package policy

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// looksLikePath is the heuristic applied to strings under keys that fieldKind does not
// recognise. It errs towards "path": a false positive only subjects an unrelated
// argument to the fs_roots check, a false negative lets a path escape that check.
func looksLikePath(s string) bool {
	if s == "" {
		return false
	}
	if filepath.IsAbs(s) || s == "." || s == ".." {
		return true
	}
	switch s[0] {
	case '~':
		return s == "~" || strings.ContainsAny(s, `/\`)
	case '/':
		return true
	case '\\':
		// A leading backslash is a rooted Windows path even when it looks like a
		// backslash-u escape (ꯍ can name a directory): ambiguous values go through
		// path validation, which denies them.
		return true
	}
	if len(s) >= 2 && isASCIIAlpha(s[0]) && s[1] == ':' {
		return true
	}
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
		if strings.TrimRight(seg, " ") == ".." {
			return true
		}
		if len(seg) > 1 && seg[0] == '.' {
			return true // Dotfiles and dot-directories such as .env or .ssh/id_rsa.
		}
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isWindowsDriveRelative(s string) bool {
	if len(s) < 2 || !isASCIIAlpha(s[0]) || s[1] != ':' {
		return false
	}
	return len(s) == 2 || (s[2] != '/' && s[2] != '\\')
}

// isDeniedPathSyntax rejects UNC paths (\\host\share, //host/share, mixed slashes),
// Windows device/NT paths (\\?\, \\.\, \??\, /??/), drive-rooted paths (\Windows),
// and Windows drive-relative paths (C:a) before any filesystem I/O occurs.
func isDeniedPathSyntax(raw string) bool {
	// A leading "~" is expanded to the home directory by many servers but is a plain
	// relative name here, so the two interpretations disagree.
	if strings.HasPrefix(raw, "~") ||
		strings.HasPrefix(raw, `\`) ||
		strings.HasPrefix(raw, "//") ||
		strings.HasPrefix(raw, `/\`) ||
		strings.HasPrefix(raw, "/??/") ||
		raw == "/??" {
		return true
	}
	return isWindowsDriveRelative(raw)
}

// isShortName83 reports whether part matches a Windows 8.3 short-name pattern
// such as PROGRA~1 or SECRET~1.ENV.
func isShortName83(part string) bool {
	stem, ext, hasExt := strings.Cut(part, ".")
	if hasExt {
		if len(ext) == 0 || len(ext) > 3 || strings.Contains(ext, ".") {
			return false
		}
	}
	if len(stem) < 3 || len(stem) > 8 {
		return false
	}
	prefix, digits, ok := strings.Cut(stem, "~")
	if !ok || prefix == "" || digits == "" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}

// resolvePath resolves links before processing "..". Cleaning the whole input
// first would silently discard a symlink immediately preceding that component.
//
// Symlink TOCTOU limit: because the broker validates paths in userspace before a
// child MCP server opens them, a concurrent writer with access to a parent directory
// (especially a non-existent parent created between CheckCall and open) could swap a
// path component for a symlink after resolvePath returns. Eliminating that race
// requires OS-level containment (e.g. openat2/RESOLVE_BENEATH or container isolation).
func resolvePath(raw string) (string, error) {
	if raw == "" || strings.IndexByte(raw, 0) >= 0 || isDeniedPathSyntax(raw) {
		return "", fs.ErrInvalid
	}
	path := filepath.FromSlash(raw)
	volume := filepath.VolumeName(path)
	tail := path[len(volume):]
	sep := string(filepath.Separator)
	var base string
	if filepath.IsAbs(path) {
		base = volume + sep
	} else {
		if volume != "" || strings.HasPrefix(tail, sep) {
			return "", fs.ErrInvalid // Ambiguous Windows drive-relative or rooted path.
		}
		cwd, err := filepath.Abs(".")
		if err != nil {
			return "", err
		}
		base = cwd
	}
	if runtime.GOOS == "windows" && (strings.HasPrefix(volume, `\\`) || strings.HasPrefix(volume, `\??\`)) {
		return "", fs.ErrInvalid
	}
	hasParent := false
	parts := []string{base}
	for _, part := range strings.Split(tail, sep) {
		switch part {
		case "", ".":
		case "..":
			hasParent = true
			resolved, err := resolveExistingParent(filepath.Join(parts...))
			if err != nil {
				return "", err
			}
			parts = []string{filepath.Dir(resolved)}
		default:
			if runtime.GOOS == "windows" && (!filepath.IsLocal(part) || strings.Contains(part, ":") ||
				strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ")) {
				return "", fs.ErrInvalid
			}
			parts = append(parts, part)
		}
	}
	resolved, err := resolveExistingParent(filepath.Join(parts...))
	if err != nil {
		return "", err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return "", err
	}
	if hasParent {
		// Servers differ on whether ".." is applied lexically (filepath.Clean, Win32 path
		// normalization) or after following links (the kernel). Both interpretations must
		// identify the same target on every OS, otherwise the path is denied.
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		lexical, err := resolveExistingParent(abs)
		if err != nil {
			return "", fs.ErrInvalid
		}
		same := lexical == resolved
		if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
			same = strings.EqualFold(lexical, resolved)
		}
		if !same {
			return "", fs.ErrInvalid
		}
	}
	return resolved, nil
}

// equivalentPaths reports whether two resolved paths name the same target. Exact equality
// always qualifies. On platforms whose volumes are usually case-insensitive a case-only
// difference is accepted only when both paths exist and are the same file: the volume may
// be case-sensitive, where the two spellings are different directories.
func equivalentPaths(a, b string, foldOS bool) bool {
	if a == b {
		return true
	}
	if !foldOS || !strings.EqualFold(a, b) {
		return false
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

func resolveExistingParent(path string) (string, error) {
	parent := path
	for {
		_, err := os.Lstat(parent)
		if err == nil {
			// Lstat distinguishes a dangling symlink from a creatable path.
			resolved, err := filepath.EvalSymlinks(parent)
			if err != nil || parent == path {
				return resolved, err
			}
			info, err := os.Stat(resolved)
			if err != nil {
				return "", err
			}
			if !info.IsDir() {
				return "", fs.ErrInvalid
			}
			suffix, err := filepath.Rel(parent, path)
			if err != nil {
				return "", err
			}
			for _, part := range strings.Split(suffix, string(filepath.Separator)) {
				if isShortName83(part) {
					return "", fs.ErrInvalid
				}
			}
			return filepath.Join(resolved, suffix), nil
		}
		next := filepath.Dir(parent)
		if !errors.Is(err, fs.ErrNotExist) || next == parent {
			return "", err
		}
		parent = next
	}
}

// foldsCase reports whether volumes on this OS are usually case-insensitive.
func foldsCase() bool { return runtime.GOOS == "windows" || runtime.GOOS == "darwin" }

func within(root, path string) bool { return withinFold(root, path, foldsCase()) }

// withinFold reports whether path is root or lies below it. Components must match exactly.
// When foldOS is set, a case-only difference is accepted only if the matching prefix of
// path and root both exist and are the same file: the volume (or directory) may be
// case-sensitive, where the two spellings name different directories. Otherwise deny.
func withinFold(root, path string, foldOS bool) bool {
	if !foldOS {
		rel, err := filepath.Rel(root, path)
		return err == nil && (rel == "." || filepath.IsLocal(rel))
	}
	root, path = filepath.Clean(root), filepath.Clean(path)
	if withinPath(root, path, false) {
		return true
	}
	if !withinPath(root, path, true) {
		return false
	}
	// Case-only difference: compare the existing prefix of path that spans root.
	sep := string(filepath.Separator)
	rv, pv := filepath.VolumeName(root), filepath.VolumeName(path)
	rParts := splitPathParts(root[len(rv):], sep)
	pParts := splitPathParts(path[len(pv):], sep)
	prefix := pv + sep + strings.Join(pParts[:len(rParts)], sep)
	return equivalentPaths(root, prefix, true)
}

func withinPath(root, path string, caseInsensitive bool) bool {
	root = filepath.Clean(root)
	path = filepath.Clean(path)
	rv := filepath.VolumeName(root)
	pv := filepath.VolumeName(path)
	if caseInsensitive && !strings.EqualFold(rv, pv) || !caseInsensitive && rv != pv {
		return false
	}
	sep := string(filepath.Separator)
	rt := root[len(rv):]
	pt := path[len(pv):]
	if strings.HasPrefix(rt, sep) != strings.HasPrefix(pt, sep) {
		return false
	}
	rParts := splitPathParts(rt, sep)
	pParts := splitPathParts(pt, sep)
	if len(rParts) > len(pParts) {
		return false
	}
	for i := range rParts {
		if caseInsensitive && !strings.EqualFold(rParts[i], pParts[i]) || !caseInsensitive && rParts[i] != pParts[i] {
			return false
		}
	}
	return true
}

func splitPathParts(tail, sep string) []string {
	raw := strings.Split(tail, sep)
	parts := make([]string, 0, len(raw))
	for _, part := range raw {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	return parts
}

func protectedMatch(protectedRoot, candidate string) bool {
	foldCase := foldsCase()
	// Treat both descendants of a protected path and ancestor directories
	// containing a protected path as protected.
	if withinPath(protectedRoot, candidate, foldCase) || withinPath(candidate, protectedRoot, foldCase) {
		return true
	}
	return sameFileOverlap(protectedRoot, candidate)
}

func sameFileOverlap(a, b string) bool {
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	if errA == nil && errB == nil && os.SameFile(infoA, infoB) {
		return true
	}
	if errA == nil && hasSameFileAncestor(b, infoA) {
		return true
	}
	if errB == nil && hasSameFileAncestor(a, infoB) {
		return true
	}
	return false
}

func hasSameFileAncestor(path string, target os.FileInfo) bool {
	for cur := path; ; {
		if fi, err := os.Stat(cur); err == nil && os.SameFile(target, fi) {
			return true
		}
		next := filepath.Dir(cur)
		if next == cur {
			return false
		}
		cur = next
	}
}

func underAny(roots []string, path string) bool {
	for _, root := range roots {
		if resolved, err := resolvePath(root); err == nil && within(resolved, path) {
			return true
		}
	}
	return false
}

func (e *Engine) readsProtected(raw json.RawMessage) bool {
	if len(e.cfg.ProtectedPaths) == 0 {
		return false
	}
	args, ok := parseArgs(raw)
	var targets argumentTargets
	if !ok || !targets.collect("", args) {
		return true
	}
	for _, path := range targets.paths {
		if hasGlobMeta(path) {
			return true // A glob can expand to a protected file.
		}
		resolved, err := resolvePath(path)
		if err != nil {
			return true
		}
		for _, protected := range e.cfg.ProtectedPaths {
			root, err := resolvePath(protected)
			if err != nil || protectedMatch(root, resolved) {
				return true
			}
		}
	}
	return false
}
