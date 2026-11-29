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

func looksLikePath(s string) bool {
	return filepath.IsAbs(s) || s == ".." || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "./") || strings.HasPrefix(s, `..\`) || strings.HasPrefix(s, `.\`)
}

// resolvePath resolves links before processing "..". Cleaning the whole input
// first would silently discard a symlink immediately preceding that component.
func resolvePath(path string) (string, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return "", fs.ErrInvalid
	}
	path = filepath.FromSlash(path)
	volume := filepath.VolumeName(path)
	tail := path[len(volume):]
	sep := string(filepath.Separator)
	var base string
	if filepath.IsAbs(path) {
		base = volume + sep
	} else {
		if volume != "" || strings.HasPrefix(tail, sep) {
			return "", fs.ErrInvalid // Ambiguous Windows drive-relative path.
		}
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		base = cwd
	}
	if runtime.GOOS == "windows" && (strings.HasPrefix(volume, `\\?\`) ||
		strings.HasPrefix(volume, `\\.\`) || strings.HasPrefix(volume, `\??\`)) {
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
	if runtime.GOOS == "windows" && hasParent {
		// Win32 callers may normalize dot components before following reparse points.
		// Both interpretations must identify the same target.
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		lexical, err := resolveExistingParent(abs)
		if err != nil || !strings.EqualFold(lexical, resolved) {
			return "", fs.ErrInvalid
		}
	}
	return resolved, nil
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
			return filepath.Join(resolved, suffix), nil
		}
		next := filepath.Dir(parent)
		if !errors.Is(err, fs.ErrNotExist) || next == parent {
			return "", err
		}
		parent = next
	}
}

func within(root, path string) bool {
	// Rel compares whole components and uses case-insensitive matching on Windows.
	rel, err := filepath.Rel(root, path)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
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
		resolved, err := resolvePath(path)
		if err != nil {
			return true
		}
		for _, protected := range e.cfg.ProtectedPaths {
			root, err := resolvePath(protected)
			if err != nil || within(root, resolved) {
				return true
			}
		}
	}
	return false
}
