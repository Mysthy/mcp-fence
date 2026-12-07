package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"
)

var ErrLockfile = errors.New("invalid or inaccessible lockfile")

var digestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type ServerEntry struct {
	Name             string            `json:"name"`
	EntrypointSHA256 string            `json:"entrypoint_sha256"`
	DepsLockSHA256   string            `json:"deps_lock_sha256"`
	ToolsSHA256      string            `json:"tools_sha256"`
	Tools            map[string]string `json:"tools"`
	// URL is set only for transport "http" servers (Streamable HTTP). Such an
	// entry has no entrypoint/deps digests; a changed URL is drift. It is the
	// last field so existing unkeyed literals keep compiling.
	URL string `json:"url,omitempty"`
}

type Lock struct {
	Version int                    `json:"version"`
	Servers map[string]ServerEntry `json:"servers"`
}

// Load reads a v1 lockfile. Match field names exactly so differently cased
// aliases cannot overwrite pins during decoding.
func Load(path string) (*Lock, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	value, err := parseJSON(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	root, _ := value.(map[string]any)
	servers, ok := root["servers"].(map[string]any)
	if _, hasVersion := root["version"]; !ok || !hasVersion || len(root) != 2 {
		return nil, fmt.Errorf("%w: expected version 1 and a servers object", ErrLockfile)
	}
	// Read the integer from its original spelling: float64 rounding can turn
	// a fractional version such as 1.00000000000000001 into exactly 1.
	var header struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &header); err != nil || header.Version != 1 {
		return nil, fmt.Errorf("%w: expected version 1 and a servers object", ErrLockfile)
	}
	lock := &Lock{Version: 1, Servers: make(map[string]ServerEntry, len(servers))}
	for name, value := range servers {
		entry, err := decodeEntry(value)
		if err != nil {
			return nil, err
		}
		if err := validateEntry(name, entry); err != nil {
			return nil, err
		}
		lock.Servers[name] = entry
	}
	return lock, nil
}

func validateEntry(key string, entry ServerEntry) error {
	if key == "" || entry.Name == "" {
		return fmt.Errorf("%w: empty server name", ErrLockfile)
	}
	if entry.Name != key {
		return fmt.Errorf("%w: server entry name %q does not match key %q", ErrLockfile, entry.Name, key)
	}
	// Marshal would silently replace malformed Go strings (including map keys).
	if !utf8.ValidString(key) || !utf8.ValidString(entry.Name) ||
		!utf8.ValidString(entry.EntrypointSHA256) || !utf8.ValidString(entry.DepsLockSHA256) ||
		!utf8.ValidString(entry.ToolsSHA256) {
		return fmt.Errorf("%w: invalid Unicode in server entry", ErrLockfile)
	}
	if entry.URL != "" {
		// Transport "http": the pinned identity is the URL plus the tools hash.
		// Empty entrypoint/deps digests are allowed only for such entries.
		if !utf8.ValidString(entry.URL) || len(entry.URL) > 2048 || strings.ContainsAny(entry.URL, "\x00\r\n\t ") {
			return fmt.Errorf("%w: server %q has an invalid url", ErrLockfile, key)
		}
		if entry.EntrypointSHA256 != "" || entry.DepsLockSHA256 != "" {
			return fmt.Errorf("%w: http server %q must not carry entrypoint or deps digests", ErrLockfile, key)
		}
	} else if !digestRe.MatchString(entry.EntrypointSHA256) {
		return fmt.Errorf("%w: server %q has an invalid entrypoint_sha256 (want 64 lowercase hex)", ErrLockfile, key)
	}
	// An empty deps digest is allowed: it records an explicit no_deps_lock opt-out.
	if entry.DepsLockSHA256 != "" && !digestRe.MatchString(entry.DepsLockSHA256) {
		return fmt.Errorf("%w: server %q has an invalid deps_lock_sha256 (want 64 lowercase hex)", ErrLockfile, key)
	}
	if !digestRe.MatchString(entry.ToolsSHA256) {
		return fmt.Errorf("%w: server %q has an invalid tools_sha256 (want 64 lowercase hex)", ErrLockfile, key)
	}
	for tool, digest := range entry.Tools {
		if tool == "" {
			return fmt.Errorf("%w: empty tool name", ErrLockfile)
		}
		if digest == "" {
			return fmt.Errorf("%w: empty tool digest", ErrLockfile)
		}
		if !utf8.ValidString(tool) || !utf8.ValidString(digest) {
			return fmt.Errorf("%w: invalid Unicode in tool entry", ErrLockfile)
		}
		if !digestRe.MatchString(digest) {
			return fmt.Errorf("%w: invalid digest for tool %q (want 64 lowercase hex)", ErrLockfile, tool)
		}
	}
	return nil
}

func decodeEntry(value any) (ServerEntry, error) {
	obj, ok := value.(map[string]any)
	if !ok {
		return ServerEntry{}, fmt.Errorf("%w: expected server object", ErrLockfile)
	}
	var entry ServerEntry
	for key, value := range obj {
		if key == "tools" {
			if value == nil {
				continue // a nil map saved by Go
			}
			tools, ok := value.(map[string]any)
			if !ok {
				return ServerEntry{}, fmt.Errorf("%w: expected tool hash map", ErrLockfile)
			}
			entry.Tools = make(map[string]string, len(tools))
			for name, digest := range tools {
				s, ok := digest.(string)
				if !ok {
					return ServerEntry{}, fmt.Errorf("%w: expected tool hash string", ErrLockfile)
				}
				entry.Tools[name] = s
			}
			continue
		}
		s, ok := value.(string)
		if !ok {
			return ServerEntry{}, fmt.Errorf("%w: expected server field string", ErrLockfile)
		}
		switch key {
		case "name":
			entry.Name = s
		case "entrypoint_sha256":
			entry.EntrypointSHA256 = s
		case "deps_lock_sha256":
			entry.DepsLockSHA256 = s
		case "url":
			entry.URL = s
		case "tools_sha256":
			entry.ToolsSHA256 = s
		default:
			return ServerEntry{}, fmt.Errorf("%w: unknown server field", ErrLockfile)
		}
	}
	return entry, nil
}

// Save writes canonical JSON atomically via a temporary file in the destination
// directory and verifies the written bytes. The lockfile stores integrity data
// (server names and SHA-256 digests), not secrets: on POSIX systems the file is
// written with mode 0600 (tightening permissions when replacing an existing
// file), while on Windows/NTFS POSIX mode bits are ignored and the file relies
// on the parent directory's inherited ACL.
func (l *Lock) Save(path string) error {
	if path == "" {
		return fmt.Errorf("%w: empty path", ErrLockfile)
	}
	if l == nil || l.Version != 1 || l.Servers == nil {
		return fmt.Errorf("%w: expected version 1 and a servers map", ErrLockfile)
	}
	for name, entry := range l.Servers {
		if err := validateEntry(name, entry); err != nil {
			return err
		}
	}
	data, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	data, err = Canonicalize(data)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	clean := filepath.Clean(path)
	f, err := os.CreateTemp(filepath.Dir(clean), ".mcp-lock-*")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	tmpName := f.Name()
	defer os.Remove(tmpName)
	if err = f.Chmod(0600); err == nil {
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
	}
	closeErr := f.Close()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, closeErr)
	}
	if err := os.Rename(tmpName, clean); err != nil {
		if runtime.GOOS == "windows" {
			if info, statErr := os.Lstat(clean); statErr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0200 == 0 {
				if chmodErr := os.Chmod(clean, info.Mode().Perm()|0200); chmodErr == nil {
					err = os.Rename(tmpName, clean)
					if err != nil {
						_ = os.Chmod(clean, info.Mode().Perm())
					}
				}
			}
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrLockfile, err)
		}
	}
	written, err := os.ReadFile(clean)
	if err != nil {
		return fmt.Errorf("%w: verify written lockfile: %w", ErrLockfile, err)
	}
	if !bytes.Equal(written, data) {
		return fmt.Errorf("%w: written lockfile contents mismatch", ErrLockfile)
	}
	return nil
}
