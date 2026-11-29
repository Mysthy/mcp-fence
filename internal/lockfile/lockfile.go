package lockfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unicode/utf8"
)

var ErrLockfile = errors.New("invalid or inaccessible lockfile")

type ServerEntry struct {
	Name             string            `json:"name"`
	EntrypointSHA256 string            `json:"entrypoint_sha256"`
	DepsLockSHA256   string            `json:"deps_lock_sha256"`
	ToolsSHA256      string            `json:"tools_sha256"`
	Tools            map[string]string `json:"tools"`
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
		lock.Servers[name] = entry
	}
	return lock, nil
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
		case "tools_sha256":
			entry.ToolsSHA256 = s
		default:
			return ServerEntry{}, fmt.Errorf("%w: unknown server field", ErrLockfile)
		}
	}
	return entry, nil
}

// Save writes canonical JSON via a private file in the destination directory.
// Replacing the file also tightens permissions on a previously public lockfile.
func (l *Lock) Save(path string) error {
	if l == nil || l.Version != 1 || l.Servers == nil {
		return fmt.Errorf("%w: expected version 1 and a servers map", ErrLockfile)
	}
	// Marshal would silently replace malformed Go strings (including map keys).
	for name, entry := range l.Servers {
		if !utf8.ValidString(name) || !utf8.ValidString(entry.Name) ||
			!utf8.ValidString(entry.EntrypointSHA256) || !utf8.ValidString(entry.DepsLockSHA256) ||
			!utf8.ValidString(entry.ToolsSHA256) {
			return fmt.Errorf("%w: invalid Unicode in server entry", ErrLockfile)
		}
		for tool, digest := range entry.Tools {
			if !utf8.ValidString(tool) || !utf8.ValidString(digest) {
				return fmt.Errorf("%w: invalid Unicode in tool entry", ErrLockfile)
			}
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
	f, err := os.CreateTemp(filepath.Dir(path), ".mcp-lock-*")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	closeErr := f.Close()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	if closeErr != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, closeErr)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("%w: %w", ErrLockfile, err)
	}
	return nil
}
