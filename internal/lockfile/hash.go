package lockfile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var (
	ErrHashFile  = errors.New("cannot hash file")
	ErrToolsList = errors.New("invalid tools/list result")
)

// HashFile computes the lowercase SHA-256 hex digest of a regular file's raw bytes.
func HashFile(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: empty path", ErrHashFile)
	}
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrHashFile, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: not a regular file", ErrHashFile)
	}
	f, err := os.Open(clean)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrHashFile, err)
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrHashFile, err)
	}
	if !finfo.Mode().IsRegular() {
		return "", fmt.Errorf("%w: not a regular file", ErrHashFile)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("%w: %w", ErrHashFile, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// HashTools pins the whole result (including array order and result metadata)
// and each complete tool definition, including unknown extension properties.
func HashTools(toolsListResult json.RawMessage) (total string, perTool map[string]string, err error) {
	value, err := parseJSON(toolsListResult)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrToolsList, err)
	}
	result, _ := value.(map[string]any)
	items, ok := result["tools"].([]any)
	if !ok {
		return "", nil, fmt.Errorf("%w: expected a tools array", ErrToolsList)
	}
	perTool = make(map[string]string, len(items))
	for i, item := range items {
		tool, _ := item.(map[string]any)
		name, _ := tool["name"].(string)
		if name == "" {
			return "", nil, fmt.Errorf("%w: missing or invalid name at index %d", ErrToolsList, i)
		}
		if _, exists := perTool[name]; exists {
			return "", nil, fmt.Errorf("%w: duplicate tool name at index %d", ErrToolsList, i)
		}
		perTool[name] = canonicalHash(tool)
	}
	return canonicalHash(result), perTool, nil
}

func canonicalHash(value any) string {
	sum := sha256.Sum256(appendCanonical(nil, value))
	return hex.EncodeToString(sum[:])
}
