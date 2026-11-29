package config

import (
	"runtime"
	"strings"
)

// FilterEnv builds a child process environment, deduplicating keys (keeping the last
// entry for each key) in deterministic order while preserving spelling.
// Even an empty result is non-nil so exec.Cmd.Env cannot fall back to the parent.
func FilterEnv(environ, allow []string) []string {
	return filterEnv(environ, allow, runtime.GOOS == "windows")
}

func filterEnv(environ, allow []string, windows bool) []string {
	key := func(name string) string {
		if windows {
			return upperASCII(name)
		}
		return name
	}
	// Only these six non-secret names are implicit. Every other name,
	// including AWS_* and *_TOKEN/SECRET/KEY, requires a literal match.
	keep := map[string]bool{
		"PATH": true, "SYSTEMROOT": true, "TEMP": true,
		"TMP": true, "HOME": true, "USERPROFILE": true,
	}
	for _, name := range allow {
		if name == "" || strings.ContainsAny(name, "=\x00") {
			continue
		}
		keep[key(name)] = true
	}
	result := make([]string, 0, len(environ))
	index := make(map[string]int, len(environ))
	for _, entry := range environ {
		name, _, ok := strings.Cut(entry, "=")
		if !ok || name == "" || strings.ContainsRune(entry, '\x00') {
			continue
		}
		k := key(name)
		if !keep[k] {
			continue
		}
		if pos, dup := index[k]; dup {
			result[pos] = entry
			continue
		}
		index[k] = len(result)
		result = append(result, entry)
	}
	return result
}

func upperASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c - ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}
