package config

import (
	"runtime"
	"strings"
)

// FilterEnv builds a child process environment, preserving entry order and spelling.
// Even an empty result is non-nil so exec.Cmd.Env cannot fall back to the parent.
func FilterEnv(environ, allow []string) []string {
	return filterEnv(environ, allow, runtime.GOOS == "windows")
}

func filterEnv(environ, allow []string, windows bool) []string {
	key := func(name string) string {
		if windows {
			return strings.ToUpper(name)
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
		keep[key(name)] = true
	}
	result := make([]string, 0, len(environ))
	for _, entry := range environ {
		name, _, ok := strings.Cut(entry, "=")
		if ok && name != "" && keep[key(name)] && !strings.ContainsRune(entry, '\x00') {
			result = append(result, entry)
		}
	}
	return result
}
