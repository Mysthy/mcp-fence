package sandbox

import "strings"

// sbplSystemRead are read-only system locations needed to load a runtime.
var sbplSystemRead = []string{
	"/usr", "/bin", "/sbin", "/System", "/Library", "/private/etc", "/private/var/db", "/dev",
	"/Applications/Xcode.app", "/opt/homebrew", "/usr/local",
}

// SBPLProfile generates a macOS sandbox-exec (Seatbelt) profile: deny by
// default, allow exec of command only, read of system paths plus
// spec.ReadPaths/extraRead/WritePaths, write of spec.WritePaths, and network
// only when spec.Network is true. Paths must be absolute and symlink-resolved.
// The function is pure and deterministic.
func SBPLProfile(spec Spec, command string, extraRead []string) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(deny default)\n")
	b.WriteString("(allow process-fork)\n")
	b.WriteString("(allow process-exec (literal " + sbplQuote(command) + "))\n")
	b.WriteString("(allow signal (target self))\n(allow sysctl-read)\n(allow mach-lookup)\n")
	b.WriteString("(allow file-read-metadata)\n(allow file-read* (literal \"/\"))\n")
	for _, p := range sbplSystemRead {
		b.WriteString("(allow file-read* (subpath " + sbplQuote(p) + "))\n")
	}
	b.WriteString("(allow file-read* (literal " + sbplQuote(command) + "))\n")
	for _, p := range extraRead {
		b.WriteString("(allow file-read* (subpath " + sbplQuote(p) + "))\n")
	}
	for _, p := range spec.ReadPaths {
		b.WriteString("(allow file-read* (subpath " + sbplQuote(p) + "))\n")
	}
	b.WriteString("(allow file-write* (literal \"/dev/null\") (literal \"/dev/dtracehelper\") (literal \"/dev/tty\"))\n")
	for _, p := range spec.WritePaths {
		q := sbplQuote(p)
		b.WriteString("(allow file-read* (subpath " + q + "))\n")
		b.WriteString("(allow file-write* (subpath " + q + "))\n")
	}
	if spec.Network {
		b.WriteString("(allow network*)\n")
	}
	return b.String()
}

// sbplQuote renders s as an SBPL string literal. Backslash and double quote are
// escaped; control characters are dropped (config validation rejects them, this
// is defence in depth so a path can never break out of the literal).
func sbplQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '\\' || r == '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
