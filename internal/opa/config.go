package opa

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ErrInvalidConfig is wrapped by every Config validation failure.
var ErrInvalidConfig = errors.New("invalid opa configuration")

const (
	DefaultQuery        = "data.mcpfence.decision"
	DefaultURLTimeoutMS = 500
	DefaultCLITimeoutMS = 2000
	MaxTimeoutMS        = 60000
	maxPolicyFiles      = 64
)

var queryRe = regexp.MustCompile(`^data(\.[A-Za-z_][A-Za-z0-9_]*)+$`)

// Config is the policy.opa section: either URL (REST mode) or Binary plus PolicyFiles
// (CLI mode), never both.
type Config struct {
	URL         string   `json:"url,omitempty"`
	Binary      string   `json:"binary,omitempty"`
	PolicyFiles []string `json:"policy_files,omitempty"`
	Query       string   `json:"query,omitempty"`
	TimeoutMS   int      `json:"timeout_ms,omitempty"`
}

// Validate checks the section. It is fail-closed: anything ambiguous is rejected.
func (c *Config) Validate() error {
	if c == nil {
		return nil
	}
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidConfig, fmt.Sprintf(format, a...))
	}
	if c.TimeoutMS < 0 || c.TimeoutMS > MaxTimeoutMS {
		return bad("timeout_ms must be between 1 and %d", MaxTimeoutMS)
	}
	hasURL := c.URL != ""
	hasCLI := c.Binary != "" || len(c.PolicyFiles) > 0
	switch {
	case hasURL && hasCLI:
		return bad("set either url or binary/policy_files, not both")
	case !hasURL && !hasCLI:
		return bad("url or binary with policy_files is required")
	}
	if hasURL {
		if c.Query != "" {
			return bad("query applies to binary mode only (put the rule path in url)")
		}
		return validateURL(c.URL)
	}
	if c.Binary == "" || len(c.PolicyFiles) == 0 {
		return bad("binary mode requires both binary and policy_files")
	}
	if len(c.PolicyFiles) > maxPolicyFiles {
		return bad("at most %d policy_files", maxPolicyFiles)
	}
	if hasCtl(c.Binary) || strings.HasPrefix(c.Binary, "-") {
		return bad("binary is invalid")
	}
	for i, f := range c.PolicyFiles {
		if strings.TrimSpace(f) == "" || hasCtl(f) || strings.HasPrefix(f, "-") {
			return bad("policy_files[%d] is invalid", i)
		}
	}
	if c.Query != "" && !queryRe.MatchString(c.Query) {
		return bad("query must look like data.package.rule")
	}
	return nil
}

func validateURL(raw string) error {
	bad := func(msg string) error { return fmt.Errorf("%w: url %s", ErrInvalidConfig, msg) }
	if hasCtl(raw) {
		return bad("has control characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return bad("is not a valid absolute URL")
	}
	if u.User != nil {
		return bad("must not embed credentials")
	}
	if u.Fragment != "" {
		return bad("must not have a fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
		return bad("must be https unless the host is loopback")
	}
	return bad("must use http (loopback only) or https")
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasCtl(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// ResolvePaths makes relative policy_files and a path-like binary absolute against baseDir.
// A bare binary name ("opa") is left for PATH lookup.
func (c *Config) ResolvePaths(baseDir string) {
	if c == nil || baseDir == "" {
		return
	}
	for i, f := range c.PolicyFiles {
		if f != "" && !filepath.IsAbs(f) {
			c.PolicyFiles[i] = filepath.Join(baseDir, f)
		}
	}
	if strings.ContainsAny(c.Binary, `/\`) && !filepath.IsAbs(c.Binary) {
		c.Binary = filepath.Join(baseDir, c.Binary)
	}
}

func (c *Config) timeoutMS() int {
	if c.TimeoutMS > 0 {
		return c.TimeoutMS
	}
	if c.URL != "" {
		return DefaultURLTimeoutMS
	}
	return DefaultCLITimeoutMS
}
