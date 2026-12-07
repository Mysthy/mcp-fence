package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

const (
	// TransportStdio is the default transport: a spawned child process.
	TransportStdio = "stdio"
	// TransportHTTP is the MCP Streamable HTTP transport (remote server).
	TransportHTTP = "http"

	maxURLLen = 2048
)

// reservedHeaders cannot be set through headers_from_env: the broker owns them.
var reservedHeaders = map[string]bool{
	"accept": true, "content-type": true, "content-length": true, "host": true,
	"mcp-session-id": true, "mcp-protocol-version": true, "last-event-id": true,
	"transfer-encoding": true, "connection": true, "user-agent": true,
}

// validateTransport enforces the per-transport field rules, failing closed:
// http servers carry no process fields, stdio servers carry no http fields.
func validateTransport(s Server) error {
	switch s.Transport {
	case "", TransportStdio:
		if s.URL != "" || len(s.HeadersFromEnv) > 0 {
			return fmt.Errorf("%w: server %q sets url/headers_from_env but is not transport \"http\"", ErrInvalidConfig, s.Name)
		}
		return nil
	case TransportHTTP:
	default:
		return fmt.Errorf("%w: server %q has an unknown transport", ErrInvalidConfig, s.Name)
	}
	if s.Command != "" || len(s.Args) > 0 || s.Entrypoint != "" || s.DepsLock != "" || s.NoDepsLock || len(s.EnvAllow) > 0 {
		return fmt.Errorf("%w: http server %q must not set command, args, entrypoint, deps_lock, no_deps_lock or env_allow", ErrInvalidConfig, s.Name)
	}
	// A remote server has no local process to sandbox.
	if s.Sandbox != nil {
		return fmt.Errorf("%w: http server %q must not set sandbox", ErrInvalidConfig, s.Name)
	}
	if err := validateServerURL(s.URL); err != nil {
		return fmt.Errorf("%w: http server %q: %w", ErrInvalidConfig, s.Name, err)
	}
	for name, env := range s.HeadersFromEnv {
		if !validHeaderName(name) || reservedHeaders[strings.ToLower(name)] {
			return fmt.Errorf("%w: http server %q has an invalid or reserved headers_from_env name", ErrInvalidConfig, s.Name)
		}
		if !envVarName.MatchString(env) {
			return fmt.Errorf("%w: http server %q has an invalid environment variable name in headers_from_env", ErrInvalidConfig, s.Name)
		}
	}
	return nil
}

func validateServerURL(raw string) error {
	if raw == "" || len(raw) > maxURLLen || hasControl(raw) || strings.ContainsAny(raw, " \t\\") {
		return fmt.Errorf("url is required and must be a plain absolute URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("url is not a valid absolute URL")
	}
	if u.User != nil {
		return fmt.Errorf("url must not contain credentials (use headers_from_env)")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("url must not contain a query or fragment (use headers_from_env for secrets)")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("plain http is only allowed for loopback hosts; use https")
	}
	return fmt.Errorf("url scheme must be https (or http for loopback)")
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func validHeaderName(n string) bool {
	if n == "" || len(n) > 128 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		if !(isASCIIAlnum(c) || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}
