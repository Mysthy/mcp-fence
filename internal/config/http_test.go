package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestHTTPTransportValidation(t *testing.T) {
	const (
		pre  = `{"servers":[{"name":"r","role":"trusted",`
		post = `}]}`
	)
	for _, tc := range []struct {
		name string
		body string
		ok   bool
	}{
		{"https", `"transport":"http","url":"https://mcp.example.com/mcp"`, true},
		{"https with port and path", `"transport":"http","url":"https://mcp.example.com:8443/a/b"`, true},
		{"http loopback ipv4", `"transport":"http","url":"http://127.0.0.1:8080/mcp"`, true},
		{"http localhost", `"transport":"http","url":"http://localhost:8080/mcp"`, true},
		{"http loopback ipv6", `"transport":"http","url":"http://[::1]:8080/mcp"`, true},
		{"with headers", `"transport":"http","url":"https://x.example/mcp","headers_from_env":{"Authorization":"MCP_TOKEN"}`, true},
		{"http non-loopback", `"transport":"http","url":"http://mcp.example.com/mcp"`, false},
		{"http private ip is not loopback", `"transport":"http","url":"http://10.0.0.5/mcp"`, false},
		{"http lookalike host", `"transport":"http","url":"http://localhost.evil.com/mcp"`, false},
		{"ftp", `"transport":"http","url":"ftp://example.com/mcp"`, false},
		{"missing url", `"transport":"http"`, false},
		{"relative url", `"transport":"http","url":"/mcp"`, false},
		{"credentials in url", `"transport":"http","url":"https://u:p@example.com/mcp"`, false},
		{"query in url", `"transport":"http","url":"https://example.com/mcp?token=abc"`, false},
		{"fragment in url", `"transport":"http","url":"https://example.com/mcp#x"`, false},
		{"control char in url", `"transport":"http","url":"https://example.com/\u0001"`, false},
		{"command on http", `"transport":"http","url":"https://example.com/mcp","command":"node"`, false},
		{"args on http", `"transport":"http","url":"https://example.com/mcp","args":["x"]`, false},
		{"entrypoint on http", `"transport":"http","url":"https://example.com/mcp","entrypoint":"a.js"`, false},
		{"deps_lock on http", `"transport":"http","url":"https://example.com/mcp","deps_lock":"l.json"`, false},
		{"no_deps_lock on http", `"transport":"http","url":"https://example.com/mcp","no_deps_lock":true`, false},
		{"env_allow on http", `"transport":"http","url":"https://example.com/mcp","env_allow":["A"]`, false},
		{"unknown transport", `"transport":"ws","url":"https://example.com/mcp"`, false},
		{"reserved header", `"transport":"http","url":"https://example.com/mcp","headers_from_env":{"Mcp-Session-Id":"X"}`, false},
		{"bad header name", `"transport":"http","url":"https://example.com/mcp","headers_from_env":{"Bad Name":"X"}`, false},
		{"bad env name", `"transport":"http","url":"https://example.com/mcp","headers_from_env":{"Authorization":"a b"}`, false},
		{"url on stdio", `"command":"node","no_deps_lock":true,"url":"https://example.com/mcp"`, false},
		{"headers on stdio", `"command":"node","no_deps_lock":true,"headers_from_env":{"A":"B"}`, false},
		{"explicit stdio", `"transport":"stdio","command":"node","no_deps_lock":true`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, pre+tc.body+post)
			_, err := Load(path)
			if tc.ok && err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !tc.ok && !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Load err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestHTTPTransportBadRole(t *testing.T) {
	path := writeConfig(t, `{"servers":[{"name":"r","role":"bogus","transport":"http","url":"https://example.com/mcp"}]}`)
	if _, err := Load(path); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("err = %v", err)
	}
}

func writeConfig(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "servers.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHTTPServerRejectsSandbox(t *testing.T) {
	s := Server{Name: "remote", Transport: TransportHTTP, URL: "https://mcp.example.test/mcp", Sandbox: &Sandbox{Enabled: true}}
	if err := validateTransport(s); err == nil {
		t.Fatal("http server with sandbox accepted")
	}
}
