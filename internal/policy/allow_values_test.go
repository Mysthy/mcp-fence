package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAllowValuesGlobPath(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	lit := filepath.Join(root, "src", "[id].js")
	e := New(PolicyConfig{
		FSRoots:     []string{root},
		AllowValues: []AllowValue{{Tool: "fs__read_file", Key: "path", Value: lit}},
	})
	call := func(tool, key, v string) Call {
		return Call{Server: "fs", Tool: tool, Role: RoleTrusted, Args: raw(t, map[string]string{key: v})}
	}
	check(t, e, &Session{}, call("read_file", "path", lit), "")
	// Exact match only: another glob, another key, another tool stay denied.
	check(t, e, &Session{}, call("read_file", "path", filepath.Join(root, "src", "[ix].js")), "path_outside_roots")
	check(t, e, &Session{}, call("read_file", "file", lit), "path_outside_roots")
	check(t, e, &Session{}, call("write_file", "path", lit), "path_outside_roots")
	check(t, e, &Session{}, call("read_file", "path", lit+"x"), "path_outside_roots")
	// The roots are still enforced for an allowed value.
	outside := filepath.Join(t.TempDir(), "[id].js")
	e2 := New(PolicyConfig{
		FSRoots:     []string{root},
		AllowValues: []AllowValue{{Tool: "fs__read_file", Value: outside}},
	})
	check(t, e2, &Session{}, call("read_file", "path", outside), "path_outside_roots")
}

func TestAllowValuesHosts(t *testing.T) {
	e := New(PolicyConfig{
		AllowedHosts: []string{"api.example.com"},
		AllowValues: []AllowValue{
			{Tool: "web__fetch", Key: "endpoint", Value: "internal-svc"},
			{Tool: "web__fetch", Value: "https://docs.example.org/x"},
		},
	})
	call := func(k, v string) Call {
		return Call{Server: "web", Tool: "fetch", Role: RoleTrusted, Args: raw(t, map[string]string{k: v})}
	}
	check(t, e, &Session{}, call("endpoint", "internal-svc"), "")
	check(t, e, &Session{}, call("endpoint", "other-svc"), "host_not_allowed")
	check(t, e, &Session{}, call("host", "internal-svc"), "host_not_allowed") // key-scoped
	check(t, e, &Session{}, call("url", "https://docs.example.org/x"), "")
	check(t, e, &Session{}, call("url", "https://docs.example.org/y"), "host_not_allowed")
}

// An allowed value is still a sink and never clears secret_egress.
func TestAllowValuesDoNotBypassFlowRules(t *testing.T) {
	e := New(PolicyConfig{
		AllowValues: []AllowValue{{Tool: "web__fetch", Key: "url", Value: "https://docs.example.org/x"}},
	})
	call := Call{Server: "web", Tool: "fetch", Role: RoleTrusted, Args: raw(t, map[string]string{"url": "https://docs.example.org/x"})}

	s := &Session{}
	check(t, e, s, Call{Server: "other", Role: RoleUntrustedReader}, "")
	check(t, e, s, call, "cross_server_taint")

	s = &Session{}
	observeSensitive(t, e, s, "API_KEY=zz9last0secret7value")
	check(t, e, s, Call{Server: "web", Tool: "fetch", Role: RoleTrusted,
		Args: raw(t, map[string]string{"url": "https://docs.example.org/x", "body": "zz9last0secret7value"})}, "secret_egress")
	// The allowed value itself carrying a watched secret is denied too.
	s = &Session{}
	observeSensitive(t, e, s, "https://docs.example.org/x")
	check(t, e, s, call, "secret_egress")
}

func TestAllowValuesMalformedFailsClosed(t *testing.T) {
	for _, av := range []AllowValue{
		{Tool: "fetch", Value: "x"},
		{Tool: "web__fetch"},
		{Tool: "web__", Value: "x"},
		{Tool: "__fetch", Value: "x"},
	} {
		e := New(PolicyConfig{AllowValues: []AllowValue{av}})
		check(t, e, &Session{}, Call{Server: "web", Tool: "fetch", Role: RoleTrusted}, "invalid_config")
	}
}
