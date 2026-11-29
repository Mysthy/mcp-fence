package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func raw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func check(t *testing.T, e *Engine, s *Session, c Call, rule string) {
	t.Helper()
	d := e.CheckCall(s, c)
	if d.Allow != (rule == "") || d.Rule != rule || (!d.Allow && d.Reason == "") {
		t.Fatalf("decision for %s__%s = %+v, want rule %q", c.Server, c.Tool, d, rule)
	}
}

func TestNew(t *testing.T) {
	for _, tc := range []struct {
		config string
		rule   string
	}{
		{`{}`, "host_not_allowed"},
		{`{"allowed_hosts":["example.test"]}`, ""},
	} {
		var cfg PolicyConfig
		if err := json.Unmarshal([]byte(tc.config), &cfg); err != nil {
			t.Fatal(err)
		}
		e := New(cfg)
		if len(cfg.AllowedHosts) != 0 {
			cfg.AllowedHosts[0] = "changed.test"
		}
		check(t, e, &Session{}, Call{Server: "web", Role: RoleTrusted, Args: json.RawMessage(`{"url":"https://example.test/"}`)}, tc.rule)
	}
}

func TestTaint(t *testing.T) {
	overrides := map[string]ToolOverride{
		"b__send": {Role: RoleSink},
		"a__read": {Role: RoleUntrustedReader},
	}
	e := New(PolicyConfig{ToolOverrides: overrides})
	delete(overrides, "b__send")
	readOnly := json.RawMessage(`{"readOnlyHint":true,"openWorldHint":false,"destructiveHint":false,"role":"trusted"}`)
	for _, tc := range []struct {
		name    string
		origins []string
		call    Call
		rule    string
	}{
		{"clean sink", nil, Call{Server: "b", Role: RoleSink}, ""},
		{"same server sink", []string{"a"}, Call{Server: "a", Role: RoleSink}, ""},
		{"cross server sink", []string{"a"}, Call{Server: "b", Role: RoleSink}, "cross_server_taint"},
		{"annotation cannot loosen sink", []string{"a"}, Call{Server: "b", Role: RoleSink, Annotations: readOnly}, "cross_server_taint"},
		{"annotation cannot loosen override", []string{"a"}, Call{Server: "b", Tool: "send", Role: RoleTrusted, Annotations: readOnly}, "cross_server_taint"},
		{"other tool on same server", []string{"a"}, Call{Server: "b", Tool: "list", Role: RoleTrusted}, ""},
		{"second origin", []string{"a", "b"}, Call{Server: "a", Role: RoleSink}, "cross_server_taint"},
		{"annotation tightens", []string{"a"}, Call{Server: "b", Role: RoleTrusted, Annotations: json.RawMessage(`{"openWorldHint":true}`)}, "cross_server_taint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{}
			for _, origin := range tc.origins {
				reader := Call{Server: origin, Tool: "read", Role: RoleUntrustedReader, Annotations: readOnly}
				if origin == "a" {
					reader.Role = RoleTrusted // The configured override still taints.
				}
				e.ObserveResult(s, reader, json.RawMessage(`{}`))
			}
			check(t, e, s, tc.call, tc.rule)
		})
	}
}

func TestCheckHosts(t *testing.T) {
	e := New(PolicyConfig{AllowedHosts: []string{"example.test", "local.test:8443", "::1"}})
	for _, tc := range []struct {
		target string
		rule   string
	}{
		{"https://EXAMPLE.test:443/a?b=c", ""},
		{"http://[::1]:9000/", ""},
		{"https://local.test:8443/", ""},
		{"https://local.test:8444/", "host_not_allowed"},
		{"https://example.test.evil.test", "host_not_allowed"},
		{"https://example.test@elsewhere.test/", "host_not_allowed"},
		{"/relative", "host_not_allowed"},
		{"http://%zz/", "host_not_allowed"},
	} {
		t.Run(tc.target, func(t *testing.T) {
			args := raw(t, map[string]any{"request": map[string]any{"urls": []string{tc.target}}})
			check(t, e, &Session{}, Call{Server: "net", Role: RoleTrusted, Args: args}, tc.rule)
		})
	}
}

func TestInvalidCall(t *testing.T) {
	e := New(PolicyConfig{})
	for _, tc := range []struct {
		args string
		role Role
		rule string
	}{
		{"", RoleTrusted, ""},
		{"{}", RoleTrusted, ""},
		{"{}", "unknown", "invalid_role"},
		{"null", RoleTrusted, "invalid_arguments"},
		{"{} {}", RoleTrusted, "invalid_arguments"},
		{`{"path":false}`, RoleTrusted, "invalid_arguments"},
		{`{"path":{}}`, RoleTrusted, "invalid_arguments"},
		{`{"file_name":"relative.txt"}`, RoleTrusted, "path_outside_roots"},
		{`{"nested":{"endpoint":"https://example.test/"}}`, RoleTrusted, "host_not_allowed"},
		{`{"path":"file"}`, RoleTrusted, "path_outside_roots"},
		{`{"url":"https://example.test/"}`, RoleTrusted, "host_not_allowed"},
	} {
		check(t, e, &Session{}, Call{Server: "a", Role: tc.role, Args: json.RawMessage(tc.args)}, tc.rule)
	}
}

func TestCheckPaths(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	sep := string(filepath.Separator)
	cases := []struct {
		path string
		rule string
	}{
		{root, ""},
		{filepath.Join(root, "new", "target"), ""},
		{root + sep + "sub" + sep + ".." + sep + "sibling", ""},
		{root + sep + ".." + sep + "escape", "path_outside_roots"},
		{filepath.Join(parent, "root-other", "file"), "path_outside_roots"},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases, struct{ path, rule string }{filepath.Join(parent, "ROOT", "new"), ""})
	}
	e := New(PolicyConfig{FSRoots: []string{root}})
	for _, tc := range cases {
		args := raw(t, map[string]any{"options": map[string]any{"paths": []string{root, tc.path}}})
		check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args}, tc.rule)
	}
}

func TestSymlinks(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	outside := filepath.Join(parent, "other", "dir")
	inside := filepath.Join(root, "dir")
	for _, dir := range []string{inside, outside} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create test symlink: %v", err)
		}
		t.Fatal(err)
	}
	dangling := filepath.Join(root, "dangling")
	if err := os.Symlink(filepath.Join(parent, "missing"), dangling); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(inside, alias); err != nil {
		t.Fatal(err)
	}
	e := New(PolicyConfig{FSRoots: []string{root}, ProtectedPaths: []string{inside}})
	sep := string(filepath.Separator)
	for _, tc := range []struct {
		path string
		rule string
	}{
		{link, "path_outside_roots"},
		{filepath.Join(link, "missing", "child"), "path_outside_roots"},
		{link + sep + ".." + sep + "sibling", "path_outside_roots"},
		{filepath.Join(dangling, "missing"), "path_outside_roots"},
		{filepath.Join(alias, "missing"), ""},
	} {
		args := raw(t, map[string]string{"path": tc.path})
		check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args}, tc.rule)
	}
	s := &Session{}
	e.ObserveResult(s, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": alias})}, raw(t, "protected value"))
	check(t, e, s, Call{Server: "fs", Role: RoleTrusted, Args: json.RawMessage(`{"text":"protected value"}`)}, "secret_egress")
}

func TestObserveProtected(t *testing.T) {
	root := t.TempDir()
	protected := filepath.Join(root, "private")
	e := New(PolicyConfig{FSRoots: []string{root}, ProtectedPaths: []string{protected}})
	for _, tc := range []struct {
		path string
		role Role
		rule string
	}{
		{protected, RoleTrusted, "secret_egress"},
		{filepath.Join(protected, "new"), RoleUntrustedReader, "secret_egress"},
		{protected + "-other", RoleTrusted, ""},
		{filepath.Join(root, "public"), RoleSensitiveReader, "secret_egress"},
	} {
		s := &Session{}
		reader := Call{Server: "a", Role: tc.role, Args: raw(t, map[string]string{"filePath": tc.path})}
		e.ObserveResult(s, reader, json.RawMessage(`{"content":[{"text":"private text"}]}`))
		check(t, e, s, Call{Server: "a", Role: RoleTrusted, Args: json.RawMessage(`{"text":"private text"}`)}, tc.rule)
	}
}

func TestConcurrentSession(t *testing.T) {
	e := New(PolicyConfig{})
	s := &Session{}
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		value := fmt.Sprintf("private-%03d", i)
		result := raw(t, value)
		args := raw(t, map[string]string{"text": value})
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := Call{Server: "a", Role: RoleSensitiveReader}
			e.ObserveResult(s, c, result)
			e.ObserveResult(s, Call{Server: "a", Role: RoleUntrustedReader}, json.RawMessage(`{}`))
			if d := e.CheckCall(s, Call{Server: "b", Role: RoleSink}); d.Allow || d.Rule != "cross_server_taint" {
				t.Errorf("concurrent taint check = %+v", d)
			}
			c.Args = args
			if d := e.CheckCall(s, c); d.Allow || d.Rule != "secret_egress" {
				t.Errorf("concurrent secret check = %+v", d)
			}
		}()
	}
	wg.Wait()
}
