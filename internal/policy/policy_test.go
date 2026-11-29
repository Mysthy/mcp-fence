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
	e := New(PolicyConfig{AllowedHosts: []string{"example.test", "local.test:8443", "::1", "[::1]:9000"}})
	for _, tc := range []struct {
		target string
		rule   string
	}{
		{"https://EXAMPLE.test:443/a?b=c", ""},
		{"http://example.test:80/", ""},
		{"https://example.test./", ""},
		{"http://[::1]/", ""},
		{"http://[::1]:80/", ""},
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

func TestURLBypasses(t *testing.T) {
	e := New(PolicyConfig{AllowedHosts: []string{"example.test", "::1", "local.test:8443"}})
	for _, tc := range []struct {
		name   string
		target string
		rule   string
	}{
		{"file scheme with allowed host", "file://example.test/etc/passwd", "host_not_allowed"},
		{"file scheme triple slash", "file:///etc/passwd", "host_not_allowed"},
		{"gopher scheme", "gopher://example.test/1", "host_not_allowed"},
		{"protocol relative", "//example.test/path", "host_not_allowed"},
		{"double at userinfo", "https://user@evil@example.test/", "host_not_allowed"},
		{"userinfo on allowed host", "https://user@example.test/", "host_not_allowed"},
		{"port on portless host", "https://example.test:8443/", "host_not_allowed"},
		{"port on portless ipv6", "http://[::1]:9000/", "host_not_allowed"},
		{"http default port on https", "https://example.test:80/", "host_not_allowed"},
		{"https default port on http", "http://example.test:443/", "host_not_allowed"},
		{"empty explicit port", "https://example.test:/", "host_not_allowed"},
		{"leading zero port", "https://example.test:0443/", "host_not_allowed"},
		{"single trailing dot allowed", "https://example.test./", ""},
		{"uppercase trailing dot allowed", "https://EXAMPLE.TEST./", ""},
		{"double trailing dot denied", "https://example.test../", "host_not_allowed"},
		{"disallowed host trailing dot", "https://evil.test./", "host_not_allowed"},
		{"percent encoded dot in host", "https://example%2etest/", "host_not_allowed"},
		{"backslash after scheme", `https:\evil`, "host_not_allowed"},
		{"backslash allowed host", `https:\example.test`, "host_not_allowed"},
		{"leading space url", " https://example.test/", "host_not_allowed"},
		{"trailing space url", "https://example.test/ ", "host_not_allowed"},
		{"port required when allowlisted with port", "https://local.test/", "host_not_allowed"},
		{"default https port allowed", "https://example.test:443/", ""},
		{"default http port allowed", "http://example.test:80/", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := raw(t, map[string]string{"url": tc.target})
			check(t, e, &Session{}, Call{Server: "net", Role: RoleTrusted, Args: args}, tc.rule)
		})
	}

	// Non-URL field names must also reject URL bypass inputs.
	for _, target := range []string{
		"file://example.test/etc/passwd",
		"gopher://example.test/1",
		"https://user@evil@example.test/",
		"https://example.test:8443/",
		"https://example%2etest/",
		`https:\evil`,
		" https://example.test/",
	} {
		t.Run("non-url-field/"+target, func(t *testing.T) {
			args := raw(t, map[string]string{"endpoint": target})
			check(t, e, &Session{}, Call{Server: "net", Role: RoleTrusted, Args: args}, "host_not_allowed")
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

func TestPathBypasses(t *testing.T) {
	root := t.TempDir()
	e := New(PolicyConfig{FSRoots: []string{root}})
	bypassPaths := []struct {
		name string
		path string
	}{
		{"unc double backslash", `\\host\share`},
		{"unc with file", `\\host\share\file.txt`},
		{"unc single backslash", `\host\share`},
		{"unc double slash", `//host/share`},
		{"unc mixed slash", `\/host/share`},
		{"unc mixed backslash", `/\host\share`},
		{"drive relative", `C:a`},
		{"drive relative bare", `C:`},
		{"rooted windows", `\Windows`},
		{"rooted windows sub", `\Windows\System32`},
		{"nt prefix", `\??\C:\Windows`},
		{"nt forward prefix", `/??/C:/Windows`},
		{"win32 device prefix", `\\?\C:\Windows`},
		{"win32 pipe prefix", `\\.\pipe\test`},
		{"short name 8.3 file", filepath.Join(root, "SECRET~1.ENV")},
		{"short name 8.3 dir", filepath.Join(root, "PROGRA~1")},
	}
	for _, tc := range bypassPaths {
		t.Run("path/"+tc.name, func(t *testing.T) {
			args := raw(t, map[string]string{"path": tc.path})
			check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args}, "path_outside_roots")
		})
		t.Run("target/"+tc.name, func(t *testing.T) {
			args := raw(t, map[string]string{"target": tc.path})
			check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args}, "path_outside_roots")
		})
	}

	// Relative paths resolve via filepath.Abs before root checks, while special syntax stays denied.
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	cwdEngine := New(PolicyConfig{FSRoots: []string{cwd}})
	check(t, cwdEngine, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": "."})}, "")
	check(t, cwdEngine, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": "policy.go"})}, "")
	for _, denied := range []string{"..", `C:a`, `\Windows`, `\\host\share`, `\??\C:\Windows`} {
		check(t, cwdEngine, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": denied})}, "path_outside_roots")
	}
}

func TestProtectedPathsRegression(t *testing.T) {
	ws := t.TempDir()
	privDir := filepath.Join(ws, "private")
	pubDir := filepath.Join(ws, "public")
	for _, d := range []string{privDir, pubDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	envFile := filepath.Join(ws, ".env")
	privFile := filepath.Join(privDir, "creds.env")
	if err := os.WriteFile(envFile, []byte("TOKEN=topsecret123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privFile, []byte("API_KEY=hardlink9876\n"), 0600); err != nil {
		t.Fatal(err)
	}

	t.Run("descendant of protected dir", func(t *testing.T) {
		e := New(PolicyConfig{FSRoots: []string{ws}, ProtectedPaths: []string{ws}})
		s := &Session{}
		e.ObserveResult(s, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": envFile})}, raw(t, "descendant-secret"))
		check(t, e, s, Call{Server: "fs", Role: RoleTrusted, Args: json.RawMessage(`{"text":"descendant-secret"}`)}, "secret_egress")
	})

	t.Run("ancestor directory containing protected file", func(t *testing.T) {
		e := New(PolicyConfig{FSRoots: []string{ws}, ProtectedPaths: []string{envFile}})
		s := &Session{}
		e.ObserveResult(s, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"dir": ws})}, raw(t, "ancestor-dir-secret"))
		check(t, e, s, Call{Server: "fs", Role: RoleTrusted, Args: json.RawMessage(`{"text":"ancestor-dir-secret"}`)}, "secret_egress")
	})

	t.Run("unrelated sibling directory not protected", func(t *testing.T) {
		e := New(PolicyConfig{FSRoots: []string{ws}, ProtectedPaths: []string{privFile}})
		s := &Session{}
		e.ObserveResult(s, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"dir": pubDir})}, raw(t, "public-dir-value"))
		check(t, e, s, Call{Server: "fs", Role: RoleTrusted, Args: json.RawMessage(`{"text":"public-dir-value"}`)}, "")
	})

	t.Run("hardlink detected via os.SameFile", func(t *testing.T) {
		hardlink := filepath.Join(pubDir, "alias.txt")
		if err := os.Link(privFile, hardlink); err != nil {
			t.Skipf("cannot create hardlink: %v", err)
		}
		e := New(PolicyConfig{FSRoots: []string{ws}, ProtectedPaths: []string{privFile}})
		s := &Session{}
		e.ObserveResult(s, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": hardlink})}, raw(t, "hardlink9876"))
		check(t, e, s, Call{Server: "fs", Role: RoleTrusted, Args: json.RawMessage(`{"text":"hardlink9876"}`)}, "secret_egress")
	})

	t.Run("case-insensitive helper", func(t *testing.T) {
		if !withinPath(filepath.Join(ws, "Private"), filepath.Join(ws, "private", "a.txt"), true) {
			t.Fatal("expected case-insensitive descendant match")
		}
		if !withinPath(filepath.Join(ws, "PRIVATE"), filepath.Join(ws, "private"), true) {
			t.Fatal("expected case-insensitive exact match")
		}
		if withinPath(filepath.Join(ws, "private"), filepath.Join(ws, "private-other"), true) {
			t.Fatal("unexpected match for sibling prefix")
		}
	})

	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Run("case variant protected read", func(t *testing.T) {
			e := New(PolicyConfig{FSRoots: []string{ws}, ProtectedPaths: []string{privDir}})
			s := &Session{}
			variant := filepath.Join(ws, "PRIVATE", "new.txt")
			e.ObserveResult(s, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": variant})}, raw(t, "case-variant-secret"))
			check(t, e, s, Call{Server: "fs", Role: RoleTrusted, Args: json.RawMessage(`{"text":"case-variant-secret"}`)}, "secret_egress")
		})
		t.Run("non-existent case variant protected read", func(t *testing.T) {
			missingProt := filepath.Join(ws, "future_secret")
			e := New(PolicyConfig{FSRoots: []string{ws}, ProtectedPaths: []string{missingProt}})
			s := &Session{}
			variant := filepath.Join(ws, "FUTURE_SECRET", "token.txt")
			e.ObserveResult(s, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": variant})}, raw(t, "future-case-secret"))
			check(t, e, s, Call{Server: "fs", Role: RoleTrusted, Args: json.RawMessage(`{"text":"future-case-secret"}`)}, "secret_egress")
		})
	}
}

func TestPipelinedTaint(t *testing.T) {
	e := New(PolicyConfig{AllowedHosts: []string{"example.test"}})

	t.Run("untrusted reader taints at CheckCall time", func(t *testing.T) {
		s := &Session{}
		check(t, e, s, Call{Server: "a", Role: RoleUntrustedReader}, "")
		// Pipelined sink arrives before ObserveResult is called.
		check(t, e, s, Call{Server: "b", Role: RoleSink}, "cross_server_taint")
		// Same-server sink remains allowed.
		check(t, e, s, Call{Server: "a", Role: RoleSink}, "")
	})

	t.Run("denied untrusted reader does not taint", func(t *testing.T) {
		s := &Session{}
		check(t, e, s, Call{Server: "a", Role: RoleUntrustedReader, Args: json.RawMessage(`{"url":"https://evil.test/"}`)}, "host_not_allowed")
		check(t, e, s, Call{Server: "b", Role: RoleSink}, "")
	})

	t.Run("openWorldHint taints at CheckCall time", func(t *testing.T) {
		s := &Session{}
		check(t, e, s, Call{Server: "a", Role: RoleTrusted, Annotations: json.RawMessage(`{"openWorldHint":true}`)}, "")
		check(t, e, s, Call{Server: "b", Role: RoleSink}, "cross_server_taint")
	})

	t.Run("concurrent pipelined calls", func(t *testing.T) {
		s := &Session{}
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				_ = e.CheckCall(s, Call{Server: "a", Role: RoleUntrustedReader})
			}()
			go func() {
				defer wg.Done()
				_ = e.CheckCall(s, Call{Server: "b", Role: RoleSink})
			}()
		}
		wg.Wait()
		check(t, e, s, Call{Server: "b", Role: RoleSink}, "cross_server_taint")
	})
}

func TestOverrideKeyNoCollision(t *testing.T) {
	e := New(PolicyConfig{
		ToolOverrides: map[string]ToolOverride{
			"a__b__c": {Role: RoleSink},
		},
	})
	s := &Session{}
	e.ObserveResult(s, Call{Server: "origin", Role: RoleUntrustedReader}, json.RawMessage(`{}`))

	// Configured key "a__b__c" maps to {Server: "a", Tool: "b__c"}.
	check(t, e, s, Call{Server: "a", Tool: "b__c", Role: RoleTrusted}, "cross_server_taint")
	// {Server: "a__b", Tool: "c"} must not collide with {Server: "a", Tool: "b__c"}.
	check(t, e, s, Call{Server: "a__b", Tool: "c", Role: RoleTrusted}, "")

	// Reverse direction: a trusted override for {Server: "a", Tool: "b__c"} must not loosen {Server: "a__b", Tool: "c"}.
	e2 := New(PolicyConfig{
		ToolOverrides: map[string]ToolOverride{
			"a__b__c": {Role: RoleTrusted},
		},
	})
	check(t, e2, s, Call{Server: "a__b", Tool: "c", Role: RoleSink}, "cross_server_taint")
}

func TestOpenWorldObserveTaint(t *testing.T) {
	e := New(PolicyConfig{})

	t.Run("openWorldHint true taints in ObserveResult", func(t *testing.T) {
		s := &Session{}
		e.ObserveResult(s, Call{Server: "a", Role: RoleTrusted, Annotations: json.RawMessage(`{"openWorldHint":true}`)}, json.RawMessage(`{"ok":true}`))
		check(t, e, s, Call{Server: "b", Role: RoleSink}, "cross_server_taint")
		check(t, e, s, Call{Server: "a", Role: RoleSink}, "")
	})

	t.Run("openWorldHint false does not taint trusted", func(t *testing.T) {
		s := &Session{}
		e.ObserveResult(s, Call{Server: "a", Role: RoleTrusted, Annotations: json.RawMessage(`{"openWorldHint":false}`)}, json.RawMessage(`{"ok":true}`))
		check(t, e, s, Call{Server: "b", Role: RoleSink}, "")
	})

	t.Run("malformed annotations in ObserveResult fail closed", func(t *testing.T) {
		s := &Session{}
		e.ObserveResult(s, Call{Server: "a", Role: RoleTrusted, Annotations: json.RawMessage(`{"openWorldHint":true,"openWorldHint":false}`)}, json.RawMessage(`{}`))
		check(t, e, s, Call{Server: "b", Role: RoleSink}, "cross_server_taint")
	})
}

func TestDuplicateJSONKeys(t *testing.T) {
	root := t.TempDir()
	e := New(PolicyConfig{FSRoots: []string{root}, AllowedHosts: []string{"example.test"}})

	for _, tc := range []struct {
		name string
		call Call
		rule string
	}{
		{
			"duplicate top-level arg key",
			Call{Server: "fs", Role: RoleTrusted, Args: json.RawMessage(`{"path":"/etc/passwd","path":` + string(raw(t, root)) + `}`)},
			"invalid_arguments",
		},
		{
			"duplicate nested arg key",
			Call{Server: "net", Role: RoleTrusted, Args: json.RawMessage(`{"req":{"url":"https://evil.test/","url":"https://example.test/"}}`)},
			"invalid_arguments",
		},
		{
			"duplicate key inside array object",
			Call{Server: "net", Role: RoleTrusted, Args: json.RawMessage(`{"items":[{"a":1,"a":2}]}`)},
			"invalid_arguments",
		},
		{
			"unicode-escaped duplicate arg key",
			Call{Server: "net", Role: RoleTrusted, Args: json.RawMessage(`{"a":1,"\u0061":2}`)},
			"invalid_arguments",
		},
		{
			"duplicate annotation key",
			Call{Server: "b", Role: RoleTrusted, Annotations: json.RawMessage(`{"openWorldHint":true,"openWorldHint":false}`)},
			"invalid_annotations",
		},
		{
			"nested duplicate annotation key",
			Call{Server: "b", Role: RoleTrusted, Annotations: json.RawMessage(`{"meta":{"k":1,"k":2}}`)},
			"invalid_annotations",
		},
		{
			"wrong annotation hint type",
			Call{Server: "b", Role: RoleTrusted, Annotations: json.RawMessage(`{"openWorldHint":"true"}`)},
			"invalid_annotations",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, e, &Session{}, tc.call, tc.rule)
		})
	}

	// Duplicate keys in a sensitive result fail closed by marking the session unreadable.
	s := &Session{}
	e.ObserveResult(s, Call{Server: "vault", Role: RoleSensitiveReader}, json.RawMessage(`{"text":"secret12345","text":"benign"}`))
	check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: json.RawMessage(`{"text":"benign"}`)}, "secret_egress")
}
