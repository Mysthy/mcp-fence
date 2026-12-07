package opa

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func sampleInput() Input {
	return Input{
		Server:      "fs",
		Tool:        "write_file",
		Role:        "trusted",
		Arguments:   json.RawMessage(`{"path":"a.txt"}`),
		Annotations: json.RawMessage(`null`),
		Session:     Session{TaintedOrigins: []string{"web"}, SecretsWatched: true},
	}
}

func TestHTTPMapping(t *testing.T) {
	long := strings.Repeat("é", 300)
	longJSON, _ := json.Marshal(long)
	cases := []struct {
		name       string
		status     int
		body       string
		sleep      time.Duration
		wantAllow  bool
		wantRule   string
		wantReason string
	}{
		{name: "allow", status: 200, body: `{"result":{"allow":true}}`, wantAllow: true},
		{name: "bool true", status: 200, body: `{"result":true}`, wantAllow: true},
		{name: "bool false", status: 200, body: `{"result":false}`, wantRule: RuleDenied, wantReason: "denied by OPA policy"},
		{name: "deny reason", status: 200, body: `{"result":{"allow":false,"reason":"no writes\nwhile tainted"}}`, wantRule: RuleDenied, wantReason: "no writes while tainted"},
		{name: "deny no reason", status: 200, body: `{"result":{"allow":false}}`, wantRule: RuleDenied, wantReason: "denied by OPA policy"},
		{name: "reason truncated", status: 200, body: `{"result":{"allow":false,"reason":` + string(longJSON) + `}}`, wantRule: RuleDenied},
		{name: "undefined", status: 200, body: `{}`, wantRule: RuleError},
		{name: "null result", status: 200, body: `{"result":null}`, wantRule: RuleError},
		{name: "string result", status: 200, body: `{"result":"yes"}`, wantRule: RuleError},
		{name: "number result", status: 200, body: `{"result":1}`, wantRule: RuleError},
		{name: "allow not bool", status: 200, body: `{"result":{"allow":"true"}}`, wantRule: RuleError},
		{name: "missing allow", status: 200, body: `{"result":{"reason":"x"}}`, wantRule: RuleError},
		{name: "reason not string", status: 200, body: `{"result":{"allow":false,"reason":5}}`, wantRule: RuleError},
		{name: "array result", status: 200, body: `{"result":[true]}`, wantRule: RuleError},
		{name: "malformed", status: 200, body: `{"result":`, wantRule: RuleError},
		{name: "not json", status: 200, body: `<html>`, wantRule: RuleError},
		{name: "500", status: 500, body: `{"result":true}`, wantRule: RuleError},
		{name: "404", status: 404, body: `{"result":true}`, wantRule: RuleError},
		{name: "redirect", status: 302, body: ``, wantRule: RuleError},
		{name: "timeout", status: 200, body: `{"result":true}`, sleep: 400 * time.Millisecond, wantRule: RuleError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody []byte
			var gotCT, gotMethod string
			var mu sync.Mutex
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				gotBody, _ = io.ReadAll(r.Body)
				gotCT, gotMethod = r.Header.Get("Content-Type"), r.Method
				mu.Unlock()
				if tc.sleep > 0 {
					select {
					case <-time.After(tc.sleep):
					case <-r.Context().Done():
					}
				}
				if tc.status == 302 {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			chk, err := New(Config{URL: srv.URL + "/v1/data/mcpfence/decision", TimeoutMS: 150})
			if err != nil {
				t.Fatal(err)
			}
			d := chk.Check(context.Background(), sampleInput())
			if d.Allow != tc.wantAllow || d.Rule != tc.wantRule {
				t.Fatalf("got %+v, want allow=%v rule=%q", d, tc.wantAllow, tc.wantRule)
			}
			if tc.wantReason != "" && d.Reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", d.Reason, tc.wantReason)
			}
			if len(d.Reason) > 256 || !strings.EqualFold(strings.ToValidUTF8(d.Reason, "?"), d.Reason) {
				t.Fatalf("reason not truncated cleanly: %d bytes", len(d.Reason))
			}
			mu.Lock()
			defer mu.Unlock()
			if gotMethod != "POST" || gotCT != "application/json" {
				t.Fatalf("method/content-type = %s %s", gotMethod, gotCT)
			}
			var doc struct {
				Input Input `json:"input"`
			}
			if err := json.Unmarshal(gotBody, &doc); err != nil {
				t.Fatalf("request body: %v (%s)", err, gotBody)
			}
			if doc.Input.Server != "fs" || doc.Input.Session.TaintedOrigins[0] != "web" || !doc.Input.Session.SecretsWatched || string(doc.Input.Arguments) != `{"path":"a.txt"}` {
				t.Fatalf("input = %+v", doc.Input)
			}
		})
	}
}

func TestHTTPConnectionRefused(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	chk, err := New(Config{URL: url})
	if err != nil {
		t.Fatal(err)
	}
	if d := chk.Check(context.Background(), sampleInput()); d.Allow || d.Rule != RuleError {
		t.Fatalf("got %+v", d)
	}
}

func TestHTTPOversizeResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"result":"`+strings.Repeat("a", 2<<20)+`"}`)
	}))
	defer srv.Close()
	chk, _ := New(Config{URL: srv.URL, TimeoutMS: 2000})
	if d := chk.Check(context.Background(), sampleInput()); d.Allow || d.Rule != RuleError {
		t.Fatalf("got %+v", d)
	}
}

func TestHTTPNeverSendsSecretField(t *testing.T) {
	b, _ := json.Marshal(sampleInput())
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	want := map[string]bool{"server": true, "tool": true, "role": true, "arguments": true, "annotations": true, "session": true}
	for k := range m {
		if !want[k] {
			t.Fatalf("unexpected input field %q", k)
		}
	}
	sess := m["session"].(map[string]any)
	if len(sess) != 2 {
		t.Fatalf("session fields = %v", sess)
	}
}

// ---- CLI mode with a fake opa executable ----

var (
	fakeOnce sync.Once
	fakePath string
	fakeErr  error
)

func buildFakeOPA(t *testing.T) string {
	t.Helper()
	fakeOnce.Do(func() {
		goBin, err := exec.LookPath("go")
		if err != nil {
			fakeErr = err
			return
		}
		dir, err := os.MkdirTemp("", "fakeopa")
		if err != nil {
			fakeErr = err
			return
		}
		name := "opa"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		fakePath = filepath.Join(dir, name)
		cmd := exec.Command(goBin, "build", "-o", fakePath, "./testdata/fakeopa")
		if out, err := cmd.CombinedOutput(); err != nil {
			fakeErr = errors.New(string(out))
		}
	})
	if fakeErr != nil {
		t.Skipf("cannot build fake opa: %v", fakeErr)
	}
	return fakePath
}

func TestMain(m *testing.M) {
	code := m.Run()
	if fakePath != "" {
		_ = os.RemoveAll(filepath.Dir(fakePath))
	}
	os.Exit(code)
}

func cliChecker2(t *testing.T, policy string, timeoutMS int) Checker {
	t.Helper()
	bin := buildFakeOPA(t)
	f := filepath.Join(t.TempDir(), "policy.rego")
	if err := os.WriteFile(f, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	chk, err := New(Config{Binary: bin, PolicyFiles: []string{f}, TimeoutMS: timeoutMS})
	if err != nil {
		t.Fatal(err)
	}
	return chk
}

func TestCLIMapping(t *testing.T) {
	cases := []struct {
		name       string
		policy     string
		wantAllow  bool
		wantRule   string
		wantReason string
	}{
		{name: "allow", policy: "mode: allow\n", wantAllow: true},
		{name: "bool true", policy: "mode: bool_true\n", wantAllow: true},
		{name: "bool false", policy: "mode: bool_false\n", wantRule: RuleDenied},
		{name: "deny reason", policy: "mode: deny only reads\n", wantRule: RuleDenied, wantReason: "only reads"},
		{name: "undefined", policy: "mode: undefined\n", wantRule: RuleError},
		{name: "garbage", policy: "mode: garbage\n", wantRule: RuleError},
		{name: "string", policy: "mode: string\n", wantRule: RuleError},
		{name: "no allow", policy: "mode: noallow\n", wantRule: RuleError},
		{name: "exit 1", policy: "mode: fail\n", wantRule: RuleError},
		{name: "huge", policy: "mode: huge\n", wantRule: RuleError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := cliChecker2(t, tc.policy, 5000).Check(context.Background(), sampleInput())
			if d.Allow != tc.wantAllow || d.Rule != tc.wantRule {
				t.Fatalf("got %+v", d)
			}
			if tc.wantReason != "" && d.Reason != tc.wantReason {
				t.Fatalf("reason = %q", d.Reason)
			}
		})
	}
}

func TestCLITimeout(t *testing.T) {
	chk := cliChecker2(t, "mode: sleep\n", 300)
	start := time.Now()
	d := chk.Check(context.Background(), sampleInput())
	if d.Allow || d.Rule != RuleError {
		t.Fatalf("got %+v", d)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("timeout not enforced: %v", time.Since(start))
	}
}

func TestCLIPassesInputAndQuery(t *testing.T) {
	d := cliChecker2(t, "mode: echo\n", 5000).Check(context.Background(), sampleInput())
	if d.Rule != RuleDenied {
		t.Fatalf("got %+v", d)
	}
	q, in, _ := strings.Cut(d.Reason, "|")
	if q != DefaultQuery {
		t.Fatalf("query = %q", q)
	}
	var got Input
	if err := json.Unmarshal([]byte(in), &got); err != nil {
		t.Fatalf("stdin %q: %v", in, err)
	}
	if got.Tool != "write_file" || got.Session.TaintedOrigins[0] != "web" {
		t.Fatalf("stdin input = %+v", got)
	}
}

func TestCLICustomQueryAndDigest(t *testing.T) {
	bin := buildFakeOPA(t)
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.rego"), filepath.Join(dir, "b.rego")
	_ = os.WriteFile(a, []byte("mode: echo\n"), 0o600)
	_ = os.WriteFile(b, []byte("package x\n"), 0o600)
	chk, err := New(Config{Binary: bin, PolicyFiles: []string{a, b}, Query: "data.my.pkg.decide"})
	if err != nil {
		t.Fatal(err)
	}
	if q, _, _ := strings.Cut(chk.Check(context.Background(), sampleInput()).Reason, "|"); q != "data.my.pkg.decide" {
		t.Fatalf("query = %q", q)
	}
	d1 := chk.Digest()
	if !strings.HasPrefix(d1, "sha256:") || len(d1) != len("sha256:")+64 {
		t.Fatalf("digest = %q", d1)
	}
	_ = os.WriteFile(b, []byte("package y\n"), 0o600)
	chk2, _ := New(Config{Binary: bin, PolicyFiles: []string{a, b}, Query: "data.my.pkg.decide"})
	if chk2.Digest() == d1 {
		t.Fatal("digest did not change with policy content")
	}
}

func TestNewFailsClosed(t *testing.T) {
	bin := buildFakeOPA(t)
	dir := t.TempDir()
	if _, err := New(Config{Binary: bin, PolicyFiles: []string{filepath.Join(dir, "missing.rego")}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing policy file: %v", err)
	}
	f := filepath.Join(dir, "p.rego")
	_ = os.WriteFile(f, []byte("x"), 0o600)
	if _, err := New(Config{Binary: filepath.Join(dir, "no-such-opa"), PolicyFiles: []string{f}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing binary: %v", err)
	}
}

// ---- Config ----

func TestConfigValidate(t *testing.T) {
	ok := []Config{
		{URL: "http://127.0.0.1:8181/v1/data/mcpfence/decision", TimeoutMS: 500},
		{URL: "http://localhost:8181/x"},
		{URL: "http://[::1]:8181/x"},
		{URL: "https://opa.example.com/v1/data/x"},
		{Binary: "opa", PolicyFiles: []string{"policy.rego"}, Query: "data.mcpfence.decision", TimeoutMS: 2000},
		{Binary: "opa", PolicyFiles: []string{"policy.rego"}},
	}
	for _, c := range ok {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := []Config{
		{},
		{URL: "http://opa.example.com/x"},
		{URL: "http://10.0.0.5:8181/x"},
		{URL: "http://127.0.0.1.evil.com/x"},
		{URL: "ftp://127.0.0.1/x"},
		{URL: "https://user:pw@opa.example.com/x"},
		{URL: "https://opa.example.com/x#frag"},
		{URL: "127.0.0.1:8181/x"},
		{URL: "http:///x"},
		{URL: "http://127.0.0.1/x", Binary: "opa", PolicyFiles: []string{"p.rego"}},
		{URL: "http://127.0.0.1/x", Query: "data.x.y"},
		{URL: "http://127.0.0.1/x", TimeoutMS: -1},
		{URL: "http://127.0.0.1/x", TimeoutMS: MaxTimeoutMS + 1},
		{Binary: "opa"},
		{PolicyFiles: []string{"p.rego"}},
		{Binary: "-x", PolicyFiles: []string{"p.rego"}},
		{Binary: "opa", PolicyFiles: []string{"-p.rego"}},
		{Binary: "opa", PolicyFiles: []string{""}},
		{Binary: "opa", PolicyFiles: []string{"p.rego"}, Query: "x; rm"},
		{Binary: "opa", PolicyFiles: []string{"p.rego"}, Query: "input.x"},
		{Binary: "opa", PolicyFiles: []string{"p.rego"}, Query: "data"},
	}
	for _, c := range bad {
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%+v: err = %v, want ErrInvalidConfig", c, err)
		}
	}
	var nilCfg *Config
	if err := nilCfg.Validate(); err != nil {
		t.Errorf("nil config: %v", err)
	}
}

func TestResolvePaths(t *testing.T) {
	base := t.TempDir()
	c := &Config{Binary: "bin/opa", PolicyFiles: []string{"p.rego", filepath.Join(base, "abs.rego")}}
	c.ResolvePaths(base)
	if c.PolicyFiles[0] != filepath.Join(base, "p.rego") || c.PolicyFiles[1] != filepath.Join(base, "abs.rego") || c.Binary != filepath.Join(base, "bin/opa") {
		t.Fatalf("%+v", c)
	}
	c2 := &Config{Binary: "opa", PolicyFiles: []string{"p.rego"}}
	c2.ResolvePaths(base)
	if c2.Binary != "opa" {
		t.Fatalf("bare binary rewritten: %s", c2.Binary)
	}
	(*Config)(nil).ResolvePaths(base)
}

func TestTruncateRuneBoundary(t *testing.T) {
	s := truncate(strings.Repeat("é", 200))
	if len(s) > 256 || strings.ContainsRune(s, '�') {
		t.Fatalf("len=%d", len(s))
	}
	if got := truncate("a\x00b\x1b[31m"); strings.ContainsAny(got, "\x00\x1b") {
		t.Fatalf("control chars kept: %q", got)
	}
}
