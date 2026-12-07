package policy

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Regression tests for docs/reviews/gemini-deep.md (findings 2, 3, 5, 6).

// Finding 2: resolvePath uses equivalentPaths and within is case-safe.
func TestGeminiFinding2CaseSafePaths(t *testing.T) {
	dir := t.TempDir()
	upper, lower := filepath.Join(dir, "Root"), filepath.Join(dir, "root")
	if err := os.Mkdir(upper, 0700); err != nil {
		t.Fatal(err)
	}
	distinct := os.Mkdir(lower, 0700) == nil // False on a case-insensitive volume.
	if distinct {
		// Case-sensitive volume: a case-only spelling is another directory.
		if withinFold(upper, filepath.Join(lower, "f.txt"), true) {
			t.Fatal("case-only prefix accepted for a distinct directory")
		}
		if !withinFold(upper, filepath.Join(upper, "f.txt"), true) {
			t.Fatal("exact prefix denied")
		}
	} else if !withinFold(upper, filepath.Join(lower, "f.txt"), true) {
		t.Fatal("same directory under a different case denied")
	}
	if withinFold(upper, filepath.Join(dir, "Rootx", "f.txt"), true) || withinFold(upper, dir, true) {
		t.Fatal("sibling or parent accepted")
	}
	if withinFold(filepath.Join(dir, "Missing"), filepath.Join(dir, "missing", "f"), true) {
		t.Fatal("case-only difference accepted for paths that cannot be proven identical")
	}

	// End to end through CheckCall, with a ".." component so that resolvePath compares
	// the lexical and the link-following interpretation.
	sub := filepath.Join(upper, "sub")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	e := New(PolicyConfig{FSRoots: []string{upper}})
	call := func(p string) Call {
		return Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": p})}
	}
	check(t, e, &Session{}, call(filepath.Join(sub, "..", "a.txt")), "")
	check(t, e, &Session{}, call(filepath.Join(upper, "a.txt")), "")
	check(t, e, &Session{}, call(filepath.Join(dir, "x", "..", "Root", "a.txt")), "")
	if runtime.GOOS == "windows" {
		// Make "root" a distinct, case-sensitive directory next to "Root" when the OS allows it.
		cs := filepath.Join(dir, "cs")
		if err := os.Mkdir(cs, 0700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("fsutil.exe", "file", "setCaseSensitiveInfo", cs, "enable").CombinedOutput(); err != nil {
			t.Logf("case-sensitive directories unavailable: %v %s", err, out)
			return
		}
		if err := os.Mkdir(filepath.Join(cs, "Root"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(cs, "root"), 0700); err != nil {
			t.Skip("directory is not case-sensitive")
		}
		ce := New(PolicyConfig{FSRoots: []string{filepath.Join(cs, "Root")}})
		check(t, ce, &Session{}, call(filepath.Join(cs, "root", "a.txt")), "path_outside_roots")
		check(t, ce, &Session{}, call(filepath.Join(cs, "Root", "a.txt")), "")
	}
}

// Finding 3: base64 payloads in sensitive results are decoded and watched.
func TestGeminiFinding3Base64Blob(t *testing.T) {
	e := New(PolicyConfig{})
	secret := "API_KEY=sk-live-9f8e7d6c5b4a3210"
	for name, enc := range map[string]*base64.Encoding{
		"std": base64.StdEncoding, "raw": base64.RawStdEncoding,
		"url": base64.URLEncoding, "rawurl": base64.RawURLEncoding,
	} {
		t.Run(name, func(t *testing.T) {
			blob := enc.EncodeToString([]byte("pad??>>" + secret))
			s := &Session{}
			result := fmt.Sprintf(`{"contents":[{"uri":"file:///x","mimeType":"application/octet-stream","blob":%q}]}`, blob)
			e.ObserveResult(s, Call{Server: "fs", Role: RoleSensitiveReader}, []byte(result))
			if s.unreadable {
				t.Fatal("result unexpectedly unreadable")
			}
			for _, body := range []string{
				"sk-live-9f8e7d6c5b4a3210",
				hex.EncodeToString([]byte("sk-live-9f8e7d6c5b4a3210")),
				url.QueryEscape(secret),
			} {
				check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": body})}, "secret_egress")
			}
			check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": "harmless text"})}, "")
		})
	}
	t.Run("nested and wrapped", func(t *testing.T) {
		inner := base64.StdEncoding.EncodeToString([]byte(secret))
		outer := base64.StdEncoding.EncodeToString([]byte(inner))
		var w secretSet
		w.observe(map[string]any{"blob": outer[:20] + "\n" + outer[20:]})
		if !w.containsSecret(secret) {
			t.Fatal("nested wrapped base64 not decoded")
		}
	})
	t.Run("decode budget exhausted is incomplete", func(t *testing.T) {
		var items []any
		for i := 0; i < maxBase64Decodes+2; i++ {
			items = append(items, base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("secret-number-%06d", i))))
		}
		var w secretSet
		w.observe(items)
		if !w.incomplete {
			t.Fatal("exhausted decode budget not flagged incomplete")
		}
		s := &Session{}
		e.ObserveResult(s, Call{Server: "fs", Role: RoleSensitiveReader}, raw(t, items))
		check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": "x"})}, "secret_egress")
	})
}

// Finding 5: every host is paired with every port, and a non-scalar port is rejected.
func TestGeminiFinding5SiblingPorts(t *testing.T) {
	e := New(PolicyConfig{AllowedHosts: []string{"ok.test:8443", "other.test"}})
	call := func(a string) Call { return Call{Server: "net", Role: RoleTrusted, Args: args(a)} }
	for _, tc := range []struct{ args, rule string }{
		{`{"host":"ok.test","port":8443}`, ""},
		{`{"host":"ok.test","port":"8443"}`, ""},
		{`{"host":"ok.test","port":9999}`, "host_not_allowed"},
		{`{"endpoint":"ok.test","port":9999}`, "host_not_allowed"},
		{`{"endpoint":"ok.test","port":8443}`, ""},
		{`{"hosts":["ok.test","evil.test"],"port":8443}`, "host_not_allowed"},
		{`{"hosts":["ok.test"],"port":8443}`, ""},
		{`{"hosts":["ok.test"],"port":9999}`, "host_not_allowed"},
		{`{"host":"ok.test","port":8443,"proxy_port":9999}`, "host_not_allowed"},
		{`{"host":"ok.test","port":8443,"tcp_port":8443}`, ""},
		{`{"host":"other.test","port":443,"http_port":80}`, ""},
		{`{"host":"ok.test","port":[9999]}`, "invalid_arguments"},
		{`{"host":"ok.test","port":{"n":8443}}`, "invalid_arguments"},
		{`{"host":"ok.test","port":null}`, "invalid_arguments"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			// Map iteration order is random: repeat to expose order dependence.
			for i := 0; i < 20; i++ {
				check(t, e, &Session{}, call(tc.args), tc.rule)
			}
		})
	}
}

// Finding 6: dropped chunk patterns and oversized fields fail closed.
func TestGeminiFinding6ChunkLimits(t *testing.T) {
	e := New(PolicyConfig{})
	t.Run("pattern overflow marks the result unreadable", func(t *testing.T) {
		var w secretSet
		for i := 0; i <= maxChunkPatterns; i++ {
			w.addChunk(fmt.Sprintf("uniquepattern%08d", i))
		}
		if !w.incomplete {
			t.Fatal("overflow of maxChunkPatterns not flagged incomplete")
		}
		var lines []string
		for i := 0; i < maxChunkPatterns; i++ {
			lines = append(lines, fmt.Sprintf("token%07dxyz", i))
		}
		s := &Session{}
		observeSensitive(t, e, s, strings.Join(lines, "\n"))
		check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": "x"})}, "secret_egress")
	})
	t.Run("repeated pattern is not an overflow", func(t *testing.T) {
		var w secretSet
		for i := 0; i < maxChunkPatterns+10; i++ {
			w.addChunk("samepattern12345")
		}
		if w.incomplete {
			t.Fatal("duplicate pattern flagged incomplete")
		}
	})
	t.Run("oversized field is incomplete", func(t *testing.T) {
		if _, complete := newFieldIndex([]string{strings.Repeat("a", maxChunkFieldBytes-10), strings.Repeat("b", 64)}); complete {
			t.Fatal("field larger than the remaining budget indexed as complete")
		}
		if _, complete := newFieldIndex([]string{strings.Repeat("a", maxChunkFieldBytes)}); !complete {
			t.Fatal("field that fits the budget exactly flagged incomplete")
		}
		s := &Session{}
		observeSensitive(t, e, s, "secret12345")
		big := strings.Repeat("z", maxChunkFieldBytes+1)
		check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": big})}, "secret_egress")
	})
}

// A realistic large protected file must stay readable, and a secret from its last line
// must still be caught when split across fields.
func TestLargeProtectedFileStaysReadable(t *testing.T) {
	e := New(PolicyConfig{})
	var lines []string
	for i := 0; i < 3000; i++ {
		lines = append(lines, fmt.Sprintf("SERVICE_%04d_TOKEN=tok%04dvalue%08x", i, i, i*2654435761))
	}
	lines = append(lines, "LAST_API_KEY=zz9last0secret7value")
	s := &Session{}
	observeSensitive(t, e, s, strings.Join(lines, "\n"))
	if s.unreadable {
		t.Fatal("3000-line protected file made the session unreadable")
	}
	check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"b": "secret7value", "a": "zz9last0"})}, "secret_egress")
	check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": "harmless text"})}, "")
}

func BenchmarkSinkCallLargeWatchSet(b *testing.B) {
	e := New(PolicyConfig{})
	var lines []string
	for i := 0; i < 3000; i++ {
		lines = append(lines, fmt.Sprintf("SERVICE_%04d_TOKEN=tok%04dvalue%08x", i, i, i*2654435761))
	}
	s := &Session{}
	e.ObserveResult(s, Call{Server: "fs", Role: RoleSensitiveReader}, []byte(fmt.Sprintf(`{"content":[{"type":"text","text":%q}]}`, strings.Join(lines, "\n"))))
	args := []byte(`{"url":"https://example.test/x","body":"a fairly ordinary request body with some words in it"}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.CheckCall(s, Call{Server: "other", Role: RoleTrusted, Args: args})
	}
}
