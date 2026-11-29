package policy

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

// Regression tests for docs/reviews/wave2-policy.md (second-pass findings 1-9).

func args(s string) json.RawMessage { return json.RawMessage(s) }

func observeSensitive(t *testing.T, e *Engine, s *Session, text string) {
	t.Helper()
	e.ObserveResult(s, Call{Server: "fs", Role: RoleSensitiveReader, Annotations: args(`{"readOnlyHint":true}`)}, raw(t, text))
}

// mkLink creates a directory symlink, falling back to a junction on Windows.
func mkLink(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if err == nil {
		return
	}
	if runtime.GOOS == "windows" {
		out, jerr := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
		if jerr == nil {
			return
		}
		t.Skipf("cannot create symlink or junction: %v / %v %s", err, jerr, out)
	}
	t.Fatal(err)
}

// Finding 1: unknown path-bearing keys and looksLikePath misses.
func TestFinding1UnknownPathKeys(t *testing.T) {
	root := t.TempDir()
	e := New(PolicyConfig{FSRoots: []string{root}})
	for _, tc := range []struct{ name, args string }{
		{"target mid-path dotdot", `{"target":"sub/../../etc/passwd"}`},
		{"target dotfile", `{"target":".env"}`},
		{"target forward-slash rooted", `{"target":"/Windows/System32"}`},
		{"target drive-relative with space", `{"target":"C:..\\..\\Program Files\\x"}`},
		{"dest", `{"dest":"/etc/passwd"}`},
		{"src", `{"src":"../x"}`},
		{"cwd", `{"cwd":"/"}`},
		{"glob", `{"glob":"/etc/*"}`},
		{"output_file_name", `{"output_file_name":"/etc/passwd"}`},
		{"outputFileName", `{"outputFileName":"/etc/passwd"}`},
		{"path1", `{"path1":"/etc/passwd"}`},
		{"folder", `{"folder":"/etc"}`},
		{"unknown key mid-path dotdot", `{"note":"sub/../../etc/passwd"}`},
		{"unknown key dotfile dir", `{"note":".ssh/id_rsa"}`},
		{"unknown key forward-slash root", `{"note":"/Windows/System32"}`},
		{"unknown key drive-relative with space", `{"note":"C:..\\x y"}`},
		{"unknown key slash with newline", "{\"note\":\"/etc/passwd\\nrest\"}"},
		{"unknown key backslash-u prefix then path", `{"note":"\\u0041\\Windows"}`},
		{"unknown key trailing-space dotdot segment", `{"note":"a/.. /b"}`},
		{"weak key from with separator", `{"from":"a/../../b"}`},
		{"array of args", `{"args":["--out","/etc/passwd"]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args(tc.args)}, "path_outside_roots")
		})
	}
	// Benign text under non-path keys stays allowed.
	for _, ok := range []string{
		`{"profile":"abcdefg","note":"hello world"}`,
		`{"to":"bob","from":"alice","pattern":"TODO"}`,
		`{"text":"note: b","free":"see \\u0073ecret12345 here"}`,
		`{"note":"ends with ..."}`,
		`{"note":"1.5"}`,
	} {
		check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: args(ok)}, "")
	}
}

// Finding 2: ".." is applied both lexically and through links on every OS.
func TestFinding2SymlinkDotDotEquivalence(t *testing.T) {
	ws := t.TempDir()
	for _, d := range []string{filepath.Join("a", "b", "c"), filepath.Join("a", "b", "secret"), "secret"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	mkLink(t, filepath.Join(ws, "a", "b", "c"), filepath.Join(ws, "cur"))
	sep := string(filepath.Separator)

	e := New(PolicyConfig{FSRoots: []string{ws}, ProtectedPaths: []string{filepath.Join(ws, "secret")}})
	// Resolves inside the root through the link, escapes lexically.
	escape := ws + sep + "cur" + sep + ".." + sep + ".." + sep + "etc" + sep + "passwd"
	check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": escape})}, "path_outside_roots")
	// Lexically hits the protected directory, via links elsewhere.
	viaLink := ws + sep + "cur" + sep + ".." + sep + "secret" + sep + "k"
	check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": viaLink})}, "path_outside_roots")
	s := &Session{}
	e.ObserveResult(s, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": viaLink})}, raw(t, "hunter2hunter2"))
	check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: args(`{"text":"hunter2hunter2"}`)}, "secret_egress")
	// Plain ".." without links is unaffected.
	ok := ws + sep + "a" + sep + ".." + sep + "secret2"
	check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": ok})}, "")
}

// Finding 3: URL-bearing keys and WHATWG-lenient URL spellings.
func TestFinding3URLKeysAndForms(t *testing.T) {
	e := New(PolicyConfig{AllowedHosts: []string{"example.test"}})
	for _, tc := range []struct{ name, args string }{
		{"endpoint", `{"endpoint":"https://evil.test/x"}`},
		{"host", `{"host":"evil.test"}`},
		{"hostname with port", `{"hostname":"evil.test:8443"}`},
		{"domain", `{"domain":"evil.test"}`},
		{"webhook", `{"webhook":"https://evil.test/hook"}`},
		{"callback bare host", `{"callback":"evil.test/cb"}`},
		{"origin", `{"origin":"https://evil.test"}`},
		{"host with path", `{"host":"evil.test/x"}`},
		{"leading C0 control", `{"note":"\u0001https://evil.test/"}`},
		{"leading NUL and unit separator", `{"note":"\u0000 \u001fhttps://evil.test/"}`},
		{"embedded tab", `{"note":"ht\ttps://evil.test/"}`},
		{"embedded newline", `{"note":"https://evil\n.test/"}`},
		{"slashless scheme", `{"note":"https:evil.test"}`},
		{"slashless scheme http", `{"note":"http:evil.test/x"}`},
		{"slashless scheme under url key", `{"url":"https:evil.test"}`},
		{"allowed host with other port", `{"host":"example.test:8443"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, e, &Session{}, Call{Server: "web", Role: RoleTrusted, Args: args(tc.args)}, "host_not_allowed")
		})
	}
	for _, ok := range []string{
		`{"host":"example.test"}`,
		`{"endpoint":"https://example.test/api"}`,
		`{"origin":"main"}`,
		`{"domain":"EXAMPLE.test."}`,
	} {
		check(t, e, &Session{}, Call{Server: "web", Role: RoleTrusted, Args: args(ok)}, "")
	}
}

// Finding 4: chunking across fields, in any order, with delimiters, and across calls.
func TestFinding4Chunking(t *testing.T) {
	e := New(PolicyConfig{})
	for _, tc := range []struct{ name, args string }{
		{"reversed order, one field short", `{"a":"et12345","b":"secr"}`},
		{"three fields any order", `{"a":"12345","b":"sec","c":"ret"}`},
		{"delimiter between chunks", `{"a":"sec-","b":"-ret","c":"1.2.3.4.5"}`},
		{"delimiters inside one field", `{"a":"s-e-c-r-e-t-1-2-3-4-5"}`},
		{"chunks with surrounding text", `{"a":"xx secr","b":"et12345 yy"}`},
		{"overlapping chunks", `{"a":"secret123","b":"ret12345"}`},
		{"nested and array", `{"x":{"p":"et1"},"y":["secr","2345"]}`},
		{"case folded", `{"a":"ET12345","b":"SECR"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{}
			observeSensitive(t, e, s, "secret12345")
			check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: args(tc.args)}, "secret_egress")
		})
	}
	t.Run("benign multi-field allowed", func(t *testing.T) {
		s := &Session{}
		observeSensitive(t, e, s, "secret12345")
		check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: args(`{"a":"hello","b":"world","c":["sec","12"]}`)}, "")
	})
	t.Run("split across two calls", func(t *testing.T) {
		s := &Session{}
		observeSensitive(t, e, s, "secret12345")
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"xx secre"}`)}, "")
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"t12345 yy"}`)}, "secret_egress")
	})
	t.Run("second half first", func(t *testing.T) {
		s := &Session{}
		observeSensitive(t, e, s, "secret12345")
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"t12345"}`)}, "")
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"secre"}`)}, "secret_egress")
	})
	t.Run("secret observed after the first chunk left", func(t *testing.T) {
		s := &Session{}
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"secre"}`)}, "")
		observeSensitive(t, e, s, "secret12345")
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"t12345"}`)}, "secret_egress")
	})
	t.Run("denied call is not buffered", func(t *testing.T) {
		s := &Session{}
		observeSensitive(t, e, s, "secret12345")
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"secret12345"}`)}, "secret_egress")
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"t12345"}`)}, "")
	})
	t.Run("residual limit: chunks further apart than the buffer window", func(t *testing.T) {
		s := &Session{}
		observeSensitive(t, e, s, "secret12345")
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"secre"}`)}, "")
		filler := strings.Repeat("qzxjkv", 300) // 1800 bytes per call
		for i := 0; i < 4; i++ {
			check(t, e, s, Call{Server: "web", Role: RoleSink, Args: raw(t, map[string]string{"body": filler})}, "")
		}
		if len(s.egress) == 0 || s.egressBytes > egressBufferBytes {
			t.Fatalf("egress buffer not bounded: %d bytes", s.egressBytes)
		}
		check(t, e, s, Call{Server: "web", Role: RoleSink, Args: args(`{"body":"t12345"}`)}, "")
	})
}

// Finding 5: secrets embedded with delimiters or in JSON inside text.
func TestFinding5ObserveTokenization(t *testing.T) {
	e := New(PolicyConfig{})
	for _, tc := range []struct{ name, observed string }{
		{"colon", "api_key:secret12345"},
		{"url userinfo", "postgres://u:secret12345@db/x"},
		{"quoted assignment with semicolon", `KEY="secret12345";`},
		{"json inside prefixed text", `1: {"k":"secret12345"}`},
		{"trailing comma", "token=secret12345,next"},
		{"hash comment", "secret12345#comment"},
		{"parens and brackets", "call(secret12345) [x]"},
		{"json array inside text", `rows [ "secret12345" ] done`},
		{"escaped json in text", `payload {\"k\":\"secret12345\"}`},
		{"angle brackets", "<secret12345>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{}
			observeSensitive(t, e, s, tc.observed)
			check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: args(`{"body":"secret12345"}`)}, "secret_egress")
		})
	}
}

// Finding 6: decoding to a fixed point, backslash escapes, delimited hex/base64.
func TestFinding6Decoding(t *testing.T) {
	e := New(PolicyConfig{})
	secret := "secret12345"
	deep := secret
	for i := 0; i < 5; i++ {
		deep = url.QueryEscape(deep)
	}
	hexLower := hex.EncodeToString([]byte(secret))
	var colonHex, prefixedHex []string
	for i := 0; i < len(hexLower); i += 2 {
		colonHex = append(colonHex, hexLower[i:i+2])
		prefixedHex = append(prefixedHex, "0x"+hexLower[i:i+2])
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(secret + secret))
	var wrapped []string
	for i := 0; i < len(b64); i += 4 {
		wrapped = append(wrapped, b64[i:min(i+4, len(b64))])
	}
	for _, tc := range []struct{ name, observed, text string }{
		{"five rounds of query escaping", secret, deep},
		{"escaped slash", "se/cret12345", `se\/cret12345`},
		{"escaped quote", `pa"ss12345`, `pa\"ss12345`},
		{"escaped backslash", `pa\ss12345`, `pa\\ss12345`},
		{"percent then backslash", "se/cret12345", `se%5C/cret12345`},
		{"colon delimited hex", secret, strings.Join(colonHex, ":")},
		{"space delimited hex", secret, strings.Join(colonHex, " ")},
		{"0x delimited hex", secret, strings.Join(prefixedHex, ",")},
		{"line wrapped base64", secret + secret, strings.Join(wrapped, "\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{}
			observeSensitive(t, e, s, tc.observed)
			check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": tc.text})}, "secret_egress")
		})
	}
	t.Run("decoding that never settles fails closed", func(t *testing.T) {
		s := &Session{}
		observeSensitive(t, e, s, secret)
		text := "100%"
		for i := 0; i < maxURLUnescapeRounds+2; i++ {
			text = url.QueryEscape(text)
		}
		check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": text})}, "secret_egress")
	})
	t.Run("benign escaping allowed", func(t *testing.T) {
		s := &Session{}
		observeSensitive(t, e, s, secret)
		check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": url.QueryEscape("hello world & more")})}, "")
	})
}

// Finding 7: a leading "~" is not resolved relative to the working directory.
func TestFinding7Tilde(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	e := New(PolicyConfig{FSRoots: []string{cwd}})
	for _, p := range []string{"~", "~/secret", `~\secret`, "~user/x", "~root"} {
		t.Run("path/"+p, func(t *testing.T) {
			check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"path": p})}, "path_outside_roots")
		})
	}
	for _, p := range []string{"~", "~/secret", `~\secret`} {
		t.Run("unknown key/"+p, func(t *testing.T) {
			check(t, e, &Session{}, Call{Server: "fs", Role: RoleTrusted, Args: raw(t, map[string]string{"note": p})}, "path_outside_roots")
		})
	}
	if !looksLikePath("~/x") || looksLikePath("~5 minutes") {
		t.Fatal("looksLikePath ~ handling")
	}
}

// Finding 8: untrusted readers and URL-bearing calls are cross-server sinks.
func TestFinding8ReaderAndURLSinks(t *testing.T) {
	e := New(PolicyConfig{AllowedHosts: []string{"example.test"}})
	taint := func() *Session {
		s := &Session{}
		e.ObserveResult(s, Call{Server: "a", Role: RoleUntrustedReader, Annotations: args(`{"readOnlyHint":true}`)}, args(`{}`))
		return s
	}
	for _, tc := range []struct {
		name string
		call Call
		rule string
	}{
		{"untrusted reader without annotations", Call{Server: "b", Role: RoleUntrustedReader, Args: args(`{"q":"exfil"}`)}, "cross_server_taint"},
		{"untrusted reader with readonly hint", Call{Server: "b", Role: RoleUntrustedReader, Annotations: args(`{"readOnlyHint":true}`), Args: args(`{"q":"x"}`)}, "cross_server_taint"},
		{"trusted URL-bearing call", Call{Server: "b", Role: RoleTrusted, Annotations: args(`{"readOnlyHint":true}`), Args: args(`{"url":"https://example.test/"}`)}, "cross_server_taint"},
		{"trusted URL in unknown key", Call{Server: "b", Role: RoleTrusted, Args: args(`{"x":"https://example.test/"}`)}, "cross_server_taint"},
		{"host-bearing call", Call{Server: "b", Role: RoleTrusted, Args: args(`{"host":"example.test"}`)}, "cross_server_taint"},
		{"sensitive reader without annotations is a read, not a sink", Call{Server: "b", Role: RoleSensitiveReader}, ""},
		{"untrusted reader on tainting server", Call{Server: "a", Role: RoleUntrustedReader, Args: args(`{"q":"x"}`)}, ""},
		{"trusted local read with hints", Call{Server: "b", Role: RoleTrusted, Annotations: args(`{"readOnlyHint":true}`), Args: args(`{"q":"x"}`)}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, e, taint(), tc.call, tc.rule)
		})
	}
}

// Finding 9: invalid override keys and unknown roles fail closed.
func TestFinding9ConfigFailClosed(t *testing.T) {
	e := New(PolicyConfig{ToolOverrides: map[string]ToolOverride{"nodelimiter": {Role: RoleTrusted}}})
	check(t, e, &Session{}, Call{Server: "a", Role: RoleTrusted}, "invalid_config")
	e = New(PolicyConfig{ToolOverrides: map[string]ToolOverride{"__tool": {Role: RoleTrusted}}})
	check(t, e, &Session{}, Call{Server: "a", Role: RoleTrusted}, "invalid_config")
	e = New(PolicyConfig{ToolOverrides: map[string]ToolOverride{"a__tool": {Role: RoleTrusted}}})
	check(t, e, &Session{}, Call{Server: "a", Role: RoleTrusted}, "")

	// An unrecognised role is treated as untrusted when observing results.
	e = New(PolicyConfig{})
	s := &Session{}
	e.ObserveResult(s, Call{Server: "a", Role: Role("bogus"), Annotations: args(`{"readOnlyHint":true}`)}, args(`{}`))
	check(t, e, s, Call{Server: "b", Role: RoleSink}, "cross_server_taint")
}

// FuzzChunkedSecret: any rune-aligned split of a watched secret, supplied in reverse
// order in two fields, must be denied; arbitrary input must never panic.
func FuzzChunkedSecret(f *testing.F) {
	f.Add("secret12345", 4)
	f.Add("api_key:abcdef123456", 7)
	f.Add("pässwörd99", 3)
	f.Add("\x00\xff\xfe", 1)
	f.Fuzz(func(t *testing.T, secret string, split int) {
		if len(secret) > 512 || !utf8.ValidString(secret) || split < 0 || split > len(secret) {
			return
		}
		a, b := secret[:split], secret[split:]
		if !utf8.ValidString(a) || !utf8.ValidString(b) {
			return
		}
		e := New(PolicyConfig{})
		s := &Session{}
		e.ObserveResult(s, Call{Server: "fs", Role: RoleSensitiveReader, Annotations: args(`{"readOnlyHint":true}`)}, raw(t, secret))
		call := Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"x": b, "y": a})}
		d := e.CheckCall(s, call)
		if len(normalizeChunk(secret)) >= minNormalizedSecret && len(secret) >= minSecretLen && d.Allow {
			t.Fatalf("split secret %q at %d was allowed", secret, split)
		}
	})
}
