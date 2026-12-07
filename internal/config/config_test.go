package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	const server = `{"name":"fs","command":"node","role":"trusted","no_deps_lock":true}`
	for _, tc := range []struct {
		name string
		doc  string
		ok   bool
	}{
		{"minimal", `{"servers":[` + server + `]}` + "\n", true},
		{"empty array", `{"servers":[]}`, true},
		{"empty file", "", false},
		{"null", "null", false},
		{"missing servers", "{}", false},
		{"null servers", `{"servers":null}`, false},
		{"invalid name", `{"servers":[{"name":"FS","command":"node","role":"trusted","no_deps_lock":true}]}`, false},
		{"duplicate name", `{"servers":[` + server + "," + server + `]}`, false},
		{"missing command", `{"servers":[{"name":"fs","role":"trusted","no_deps_lock":true}]}`, false},
		{"unknown role", `{"servers":[{"name":"fs","command":"node","role":"reader"}]}`, false},
		{"unknown root field", `{"servers":[],"extra":true}`, false},
		{"unknown server field", `{"servers":[{"name":"fs","command":"node","role":"trusted","no_deps_lock":true,"arg":[]}]}`, false},
		{"unknown policy field", `{"servers":[],"policy":{"env":[]}}`, false},
		{"unknown override field", `{"servers":[` + server + `],"policy":{"tool_overrides":{"fs__read":{"role":"trusted","no_deps_lock":true,"x":0}}}}`, false},
		{"invalid override role", `{"servers":[` + server + `],"policy":{"tool_overrides":{"fs__read":{"role":"maybe"}}}}`, false},
		{"wrong args type", `{"servers":[{"name":"fs","command":"node","role":"trusted","no_deps_lock":true,"args":"x"}]}`, false},
		{"malformed", `{"servers":[`, false},
		{"second document", `{"servers":[]} {}`, false},
		{"trailing garbage", `{"servers":[]} #`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "servers.json")
			if err := os.WriteFile(path, []byte(tc.doc), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := Load(path)
			if tc.ok {
				if err != nil || got == nil {
					t.Fatalf("Load() = (%v, %v)", got, err)
				}
			} else if got != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Load() = (%v, %v), want ErrInvalidConfig", got, err)
			}
		})
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}

func TestLoadFields(t *testing.T) {
	const doc = `{"servers":[{"name":"fs","command":"node","args":["a=b"],"env_allow":["LANG"],
		"role":"sensitive_reader","entrypoint":"server.js","deps_lock":"lock.json"}],
		"policy":{"fs_roots":["."],"allowed_hosts":["example.org"],"protected_paths":["private"],
		"env_allow":["TZ"],"tool_overrides":{"fs__read":{"role":"trusted"}}}}`
	path := filepath.Join(t.TempDir(), "servers.json")
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		Servers: []Server{{
			Name: "fs", Command: "node", Args: []string{"a=b"}, EnvAllow: []string{"LANG"},
			Role: "sensitive_reader", Entrypoint: "server.js", DepsLock: "lock.json",
		}},
		Policy: Policy{
			FSRoots: []string{"."}, AllowedHosts: []string{"example.org"}, ProtectedPaths: []string{"private"},
			EnvAllow: []string{"TZ"}, ToolOverrides: map[string]ToolOverride{"fs__read": {Role: "trusted"}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Load() = %#v, want %#v", got, want)
	}
}

func TestExample(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "servers.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Servers) != 3 || cfg.Servers[2].Name != "remote" || cfg.Servers[2].Transport != "http" || cfg.Servers[0].Name != "filesystem" || cfg.Servers[1].Name != "fetch" {
		t.Fatalf("unexpected example servers: %v", cfg.Servers)
	}
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name, server, command, role string
		ok                          bool
	}{
		{"trusted", "a", "cmd", "trusted", true},
		{"untrusted", "a-b_9", "cmd", "untrusted_reader", true},
		{"sensitive", strings.Repeat("a", 32), "cmd", "sensitive_reader", true},
		{"sink", "9", "cmd", "sink", true},
		{"too long", strings.Repeat("a", 33), "cmd", "sink", false},
		{"empty name", "", "cmd", "sink", false},
		{"uppercase", "A", "cmd", "sink", false},
		{"punctuation", "a.b", "cmd", "sink", false},
		{"unicode", "é", "cmd", "sink", false},
		{"double underscore", "a__b", "cmd", "sink", false},
		{"only double underscore", "__", "cmd", "sink", false},
		{"leading double underscore", "__a", "cmd", "sink", false},
		{"trailing double underscore", "a__", "cmd", "sink", false},
		{"triple underscore", "a___b", "cmd", "sink", false},
		{"missing command", "a", "", "sink", false},
		{"blank command", "a", " \t", "sink", false},
		{"unknown role", "a", "cmd", "admin", false},
		{"missing role", "a", "cmd", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Servers: []Server{{Name: tc.server, Command: tc.command, Role: tc.role, NoDepsLock: true}}}
			err := cfg.Validate()
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalidConfig)) {
				t.Fatalf("Validate() = %v, want valid=%v", err, tc.ok)
			}
		})
	}
}

func TestValidateToolOverrides(t *testing.T) {
	base := []Server{{Name: "fs", Command: "node", Role: "sensitive_reader", NoDepsLock: true}}
	for _, tc := range []struct {
		name      string
		overrides map[string]ToolOverride
		ok        bool
	}{
		{"valid override", map[string]ToolOverride{"fs__read": {Role: "trusted"}}, true},
		{"valid camelCase tool", map[string]ToolOverride{"fs__readFile": {Role: "sink"}}, true},
		{"valid tool with double underscore", map[string]ToolOverride{"fs__a__b": {Role: "trusted"}}, true},
		{"missing separator", map[string]ToolOverride{"fs_read": {Role: "trusted"}}, false},
		{"empty key", map[string]ToolOverride{"": {Role: "trusted"}}, false},
		{"unknown server", map[string]ToolOverride{"other__read": {Role: "trusted"}}, false},
		{"server typo", map[string]ToolOverride{"f__read": {Role: "trusted"}}, false},
		{"empty server", map[string]ToolOverride{"__read": {Role: "trusted"}}, false},
		{"empty tool", map[string]ToolOverride{"fs__": {Role: "trusted"}}, false},
		{"blank tool", map[string]ToolOverride{"fs__   ": {Role: "trusted"}}, false},
		{"leading space in tool", map[string]ToolOverride{"fs__ read": {Role: "trusted"}}, false},
		{"trailing space in tool", map[string]ToolOverride{"fs__read ": {Role: "trusted"}}, false},
		{"NUL in tool", map[string]ToolOverride{"fs__read\x00": {Role: "trusted"}}, false},
		{"control in tool", map[string]ToolOverride{"fs__read\n": {Role: "trusted"}}, false},
		{"invalid role", map[string]ToolOverride{"fs__read": {Role: "unknown"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Servers: base, Policy: Policy{ToolOverrides: tc.overrides}}
			err := cfg.Validate()
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalidConfig)) {
				t.Fatalf("Validate() = %v, want valid=%v", err, tc.ok)
			}
		})
	}
}

func TestValidatePolicyAndServerFields(t *testing.T) {
	validServer := func() Server {
		return Server{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true}
	}
	for _, tc := range []struct {
		name string
		cfg  Config
		ok   bool
	}{
		// fs_roots
		{"fs_roots valid relative and abs", Config{Servers: []Server{validServer()}, Policy: Policy{FSRoots: []string{".", "./workspace", "/tmp/work"}}}, true},
		{"fs_roots empty entry", Config{Servers: []Server{validServer()}, Policy: Policy{FSRoots: []string{""}}}, false},
		{"fs_roots blank entry", Config{Servers: []Server{validServer()}, Policy: Policy{FSRoots: []string{"   "}}}, false},
		{"fs_roots NUL", Config{Servers: []Server{validServer()}, Policy: Policy{FSRoots: []string{"./a\x00b"}}}, false},
		{"fs_roots control", Config{Servers: []Server{validServer()}, Policy: Policy{FSRoots: []string{"./a\nb"}}}, false},
		{"fs_roots C1 control", Config{Servers: []Server{validServer()}, Policy: Policy{FSRoots: []string{"./a\u0085b"}}}, false},
		// protected_paths
		{"protected_paths valid", Config{Servers: []Server{validServer()}, Policy: Policy{ProtectedPaths: []string{"./workspace/private"}}}, true},
		{"protected_paths empty entry", Config{Servers: []Server{validServer()}, Policy: Policy{ProtectedPaths: []string{""}}}, false},
		{"protected_paths blank entry", Config{Servers: []Server{validServer()}, Policy: Policy{ProtectedPaths: []string{" \t "}}}, false},
		{"protected_paths NUL", Config{Servers: []Server{validServer()}, Policy: Policy{ProtectedPaths: []string{"./p\x00"}}}, false},
		{"protected_paths control", Config{Servers: []Server{validServer()}, Policy: Policy{ProtectedPaths: []string{"./p\x1b"}}}, false},
		// allowed_hosts
		{"allowed_hosts valid list", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{
			"example.org", "API.Example.COM", "localhost", "example.org:8443",
			"127.0.0.1", "127.0.0.1:8080", "::1", "[::1]", "[::1]:8080",
		}}}, true},
		{"allowed_hosts empty", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{""}}}, false},
		{"allowed_hosts blank", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"   "}}}, false},
		{"allowed_hosts padded", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{" example.org"}}}, false},
		{"allowed_hosts scheme", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"https://example.org"}}}, false},
		{"allowed_hosts opaque scheme", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"https:example.org"}}}, false},
		{"allowed_hosts path", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org/api"}}}, false},
		{"allowed_hosts query", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org?a=1"}}}, false},
		{"allowed_hosts fragment", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org#top"}}}, false},
		{"allowed_hosts userinfo", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"user@example.org"}}}, false},
		{"allowed_hosts star", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"*"}}}, false},
		{"allowed_hosts wildcard subdomain", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"*.example.org"}}}, false},
		{"allowed_hosts leading dot", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{".example.org"}}}, false},
		{"allowed_hosts trailing dot", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org."}}}, false},
		{"allowed_hosts empty port", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org:"}}}, false},
		{"allowed_hosts zero port", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org:0"}}}, false},
		{"allowed_hosts leading zero port", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org:080"}}}, false},
		{"allowed_hosts overflow port", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org:65536"}}}, false},
		{"allowed_hosts missing host with port", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{":443"}}}, false},
		{"allowed_hosts invalid ipv4", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"999.999.999.999"}}}, false},
		{"allowed_hosts ipv6 zone", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"fe80::1%eth0"}}}, false},
		{"allowed_hosts NUL", Config{Servers: []Server{validServer()}, Policy: Policy{AllowedHosts: []string{"example.org\x00"}}}, false},
		// env_allow (server and policy)
		{"env_allow valid", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, EnvAllow: []string{"LANG", "_PRIVATE_1"}}}, Policy: Policy{EnvAllow: []string{"TZ", "AWS_REGION"}}}, true},
		{"server env_allow empty", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, EnvAllow: []string{""}}}}, false},
		{"server env_allow equals", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, EnvAllow: []string{"FOO=BAR"}}}}, false},
		{"server env_allow wildcard", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, EnvAllow: []string{"*"}}}}, false},
		{"server env_allow prefix wildcard", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, EnvAllow: []string{"AWS_*"}}}}, false},
		{"server env_allow NUL", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, EnvAllow: []string{"FOO\x00"}}}}, false},
		{"policy env_allow empty", Config{Servers: []Server{validServer()}, Policy: Policy{EnvAllow: []string{""}}}, false},
		{"policy env_allow equals", Config{Servers: []Server{validServer()}, Policy: Policy{EnvAllow: []string{"="}}}, false},
		{"policy env_allow wildcard", Config{Servers: []Server{validServer()}, Policy: Policy{EnvAllow: []string{"*_TOKEN"}}}, false},
		{"policy env_allow NUL", Config{Servers: []Server{validServer()}, Policy: Policy{EnvAllow: []string{"TZ\x00"}}}, false},
		{"policy env_allow newline", Config{Servers: []Server{validServer()}, Policy: Policy{EnvAllow: []string{"TZ\n"}}}, false},
		// command, args, entrypoint, deps_lock NUL/control
		{"command NUL", Config{Servers: []Server{{Name: "fs", Command: "node\x00", Role: "trusted", NoDepsLock: true}}}, false},
		{"command control", Config{Servers: []Server{{Name: "fs", Command: "node\n", Role: "trusted", NoDepsLock: true}}}, false},
		{"command DEL", Config{Servers: []Server{{Name: "fs", Command: "node\x7f", Role: "trusted", NoDepsLock: true}}}, false},
		{"command C1", Config{Servers: []Server{{Name: "fs", Command: "node\u009b", Role: "trusted", NoDepsLock: true}}}, false},
		{"args empty string allowed", Config{Servers: []Server{{Name: "fs", Command: "node", Args: []string{"--prefix", ""}, Role: "trusted", NoDepsLock: true}}}, true},
		{"args NUL", Config{Servers: []Server{{Name: "fs", Command: "node", Args: []string{"a\x00b"}, Role: "trusted", NoDepsLock: true}}}, false},
		{"args control", Config{Servers: []Server{{Name: "fs", Command: "node", Args: []string{"a\x1bb"}, Role: "trusted", NoDepsLock: true}}}, false},
		{"args C1", Config{Servers: []Server{{Name: "fs", Command: "node", Args: []string{"a\u0085b"}, Role: "trusted", NoDepsLock: true}}}, false},
		{"entrypoint blank", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, Entrypoint: "   "}}}, false},
		{"entrypoint NUL", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, Entrypoint: "index.js\x00"}}}, false},
		{"entrypoint control", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true, Entrypoint: "index.js\n"}}}, false},
		{"deps_lock blank", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", DepsLock: "   "}}}, false},
		{"deps_lock NUL", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", DepsLock: "lock.json\x00"}}}, false},
		{"deps_lock control", Config{Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", DepsLock: "lock.json\r"}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalidConfig)) {
				t.Fatalf("Validate() = %v, want valid=%v", err, tc.ok)
			}
		})
	}
}

func TestLoadSizeCap(t *testing.T) {
	prefix := `{"servers":[{"name":"fs","command":"node","role":"trusted","no_deps_lock":true}]}`
	exact := prefix + strings.Repeat(" ", maxConfigBytes-len(prefix))
	if len(exact) != maxConfigBytes {
		t.Fatalf("test setup error: len = %d", len(exact))
	}
	over := exact + " "
	for _, tc := range []struct {
		name string
		data []byte
		ok   bool
	}{
		{"exact 1 MiB", []byte(exact), true},
		{"over 1 MiB", []byte(over), false},
		{"invalid utf8", append([]byte(prefix), 0xff), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "servers.json")
			if err := os.WriteFile(path, tc.data, 0600); err != nil {
				t.Fatal(err)
			}
			got, err := Load(path)
			if tc.ok {
				if err != nil || got == nil {
					t.Fatalf("Load() = (%v, %v)", got, err)
				}
			} else if got != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Load() = (%v, %v), want ErrInvalidConfig", got, err)
			}
		})
	}
}

func TestLoadDuplicateAndCaseFoldedKeys(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		ok   bool
	}{
		{"duplicate root key", `{"servers":[],"servers":[]}`, false},
		{"case-folded duplicate root key", `{"servers":[],"Servers":[]}`, false},
		{"unicode folded duplicate root key", `{"servers":[],"\u017fervers":[]}`, false},
		{"single case-folded root key", `{"Servers":[]}`, false},
		{"single unicode folded root key", `{"\u017fervers":[]}`, false},
		{"duplicate server role", `{"servers":[{"name":"fs","command":"node","role":"sink","role":"trusted","no_deps_lock":true}]}`, false},
		{"case-folded duplicate server role", `{"servers":[{"name":"fs","command":"node","role":"sink","Role":"trusted"}]}`, false},
		{"escaped duplicate server role", `{"servers":[{"name":"fs","command":"node","role":"sink","\u0072ole":"trusted"}]}`, false},
		{"single case-folded server role", `{"servers":[{"name":"fs","command":"node","Role":"trusted"}]}`, false},
		{"unicode kelvin duplicate server key", `{"servers":[{"name":"fs","command":"node","role":"trusted","no_deps_lock":true,"deps_lock":"a","deps_loc\u212a":"b"}]}`, false},
		{"case-folded duplicate policy key", `{"servers":[],"policy":{"fs_roots":["."],"FS_ROOTS":["/"]}}`, false},
		{"duplicate tool override key", `{"servers":[{"name":"fs","command":"node","role":"trusted","no_deps_lock":true}],"policy":{"tool_overrides":{"fs__read":{"role":"sink"},"fs__read":{"role":"trusted"}}}}`, false},
		{"case-folded duplicate tool override key", `{"servers":[{"name":"fs","command":"node","role":"trusted","no_deps_lock":true}],"policy":{"tool_overrides":{"fs__read":{"role":"sink"},"FS__READ":{"role":"trusted"}}}}`, false},
		{"case-folded duplicate override role", `{"servers":[{"name":"fs","command":"node","role":"trusted","no_deps_lock":true}],"policy":{"tool_overrides":{"fs__read":{"role":"sink","Role":"trusted"}}}}`, false},
		{"valid camelCase tool override key", `{"servers":[{"name":"fs","command":"node","role":"trusted","no_deps_lock":true}],"policy":{"tool_overrides":{"fs__readFile":{"role":"sink"}}}}`, true},
		{"excessive nesting depth", strings.Repeat("[", 70) + strings.Repeat("]", 70), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "servers.json")
			if err := os.WriteFile(path, []byte(tc.doc), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := Load(path)
			if tc.ok {
				if err != nil || got == nil {
					t.Fatalf("Load() = (%v, %v)", got, err)
				}
			} else if got != nil || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Load() = (%v, %v), want ErrInvalidConfig", got, err)
			}
		})
	}
}

func TestDepsLockRequiredUnlessOptedOut(t *testing.T) {
	for _, tc := range []struct {
		name string
		srv  Server
		ok   bool
	}{
		{"missing deps_lock", Server{Name: "fs", Command: "node", Role: "trusted"}, false},
		{"deps_lock set", Server{Name: "fs", Command: "node", Role: "trusted", DepsLock: "package-lock.json"}, true},
		{"explicit opt-out", Server{Name: "fs", Command: "node", Role: "trusted", NoDepsLock: true}, true},
		{"both set", Server{Name: "fs", Command: "node", Role: "trusted", DepsLock: "x", NoDepsLock: true}, false},
	} {
		err := (&Config{Servers: []Server{tc.srv}}).Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestResolvePathsAgainstBaseDir(t *testing.T) {
	base := filepath.Join(t.TempDir(), "conf")
	abs := filepath.Join(t.TempDir(), "abs")
	cfg := &Config{
		Servers: []Server{{Name: "fs", Command: "node", Role: "trusted", Entrypoint: "bin/server.js", DepsLock: "package-lock.json"}},
		Policy:  Policy{FSRoots: []string{"workspace", abs}, ProtectedPaths: []string{"workspace/private"}},
	}
	cfg.ResolvePaths(base)
	if got, want := cfg.Servers[0].Entrypoint, filepath.Join(base, "bin", "server.js"); got != want {
		t.Errorf("entrypoint = %q, want %q", got, want)
	}
	if got, want := cfg.Servers[0].DepsLock, filepath.Join(base, "package-lock.json"); got != want {
		t.Errorf("deps_lock = %q, want %q", got, want)
	}
	if got, want := cfg.Policy.FSRoots[0], filepath.Join(base, "workspace"); got != want {
		t.Errorf("fs_roots[0] = %q, want %q", got, want)
	}
	if cfg.Policy.FSRoots[1] != abs {
		t.Errorf("absolute fs_root changed: %q", cfg.Policy.FSRoots[1])
	}
	if got, want := cfg.Policy.ProtectedPaths[0], filepath.Join(base, "workspace", "private"); got != want {
		t.Errorf("protected_paths[0] = %q, want %q", got, want)
	}
}
