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
	const server = `{"name":"fs","command":"node","role":"trusted"}`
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
		{"invalid name", `{"servers":[{"name":"FS","command":"node","role":"trusted"}]}`, false},
		{"duplicate name", `{"servers":[` + server + "," + server + `]}`, false},
		{"missing command", `{"servers":[{"name":"fs","role":"trusted"}]}`, false},
		{"unknown role", `{"servers":[{"name":"fs","command":"node","role":"reader"}]}`, false},
		{"unknown root field", `{"servers":[],"extra":true}`, false},
		{"unknown server field", `{"servers":[{"name":"fs","command":"node","role":"trusted","arg":[]}]}`, false},
		{"unknown policy field", `{"servers":[],"policy":{"env":[]}}`, false},
		{"unknown override field", `{"servers":[],"policy":{"tool_overrides":{"fs__read":{"role":"trusted","x":0}}}}`, false},
		{"invalid override role", `{"servers":[],"policy":{"tool_overrides":{"fs__read":{"role":"maybe"}}}}`, false},
		{"wrong args type", `{"servers":[{"name":"fs","command":"node","role":"trusted","args":"x"}]}`, false},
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
	if len(cfg.Servers) != 2 || cfg.Servers[0].Name != "filesystem" || cfg.Servers[1].Name != "fetch" {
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
		{"missing command", "a", "", "sink", false},
		{"blank command", "a", " \t", "sink", false},
		{"unknown role", "a", "cmd", "admin", false},
		{"missing role", "a", "cmd", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Servers: []Server{{Name: tc.server, Command: tc.command, Role: tc.role}}}
			err := cfg.Validate()
			if (err == nil) != tc.ok || (err != nil && !errors.Is(err, ErrInvalidConfig)) {
				t.Fatalf("Validate() = %v, want valid=%v", err, tc.ok)
			}
		})
	}
}
