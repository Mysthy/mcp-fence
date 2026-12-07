package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSandboxValidate(t *testing.T) {
	base := `{"name":"fs","command":"node","role":"trusted","no_deps_lock":true,"sandbox":`
	for _, tc := range []struct {
		name string
		sb   string
		ok   bool
	}{
		{"absent is fine", "null", true},
		{"enabled minimal", `{"enabled":true}`, true},
		{"full", `{"enabled":true,"network":true,"read_paths":["a"],"write_paths":["b"],"best_effort":true,"max_processes":8}`, true},
		{"disabled empty", `{"enabled":false}`, true},
		{"disabled with options fails closed", `{"enabled":false,"network":true}`, false},
		{"disabled with paths fails closed", `{"read_paths":["a"]}`, false},
		{"empty path", `{"enabled":true,"read_paths":[" "]}`, false},
		{"control char", `{"enabled":true,"write_paths":["a\u0000b"]}`, false},
		{"negative procs", `{"enabled":true,"max_processes":-1}`, false},
		{"huge procs", `{"enabled":true,"max_processes":99999}`, false},
		{"unknown field", `{"enabled":true,"net":true}`, false},
		{"wrong type", `{"enabled":"yes"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "servers.json")
			if err := os.WriteFile(path, []byte(`{"servers":[`+base+tc.sb+`}]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v ok=%v", err, tc.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("want ErrInvalidConfig, got %v", err)
			}
		})
	}
}

func TestSandboxResolvePaths(t *testing.T) {
	abs, _ := filepath.Abs(filepath.Join("x", "abs"))
	c := &Config{Servers: []Server{{Name: "a", Sandbox: &Sandbox{
		Enabled: true, ReadPaths: []string{"r", abs}, WritePaths: []string{"w"},
	}}}}
	base, _ := filepath.Abs("cfgdir")
	c.ResolvePaths(base)
	sb := c.Servers[0].Sandbox
	if sb.ReadPaths[0] != filepath.Join(base, "r") || sb.ReadPaths[1] != abs || sb.WritePaths[0] != filepath.Join(base, "w") {
		t.Fatalf("resolved = %+v", sb)
	}
}
