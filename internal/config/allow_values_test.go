package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAllowValues(t *testing.T) {
	const server = `{"name":"fs","command":"node","role":"trusted","no_deps_lock":true}`
	long := make([]byte, maxAllowValueLen+1)
	for i := range long {
		long[i] = 'a'
	}
	for _, tc := range []struct {
		name  string
		entry string
		ok    bool
	}{
		{"full", `{"tool":"fs__read_file","key":"path","value":"src/[id].js"}`, true},
		{"no key", `{"tool":"fs__read_file","value":"src/[id].js"}`, true},
		{"missing value", `{"tool":"fs__read_file","key":"path"}`, false},
		{"empty value", `{"tool":"fs__read_file","value":""}`, false},
		{"missing tool", `{"value":"x"}`, false},
		{"not prefixed", `{"tool":"read_file","value":"x"}`, false},
		{"unknown server", `{"tool":"git__log","value":"x"}`, false},
		{"empty tool name", `{"tool":"fs__","value":"x"}`, false},
		{"value number", `{"tool":"fs__read_file","value":1}`, false},
		{"unknown field", `{"tool":"fs__read_file","value":"x","regex":"."}`, false},
		{"non-canonical field", `{"tool":"fs__read_file","Value":"x"}`, false},
		{"control char", `{"tool":"fs__read_file","value":"a\nb"}`, false},
		{"control in key", `{"tool":"fs__read_file","key":"a\u0000","value":"b"}`, false},
		{"too long", `{"tool":"fs__read_file","value":"` + string(long) + `"}`, false},
		{"null entry", `null`, false},
		{"string entry", `"fs__read_file"`, false},
		{"duplicate key", `{"tool":"fs__read_file","value":"a","value":"b"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "servers.json")
			doc := `{"servers":[` + server + `],"policy":{"allow_values":[` + tc.entry + `]}}`
			if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if tc.ok {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if len(cfg.Policy.AllowValues) != 1 {
					t.Fatalf("allow_values = %+v", cfg.Policy.AllowValues)
				}
				return
			}
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestAllowValuesNotAnArray(t *testing.T) {
	p := filepath.Join(t.TempDir(), "servers.json")
	doc := `{"servers":[],"policy":{"allow_values":{"tool":"fs__x","value":"y"}}}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}
