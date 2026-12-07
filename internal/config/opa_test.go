package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeOPAConfig(t *testing.T, opaJSON string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "servers.json")
	doc := `{"servers":[{"name":"a","command":"x","role":"trusted","no_deps_lock":true}],"policy":{"opa":` + opaJSON + `}}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadOPA(t *testing.T) {
	cfg, err := Load(writeOPAConfig(t, `{"url":"http://127.0.0.1:8181/v1/data/mcpfence/decision","timeout_ms":500}`))
	if err != nil || cfg.Policy.OPA == nil || cfg.Policy.OPA.TimeoutMS != 500 {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
	p := writeOPAConfig(t, `{"binary":"opa","policy_files":["policy.rego"],"query":"data.mcpfence.decision"}`)
	cfg, err = Load(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ResolvePaths(filepath.Dir(p))
	if got := cfg.Policy.OPA.PolicyFiles[0]; got != filepath.Join(filepath.Dir(p), "policy.rego") {
		t.Fatalf("policy file not resolved: %s", got)
	}
	cfg2, err := Load(writeOPAConfig(t, `null`))
	if err != nil || cfg2.Policy.OPA != nil {
		t.Fatalf("null opa: %+v %v", cfg2, err)
	}
}

func TestLoadOPAInvalid(t *testing.T) {
	for _, bad := range []string{
		`{}`,
		`{"url":"http://example.com/x"}`,
		`{"url":"http://127.0.0.1/x","binary":"opa","policy_files":["p"]}`,
		`{"url":"http://127.0.0.1/x","extra":1}`,
		`{"binary":"opa"}`,
		`{"url":"http://127.0.0.1/x","timeout_ms":-5}`,
	} {
		_, err := Load(writeOPAConfig(t, bad))
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: err = %v", bad, err)
		} else if strings.Contains(err.Error(), "<nil>") {
			t.Errorf("%s: odd error %v", bad, err)
		}
	}
}
