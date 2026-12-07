//go:build opa

package opa

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Run with: go test -tags opa ./internal/opa  (needs a real `opa` binary on PATH).
func TestRealOPA(t *testing.T) {
	if _, err := exec.LookPath("opa"); err != nil {
		t.Skip("opa not on PATH")
	}
	rego := filepath.Join("..", "..", "examples", "opa", "mcpfence.rego")
	if _, err := os.Stat(rego); err != nil {
		t.Fatal(err)
	}
	chk, err := New(Config{Binary: "opa", PolicyFiles: []string{rego}, TimeoutMS: 10000})
	if err != nil {
		t.Fatal(err)
	}
	allow := Input{Server: "fs", Tool: "read_file", Role: "trusted", Arguments: []byte(`{"path":"a"}`), Annotations: []byte(`null`)}
	if d := chk.Check(context.Background(), allow); !d.Allow {
		t.Fatalf("benign call denied: %+v", d)
	}
	deny := Input{Server: "sh", Tool: "run", Role: "trusted", Arguments: []byte(`{"command":"rm -rf /"}`), Annotations: []byte(`null`)}
	if d := chk.Check(context.Background(), deny); d.Allow || d.Rule != RuleDenied {
		t.Fatalf("rm -rf allowed: %+v", d)
	}
}
