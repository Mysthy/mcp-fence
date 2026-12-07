package broker

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"mcp-fence/internal/config"
	"mcp-fence/internal/sandbox"
)

// A sandboxed server whose guarantees the platform cannot provide must refuse
// to start (fail closed) unless best_effort is set.
func TestSandboxRefusesUnenforceableOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only limits")
	}
	f := &ExecChildFactory{}
	srv := config.Server{Name: "s", Command: "cmd.exe", Args: []string{"/c", "exit", "0"},
		Sandbox: &config.Sandbox{Enabled: true}}
	_, err := f.Spawn(context.Background(), srv, nil)
	if !errors.Is(err, ErrChildSpawn) || !errors.Is(err, sandbox.ErrUnsupported) {
		t.Fatalf("want ErrChildSpawn+ErrUnsupported, got %v", err)
	}
	if !strings.Contains(err.Error(), "network") {
		t.Errorf("error should explain the network limit: %v", err)
	}
}

func TestSandboxBestEffortWarnsOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only limits")
	}
	var stderr bytes.Buffer
	f := &ExecChildFactory{Stderr: &stderr}
	srv := config.Server{Name: "s", Command: "cmd.exe", Args: []string{"/c", "exit", "0"},
		Sandbox: &config.Sandbox{Enabled: true, BestEffort: true}}
	c, err := f.Spawn(context.Background(), srv, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if !strings.Contains(stderr.String(), "warning") || !strings.Contains(stderr.String(), "network") {
		t.Errorf("expected a warning on stderr, got %q", stderr.String())
	}
}

func TestSandboxInvalidSpecRefused(t *testing.T) {
	f := &ExecChildFactory{}
	srv := config.Server{Name: "s", Command: "x",
		Sandbox: &config.Sandbox{Enabled: true, ReadPaths: []string{"relative"}}}
	_, err := f.Spawn(context.Background(), srv, nil)
	if !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("want ErrInvalidSpec, got %v", err)
	}
}
