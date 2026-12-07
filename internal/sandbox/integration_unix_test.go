//go:build !windows

package sandbox

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func runSandboxed(t *testing.T, spec Spec, env []string) string {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no sandbox implementation")
	}
	env = append(env, "PATH=/usr/bin:/bin")
	p, err := Prepare(spec, os.Args[0], []string{"-test.run=^$"}, env, nil)
	if errors.Is(err, ErrUnavailable) {
		t.Skipf("sandbox unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(p.Path, p.Args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxed run failed: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestSandboxNetwork(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	env := []string{"SANDBOX_HELPER=net", "SANDBOX_ADDR=" + ln.Addr().String()}
	if got := runSandboxed(t, Spec{Enabled: true, Network: true}, env); got != "NETOK" {
		t.Errorf("network:true: %q", got)
	}
	if got := runSandboxed(t, Spec{Enabled: true}, env); got != "NETFAIL" {
		t.Errorf("network:false must block sockets: %q", got)
	}
}

func TestSandboxFilesystem(t *testing.T) {
	base := t.TempDir()
	ro, rw, deny := filepath.Join(base, "ro"), filepath.Join(base, "rw"), filepath.Join(base, "deny")
	for _, d := range []string{ro, rw, deny} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(ro, "f"), filepath.Join(deny, "f")} {
		if err := os.WriteFile(f, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{
		"SANDBOX_HELPER=fs",
		"SANDBOX_READ=" + filepath.Join(ro, "f"),
		"SANDBOX_WRITE=" + filepath.Join(rw, "out"),
		"SANDBOX_DENY=" + filepath.Join(deny, "f"),
	}
	got := runSandboxed(t, Spec{Enabled: true, Network: true, ReadPaths: []string{ro}, WritePaths: []string{rw}}, env)
	if got != "READ_OK,WRITE_OK" {
		t.Errorf("fs result %q, want READ_OK,WRITE_OK (denied path unreadable, read-only path unwritable)", got)
	}
	if _, err := os.Stat(filepath.Join(rw, "out")); err != nil {
		t.Errorf("write_paths file not visible on host: %v", err)
	}
}
