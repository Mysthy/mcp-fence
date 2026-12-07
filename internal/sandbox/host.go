package sandbox

import (
	"os/exec"
	"path/filepath"
	"time"
)

func defaultHost() host {
	return host{
		lookPath:    exec.LookPath,
		evalSymlink: filepath.EvalSymlinks,
		probeBwrap:  probeBwrap,
	}
}

// probeBwrap checks that bwrap can actually create a sandbox on this machine
// (unprivileged user namespaces may be disabled by the kernel or LSM policy).
// Any failure is treated as "unavailable" so the caller fails closed.
func probeBwrap(path string) error {
	cmd := exec.Command(path, "--unshare-all", "--ro-bind", "/", "/", "--", "true")
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		return errProbeTimeout
	}
}
