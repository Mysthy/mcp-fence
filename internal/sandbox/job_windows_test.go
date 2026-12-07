//go:build windows

package sandbox

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func startHelper(t *testing.T, p *Prepared, mode string) (*exec.Cmd, *bufio.Reader) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = []string{"SANDBOX_HELPER=" + mode, "SystemRoot=" + os.Getenv("SystemRoot")}
	cmd.Stdout = w
	p.Configure(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if err := p.Started(cmd); err != nil {
		_ = cmd.Process.Kill()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return cmd, bufio.NewReader(r)
}

func waitGone(t *testing.T, pid int, what string) {
	t.Helper()
	p, err := os.FindProcess(pid)
	if err != nil {
		return // already gone
	}
	done := make(chan struct{})
	go func() { _, _ = p.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = p.Kill()
		t.Fatalf("%s (pid %d) survived job close", what, pid)
	}
}

func TestJobKillsTreeOnRelease(t *testing.T) {
	p, err := Prepare(Spec{Enabled: true, Network: true}, os.Args[0], nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Sandboxed {
		t.Fatal("expected sandboxed")
	}
	cmd, out := startHelper(t, p, "spawn")
	line, err := out.ReadString('\n')
	if err != nil {
		p.Release()
		t.Fatalf("read grandchild pid: %v", err)
	}
	gpid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		p.Release()
		t.Fatalf("grandchild pid %q: %v", line, err)
	}

	p.Release() // broker closes -> KILL_ON_JOB_CLOSE
	waitGone(t, cmd.Process.Pid, "child")
	waitGone(t, gpid, "grandchild")
}

func TestJobProcessLimit(t *testing.T) {
	// A limit of 1 allows the child itself but no grandchild.
	p, err := Prepare(Spec{Enabled: true, Network: true, MaxProcesses: 1}, os.Args[0], nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	_, out := startHelper(t, p, "spawn")
	line, _ := out.ReadString('\n')
	// The grandchild either failed to start (ERR ...) or was terminated by the job;
	// a surviving grandchild would print a pid and stay alive.
	if gpid, err := strconv.Atoi(strings.TrimSpace(line)); err == nil {
		pr, ferr := os.FindProcess(gpid)
		if ferr == nil {
			done := make(chan struct{})
			go func() { _, _ = pr.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = pr.Kill()
				t.Fatal("grandchild survived MaxProcesses=1")
			}
		}
	}
}

func TestWindowsRefusesNetworkFalse(t *testing.T) {
	_, err := Prepare(Spec{Enabled: true}, os.Args[0], nil, nil, nil)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("want ErrUnsupported, got %v", err)
	}
	if !strings.Contains(err.Error(), "network") || !strings.Contains(err.Error(), "best_effort") {
		t.Errorf("error should explain the limit and the opt-out: %v", err)
	}
	p, err := Prepare(Spec{Enabled: true, BestEffort: true}, os.Args[0], nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	if len(p.Warnings) == 0 || !p.Sandboxed {
		t.Errorf("best_effort should warn and still use the job: %+v", p)
	}
}
