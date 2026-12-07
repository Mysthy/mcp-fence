package sandbox

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestMain doubles as a fake child server for the process-level tests: when
// SANDBOX_HELPER is set the test binary acts as the child instead of running tests.
func TestMain(m *testing.M) {
	switch os.Getenv("SANDBOX_HELPER") {
	case "sleep":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "spawn":
		// Start a grandchild, print its pid, then sleep.
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "SANDBOX_HELPER=sleep")
		if err := c.Start(); err != nil {
			fmt.Println("ERR", err)
			os.Exit(2)
		}
		fmt.Println(c.Process.Pid)
		time.Sleep(time.Minute)
		os.Exit(0)
	case "net":
		// Report whether an outbound TCP connection works.
		_, err := dialProbe(os.Getenv("SANDBOX_ADDR"))
		if err != nil {
			fmt.Println("NETFAIL")
		} else {
			fmt.Println("NETOK")
		}
		os.Exit(0)
	case "fs":
		// Report read/write ability for paths given in SANDBOX_READ / SANDBOX_WRITE / SANDBOX_DENY.
		out := []string{}
		if _, err := os.ReadFile(os.Getenv("SANDBOX_READ")); err == nil {
			out = append(out, "READ_OK")
		}
		if err := os.WriteFile(os.Getenv("SANDBOX_WRITE"), []byte("x"), 0o600); err == nil {
			out = append(out, "WRITE_OK")
		}
		if _, err := os.ReadFile(os.Getenv("SANDBOX_DENY")); err == nil {
			out = append(out, "DENY_READABLE")
		}
		if err := os.WriteFile(os.Getenv("SANDBOX_READ")+".new", []byte("x"), 0o600); err == nil {
			out = append(out, "RO_WRITABLE")
		}
		fmt.Println(strings.Join(out, ","))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestSpecValidate(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "x")
	root := filepath.VolumeName(abs) + string(filepath.Separator)
	tests := []struct {
		name string
		spec Spec
		bad  bool
	}{
		{"empty", Spec{Enabled: true}, false},
		{"abs paths", Spec{Enabled: true, ReadPaths: []string{abs}, WritePaths: []string{abs}}, false},
		{"relative read", Spec{Enabled: true, ReadPaths: []string{"rel"}}, true},
		{"relative write", Spec{Enabled: true, WritePaths: []string{"rel"}}, true},
		{"root", Spec{Enabled: true, WritePaths: []string{root}}, true},
		{"newline", Spec{Enabled: true, ReadPaths: []string{abs + "\nx"}}, true},
		{"empty entry", Spec{Enabled: true, ReadPaths: []string{" "}}, true},
		{"negative procs", Spec{Enabled: true, MaxProcesses: -1}, true},
		{"huge procs", Spec{Enabled: true, MaxProcesses: MaxProcessesCeiling + 1}, true},
	}
	for _, tc := range tests {
		err := tc.spec.Validate()
		if (err != nil) != tc.bad {
			t.Errorf("%s: err=%v bad=%v", tc.name, err, tc.bad)
		}
		if err != nil && !errors.Is(err, ErrInvalidSpec) {
			t.Errorf("%s: not ErrInvalidSpec: %v", tc.name, err)
		}
	}
}

func TestRequirementsWindows(t *testing.T) {
	tests := []struct {
		name     string
		goos     string
		spec     Spec
		wantErr  bool
		wantWarn int
	}{
		{"linux anything", "linux", Spec{Enabled: true}, false, 0},
		{"darwin anything", "darwin", Spec{Enabled: true, ReadPaths: []string{"/x"}}, false, 0},
		{"win network ok job only", "windows", Spec{Enabled: true, Network: true}, false, 0},
		{"win network false refuses", "windows", Spec{Enabled: true}, true, 0},
		{"win paths refuse", "windows", Spec{Enabled: true, Network: true, ReadPaths: []string{"C:\\x"}}, true, 0},
		{"win best effort net", "windows", Spec{Enabled: true, BestEffort: true}, false, 1},
		{"win best effort both", "windows", Spec{Enabled: true, BestEffort: true, WritePaths: []string{"C:\\x"}}, false, 2},
	}
	for _, tc := range tests {
		w, err := Requirements(tc.spec, tc.goos)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err=%v", tc.name, err)
		}
		if err != nil && !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: not ErrUnsupported: %v", tc.name, err)
		}
		if len(w) != tc.wantWarn {
			t.Errorf("%s: warnings=%v want %d", tc.name, w, tc.wantWarn)
		}
	}
}

func TestBwrapArgs(t *testing.T) {
	spec := Spec{Enabled: true, ReadPaths: []string{"/data/in"}, WritePaths: []string{"/data/out"}}
	a := BwrapArgs(spec, "/opt/srv/bin/node", []string{"/opt/srv/index.js", "--flag"},
		[]string{"PATH=/usr/bin", "HOME=/home/u", "EMPTY=", "=bad", "noequals"}, []string{"/opt/srv/index.js"})

	if a[0] != "--unshare-all" {
		t.Fatalf("first arg = %q", a[0])
	}
	for _, must := range []string{"--die-with-parent", "--clearenv", "--tmpfs", "--proc", "--dev"} {
		if !slices.Contains(a, must) {
			t.Errorf("missing %s in %v", must, a)
		}
	}
	if slices.Contains(a, "--share-net") {
		t.Error("--share-net present with network:false")
	}
	if hasTriple(a, "--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf") {
		t.Error("resolv.conf bound with network:false")
	}
	for _, want := range [][3]string{
		{"--ro-bind", "/usr", "/usr"},
		{"--ro-bind", "/opt/srv/bin/node", "/opt/srv/bin/node"},
		{"--ro-bind", "/opt/srv/index.js", "/opt/srv/index.js"},
		{"--ro-bind", "/data/in", "/data/in"},
		{"--bind", "/data/out", "/data/out"},
		{"--setenv", "PATH", "/usr/bin"},
		{"--setenv", "EMPTY", ""},
	} {
		if !hasTriple(a, want[0], want[1], want[2]) {
			t.Errorf("missing %v in %v", want, a)
		}
	}
	for _, bad := range []string{"=bad", "noequals", "bad", "noequals"} {
		if i := slices.Index(a, bad); i >= 0 && a[i-1] == "--setenv" {
			t.Errorf("malformed env %q emitted", bad)
		}
	}
	// "--" then command then args, at the very end.
	i := slices.Index(a, "--")
	if i < 0 || !slices.Equal(a[i:], []string{"--", "/opt/srv/bin/node", "/opt/srv/index.js", "--flag"}) {
		t.Errorf("tail = %v", a[max(i, 0):])
	}
	// tmpfs /tmp must precede binds that may live under /tmp.
	if slices.Index(a, "--tmpfs") > slices.Index(a, "--bind") {
		t.Error("--tmpfs after --bind")
	}

	n := BwrapArgs(Spec{Enabled: true, Network: true}, "/usr/bin/x", nil, nil, nil)
	if !slices.Contains(n, "--share-net") || !hasTriple(n, "--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf") {
		t.Errorf("network:true args = %v", n)
	}
	if !slices.Equal(BwrapArgs(spec, "/a", nil, nil, nil), BwrapArgs(spec, "/a", nil, nil, nil)) {
		t.Error("not deterministic")
	}
}

func hasTriple(a []string, x, y, z string) bool {
	for i := 0; i+2 < len(a); i++ {
		if a[i] == x && a[i+1] == y && a[i+2] == z {
			return true
		}
	}
	return false
}

func TestSBPLProfile(t *testing.T) {
	spec := Spec{Enabled: true, ReadPaths: []string{"/data/in"}, WritePaths: []string{`/data/o"ut`}}
	p := SBPLProfile(spec, "/opt/bin/node", []string{"/opt/srv/index.js"})
	for _, want := range []string{
		"(deny default)",
		`(allow process-exec (literal "/opt/bin/node"))`,
		`(allow file-read* (subpath "/usr"))`,
		`(allow file-read* (subpath "/data/in"))`,
		`(allow file-read* (subpath "/opt/srv/index.js"))`,
		`(allow file-write* (subpath "/data/o\"ut"))`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("profile missing %q:\n%s", want, p)
		}
	}
	if strings.Contains(p, "network") {
		t.Errorf("network rule present with network:false:\n%s", p)
	}
	if strings.Contains(p, `(allow file-write* (subpath "/data/in"))`) {
		t.Error("read path is writable")
	}
	spec.Network = true
	if !strings.Contains(SBPLProfile(spec, "/x", nil), "(allow network*)") {
		t.Error("network:true must allow network*")
	}
	// A quote/newline in a path must never terminate the literal.
	inj := SBPLProfile(Spec{WritePaths: []string{"/a\")\n(allow network*)\n(\"b"}}, "/x", nil)
	if strings.Contains(inj, "\n(allow network*)") {
		t.Errorf("path injection escaped literal:\n%s", inj)
	}
}

func fakeHost(have map[string]string, probeErr error) host {
	return host{
		lookPath: func(s string) (string, error) {
			if p, ok := have[s]; ok {
				return p, nil
			}
			return "", exec.ErrNotFound
		},
		evalSymlink: func(s string) (string, error) { return s, nil },
		probeBwrap:  func(string) error { return probeErr },
	}
}

func TestPrepareDecisions(t *testing.T) {
	abs := func(p string) string { a, _ := filepath.Abs(p); return a }
	srv := abs("/opt/srv/node")
	full := map[string]string{"bwrap": "/usr/bin/bwrap", "sandbox-exec": "/usr/bin/sandbox-exec", "node": srv}
	spec := Spec{Enabled: true}

	// Disabled: pass-through.
	p, err := prepare(Spec{}, "node", []string{"a"}, nil, nil, "linux", fakeHost(nil, nil))
	if err != nil || p.Path != "node" || p.Sandboxed {
		t.Fatalf("disabled: %+v %v", p, err)
	}

	// Linux with bwrap wraps; the real binary follows "--".
	p, err = prepare(spec, "node", []string{"x.js"}, []string{"PATH=/usr/bin"}, nil, "linux", fakeHost(full, nil))
	if err != nil || p.Path != "/usr/bin/bwrap" || !p.Sandboxed {
		t.Fatalf("linux: %+v %v", p, err)
	}
	if i := slices.Index(p.Args, "--"); i < 0 || p.Args[i+1] != srv {
		t.Fatalf("linux args: %v", p.Args)
	}

	// Linux missing bwrap: refuse, or start unsandboxed with a warning under best_effort.
	noTool := map[string]string{"node": srv}
	if _, err = prepare(spec, "node", nil, nil, nil, "linux", fakeHost(noTool, nil)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing bwrap: %v", err)
	}
	be := spec
	be.BestEffort = true
	p, err = prepare(be, "node", []string{"x"}, nil, nil, "linux", fakeHost(noTool, nil))
	if err != nil || p.Sandboxed || p.Path != "node" || len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "WITHOUT sandbox") {
		t.Fatalf("best_effort fallback: %+v %v", p, err)
	}

	// bwrap present but unusable (userns disabled).
	if _, err = prepare(spec, "node", nil, nil, nil, "linux", fakeHost(full, errors.New("no userns"))); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("probe failure: %v", err)
	}

	// Unknown command is a hard error even with best_effort (config mistake, not a platform gap).
	if _, err = prepare(be, "missing", nil, nil, nil, "linux", fakeHost(full, nil)); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("missing command: %v", err)
	}

	// macOS wraps with sandbox-exec -p <profile> <cmd> args...
	p, err = prepare(spec, "node", []string{"x.js"}, nil, nil, "darwin", fakeHost(full, nil))
	if err != nil || p.Path != "/usr/bin/sandbox-exec" || p.Args[0] != "-p" || p.Args[2] != srv || p.Args[3] != "x.js" {
		t.Fatalf("darwin: %+v %v", p, err)
	}
	if _, err = prepare(spec, "node", nil, nil, nil, "darwin", fakeHost(noTool, nil)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("darwin missing sandbox-exec: %v", err)
	}

	// Windows: network:false refuses; best_effort warns (never reaches newJob on failure paths).
	if _, err = prepare(spec, "node", nil, nil, nil, "windows", fakeHost(full, nil)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("windows network:false: %v", err)
	}
	if _, err = prepare(Spec{Enabled: true, Network: true, ReadPaths: []string{abs("/r")}}, "node", nil, nil, nil, "windows", fakeHost(full, nil)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("windows read_paths: %v", err)
	}

	// Unsupported OS.
	if _, err = prepare(spec, "node", nil, nil, nil, "plan9", fakeHost(full, nil)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("plan9: %v", err)
	}

	// Invalid spec is rejected before anything else.
	if _, err = prepare(Spec{Enabled: true, ReadPaths: []string{"rel"}}, "node", nil, nil, nil, "linux", fakeHost(full, nil)); !errors.Is(err, ErrInvalidSpec) {
		t.Fatalf("relative path: %v", err)
	}
}
