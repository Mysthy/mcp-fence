package sandbox

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// DefaultMaxProcesses is the Windows Job Object active-process limit used when
// Spec.MaxProcesses is zero.
const DefaultMaxProcesses = 16

// MaxProcessesCeiling is the largest accepted MaxProcesses value.
const MaxProcessesCeiling = 4096

var (
	// ErrInvalidSpec reports a malformed sandbox specification.
	ErrInvalidSpec = errors.New("sandbox: invalid specification")
	// ErrUnsupported reports a requested guarantee the current OS cannot provide.
	ErrUnsupported = errors.New("sandbox: requested restriction not supported on this OS")
	// ErrUnavailable reports that the OS sandbox tool is missing or unusable.
	ErrUnavailable = errors.New("sandbox: sandbox tool unavailable")

	errProbeTimeout = errors.New("probe timed out")
)

// Spec mirrors the per-server "sandbox" configuration object.
type Spec struct {
	Enabled    bool
	Network    bool
	ReadPaths  []string
	WritePaths []string
	BestEffort bool
	// MaxProcesses is the Windows Job Object active-process limit (0 = default).
	MaxProcesses int
}

// Validate checks a Spec. All paths must be absolute: callers resolve relative
// entries against the config directory first (config.ResolvePaths).
func (s Spec) Validate() error {
	if s.MaxProcesses < 0 || s.MaxProcesses > MaxProcessesCeiling {
		return fmt.Errorf("%w: max_processes must be between 0 and %d", ErrInvalidSpec, MaxProcessesCeiling)
	}
	for _, group := range []struct {
		name  string
		paths []string
	}{{"read_paths", s.ReadPaths}, {"write_paths", s.WritePaths}} {
		for i, p := range group.paths {
			if strings.TrimSpace(p) == "" || strings.ContainsAny(p, "\x00\r\n") {
				return fmt.Errorf("%w: %s[%d] is empty or contains control characters", ErrInvalidSpec, group.name, i)
			}
			if !filepath.IsAbs(p) {
				return fmt.Errorf("%w: %s[%d] must be absolute (relative paths resolve against the config directory)", ErrInvalidSpec, group.name, i)
			}
			if c := filepath.Clean(p); filepath.Dir(c) == c {
				return fmt.Errorf("%w: %s[%d] must not be a filesystem root", ErrInvalidSpec, group.name, i)
			}
		}
	}
	return nil
}

func (s Spec) maxProcesses() int {
	if s.MaxProcesses == 0 {
		return DefaultMaxProcesses
	}
	return s.MaxProcesses
}

// Requirements reports, for the given GOOS, which requested restrictions the
// platform cannot enforce. With BestEffort they become warnings, otherwise an
// ErrUnsupported error. It is pure so it can be tested on every OS.
func Requirements(s Spec, goos string) (warnings []string, err error) {
	if goos != "windows" {
		return nil, nil
	}
	var gaps []string
	if !s.Network {
		gaps = append(gaps, "network:false cannot be enforced on Windows (no stdlib per-process network block; a Job Object does not restrict sockets)")
	}
	if len(s.ReadPaths) > 0 || len(s.WritePaths) > 0 {
		gaps = append(gaps, "read_paths/write_paths filesystem restriction is not enforced on Windows (the Job Object only contains the process tree)")
	}
	if len(gaps) == 0 {
		return nil, nil
	}
	if !s.BestEffort {
		return nil, fmt.Errorf("%w: %s; set \"network\": true and drop read_paths/write_paths to accept job-only containment, or set \"best_effort\": true to start with a warning", ErrUnsupported, strings.Join(gaps, "; "))
	}
	for _, g := range gaps {
		warnings = append(warnings, "sandbox best_effort: "+g)
	}
	return warnings, nil
}

// Prepared is the result of Prepare: the command line to execute plus hooks.
type Prepared struct {
	// Path and Args are what to pass to exec.Command (Path may be bwrap or sandbox-exec).
	Path string
	Args []string
	// Warnings must be surfaced to the operator (stderr / audit).
	Warnings []string
	// Sandboxed is false when best_effort fell back to an unconfined start.
	Sandboxed bool

	job *job
}

// Configure adjusts cmd before Start (Windows: create the process suspended).
func (p *Prepared) Configure(cmd *exec.Cmd) {
	if p != nil && p.job != nil {
		p.job.configure(cmd)
	}
}

// Started must be called right after cmd.Start succeeds. On Windows it assigns
// the process to the Job Object and resumes it. On error the caller must kill
// the process and treat the spawn as failed.
func (p *Prepared) Started(cmd *exec.Cmd) error {
	if p == nil || p.job == nil {
		return nil
	}
	return p.job.started(cmd)
}

// Release frees OS resources. On Windows closing the Job Object kills every
// process still in the job (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).
func (p *Prepared) Release() {
	if p != nil && p.job != nil {
		p.job.close()
	}
}

// Prepare builds the sandboxed command line for command/args on the current OS.
// env is the already filtered environment (used by bwrap --setenv). extraRead
// lists additional read-only paths (for example the pinned entrypoint).
func Prepare(spec Spec, command string, args, env, extraRead []string) (*Prepared, error) {
	return prepare(spec, command, args, env, extraRead, runtime.GOOS, defaultHost())
}

// host abstracts the facts Prepare needs from the machine so the decision
// logic can be tested on any OS.
type host struct {
	lookPath    func(string) (string, error)
	evalSymlink func(string) (string, error)
	probeBwrap  func(path string) error
}

func prepare(spec Spec, command string, args, env, extraRead []string, goos string, h host) (*Prepared, error) {
	if !spec.Enabled {
		return &Prepared{Path: command, Args: args}, nil
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	warnings, err := Requirements(spec, goos)
	if err != nil {
		return nil, err
	}
	fallback := func(reason error) (*Prepared, error) {
		if !spec.BestEffort {
			return nil, reason
		}
		w := append(append([]string(nil), warnings...), "sandbox best_effort: starting WITHOUT sandbox: "+reason.Error())
		return &Prepared{Path: command, Args: args, Warnings: w}, nil
	}

	switch goos {
	case "windows":
		j, err := newJob(spec.maxProcesses())
		if err != nil {
			return fallback(fmt.Errorf("%w: job object: %w", ErrUnavailable, err))
		}
		return &Prepared{Path: command, Args: args, Warnings: warnings, Sandboxed: true, job: j}, nil

	case "linux", "darwin":
		tool := "bwrap"
		if goos == "darwin" {
			tool = "sandbox-exec"
		}
		toolPath, err := h.lookPath(tool)
		if err != nil {
			return fallback(fmt.Errorf("%w: %s not found in PATH", ErrUnavailable, tool))
		}
		if goos == "linux" && h.probeBwrap != nil {
			if perr := h.probeBwrap(toolPath); perr != nil {
				return fallback(fmt.Errorf("%w: bwrap cannot create a sandbox here (user namespaces disabled?): %v", ErrUnavailable, perr))
			}
		}
		real, err := h.lookPath(command)
		if err != nil {
			return nil, fmt.Errorf("%w: resolve command %q: %w", ErrInvalidSpec, command, err)
		}
		if real, err = filepath.Abs(real); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidSpec, err)
		}
		// Resolve symlinks so binds/profiles name the real files (macOS /tmp -> /private/tmp).
		resolved := func(p string) string {
			if r, err := h.evalSymlink(p); err == nil {
				return r
			}
			return p
		}
		sp := spec
		sp.ReadPaths = mapPaths(spec.ReadPaths, resolved)
		sp.WritePaths = mapPaths(spec.WritePaths, resolved)
		ro := mapPaths(extraRead, func(p string) string {
			if !filepath.IsAbs(p) {
				if a, err := filepath.Abs(p); err == nil {
					p = a
				}
			}
			return resolved(p)
		})
		realResolved := resolved(real)

		if goos == "linux" {
			return &Prepared{Path: toolPath, Args: BwrapArgs(sp, realResolved, args, env, ro), Warnings: warnings, Sandboxed: true}, nil
		}
		a := append([]string{"-p", SBPLProfile(sp, realResolved, ro), realResolved}, args...)
		return &Prepared{Path: toolPath, Args: a, Warnings: warnings, Sandboxed: true}, nil
	}
	return fallback(fmt.Errorf("%w: no sandbox implementation for %s", ErrUnavailable, goos))
}

func mapPaths(in []string, f func(string) string) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		out = append(out, f(p))
	}
	return out
}
