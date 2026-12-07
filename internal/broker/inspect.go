package broker

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
	"mcp-fence/internal/lockfile"
)

// ServerDiff groups lockfile drifts for a single configured or pinned server.
type ServerDiff struct {
	Server string
	Drifts []lockfile.Drift
}

// Inspect spawns each configured server, completes the MCP initialize handshake,
// retrieves tools/list, hashes entrypoint/deps_lock/tools, and closes each child.
// The resulting Lock has Version 1 and is ready to be saved or compared via Diff.
func Inspect(ctx context.Context, cfg *config.Config, opts Options) (*lockfile.Lock, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: config is required", ErrInvalidConfig)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	factory := opts.Factory
	if factory == nil {
		factory = &ExecChildFactory{}
	}
	limits := opts.Limits
	if limits.MaxBytes == 0 && limits.MaxDepth == 0 {
		limits = jsonrpc.DefaultLimits
	}
	baseEnv := opts.Environ
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	clientName := opts.ClientName
	if clientName == "" {
		clientName = defaultClientName
	}
	clientVersion := opts.ClientVersion
	if clientVersion == "" {
		clientVersion = defaultClientVersion
	}

	entries := make(map[string]lockfile.ServerEntry, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		entry, err := inspectServer(ctx, cfg.Policy.EnvAllow, srv, baseEnv, factory, limits, opts.CallTimeout, opts.BaseDir, clientName, clientVersion)
		if err != nil {
			return nil, err
		}
		entries[srv.Name] = entry
	}
	return &lockfile.Lock{
		Version: 1,
		Servers: entries,
	}, nil
}

func inspectServer(
	ctx context.Context,
	globalEnvAllow []string,
	srv config.Server,
	baseEnv []string,
	factory ChildFactory,
	limits jsonrpc.Limits,
	callTimeout time.Duration,
	baseDir string,
	clientName string,
	clientVersion string,
) (lockfile.ServerEntry, error) {
	env := config.FilterEnv(baseEnv, combineEnvAllow(globalEnvAllow, srv.EnvAllow))
	child, err := spawnChild(ctx, factory, srv, env, baseEnv, limits, callTimeout)
	if err != nil {
		return lockfile.ServerEntry{}, err
	}
	cc := newChildConn(ctx, srv, child, limits, callTimeout)
	cc.startReadLoop()
	defer cc.close()

	if err := cc.handshake(ctx, clientName, clientVersion); err != nil {
		return lockfile.ServerEntry{}, err
	}
	rawTools, err := cc.fetchToolsList(ctx)
	if err != nil {
		return lockfile.ServerEntry{}, err
	}
	entry, _, err := buildServerEntry(baseDir, srv, rawTools)
	if err != nil {
		return lockfile.ServerEntry{}, err
	}
	return entry, nil
}

// Diff compares an expected lockfile against an observed lockfile and returns
// per-server drifts sorted stably by server name.
func Diff(want, got *lockfile.Lock) []ServerDiff {
	var wantServers, gotServers map[string]lockfile.ServerEntry
	if want != nil {
		wantServers = want.Servers
	}
	if got != nil {
		gotServers = got.Servers
	}

	nameSet := make(map[string]struct{}, len(wantServers)+len(gotServers))
	for name := range wantServers {
		nameSet[name] = struct{}{}
	}
	for name := range gotServers {
		nameSet[name] = struct{}{}
	}
	names := make([]string, 0, len(nameSet))
	for name := range nameSet {
		names = append(names, name)
	}
	slices.Sort(names)

	var out []ServerDiff
	for _, name := range names {
		w, hasWant := wantServers[name]
		g, hasGot := gotServers[name]
		var drifts []lockfile.Drift
		switch {
		case !hasWant:
			drifts = lockfile.Verify(lockfile.ServerEntry{}, g)
			if len(drifts) == 0 {
				drifts = []lockfile.Drift{{Field: "server", Want: "", Got: name}}
			}
		case !hasGot:
			drifts = lockfile.Verify(w, lockfile.ServerEntry{})
			if len(drifts) == 0 {
				drifts = []lockfile.Drift{{Field: "server", Want: name, Got: ""}}
			}
		default:
			drifts = lockfile.Verify(w, g)
		}
		if len(drifts) > 0 {
			out = append(out, ServerDiff{Server: name, Drifts: drifts})
		}
	}
	return out
}

// FormatServerDiffs renders per-server lockfile drifts in stable, human-readable form.
func FormatServerDiffs(diffs []ServerDiff) string {
	if len(diffs) == 0 {
		return ""
	}
	ordered := slices.Clone(diffs)
	slices.SortFunc(ordered, func(a, b ServerDiff) int {
		return cmp.Compare(a.Server, b.Server)
	})
	var b strings.Builder
	for i, sd := range ordered {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "server %q:", sd.Server)
		formatted := lockfile.FormatDiff(sd.Drifts)
		if formatted != "" {
			for _, line := range strings.Split(formatted, "\n") {
				b.WriteString("\n  ")
				b.WriteString(line)
			}
		}
	}
	return b.String()
}

func combineEnvAllow(globalAllow, serverAllow []string) []string {
	allow := make([]string, 0, len(globalAllow)+len(serverAllow))
	allow = append(allow, globalAllow...)
	allow = append(allow, serverAllow...)
	return allow
}

func resolveConfigPath(baseDir, path string) string {
	if path == "" || baseDir == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(baseDir, path)
}

// resolveCommandBinary finds the executable that will actually be spawned.
// Commands containing a path separator are tried as given (relative to the
// process CWD, as exec does) and then relative to baseDir; bare names use PATH.
func resolveCommandBinary(baseDir, command string) (string, error) {
	if strings.ContainsAny(command, `/\`) {
		if p, err := exec.LookPath(command); err == nil {
			return p, nil
		}
		if r := resolveConfigPath(baseDir, command); r != command {
			if p, err := exec.LookPath(r); err == nil {
				return p, nil
			}
		}
	}
	return exec.LookPath(command)
}

func buildServerEntry(baseDir string, srv config.Server, rawTools json.RawMessage) (lockfile.ServerEntry, []cachedTool, error) {
	if srv.Transport == config.TransportHTTP {
		return buildHTTPServerEntry(srv, rawTools)
	}
	entry := lockfile.ServerEntry{
		Name: srv.Name,
	}
	entrypoint := resolveConfigPath(baseDir, srv.Entrypoint)
	if srv.Entrypoint == "" {
		// No explicit entrypoint: pin the resolved command binary instead so a
		// swapped executable still causes drift.
		bin, err := resolveCommandBinary(baseDir, srv.Command)
		if err != nil {
			return lockfile.ServerEntry{}, nil, fmt.Errorf("resolve command for %s: %w", srv.Name, err)
		}
		entrypoint = bin
	}
	{
		sum, err := lockfile.HashFile(entrypoint)
		if err != nil {
			return lockfile.ServerEntry{}, nil, fmt.Errorf("hash entrypoint for %s: %w", srv.Name, err)
		}
		entry.EntrypointSHA256 = sum
	}
	if srv.DepsLock == "" && !srv.NoDepsLock {
		return lockfile.ServerEntry{}, nil, fmt.Errorf("server %s requires deps_lock or no_deps_lock", srv.Name)
	}
	if srv.DepsLock != "" {
		sum, err := lockfile.HashFile(resolveConfigPath(baseDir, srv.DepsLock))
		if err != nil {
			return lockfile.ServerEntry{}, nil, fmt.Errorf("hash deps_lock for %s: %w", srv.Name, err)
		}
		entry.DepsLockSHA256 = sum
	}
	total, perTool, err := lockfile.HashTools(rawTools)
	if err != nil {
		return lockfile.ServerEntry{}, nil, fmt.Errorf("hash tools for %s: %w", srv.Name, err)
	}
	parsed, err := parseTools(rawTools)
	if err != nil {
		return lockfile.ServerEntry{}, nil, err
	}
	entry.ToolsSHA256 = total
	entry.Tools = perTool
	return entry, parsed, nil
}

func parseTools(raw json.RawMessage) ([]cachedTool, error) {
	var envelope struct {
		Tools []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Tools == nil {
		return nil, fmt.Errorf("%w: invalid tools/list result", ErrProtocol)
	}
	out := make([]cachedTool, 0, len(envelope.Tools))
	seen := make(map[string]struct{}, len(envelope.Tools))
	for _, item := range envelope.Tools {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(item, &fields); err != nil || fields == nil {
			return nil, fmt.Errorf("%w: tool entry must be a JSON object", ErrProtocol)
		}
		var name string
		if rawName, ok := fields["name"]; !ok || json.Unmarshal(rawName, &name) != nil || name == "" {
			return nil, fmt.Errorf("%w: tool entry missing valid name", ErrProtocol)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%w: duplicate tool name %q", ErrProtocol, name)
		}
		seen[name] = struct{}{}
		var ann json.RawMessage
		if rawAnn, ok := fields["annotations"]; ok && string(bytes.TrimSpace(rawAnn)) != "null" {
			ann = bytes.Clone(rawAnn)
		}
		out = append(out, cachedTool{
			Name:        name,
			Annotations: ann,
			Raw:         fields,
		})
	}
	return out, nil
}

func verifyAgainstLock(want *lockfile.Lock, srvName string, got lockfile.ServerEntry) []lockfile.Drift {
	if want == nil || want.Servers == nil {
		return lockfile.Verify(lockfile.ServerEntry{}, got)
	}
	pinned, ok := want.Servers[srvName]
	if !ok {
		drifts := lockfile.Verify(lockfile.ServerEntry{}, got)
		if len(drifts) == 0 {
			return []lockfile.Drift{{Field: "server", Want: "", Got: srvName}}
		}
		return drifts
	}
	return lockfile.Verify(pinned, got)
}
