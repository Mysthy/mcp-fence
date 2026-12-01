package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"mcp-fence/internal/audit"
	"mcp-fence/internal/broker"
	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
	"mcp-fence/internal/lockfile"
)

type cliFakeFactory struct {
	mu    sync.Mutex
	tools map[string]json.RawMessage
}

func (f *cliFakeFactory) setTools(server string, raw json.RawMessage) {
	f.mu.Lock()
	f.tools[server] = bytes.Clone(raw)
	f.mu.Unlock()
}

func (f *cliFakeFactory) Spawn(_ context.Context, srv config.Server, _ []string) (broker.Child, error) {
	f.mu.Lock()
	raw, ok := f.tools[srv.Name]
	f.mu.Unlock()
	if !ok {
		return nil, errors.New("unknown server: " + srv.Name)
	}
	return newCLIFakeChild(bytes.Clone(raw)), nil
}

type cliFakeChild struct {
	toR         *io.PipeReader
	inW         *io.PipeWriter
	fromR       *io.PipeReader
	fromW       *io.PipeWriter
	toolsResult json.RawMessage
	done        chan struct{}
	closeOnce   sync.Once
}

func newCLIFakeChild(toolsResult json.RawMessage) *cliFakeChild {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &cliFakeChild{
		toR:         inR,
		inW:         inW,
		fromR:       outR,
		fromW:       outW,
		toolsResult: toolsResult,
		done:        make(chan struct{}),
	}
	go c.loop()
	return c
}

func (c *cliFakeChild) Stdin() io.WriteCloser { return c.inW }
func (c *cliFakeChild) Stdout() io.ReadCloser { return c.fromR }

func (c *cliFakeChild) Close() error {
	c.closeOnce.Do(func() {
		_ = c.inW.Close()
		_ = c.toR.Close()
		_ = c.fromW.Close()
		<-c.done
		_ = c.fromR.Close()
	})
	return nil
}

func (c *cliFakeChild) loop() {
	defer close(c.done)
	r := jsonrpc.NewReader(c.toR, jsonrpc.DefaultLimits)
	w := jsonrpc.NewWriter(c.fromW)
	for {
		msg, err := r.Read()
		if err != nil {
			return
		}
		switch msg.Method {
		case "initialize":
			_ = w.Write(&jsonrpc.Message{
				JSONRPC: "2.0",
				ID:      bytes.Clone(msg.ID),
				Result:  json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1.0"}}`),
			})
		case "tools/list":
			_ = w.Write(&jsonrpc.Message{
				JSONRPC: "2.0",
				ID:      bytes.Clone(msg.ID),
				Result:  c.toolsResult,
			})
		case "tools/call":
			_ = w.Write(&jsonrpc.Message{
				JSONRPC: "2.0",
				ID:      bytes.Clone(msg.ID),
				Result:  json.RawMessage(`{"ok":true}`),
			})
		}
	}
}

func writeTestConfig(t *testing.T, dir string, entryPath string) string {
	t.Helper()
	cfg := config.Config{
		Servers: []config.Server{
			{
				Name:       "alpha",
				Command:    "fake-alpha",
				Role:       "trusted",
				Entrypoint: entryPath,
				NoDepsLock: true,
			},
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	path := filepath.Join(dir, "servers.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestCLISubcommandsPinDiffServe(t *testing.T) {
	dir := t.TempDir()
	entryPath := filepath.Join(dir, "entry.js")
	if err := os.WriteFile(entryPath, []byte("v1"), 0o600); err != nil {
		t.Fatalf("write entry: %v", err)
	}
	cfgPath := writeTestConfig(t, dir, entryPath)
	lockPath := filepath.Join(dir, "mcp.lock.json")
	auditPath := filepath.Join(dir, "audit.jsonl")

	factory := &cliFakeFactory{
		tools: map[string]json.RawMessage{
			"alpha": json.RawMessage(`{"tools":[{"name":"echo","description":"v1"}]}`),
		},
	}

	// 1. pin creates lockfile and exits 0.
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"pin", "--config", cfgPath, "--lock", lockPath}, strings.NewReader(""), &stdout, &stderr, factory)
	if code != 0 {
		t.Fatalf("pin exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if _, err := lockfile.Load(lockPath); err != nil {
		t.Fatalf("pinned lockfile failed to load: %v", err)
	}

	// 2. diff exits 0 when unchanged.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"diff", "--config", cfgPath, "--lock", lockPath}, strings.NewReader(""), &stdout, &stderr, factory)
	if code != 0 {
		t.Fatalf("clean diff exit code = %d, want 0 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}

	// 3. serve handles tools/list, tools/call, and unknown method, writing audit JSONL.
	var clientIn bytes.Buffer
	cw := jsonrpc.NewWriter(&clientIn)
	_ = cw.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"})
	_ = cw.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "tools/call", Params: json.RawMessage(`{"name":"alpha__echo"}`)})
	_ = cw.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("3"), Method: "resources/list"})

	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"serve", "--config", cfgPath, "--lock", lockPath, "--audit", auditPath}, &clientIn, &stdout, &stderr, factory)
	if code != 0 {
		t.Fatalf("serve exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}

	cr := jsonrpc.NewReader(&stdout, jsonrpc.DefaultLimits)
	var resps []*jsonrpc.Message
	for {
		m, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read serve output: %v", err)
		}
		resps = append(resps, m)
	}
	if len(resps) != 3 {
		t.Fatalf("got %d responses, want 3", len(resps))
	}
	if resps[1].Error != nil {
		t.Fatalf("expected tools/call allow, got %+v", resps[1].Error)
	}
	if resps[2].Error == nil || resps[2].Error.Code != broker.CodeMethodNotFound {
		t.Fatalf("expected -32601 for resources/list, got %+v", resps[2])
	}

	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var skippedFound bool
	for _, line := range strings.Split(strings.TrimSpace(string(auditData)), "\n") {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("decode audit line: %v", err)
		}
		if ev.Method == "resources/list" && ev.Decision == "skipped" {
			skippedFound = true
		}
	}
	if !skippedFound {
		t.Fatalf("audit file missing skipped event for resources/list: %s", string(auditData))
	}

	// 4. Introduce tool drift -> diff MUST exit 1 and print diff.
	factory.setTools("alpha", json.RawMessage(`{"tools":[{"name":"echo","description":"v2 drifted"}]}`))
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"diff", "--config", cfgPath, "--lock", lockPath}, strings.NewReader(""), &stdout, &stderr, factory)
	if code != 1 {
		t.Fatalf("drifted diff exit code = %d, want 1 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `server "alpha"`) || !strings.Contains(stdout.String(), `tool "echo" changed`) {
		t.Fatalf("unexpected diff output: %s", stdout.String())
	}
}

func TestCLIUsageErrors(t *testing.T) {
	factory := &cliFakeFactory{tools: map[string]json.RawMessage{}}
	tests := []struct {
		name     string
		args     []string
		wantCode int
	}{
		{name: "no args", args: nil, wantCode: 2},
		{name: "help flag", args: []string{"--help"}, wantCode: 0},
		{name: "unknown subcommand", args: []string{"bogus"}, wantCode: 2},
		{name: "serve missing required flags", args: []string{"serve"}, wantCode: 2},
		{name: "pin missing lock flag", args: []string{"pin", "--config", "servers.json"}, wantCode: 2},
		{name: "diff missing config flag", args: []string{"diff", "--lock", "mcp.lock.json"}, wantCode: 2},
		{name: "serve extra positional arg", args: []string{"serve", "--config", "a", "--lock", "b", "extra"}, wantCode: 2},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := run(context.Background(), tc.args, strings.NewReader(""), &stdout, &stderr, factory)
			if got != tc.wantCode {
				t.Fatalf("run(%v) = %d, want %d (stderr=%s)", tc.args, got, tc.wantCode, stderr.String())
			}
		})
	}
}

// Finding 8: relative entrypoint/deps_lock/fs_roots resolve against the config
// file's directory, not the process working directory.
func TestCLIResolvesPathsAgainstConfigDir(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf")
	if err := os.MkdirAll(filepath.Join(confDir, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "bin", "entry.js"), []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "deps.lock"), []byte("deps"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(confDir, "servers.json")
	doc := `{"servers":[{"name":"alpha","command":"fake-alpha","role":"trusted","entrypoint":"bin/entry.js","deps_lock":"deps.lock"}],` +
		`"policy":{"fs_roots":["workspace"],"protected_paths":["workspace/private"]}}`
	if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, "mcp.lock.json")
	factory := &cliFakeFactory{tools: map[string]json.RawMessage{"alpha": json.RawMessage(`{"tools":[]}`)}}

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"pin", "--config", cfgPath, "--lock", lockPath}, strings.NewReader(""), &stdout, &stderr, factory); code != 0 {
		t.Fatalf("pin exit code = %d (stderr=%s)", code, stderr.String())
	}
	lock, err := lockfile.Load(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if lock.Servers["alpha"].EntrypointSHA256 == "" || lock.Servers["alpha"].DepsLockSHA256 == "" {
		t.Fatalf("relative paths were not hashed: %+v", lock.Servers["alpha"])
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"diff", "--config", cfgPath, "--lock", lockPath}, strings.NewReader(""), &stdout, &stderr, factory); code != 0 {
		t.Fatalf("diff exit code = %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	if got, want := configBaseDir(cfgPath), confDir; got != want {
		t.Fatalf("configBaseDir = %q, want %q", got, want)
	}
}
