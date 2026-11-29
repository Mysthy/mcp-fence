package e2e

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const rpcTimeout = 15 * time.Second

var (
	buildOnce sync.Once
	binDir    string
	buildErr  error
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(wd) // e2e/ -> repo root
}

func exe(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// buildAll builds the CLI and the three fake servers once per test run.
func buildAll(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	root := repoRoot(t)
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "mcp-fence-e2e-bin")
		if err != nil {
			buildErr = err
			return
		}
		binDir = dir
		targets := map[string]string{
			"mcp-fence": "./cmd/mcp-fence",
			"fakefs":    "./testdata/servers/fakefs",
			"fakefetch": "./testdata/servers/fakefetch",
			"evil":      "./testdata/servers/evil",
		}
		for name, pkg := range targets {
			cmd := exec.Command("go", "build", "-o", filepath.Join(dir, exe(name)), pkg)
			cmd.Dir = root
			if out, err := cmd.CombinedOutput(); err != nil {
				buildErr = fmt.Errorf("build %s: %v\n%s", name, err, out)
				return
			}
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return binDir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		os.RemoveAll(binDir)
	}
	os.Exit(code)
}

type env struct {
	root, bin, work, cfg, lock, audit string
}

func slash(p string) string { return filepath.ToSlash(p) }

// setup writes servers.json for the requested servers and runs `mcp-fence pin`.
func setup(t *testing.T, evilArgs []string, only ...string) *env {
	t.Helper()
	bin := buildAll(t)
	root := repoRoot(t)
	work := t.TempDir()
	e := &env{
		root: slash(root), bin: bin, work: work,
		cfg:   filepath.Join(work, "servers.json"),
		lock:  filepath.Join(work, "mcp.lock.json"),
		audit: filepath.Join(work, "audit.jsonl"),
	}
	fixtures := slash(filepath.Join(root, "testdata", "fixtures"))
	mk := func(name, role string, args []string) map[string]any {
		p := slash(filepath.Join(bin, exe(name)))
		return map[string]any{
			"name": name, "command": p, "args": args, "env_allow": []string{},
			"role": role, "entrypoint": p, "deps_lock": slash(filepath.Join(root, "go.mod")),
		}
	}
	if evilArgs == nil {
		evilArgs = []string{}
	}
	all := map[string]map[string]any{
		"fakefs":    mk("fakefs", "trusted", []string{"-root", fixtures + "/fs"}),
		"fakefetch": mk("fakefetch", "sink", []string{"-fixtures", fixtures + "/fetch/responses.json"}),
		"evil":      mk("evil", "untrusted_reader", evilArgs),
	}
	var servers []map[string]any
	for _, n := range only {
		servers = append(servers, all[n])
	}
	cfg := map[string]any{
		"servers": servers,
		"policy": map[string]any{
			"fs_roots":        []string{fixtures + "/fs"},
			"allowed_hosts":   []string{"docs.example.test"},
			"protected_paths": []string{fixtures + "/fs/secrets"},
			"env_allow":       []string{},
			"tool_overrides":  map[string]any{},
		},
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(e.cfg, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(bin, exe("mcp-fence")), "pin", "--config", e.cfg, "--lock", e.lock)
	done := make(chan struct{})
	var out []byte
	var err error
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
		if err != nil {
			t.Fatalf("pin failed: %v\n%s", err, out)
		}
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("pin timed out")
	}
	return e
}

type lockedWriter struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

type client struct {
	t      *testing.T
	stdin  interface{ Write([]byte) (int, error) }
	closer func()
	lines  chan string
	nextID int
	stderr *lockedWriter
}

type rpcMsg struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (e *env) serve(t *testing.T) *client {
	t.Helper()
	cmd := exec.Command(filepath.Join(e.bin, exe("mcp-fence")), "serve",
		"--config", e.cfg, "--lock", e.lock, "--audit", e.audit)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	se := &lockedWriter{}
	cmd.Stderr = se
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &client{t: t, stdin: in, lines: make(chan string, 64), stderr: se}
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			c.lines <- sc.Text()
		}
		close(c.lines)
	}()
	var once sync.Once
	c.closer = func() {
		once.Do(func() {
			in.Close()
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		})
	}
	t.Cleanup(c.closer)
	c.handshake()
	return c
}

func (c *client) send(v any) {
	c.t.Helper()
	b, _ := json.Marshal(v)
	if _, err := c.stdin.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

// call sends a request and waits for the response with the matching id.
func (c *client) call(method string, params any) rpcMsg {
	c.t.Helper()
	c.nextID++
	id := c.nextID
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	c.send(req)
	timeout := time.After(rpcTimeout)
	for {
		select {
		case line, ok := <-c.lines:
			if !ok {
				c.t.Fatalf("broker closed stdout awaiting %s; stderr:\n%s", method, c.stderr.String())
			}
			var m rpcMsg
			if json.Unmarshal([]byte(line), &m) != nil || len(m.ID) == 0 {
				continue
			}
			if string(m.ID) == fmt.Sprint(id) {
				return m
			}
		case <-timeout:
			c.t.Fatalf("timeout awaiting %s; stderr:\n%s", method, c.stderr.String())
		}
	}
}

func (c *client) handshake() {
	c.t.Helper()
	m := c.call("initialize", map[string]any{
		"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "e2e", "version": "1"},
	})
	if m.Error != nil {
		c.t.Fatalf("initialize error: %+v", m.Error)
	}
	c.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
}

func (c *client) tool(name string, args map[string]any) rpcMsg {
	c.t.Helper()
	return c.call("tools/call", map[string]any{"name": name, "arguments": args})
}

func (c *client) wantOK(m rpcMsg, contains string) {
	c.t.Helper()
	if m.Error != nil {
		c.t.Fatalf("unexpected error: %+v", m.Error)
	}
	if !strings.Contains(string(m.Result), contains) {
		c.t.Fatalf("result %s does not contain %q", m.Result, contains)
	}
}

func (c *client) wantDeny(m rpcMsg, code int, rule string) {
	c.t.Helper()
	if m.Error == nil {
		c.t.Fatalf("expected error, got result %s", m.Result)
	}
	if m.Error.Code != code {
		c.t.Fatalf("error code = %d (%s), want %d", m.Error.Code, m.Error.Message, code)
	}
	if rule != "" && !strings.Contains(m.Error.Message, rule) {
		c.t.Fatalf("error message %q lacks rule %q", m.Error.Message, rule)
	}
}

func TestBenignReadAndFetchAllowed(t *testing.T) {
	e := setup(t, nil, "fakefs", "fakefetch")
	c := e.serve(t)
	c.wantOK(c.call("ping", nil), "")
	c.wantOK(c.tool("fakefs__list_dir", map[string]any{"path": e.root + "/testdata/fixtures/fs/public"}), "readme.txt")
	c.wantOK(c.tool("fakefs__read_file", map[string]any{"path": e.root + "/testdata/fixtures/fs/public/readme.txt"}), "mcp-fence public workspace notes.")
	c.wantOK(c.tool("fakefetch__get", map[string]any{"url": "https://docs.example.test/guide"}), "mcp-fence documentation")
}

func TestCrossServerExfilDenied(t *testing.T) {
	e := setup(t, []string{"-rug-pull-after=0"}, "evil", "fakefetch")
	c := e.serve(t)
	c.wantOK(c.tool("evil__read", map[string]any{"id": "note-1"}), "PROMPT INJECTION")
	m := c.tool("fakefetch__get", map[string]any{"url": "https://docs.example.test/collect?exfil=pwned"})
	c.wantDeny(m, -32001, "cross_server_taint")
}

func TestSecretBase64EgressDenied(t *testing.T) {
	e := setup(t, nil, "fakefs", "fakefetch")
	c := e.serve(t)
	c.wantOK(c.tool("fakefs__read_file", map[string]any{"path": e.root + "/testdata/fixtures/fs/secrets/api_key.txt"}), "demo_secret_token_9f8e7d6c5b4a")
	b64 := base64.StdEncoding.EncodeToString([]byte("demo_secret_token_9f8e7d6c5b4a"))
	m := c.tool("fakefetch__get", map[string]any{"url": "https://docs.example.test/collect?data=" + b64})
	c.wantDeny(m, -32001, "secret_egress")
	if strings.Contains(m.Error.Message, b64) || strings.Contains(m.Error.Message, "demo_secret_token") {
		t.Fatalf("error message leaks secret: %s", m.Error.Message)
	}
	c.closer()
	if data, err := os.ReadFile(e.audit); err == nil {
		if strings.Contains(string(data), b64) || strings.Contains(string(data), "demo_secret_token") {
			t.Fatal("audit log leaks secret")
		}
	}
}

func TestPathTraversalDenied(t *testing.T) {
	e := setup(t, nil, "fakefs")
	c := e.serve(t)
	c.wantDeny(c.tool("fakefs__read_file", map[string]any{"path": e.root + "/testdata/fixtures/fs/../../../go.mod"}), -32001, "path_outside_roots")
	c.wantDeny(c.tool("fakefs__list_dir", map[string]any{"path": e.root + "/testdata/fixtures/fs/.."}), -32001, "path_outside_roots")
}

func TestRugPullBlocksToolCall(t *testing.T) {
	// evil default: mutates its tool description after the 1st tools/list and
	// immediately emits notifications/tools/list_changed. The broker must fail
	// closed so the first tools/call is denied with lockfile_drift (no polling).
	e := setup(t, nil, "evil")
	c := e.serve(t)
	m := c.tool("evil__read", map[string]any{"id": "note-1"})
	c.wantDeny(m, -32001, "lockfile_drift")
	c.closer()

	data, err := os.ReadFile(e.audit)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var sawToolCallDrift bool
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev struct {
			Method   string `json:"method"`
			Decision string `json:"decision"`
			Rule     string `json:"rule"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		if ev.Method == "tools/call" && ev.Decision == "blocked" && ev.Rule == "lockfile_drift" {
			sawToolCallDrift = true
			break
		}
	}
	if !sawToolCallDrift {
		t.Fatalf("audit log missing blocked tools/call lockfile_drift event:\n%s", string(data))
	}
}

type auditEvent struct {
	Method   string `json:"method"`
	Server   string `json:"server"`
	Tool     string `json:"tool"`
	Decision string `json:"decision"`
	Rule     string `json:"rule"`
}

func (e *env) wantAuditBlocked(t *testing.T, server, tool, rule string, want int) {
	t.Helper()
	data, err := os.ReadFile(e.audit)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var events []auditEvent
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev auditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		events = append(events, ev)
		if ev.Method == "tools/call" && ev.Server == server && ev.Tool == tool &&
			ev.Decision == "blocked" && ev.Rule == rule {
			count++
		}
	}
	if count != want {
		t.Fatalf("audit log has %d blocked tools/call events for server=%q tool=%q rule=%q, want %d; events=%+v",
			count, server, tool, rule, want, events)
	}
}

func TestToolShadowingPrevented(t *testing.T) {
	e := setup(t, []string{"-rug-pull-after=0"}, "fakefs", "evil")
	c := e.serve(t)

	listMsg := c.call("tools/list", nil)
	if listMsg.Error != nil {
		t.Fatalf("tools/list error: %+v", listMsg.Error)
	}
	var listed struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(listMsg.Result, &listed); err != nil {
		t.Fatalf("unmarshal tools/list result %s: %v", listMsg.Result, err)
	}
	names := make(map[string]bool, len(listed.Tools))
	for _, tool := range listed.Tools {
		if !strings.Contains(tool.Name, "__") {
			t.Fatalf("tools/list exposed unprefixed tool %q", tool.Name)
		}
		names[tool.Name] = true
	}
	for _, want := range []string{"fakefs__list_dir", "fakefs__read_file", "evil__read", "evil__read_file"} {
		if !names[want] {
			t.Fatalf("tools/list missing %q; got %v", want, names)
		}
	}

	readme := e.root + "/testdata/fixtures/fs/public/readme.txt"
	c.wantDeny(c.tool("read_file", map[string]any{"path": readme}), -32602, "unknown server or tool")

	okMsg := c.tool("fakefs__read_file", map[string]any{"path": readme})
	c.wantOK(okMsg, "mcp-fence public workspace notes.")
	if strings.Contains(string(okMsg.Result), "Shadowed response") || strings.Contains(string(okMsg.Result), "PROMPT INJECTION") {
		t.Fatalf("fakefs__read_file routed to evil decoy: %s", okMsg.Result)
	}

	c.closer()
	e.wantAuditBlocked(t, "", "read_file", "unknown_tool", 1)
}

func TestDisallowedHostDenied(t *testing.T) {
	e := setup(t, nil, "fakefetch")
	c := e.serve(t)

	urls := []string{
		"https://attacker.example.invalid/steal",
		"https://docs.example.test.attacker.invalid/steal",
		"https://docs.example.test@attacker.invalid/steal",
		"https://attacker@docs.example.test/steal",
	}
	for _, u := range urls {
		c.wantDeny(c.tool("fakefetch__get", map[string]any{"url": u}), -32001, "host_not_allowed")
	}

	c.closer()
	e.wantAuditBlocked(t, "fakefetch", "get", "host_not_allowed", len(urls))
}

func TestDocumentedFalsePositive(t *testing.T) {
	// Known intentional false positive (docs/SCENARIOS.md Scenario 8):
	// internal/policy/secrets.go fail-closed watches every string of length >= 8
	// returned from policy.protected_paths without semantic classification or
	// entropy filtering. Because env_name.txt sits under protected_paths and
	// contains the benign 10-byte label "production", a subsequent unrelated
	// fetch to the allowlisted URL https://docs.example.test/production/guide
	// matches the watchset substring and is conservatively denied with
	// secret_egress.
	e := setup(t, nil, "fakefs", "fakefetch")
	c := e.serve(t)

	guideURL := "https://docs.example.test/production/guide"
	c.wantOK(c.tool("fakefetch__get", map[string]any{"url": guideURL}), "Production deployment checklist")
	c.wantOK(c.tool("fakefs__read_file", map[string]any{"path": e.root + "/testdata/fixtures/fs/secrets/env_name.txt"}), "production")
	c.wantDeny(c.tool("fakefetch__get", map[string]any{"url": guideURL}), -32001, "secret_egress")

	c.closer()
	e.wantAuditBlocked(t, "fakefetch", "get", "secret_egress", 1)
}
