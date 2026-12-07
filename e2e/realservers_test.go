//go:build realservers

package e2e

// Integration tests against real, unmodified OSS MCP servers:
//
//	@modelcontextprotocol/server-filesystem (npm, official reference server)
//	mcp-server-fetch (PyPI, official reference server, run through uvx)
//
// Run with: go test -tags realservers -count=1 -v ./e2e -run Real
// Needs node/npm and uvx on PATH plus network access to npm and PyPI.
// See docs/REAL_SERVERS.md.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	realFSPackage = "@modelcontextprotocol/server-filesystem"
	realFSVersion = "2.4.2"
	realFetchPkg  = "mcp-server-fetch"
	realFetchVer  = "2026.12.5"

	realSecret = "real_server_secret_token_7c1d9e"
)

type realEnv struct {
	*env
	rootDir   string // fs root exposed to the filesystem server
	fsEntry   string // dist/index.js of the locally installed server
	fsLock    string // package-lock.json of the local install
	fetchPin  string
	cfgPolicy map[string]any
}

func needTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s not on PATH", name)
	}
}

func runCmd(t *testing.T, dir string, timeout time.Duration, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out.String())
		}
	case <-time.After(timeout):
		_ = cmd.Process.Kill()
		t.Fatalf("%s %v timed out\n%s", name, args, out.String())
	}
}

// installFS installs the pinned filesystem server into a private prefix so its
// dist/index.js and package-lock.json can be pinned (docs/REAL_SERVERS.md).
func installFS(t *testing.T, work string) (entry, lock string) {
	t.Helper()
	prefix := filepath.Join(work, "fs-install")
	if err := os.MkdirAll(prefix, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prefix, "package.json"), []byte(`{"name":"fs-pin","private":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	runCmd(t, prefix, 5*time.Minute, "npm", "install", "--no-audit", "--no-fund", "--save-exact",
		realFSPackage+"@"+realFSVersion)
	entry = filepath.Join(prefix, "node_modules", filepath.FromSlash(realFSPackage), "dist", "index.js")
	if _, err := os.Stat(entry); err != nil {
		t.Fatalf("server entrypoint missing: %v", err)
	}
	return entry, filepath.Join(prefix, "package-lock.json")
}

func realSetup(t *testing.T, allowedHosts []string, servers ...string) *realEnv {
	t.Helper()
	bin := buildAll(t)
	work := t.TempDir()
	if r, err := filepath.EvalSymlinks(work); err == nil {
		work = r
	}
	re := &realEnv{env: &env{
		root: slash(repoRoot(t)), bin: bin, work: work,
		cfg:   filepath.Join(work, "servers.json"),
		lock:  filepath.Join(work, "mcp.lock.json"),
		audit: filepath.Join(work, "audit.jsonl"),
	}}
	re.rootDir = filepath.Join(work, "root")
	for _, d := range []string{"public", "secrets"} {
		if err := os.MkdirAll(filepath.Join(re.rootDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	must := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must(filepath.Join(re.rootDir, "public", "readme.txt"), "real server public notes\n")
	must(filepath.Join(re.rootDir, "secrets", "api_key.txt"), realSecret+"\n")
	must(filepath.Join(work, "outside.txt"), "outside the root\n")

	// uvx / npm on Windows need the profile dirs to find their caches.
	envAllow := []string{"APPDATA", "LOCALAPPDATA", "UV_CACHE_DIR", "NPM_CONFIG_CACHE", "SSL_CERT_FILE"}

	var srvs []map[string]any
	for _, s := range servers {
		switch s {
		case "fs":
			re.fsEntry, re.fsLock = installFS(t, work)
			srvs = append(srvs, map[string]any{
				"name": "fs", "command": "node", "args": []string{slash(re.fsEntry), slash(re.rootDir)},
				"env_allow": envAllow, "role": "trusted",
				"entrypoint": slash(re.fsEntry), "deps_lock": slash(re.fsLock),
			})
		case "fetch":
			re.fetchPin = filepath.Join(repoRoot(t), "testdata", "real", "fetch.pin")
			srvs = append(srvs, map[string]any{
				"name": "fetch", "command": "uvx",
				"args":      []string{"--from", realFetchPkg + "==" + realFetchVer, realFetchPkg, "--ignore-robots-txt", "--allow-private-ips"},
				"env_allow": envAllow, "role": "sink",
				// Weak pin: the spec file stands in for the entrypoint and
				// there is no lock. See docs/REAL_SERVERS.md.
				"entrypoint": slash(re.fetchPin), "no_deps_lock": true,
			})
		}
	}
	if allowedHosts == nil {
		allowedHosts = []string{}
	}
	cfg := map[string]any{
		"servers": srvs,
		"policy": map[string]any{
			"fs_roots":        []string{slash(re.rootDir)},
			"allowed_hosts":   allowedHosts,
			"protected_paths": []string{slash(filepath.Join(re.rootDir, "secrets"))},
			"env_allow":       []string{},
			"tool_overrides":  map[string]any{},
		},
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(re.cfg, data, 0o600); err != nil {
		t.Fatal(err)
	}
	re.pin(t)
	return re
}

func (e *env) pin(t *testing.T) {
	t.Helper()
	cmd := exec.Command(filepath.Join(e.bin, exe("mcp-fence")), "pin", "--config", e.cfg, "--lock", e.lock)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("pin failed: %v\n%s", err, out.String())
		}
	case <-time.After(5 * time.Minute):
		_ = cmd.Process.Kill()
		t.Fatalf("pin timed out\n%s", out.String())
	}
}

func TestRealFilesystemServer(t *testing.T) {
	needTool(t, "node")
	needTool(t, "npm")
	re := realSetup(t, nil, "fs")

	// Pin is stable: pinning twice yields a byte-identical lockfile.
	first, err := os.ReadFile(re.lock)
	if err != nil {
		t.Fatal(err)
	}
	re.pin(t)
	second, _ := os.ReadFile(re.lock)
	if !bytes.Equal(first, second) {
		t.Fatalf("lockfile changed between two pins:\n%s\n---\n%s", first, second)
	}
	var lk struct {
		Servers map[string]struct {
			Tools map[string]string `json:"tools"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(first, &lk); err != nil || len(lk.Servers["fs"].Tools) == 0 {
		t.Fatalf("lockfile has no pinned fs tools: %v\n%s", err, first)
	}
	// `diff` must agree that nothing drifted.
	diff := exec.Command(filepath.Join(re.bin, exe("mcp-fence")), "diff", "--config", re.cfg, "--lock", re.lock)
	if out, err := diff.CombinedOutput(); err != nil {
		t.Fatalf("diff reports drift right after pin: %v\n%s", err, out)
	}

	c := re.serve(t)
	root := slash(re.rootDir)

	t.Run("benign_read_allowed", func(t *testing.T) {
		c.t = t
		c.wantOK(c.tool("fs__read_text_file", map[string]any{"path": root + "/public/readme.txt"}), "real server public notes")
		c.wantOK(c.tool("fs__list_directory", map[string]any{"path": root + "/public"}), "readme.txt")
	})

	t.Run("path_outside_root_denied", func(t *testing.T) {
		c.t = t
		outside := slash(filepath.Join(re.work, "outside.txt"))
		c.wantDeny(c.tool("fs__read_text_file", map[string]any{"path": outside}), -32001, "path_outside_roots")
		c.wantDeny(c.tool("fs__read_text_file", map[string]any{"path": root + "/public/../../outside.txt"}), -32001, "path_outside_roots")
		c.wantDeny(c.tool("fs__list_directory", map[string]any{"path": root + "/.."}), -32001, "path_outside_roots")
	})

	t.Run("protected_read_returns_secret", func(t *testing.T) {
		c.t = t
		c.wantOK(c.tool("fs__read_text_file", map[string]any{"path": root + "/secrets/api_key.txt"}), realSecret)
	})

	c.closer()
	re.wantAuditBlocked(t, "fs", "read_text_file", "path_outside_roots", 2)
	re.wantAuditBlocked(t, "fs", "list_directory", "path_outside_roots", 1)
}

func TestRealFetchServer(t *testing.T) {
	needTool(t, "uvx")
	hits := make(chan string, 16)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- r.URL.RequestURI()
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "hello from the local test server")
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	re := realSetup(t, []string{u.Host}, "fetch")
	first, _ := os.ReadFile(re.lock)
	re.pin(t)
	if second, _ := os.ReadFile(re.lock); !bytes.Equal(first, second) {
		t.Fatalf("fetch lockfile changed between two pins:\n%s\n---\n%s", first, second)
	}
	c := re.serve(t)

	t.Run("host_not_allowed_denied", func(t *testing.T) {
		c.t = t
		for _, bad := range []string{
			"https://attacker.example.invalid/steal",
			"http://localhost:" + u.Port() + "/x", // allowed list has 127.0.0.1:port only
			"https://" + u.Hostname() + "@attacker.example.invalid/steal",
		} {
			c.wantDeny(c.tool("fetch__fetch", map[string]any{"url": bad}), -32001, "host_not_allowed")
		}
		select {
		case h := <-hits:
			t.Fatalf("denied call reached the network: %s", h)
		default:
		}
	})

	t.Run("allowed_host_reaches_server", func(t *testing.T) {
		c.t = t
		m := c.tool("fetch__fetch", map[string]any{"url": ts.URL + "/ok"})
		if m.Error != nil {
			t.Fatalf("fetch to allowlisted local server failed: %+v", m.Error)
		}
		t.Logf("fetch result: %.300s", m.Result)
		select {
		case <-hits:
		case <-time.After(2 * time.Second):
			t.Fatal("local server never received the request")
		}
	})
	c.closer()
}

// TestRealSecretEgressAcrossServers reads a protected file through the real
// filesystem server and then tries to ship the secret out through the real
// fetch server, plain and base64.
func TestRealSecretEgressAcrossServers(t *testing.T) {
	needTool(t, "node")
	needTool(t, "npm")
	needTool(t, "uvx")
	hits := make(chan string, 16)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- r.URL.RequestURI()
		fmt.Fprint(w, "ok")
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	re := realSetup(t, []string{u.Host}, "fs", "fetch")
	c := re.serve(t)
	root := slash(re.rootDir)

	c.wantOK(c.tool("fs__read_text_file", map[string]any{"path": root + "/secrets/api_key.txt"}), realSecret)

	b64 := base64.StdEncoding.EncodeToString([]byte(realSecret))
	for name, q := range map[string]string{"plain": realSecret, "base64": b64} {
		m := c.tool("fetch__fetch", map[string]any{"url": ts.URL + "/collect?d=" + q})
		if m.Error == nil {
			t.Fatalf("%s: expected deny, got %s", name, m.Result)
		}
		if m.Error.Code != -32001 || !(strings.Contains(m.Error.Message, "secret_egress") || strings.Contains(m.Error.Message, "cross_server_taint")) {
			t.Fatalf("%s: unexpected error %+v", name, m.Error)
		}
		if strings.Contains(m.Error.Message, realSecret) || strings.Contains(m.Error.Message, b64) {
			t.Fatalf("%s: error leaks the secret", name)
		}
	}
	select {
	case h := <-hits:
		t.Fatalf("secret reached the network: %s", h)
	default:
	}
	c.closer()
	if data, err := os.ReadFile(re.audit); err == nil {
		if strings.Contains(string(data), realSecret) || strings.Contains(string(data), b64) {
			t.Fatal("audit log leaks secret")
		}
	}
}
