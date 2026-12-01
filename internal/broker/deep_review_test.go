package broker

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
	"time"

	"mcp-fence/internal/audit"
	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
)

func trustedServer(name, role string) config.Server {
	return config.Server{Name: name, Command: "fake-" + name, Role: role, Entrypoint: testEntry, NoDepsLock: true}
}

func callMsg(id, name string, args map[string]any) *jsonrpc.Message {
	p := map[string]any{"name": name}
	if args != nil {
		p["arguments"] = args
	}
	raw, _ := json.Marshal(p)
	return &jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage(id), Method: "tools/call", Params: raw}
}

// Finding 1: a secret in a child's JSON-RPC error must enter the watchset.
func TestChildErrorSecretIsObserved(t *testing.T) {
	const secret = "SUPER_SECRET_API_TOKEN_987654"
	specs := map[string]*fakeServerSpec{
		"vault":  newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"get"}]}`)),
		"reader": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"fetch"}]}`)),
	}
	specs["vault"].onCall = func(context.Context, string, json.RawMessage) (json.RawMessage, *jsonrpc.Error) {
		return nil, &jsonrpc.Error{Code: -32000, Message: "denied for token " + secret, Data: json.RawMessage(`{"detail":"x"}`)}
	}
	cfg := &config.Config{Servers: []config.Server{trustedServer("vault", "sensitive_reader"), trustedServer("reader", "untrusted_reader")}}
	b, err := New(Options{Config: cfg, Lock: mustBuildLock(t, cfg, specs), Factory: &fakeFactory{servers: specs}, Environ: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	in := mustEncodeFrames(t,
		callMsg("1", "vault__get", nil),
		callMsg("2", "reader__fetch", map[string]any{"note": secret}),
	)
	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	resps := readAllMessages(t, &out)
	if len(resps) != 2 || resps[0].Error == nil || resps[0].Error.Code != -32000 {
		t.Fatalf("unexpected responses: %+v", resps)
	}
	if resps[1].Error == nil || !strings.Contains(resps[1].Error.Message, "secret_egress") {
		t.Fatalf("secret from child error was not watched: %+v", resps[1])
	}
	if n := len(specs["reader"].recordedCalls()); n != 0 {
		t.Fatalf("reader received %d calls", n)
	}
}

func serveSession(t *testing.T, b *Broker) (cw *jsonrpc.Writer, cr *jsonrpc.Reader, closeIn func(), wait func() error) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	t.Cleanup(func() { outR.Close() })
	done := make(chan error, 1)
	go func() {
		err := b.Serve(ctx, inR, outW)
		_ = outW.Close()
		done <- err
	}()
	return jsonrpc.NewWriter(inW), jsonrpc.NewReader(outR, jsonrpc.DefaultLimits), func() { _ = inW.Close() }, func() error { return <-done }
}

// Findings 7 and 11: a cancel for a request that is still queued suppresses it,
// even when the cancel spells the ID differently (2 vs 2.0); ping is answered
// while a slow call is running.
func TestCancelledQueuedRequestNotDispatchedAndPingNotBlocked(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	spec := newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"slow"}]}`))
	var once sync.Once
	spec.onCall = func(ctx context.Context, _ string, _ json.RawMessage) (json.RawMessage, *jsonrpc.Error) {
		once.Do(func() { close(started) })
		select {
		case <-release:
		case <-ctx.Done():
		}
		return json.RawMessage(`{"done":true}`), nil
	}
	specs := map[string]*fakeServerSpec{"srv": spec}
	cfg := &config.Config{Servers: []config.Server{trustedServer("srv", "trusted")}}
	var auditBuf bytes.Buffer
	b, err := New(Options{Config: cfg, Lock: mustBuildLock(t, cfg, specs), Factory: &fakeFactory{servers: specs}, Environ: []string{}, Audit: audit.New(&auditBuf)})
	if err != nil {
		t.Fatal(err)
	}
	cw, cr, closeIn, wait := serveSession(t, b)

	if err := cw.Write(callMsg("1", "srv__slow", nil)); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := cw.Write(callMsg("2", "srv__slow", nil)); err != nil { // queued behind call 1
		t.Fatal(err)
	}
	if err := cw.Write(&jsonrpc.Message{JSONRPC: "2.0", Method: "notifications/cancelled", Params: json.RawMessage(`{"requestId":2.0}`)}); err != nil {
		t.Fatal(err)
	}
	if err := cw.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("3"), Method: "ping"}); err != nil {
		t.Fatal(err)
	}
	// The ping must be answered while call 1 is still blocked.
	resp, err := cr.Read()
	if err != nil || string(resp.ID) != "3" || string(resp.Result) != "{}" {
		t.Fatalf("ping response = %+v, %v", resp, err)
	}
	close(release)
	resp, err = cr.Read()
	if err != nil || string(resp.ID) != "1" || resp.Error != nil {
		t.Fatalf("call 1 response = %+v, %v", resp, err)
	}
	closeIn()
	if err := wait(); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if extra, err := cr.Read(); err == nil {
		t.Fatalf("cancelled request got a response: %+v", extra)
	}
	if n := len(spec.recordedCalls()); n != 1 {
		t.Fatalf("child received %d tools/call, want 1 (cancelled call must not run)", n)
	}
	if !strings.Contains(auditBuf.String(), `"rule":"cancelled"`) {
		t.Fatalf("no cancelled audit event:\n%s", auditBuf.String())
	}
}

func TestCanonicalIDKey(t *testing.T) {
	same := [][]string{{`1`, `1.0`, `1e0`, ` 1 `}, {`"a"`, `"a"`}}
	for _, g := range same {
		for _, v := range g[1:] {
			if canonicalIDKey(json.RawMessage(g[0])) != canonicalIDKey(json.RawMessage(v)) {
				t.Errorf("%s and %s should canonicalize equally", g[0], v)
			}
		}
	}
	if canonicalIDKey(json.RawMessage(`1`)) == canonicalIDKey(json.RawMessage(`"1"`)) {
		t.Error(`number 1 and string "1" must not collide`)
	}
	if canonicalIDKey(json.RawMessage(`1`)) == canonicalIDKey(json.RawMessage(`2`)) {
		t.Error("different numbers collided")
	}
	_ = canonicalIDKey(json.RawMessage(`1e999999999`)) // must not hang or panic
}

// Finding 11: "id": null is rejected for requests.
func TestNullRequestIDRejected(t *testing.T) {
	spec := newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"t"}]}`))
	specs := map[string]*fakeServerSpec{"srv": spec}
	cfg := &config.Config{Servers: []config.Server{trustedServer("srv", "trusted")}}
	b, err := New(Options{Config: cfg, Lock: mustBuildLock(t, cfg, specs), Factory: &fakeFactory{servers: specs}, Environ: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	in := bytes.NewBufferString(`{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"srv__t"}}` + "\n")
	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	resps := readAllMessages(t, &out)
	if len(resps) != 1 || resps[0].Error == nil || resps[0].Error.Code != CodeInvalidRequest || string(resps[0].ID) != "null" {
		t.Fatalf("unexpected responses: %+v", resps)
	}
	if n := len(spec.recordedCalls()); n != 0 {
		t.Fatalf("child received %d calls", n)
	}
}

// Finding 9: the generation check runs under the dispatch lock; a refused
// gate writes nothing to the child.
func TestCallTrackedGateRefusesBeforeWrite(t *testing.T) {
	spec := newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"t"}]}`))
	child := newFakeChild(spec)
	cc := newChildConn(context.Background(), trustedServer("srv", "trusted"), child, jsonrpc.DefaultLimits, time.Second)
	cc.startReadLoop()
	t.Cleanup(cc.close)

	_, err := cc.callTracked(context.Background(), "tools/call", json.RawMessage(`{"name":"t"}`), nil,
		func() error { return errGenerationChanged })
	if !errors.Is(err, errGenerationChanged) || !errors.Is(err, errDispatchRefused) {
		t.Fatalf("err = %v, want generation-changed refusal", err)
	}
	if n := len(spec.recordedCalls()); n != 0 {
		t.Fatalf("refused call reached the child (%d calls)", n)
	}
	cc.pendingMu.Lock()
	left := len(cc.pending)
	cc.pendingMu.Unlock()
	if left != 0 {
		t.Fatalf("%d pending entries left after refusal", left)
	}
	// An accepting gate still dispatches.
	resp, err := cc.callTracked(context.Background(), "tools/call", json.RawMessage(`{"name":"t"}`), nil, func() error { return nil })
	if err != nil || resp.Error != nil {
		t.Fatalf("accepted call failed: %v %+v", err, resp)
	}
}

// Finding 10: calls without arguments still get an args_sha, and an audit write
// failure denies further tool calls and reports on stderr.
func TestAuditArgsShaAlwaysPresent(t *testing.T) {
	spec := newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"t"}]}`))
	specs := map[string]*fakeServerSpec{"srv": spec}
	cfg := &config.Config{Servers: []config.Server{trustedServer("srv", "trusted")}}
	var auditBuf bytes.Buffer
	b, err := New(Options{Config: cfg, Lock: mustBuildLock(t, cfg, specs), Factory: &fakeFactory{servers: specs}, Environ: []string{}, Audit: audit.New(&auditBuf)})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := b.Serve(context.Background(), mustEncodeFrames(t, callMsg("1", "srv__t", nil)), &out); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range parseAuditEvents(t, auditBuf.Bytes()) {
		if ev.Method == "tools/call" {
			found = true
			if ev.ArgsSHA != audit.Fingerprint(nil) {
				t.Errorf("args_sha = %q, want fingerprint of empty input", ev.ArgsSHA)
			}
		}
	}
	if !found {
		t.Fatal("no tools/call audit event")
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestAuditWriteFailureFailsClosed(t *testing.T) {
	spec := newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"t"}]}`))
	specs := map[string]*fakeServerSpec{"srv": spec}
	cfg := &config.Config{Servers: []config.Server{trustedServer("srv", "trusted")}}
	var stderr bytes.Buffer
	b, err := New(Options{Config: cfg, Lock: mustBuildLock(t, cfg, specs), Factory: &fakeFactory{servers: specs}, Environ: []string{},
		Audit: audit.New(failingWriter{}), Stderr: &stderr})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := b.Serve(context.Background(), mustEncodeFrames(t, callMsg("1", "srv__t", map[string]any{"a": 1})), &out); err != nil {
		t.Fatal(err)
	}
	resps := readAllMessages(t, &out)
	if len(resps) != 1 || resps[0].Error == nil || !strings.Contains(resps[0].Error.Message, "audit_failure") {
		t.Fatalf("expected audit_failure denial, got %+v", resps)
	}
	if n := len(spec.recordedCalls()); n != 0 {
		t.Fatalf("child received %d calls despite audit failure", n)
	}
	if !strings.Contains(stderr.String(), "audit log write failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

// Finding 4: a server without an explicit entrypoint is pinned by its resolved
// command binary; no deps_lock without opt-out is a config error.
func TestEntrypointFallsBackToCommandBinary(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "srvbin.exe")
	if err := os.WriteFile(bin, []byte("v1"), 0o700); err != nil {
		t.Fatal(err)
	}
	srv := config.Server{Name: "s", Command: bin, Role: "trusted", NoDepsLock: true}
	raw := json.RawMessage(`{"tools":[]}`)
	e1, _, err := buildServerEntry("", srv, raw)
	if err != nil || e1.EntrypointSHA256 == "" {
		t.Fatalf("buildServerEntry: %+v, %v", e1, err)
	}
	if err := os.WriteFile(bin, []byte("v2 swapped"), 0o700); err != nil {
		t.Fatal(err)
	}
	e2, _, err := buildServerEntry("", srv, raw)
	if err != nil || e2.EntrypointSHA256 == e1.EntrypointSHA256 {
		t.Fatalf("swapped command binary did not change the pinned digest: %v", err)
	}
	if _, _, err := buildServerEntry("", config.Server{Name: "s", Command: bin, Role: "trusted"}, raw); err == nil {
		t.Fatal("missing deps_lock without opt-out must fail")
	}
	cfg := &config.Config{Servers: []config.Server{{Name: "s", Command: bin, Role: "trusted"}}}
	if _, err := Inspect(context.Background(), cfg, Options{}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Inspect err = %v, want ErrInvalidConfig", err)
	}
}
