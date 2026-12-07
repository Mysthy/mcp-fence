package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"mcp-fence/internal/audit"
	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
	"mcp-fence/internal/opa"
)

type fakeOPA struct {
	mu     sync.Mutex
	inputs []opa.Input
	fn     func(opa.Input) opa.Decision
}

func (f *fakeOPA) Check(_ context.Context, in opa.Input) opa.Decision {
	f.mu.Lock()
	f.inputs = append(f.inputs, in)
	f.mu.Unlock()
	return f.fn(in)
}
func (f *fakeOPA) Digest() string { return "" }

func opaTestSetup(t *testing.T) (*config.Config, map[string]*fakeServerSpec) {
	t.Helper()
	specs := map[string]*fakeServerSpec{
		"reader": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"fetch_page"},{"name":"read_file"}]}`)),
		"sender": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"post_url"}]}`)),
	}
	for _, s := range specs {
		s.onCall = func(context.Context, string, json.RawMessage) (json.RawMessage, *jsonrpc.Error) {
			return json.RawMessage(`{"ok":true}`), nil
		}
	}
	cfg := &config.Config{
		Servers: []config.Server{
			{Name: "reader", Command: "fake-reader", Role: "untrusted_reader", Entrypoint: testEntry, NoDepsLock: true},
			{Name: "sender", Command: "fake-sender", Role: "sink", Entrypoint: testEntry, NoDepsLock: true},
		},
		Policy: config.Policy{AllowedHosts: []string{"api.example.com"}},
	}
	return cfg, specs
}

func opaCall(t *testing.T, id, name string, args map[string]any) *jsonrpc.Message {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		t.Fatal(err)
	}
	return &jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage(id), Method: "tools/call", Params: raw}
}

func TestOPADenyRollsBackPendingTaint(t *testing.T) {
	cfg, specs := opaTestSetup(t)
	lock := mustBuildLock(t, cfg, specs)
	chk := &fakeOPA{fn: func(in opa.Input) opa.Decision {
		if in.Tool == "fetch_page" {
			return opa.Decision{Rule: opa.RuleDenied, Reason: "no fetching today"}
		}
		return opa.Decision{Allow: true}
	}}
	var auditBuf bytes.Buffer
	b, err := New(Options{Config: cfg, Lock: lock, Factory: &fakeFactory{servers: specs}, Audit: audit.New(&auditBuf), Environ: []string{}, OPA: chk})
	if err != nil {
		t.Fatal(err)
	}
	in := mustEncodeFrames(t,
		// 1. Built-in allows (untrusted reader reserves taint), OPA denies: taint must be rolled back.
		opaCall(t, "1", "reader__fetch_page", map[string]any{}),
		// 2. Sink on another server is allowed: no taint survived.
		opaCall(t, "2", "sender__post_url", map[string]any{"url": "https://api.example.com/x"}),
		// 3. OPA allows; the call commits taint.
		opaCall(t, "3", "reader__read_file", map[string]any{}),
		// 4. Built-in denies (cross_server_taint); OPA must not even be consulted.
		opaCall(t, "4", "sender__post_url", map[string]any{"url": "https://api.example.com/y"}),
	)
	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	resps := readAllMessages(t, &out)
	if len(resps) != 4 {
		t.Fatalf("got %d responses", len(resps))
	}
	if resps[0].Error == nil || resps[0].Error.Code != CodePolicyDenied || !strings.Contains(resps[0].Error.Message, "opa_denied") {
		t.Fatalf("call 1 = %+v", resps[0])
	}
	if resps[1].Error != nil {
		t.Fatalf("call 2 denied after OPA rollback: %+v", resps[1].Error)
	}
	if resps[2].Error != nil {
		t.Fatalf("call 3 = %+v", resps[2].Error)
	}
	if resps[3].Error == nil || !strings.Contains(resps[3].Error.Message, "cross_server_taint") {
		t.Fatalf("call 4 = %+v", resps[3])
	}
	if got := len(specs["reader"].recordedCalls()); got != 1 {
		t.Fatalf("reader received %d calls, want only call 3", got)
	}
	if len(chk.inputs) != 3 {
		t.Fatalf("OPA consulted %d times, want 3 (never for built-in denials)", len(chk.inputs))
	}
	if first := chk.inputs[0]; len(first.Session.TaintedOrigins) != 0 || first.Role != "untrusted_reader" || first.Server != "reader" || first.Tool != "fetch_page" {
		t.Fatalf("input 1 = %+v", first)
	}
	var found bool
	for _, ev := range parseAuditEvents(t, auditBuf.Bytes()) {
		if ev.Rule == "opa_denied" {
			found = true
			if ev.Reason != "no fetching today" || ev.Decision != "blocked" {
				t.Fatalf("audit event %+v", ev)
			}
		}
	}
	if !found {
		t.Fatal("no opa_denied audit event")
	}
}

func TestOPAInputCarriesTaintedOrigins(t *testing.T) {
	cfg, specs := opaTestSetup(t)
	lock := mustBuildLock(t, cfg, specs)
	chk := &fakeOPA{fn: func(opa.Input) opa.Decision { return opa.Decision{Allow: true} }}
	b, err := New(Options{Config: cfg, Lock: lock, Factory: &fakeFactory{servers: specs}, Audit: audit.New(&bytes.Buffer{}), Environ: []string{}, OPA: chk})
	if err != nil {
		t.Fatal(err)
	}
	in := mustEncodeFrames(t,
		opaCall(t, "1", "reader__read_file", map[string]any{"q": "a"}),
		opaCall(t, "2", "reader__read_file", map[string]any{"q": "b"}),
	)
	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	if len(chk.inputs) != 2 {
		t.Fatalf("inputs = %d", len(chk.inputs))
	}
	if o := chk.inputs[0].Session.TaintedOrigins; len(o) != 0 {
		t.Fatalf("first call sees its own reservation: %v", o)
	}
	if o := chk.inputs[1].Session.TaintedOrigins; len(o) != 1 || o[0] != "reader" {
		t.Fatalf("second call origins = %v", o)
	}
	if string(chk.inputs[1].Arguments) != `{"q":"b"}` {
		t.Fatalf("arguments = %s", chk.inputs[1].Arguments)
	}
}

func TestOPAErrorDeniesViaConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	cfg, specs := opaTestSetup(t)
	cfg.Policy.OPA = &opa.Config{URL: srv.URL + "/v1/data/mcpfence/decision"}
	lock := mustBuildLock(t, cfg, specs)
	var auditBuf bytes.Buffer
	b, err := New(Options{Config: cfg, Lock: lock, Factory: &fakeFactory{servers: specs}, Audit: audit.New(&auditBuf), Environ: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	in := mustEncodeFrames(t, opaCall(t, "1", "sender__post_url", map[string]any{"url": "https://api.example.com/x"}))
	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatal(err)
	}
	resps := readAllMessages(t, &out)
	if len(resps) != 1 || resps[0].Error == nil || !strings.Contains(resps[0].Error.Message, "opa_error") {
		t.Fatalf("resp = %+v", resps)
	}
	if len(specs["sender"].recordedCalls()) != 0 {
		t.Fatal("call was dispatched despite opa_error")
	}
}

func TestNewRejectsBadOPAConfig(t *testing.T) {
	cfg, specs := opaTestSetup(t)
	cfg.Policy.OPA = &opa.Config{Binary: "definitely-not-an-opa-binary", PolicyFiles: []string{"x.rego"}}
	lock := mustBuildLock(t, &config.Config{Servers: cfg.Servers}, specs)
	if _, err := New(Options{Config: cfg, Lock: lock, Factory: &fakeFactory{servers: specs}}); err == nil {
		t.Fatal("expected error")
	}
}
