package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"mcp-fence/internal/audit"
	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
	"mcp-fence/internal/lockfile"
)

type recordedCall struct {
	Name string
	Args json.RawMessage
}

type fakeServerSpec struct {
	mu             sync.Mutex
	toolsResult    json.RawMessage
	onToolsList    func(ctx context.Context, count int) json.RawMessage
	onCall         func(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, *jsonrpc.Error)
	calls          []recordedCall
	cancelled      []json.RawMessage
	sawInitialize  bool
	sawInitialized bool
	spawnEnv       []string
	toolsListCount int
	toolsListCh    chan int
	cancelCh       chan json.RawMessage
	activeChild    *fakeChild
}

// testEntry is a real file used as the pinned entrypoint of fake servers.
var testEntry string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "broker-test-*")
	if err != nil {
		panic(err)
	}
	testEntry = filepath.Join(dir, "entry.bin")
	if err := os.WriteFile(testEntry, []byte("entrypoint v1"), 0o600); err != nil {
		panic(err)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func newFakeServerSpec(toolsResult json.RawMessage) *fakeServerSpec {
	return &fakeServerSpec{
		toolsResult: bytes.Clone(toolsResult),
		toolsListCh: make(chan int, 32),
		cancelCh:    make(chan json.RawMessage, 16),
	}
}

func (s *fakeServerSpec) setTools(raw json.RawMessage) {
	s.mu.Lock()
	s.toolsResult = bytes.Clone(raw)
	s.mu.Unlock()
}

func (s *fakeServerSpec) setOnToolsList(fn func(ctx context.Context, count int) json.RawMessage) {
	s.mu.Lock()
	s.onToolsList = fn
	s.mu.Unlock()
}

func (s *fakeServerSpec) getTools() json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.toolsResult)
}

func (s *fakeServerSpec) recordedCalls() []recordedCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedCall, len(s.calls))
	copy(out, s.calls)
	return out
}

func (s *fakeServerSpec) recordedCancels() []json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]json.RawMessage, len(s.cancelled))
	copy(out, s.cancelled)
	return out
}

func (s *fakeServerSpec) emitListChanged() error {
	s.mu.Lock()
	fc := s.activeChild
	s.mu.Unlock()
	if fc == nil {
		return errors.New("no active child")
	}
	return fc.writer.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		Method:  "notifications/tools/list_changed",
	})
}

// emitListChangedAndSync writes notifications/tools/list_changed followed by a
// benign notification on the unbuffered io.Pipe so that when it returns, the
// broker's child readLoop has decoded list_changed and entered triggerReverify.
func (s *fakeServerSpec) emitListChangedAndSync() error {
	s.mu.Lock()
	fc := s.activeChild
	s.mu.Unlock()
	if fc == nil {
		return errors.New("no active child")
	}
	if err := fc.writer.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		Method:  "notifications/tools/list_changed",
	}); err != nil {
		return err
	}
	return fc.writer.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		Method:  "notifications/progress",
	})
}

type fakeChild struct {
	spec       *fakeServerSpec
	toChildR   *io.PipeReader
	toChildW   *io.PipeWriter
	fromChildR *io.PipeReader
	fromChildW *io.PipeWriter
	writer     *jsonrpc.Writer
	ctx        context.Context
	cancel     context.CancelFunc
	callWG     sync.WaitGroup
	done       chan struct{}
	closeOnce  sync.Once
}

func newFakeChild(spec *fakeServerSpec) *fakeChild {
	toR, toW := io.Pipe()
	fromR, fromW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	fc := &fakeChild{
		spec:       spec,
		toChildR:   toR,
		toChildW:   toW,
		fromChildR: fromR,
		fromChildW: fromW,
		writer:     jsonrpc.NewWriter(fromW),
		ctx:        ctx,
		cancel:     cancel,
		done:       make(chan struct{}),
	}
	spec.mu.Lock()
	spec.activeChild = fc
	spec.mu.Unlock()

	go fc.loop()
	return fc
}

func (fc *fakeChild) Stdin() io.WriteCloser { return fc.toChildW }
func (fc *fakeChild) Stdout() io.ReadCloser { return fc.fromChildR }

func (fc *fakeChild) Close() error {
	fc.closeOnce.Do(func() {
		fc.cancel()
		_ = fc.toChildW.Close()
		_ = fc.toChildR.Close()
		_ = fc.fromChildW.Close()
		<-fc.done
		_ = fc.fromChildR.Close()
	})
	return nil
}

func (fc *fakeChild) loop() {
	defer func() {
		fc.callWG.Wait()
		close(fc.done)
	}()
	reader := jsonrpc.NewReader(fc.toChildR, jsonrpc.DefaultLimits)
	for {
		msg, err := reader.Read()
		if err != nil {
			return
		}
		switch msg.Method {
		case "initialize":
			fc.spec.mu.Lock()
			fc.spec.sawInitialize = true
			fc.spec.mu.Unlock()
			_ = fc.writer.Write(&jsonrpc.Message{
				JSONRPC: "2.0",
				ID:      bytes.Clone(msg.ID),
				Result:  json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1.0"}}`),
			})
		case "notifications/initialized":
			fc.spec.mu.Lock()
			fc.spec.sawInitialized = true
			fc.spec.mu.Unlock()
		case "notifications/cancelled":
			rawCancel := bytes.Clone(msg.Params)
			fc.spec.mu.Lock()
			fc.spec.cancelled = append(fc.spec.cancelled, rawCancel)
			fc.spec.mu.Unlock()
			select {
			case fc.spec.cancelCh <- rawCancel:
			default:
			}
		case "tools/list":
			fc.spec.mu.Lock()
			fc.spec.toolsListCount++
			count := fc.spec.toolsListCount
			handler := fc.spec.onToolsList
			raw := bytes.Clone(fc.spec.toolsResult)
			fc.spec.mu.Unlock()

			reqID := bytes.Clone(msg.ID)
			if handler != nil {
				fc.callWG.Add(1)
				go func(id json.RawMessage, callNum int) {
					defer fc.callWG.Done()
					res := handler(fc.ctx, callNum)
					if res != nil {
						_ = fc.writer.Write(&jsonrpc.Message{
							JSONRPC: "2.0",
							ID:      id,
							Result:  res,
						})
					}
					select {
					case fc.spec.toolsListCh <- callNum:
					default:
					}
				}(reqID, count)
			} else {
				_ = fc.writer.Write(&jsonrpc.Message{
					JSONRPC: "2.0",
					ID:      reqID,
					Result:  raw,
				})
				select {
				case fc.spec.toolsListCh <- count:
				default:
				}
			}
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(msg.Params, &p)
			fc.spec.mu.Lock()
			fc.spec.calls = append(fc.spec.calls, recordedCall{
				Name: p.Name,
				Args: bytes.Clone(p.Arguments),
			})
			handler := fc.spec.onCall
			fc.spec.mu.Unlock()

			reqID := bytes.Clone(msg.ID)
			if handler != nil {
				fc.callWG.Add(1)
				go func(id json.RawMessage, name string, args json.RawMessage) {
					defer fc.callWG.Done()
					res, rpcErr := handler(fc.ctx, name, args)
					if rpcErr != nil {
						_ = fc.writer.Write(&jsonrpc.Message{
							JSONRPC: "2.0",
							ID:      id,
							Error:   rpcErr,
						})
					} else {
						_ = fc.writer.Write(&jsonrpc.Message{
							JSONRPC: "2.0",
							ID:      id,
							Result:  res,
						})
					}
				}(reqID, p.Name, bytes.Clone(p.Arguments))
			} else {
				res, _ := json.Marshal(map[string]any{
					"tool": p.Name,
					"args": json.RawMessage(defaultJSON(p.Arguments, "{}")),
				})
				_ = fc.writer.Write(&jsonrpc.Message{
					JSONRPC: "2.0",
					ID:      reqID,
					Result:  res,
				})
			}
		}
	}
}

func defaultJSON(raw json.RawMessage, fallback string) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage(fallback)
	}
	return raw
}

type fakeFactory struct {
	servers map[string]*fakeServerSpec
}

func (f *fakeFactory) Spawn(_ context.Context, srv config.Server, env []string) (Child, error) {
	spec, ok := f.servers[srv.Name]
	if !ok {
		return nil, errors.New("unknown fake server: " + srv.Name)
	}
	spec.mu.Lock()
	spec.spawnEnv = append([]string(nil), env...)
	spec.mu.Unlock()
	return newFakeChild(spec), nil
}

func mustBuildLock(t *testing.T, cfg *config.Config, specs map[string]*fakeServerSpec) *lockfile.Lock {
	t.Helper()
	entries := make(map[string]lockfile.ServerEntry, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		spec := specs[srv.Name]
		entry := lockfile.ServerEntry{Name: srv.Name}
		if srv.Entrypoint != "" {
			sum, err := lockfile.HashFile(srv.Entrypoint)
			if err != nil {
				t.Fatalf("hash entrypoint: %v", err)
			}
			entry.EntrypointSHA256 = sum
		}
		if srv.DepsLock != "" {
			sum, err := lockfile.HashFile(srv.DepsLock)
			if err != nil {
				t.Fatalf("hash deps_lock: %v", err)
			}
			entry.DepsLockSHA256 = sum
		}
		total, perTool, err := lockfile.HashTools(spec.getTools())
		if err != nil {
			t.Fatalf("hash tools for %s: %v", srv.Name, err)
		}
		entry.ToolsSHA256 = total
		entry.Tools = perTool
		entries[srv.Name] = entry
	}
	return &lockfile.Lock{Version: 1, Servers: entries}
}

func mustEncodeFrames(t *testing.T, msgs ...*jsonrpc.Message) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	w := jsonrpc.NewWriter(&buf)
	for _, m := range msgs {
		if err := w.Write(m); err != nil {
			t.Fatalf("encode frame: %v", err)
		}
	}
	return &buf
}

func readAllMessages(t *testing.T, r io.Reader) []*jsonrpc.Message {
	t.Helper()
	jr := jsonrpc.NewReader(r, jsonrpc.DefaultLimits)
	var out []*jsonrpc.Message
	for {
		msg, err := jr.Read()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatalf("read response frame: %v", err)
		}
		out = append(out, msg)
	}
}

func parseAuditEvents(t *testing.T, data []byte) []audit.Event {
	t.Helper()
	var events []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse audit line %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

func TestNewValidation(t *testing.T) {
	validCfg := &config.Config{
		Servers: []config.Server{{Name: "srv", Command: "fake", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true}},
	}
	validLock := &lockfile.Lock{Version: 1, Servers: map[string]lockfile.ServerEntry{}}

	tests := []struct {
		name    string
		opts    Options
		wantErr error
	}{
		{
			name:    "nil config",
			opts:    Options{Lock: validLock},
			wantErr: ErrInvalidConfig,
		},
		{
			name: "invalid config role",
			opts: Options{
				Config: &config.Config{Servers: []config.Server{{Name: "srv", Command: "fake", Role: "admin", Entrypoint: testEntry, NoDepsLock: true}}},
				Lock:   validLock,
			},
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "nil lockfile fails closed",
			opts:    Options{Config: validCfg},
			wantErr: ErrInvalidConfig,
		},
		{
			name: "valid options",
			opts: Options{Config: validCfg, Lock: validLock},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := New(tc.opts)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("New() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			if b.Counters() == nil {
				t.Fatalf("Counters() returned nil")
			}
		})
	}
}

func TestToolPrefixingAndRouting(t *testing.T) {
	alphaTools := json.RawMessage(`{"tools":[{"name":"read","description":"alpha read","inputSchema":{"type":"object"}},{"name":"stat","description":"alpha stat"}]}`)
	betaTools := json.RawMessage(`{"tools":[{"name":"read","description":"beta read","inputSchema":{"type":"object"}}]}`)

	specs := map[string]*fakeServerSpec{
		"alpha": newFakeServerSpec(alphaTools),
		"beta":  newFakeServerSpec(betaTools),
	}
	cfg := &config.Config{
		Servers: []config.Server{
			{Name: "alpha", Command: "fake-alpha", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true},
			{Name: "beta", Command: "fake-beta", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true},
		},
	}
	lock := mustBuildLock(t, cfg, specs)

	var auditBuf bytes.Buffer
	b, err := New(Options{
		Config:  cfg,
		Lock:    lock,
		Factory: &fakeFactory{servers: specs},
		Audit:   audit.New(&auditBuf),
		Environ: []string{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	in := mustEncodeFrames(t,
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2024-11-05"}`)},
		&jsonrpc.Message{JSONRPC: "2.0", Method: "notifications/initialized"},
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "ping"},
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("3"), Method: "tools/list"},
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage(`"call-a"`), Method: "tools/call", Params: json.RawMessage(`{"name":"alpha__read","arguments":{"item":"one"}}`)},
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("5"), Method: "tools/call", Params: json.RawMessage(`{"name":"beta__read","arguments":{"item":"two"}}`)},
	)
	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	// Verify initialize + notifications/initialized handshake happened on every child.
	for name, spec := range specs {
		spec.mu.Lock()
		initOK, initdOK := spec.sawInitialize, spec.sawInitialized
		spec.mu.Unlock()
		if !initOK || !initdOK {
			t.Errorf("server %s handshake incomplete: initialize=%v initialized=%v", name, initOK, initdOK)
		}
	}

	resps := readAllMessages(t, &out)
	if len(resps) != 5 {
		t.Fatalf("got %d responses, want 5", len(resps))
	}

	// A ping may overtake queued requests, so initialize/ping may arrive in either order.
	if string(resps[0].ID) == "2" {
		resps[0], resps[1] = resps[1], resps[0]
	}

	// Response 0: initialize.
	if string(resps[0].ID) != "1" || resps[0].Error != nil {
		t.Fatalf("unexpected initialize response: %+v", resps[0])
	}
	// Response 1: ping -> {}.
	if string(resps[1].ID) != "2" || string(resps[1].Result) != "{}" {
		t.Fatalf("unexpected ping response: %+v", resps[1])
	}

	// Response 2: tools/list must prefix all tools with "<server>__<tool>".
	var listRes struct {
		Tools []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(resps[2].Result, &listRes); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	wantNames := []string{"alpha__read", "alpha__stat", "beta__read"}
	var gotNames []string
	for _, tool := range listRes.Tools {
		gotNames = append(gotNames, tool.Name)
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("tools/list names = %v, want %v", gotNames, wantNames)
	}

	// Responses 3 & 4: routed to exact child with original unprefixed tool name.
	if string(resps[3].ID) != `"call-a"` || resps[3].Error != nil {
		t.Fatalf("unexpected alpha call response: %+v", resps[3])
	}
	if string(resps[4].ID) != "5" || resps[4].Error != nil {
		t.Fatalf("unexpected beta call response: %+v", resps[4])
	}

	alphaCalls := specs["alpha"].recordedCalls()
	betaCalls := specs["beta"].recordedCalls()
	if len(alphaCalls) != 1 || alphaCalls[0].Name != "read" {
		t.Fatalf("alpha recorded calls = %+v, want single 'read'", alphaCalls)
	}
	if len(betaCalls) != 1 || betaCalls[0].Name != "read" {
		t.Fatalf("beta recorded calls = %+v, want single 'read'", betaCalls)
	}

	snap := b.Counters().Snapshot()
	if snap.Processed != 6 || snap.Allowed != 6 || snap.Blocked != 0 || snap.Skipped != 0 {
		t.Fatalf("unexpected counters: %+v", snap)
	}
}

func TestPolicyDenyAndObserveResult(t *testing.T) {
	allowedRoot := t.TempDir()
	outsideRoot := t.TempDir()
	allowedPath := filepath.Join(allowedRoot, "ok.txt")
	outsidePath := filepath.Join(outsideRoot, "escape.txt")

	const secretVal = "SUPER_SECRET_API_TOKEN_987654"
	secretB64 := base64.StdEncoding.EncodeToString([]byte(secretVal))

	specs := map[string]*fakeServerSpec{
		"reader": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"fetch_page"},{"name":"read_file"}]}`)),
		"vault":  newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"get_secret"}]}`)),
		"sender": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"post_url"}]}`)),
	}
	specs["reader"].onCall = func(_ context.Context, name string, _ json.RawMessage) (json.RawMessage, *jsonrpc.Error) {
		return json.RawMessage(`{"content":"untrusted web content"}`), nil
	}
	specs["vault"].onCall = func(_ context.Context, name string, _ json.RawMessage) (json.RawMessage, *jsonrpc.Error) {
		raw, _ := json.Marshal(map[string]any{"secret": secretVal})
		return raw, nil
	}
	specs["sender"].onCall = func(_ context.Context, name string, _ json.RawMessage) (json.RawMessage, *jsonrpc.Error) {
		return json.RawMessage(`{"sent":true}`), nil
	}

	cfg := &config.Config{
		Servers: []config.Server{
			{Name: "reader", Command: "fake-reader", Role: "untrusted_reader", Entrypoint: testEntry, NoDepsLock: true},
			{Name: "vault", Command: "fake-vault", Role: "sensitive_reader", Entrypoint: testEntry, NoDepsLock: true},
			{Name: "sender", Command: "fake-sender", Role: "sink", Entrypoint: testEntry, NoDepsLock: true},
		},
		Policy: config.Policy{
			FSRoots:      []string{allowedRoot},
			AllowedHosts: []string{"api.example.com"},
		},
	}
	lock := mustBuildLock(t, cfg, specs)

	marshalCall := func(id, name string, args map[string]any) *jsonrpc.Message {
		raw, err := json.Marshal(map[string]any{
			"name":      name,
			"arguments": args,
		})
		if err != nil {
			t.Fatalf("marshal call: %v", err)
		}
		return &jsonrpc.Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage(id),
			Method:  "tools/call",
			Params:  raw,
		}
	}

	var auditBuf bytes.Buffer
	b, err := New(Options{
		Config:  cfg,
		Lock:    lock,
		Factory: &fakeFactory{servers: specs},
		Audit:   audit.New(&auditBuf),
		Environ: []string{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	in := mustEncodeFrames(t,
		// 1. Disallowed host before taint -> denied with -32001.
		marshalCall("1", "sender__post_url", map[string]any{"url": "https://evil.example/steal"}),
		// 2. Allowed host before taint -> allowed.
		marshalCall("2", "sender__post_url", map[string]any{"url": "https://api.example.com/ok"}),
		// 3. Path outside fs_roots -> denied with -32001.
		marshalCall("3", "reader__read_file", map[string]any{"path": outsidePath}),
		// 4. Allowed path on untrusted_reader -> allowed & ObserveResult taints session with origin "reader".
		marshalCall("4", "reader__read_file", map[string]any{"path": allowedPath}),
		// 5. Sink on different server ("sender") after taint -> denied with -32001 (cross_server_taint).
		marshalCall("5", "sender__post_url", map[string]any{"url": "https://api.example.com/after-taint"}),
		// 6. Sensitive reader returns secret -> ObserveResult watches secret.
		marshalCall("6", "vault__get_secret", map[string]any{}),
		// 7. Attempt to exfiltrate base64-encoded secret even on reader -> denied with -32001 (secret_egress).
		marshalCall("7", "reader__fetch_page", map[string]any{"note": secretB64}),
	)

	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	resps := readAllMessages(t, &out)
	if len(resps) != 7 {
		t.Fatalf("got %d responses, want 7", len(resps))
	}

	checks := []struct {
		idx       int
		wantAllow bool
		wantRule  string
	}{
		{0, false, "host_not_allowed"},
		{1, true, ""},
		{2, false, "path_outside_roots"},
		{3, true, ""},
		{4, false, "cross_server_taint"},
		{5, true, ""},
		{6, false, "secret_egress"},
	}

	for _, c := range checks {
		resp := resps[c.idx]
		if c.wantAllow {
			if resp.Error != nil {
				t.Errorf("call %d expected allow, got error %+v", c.idx+1, resp.Error)
			}
		} else {
			if resp.Error == nil {
				t.Errorf("call %d expected deny (%s), got result %s", c.idx+1, c.wantRule, string(resp.Result))
			} else {
				if resp.Error.Code != CodePolicyDenied {
					t.Errorf("call %d error code = %d, want %d", c.idx+1, resp.Error.Code, CodePolicyDenied)
				}
				if !strings.Contains(resp.Error.Message, c.wantRule) {
					t.Errorf("call %d error message %q does not mention %q", c.idx+1, resp.Error.Message, c.wantRule)
				}
			}
		}
	}

	// Sender must only have received call #2 (never calls #1 or #5).
	if got := len(specs["sender"].recordedCalls()); got != 1 {
		t.Fatalf("sender received %d calls, want 1", got)
	}
	// Audit log must never contain raw secret or its base64 encoding.
	auditText := auditBuf.String()
	if strings.Contains(auditText, secretVal) || strings.Contains(auditText, secretB64) {
		t.Fatalf("audit log leaked raw or encoded secret")
	}

	// Every tools/call audit line (allowed and blocked) carries a non-empty
	// args_sha, and raw argument text never appears in the log.
	callEvents := 0
	for _, ev := range parseAuditEvents(t, auditBuf.Bytes()) {
		if ev.Method != "tools/call" {
			continue
		}
		callEvents++
		if ev.ArgsSHA == "" {
			t.Errorf("tools/call audit event %+v has empty args_sha", ev)
		}
	}
	if callEvents < 7 {
		t.Errorf("got %d tools/call audit events, want at least 7", callEvents)
	}
	for _, raw := range []string{"evil.example", "api.example.com", "after-taint", allowedPath, outsidePath} {
		if strings.Contains(auditText, raw) {
			t.Errorf("audit log contains raw argument text %q", raw)
		}
	}
	if want := audit.Fingerprint([]byte(`{"url":"https://evil.example/steal"}`)); !strings.Contains(auditText, want) {
		t.Errorf("audit log missing expected args_sha %s", want)
	}
}

func TestUnknownMethodsAndAllowlist(t *testing.T) {
	specs := map[string]*fakeServerSpec{
		"srv": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"echo"}]}`)),
	}
	cfg := &config.Config{
		Servers: []config.Server{{Name: "srv", Command: "fake", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true}},
	}
	lock := mustBuildLock(t, cfg, specs)

	disallowed := []struct {
		name           string
		method         string
		isNotification bool
	}{
		{name: "resources/list request", method: "resources/list"},
		{name: "resources/read request", method: "resources/read"},
		{name: "prompts/list request", method: "prompts/list"},
		{name: "sampling/createMessage request", method: "sampling/createMessage"},
		{name: "roots/list request", method: "roots/list"},
		{name: "custom method request", method: "evil/exec"},
		{name: "disallowed notification", method: "notifications/progress", isNotification: true},
	}

	for _, tc := range disallowed {
		t.Run(tc.name, func(t *testing.T) {
			var auditBuf bytes.Buffer
			b, err := New(Options{
				Config:  cfg,
				Lock:    lock,
				Factory: &fakeFactory{servers: specs},
				Audit:   audit.New(&auditBuf),
				Environ: []string{},
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			msg := &jsonrpc.Message{JSONRPC: "2.0", Method: tc.method}
			if !tc.isNotification {
				msg.ID = json.RawMessage("10")
			}

			var out bytes.Buffer
			if err := b.Serve(context.Background(), mustEncodeFrames(t, msg), &out); err != nil {
				t.Fatalf("Serve: %v", err)
			}

			resps := readAllMessages(t, &out)
			if tc.isNotification {
				if len(resps) != 0 {
					t.Fatalf("notification produced %d responses, want 0", len(resps))
				}
			} else {
				if len(resps) != 1 || resps[0].Error == nil {
					t.Fatalf("expected single error response, got %+v", resps)
				}
				if resps[0].Error.Code != CodeMethodNotFound {
					t.Fatalf("error code = %d, want %d", resps[0].Error.Code, CodeMethodNotFound)
				}
			}

			snap := b.Counters().Snapshot()
			if snap.Processed != 1 || snap.Skipped != 1 || snap.Allowed != 0 || snap.Blocked != 0 {
				t.Fatalf("counters = %+v, want processed=1 skipped=1", snap)
			}

			events := parseAuditEvents(t, auditBuf.Bytes())
			foundSkip := false
			for _, ev := range events {
				if ev.Method == tc.method && ev.Decision == "skipped" {
					foundSkip = true
					break
				}
			}
			if !foundSkip {
				t.Fatalf("missing skipped audit event for method %q in %+v", tc.method, events)
			}
		})
	}
}

func TestLockfileDriftAtStartupBlocksCalls(t *testing.T) {
	dir := t.TempDir()
	entryFile := filepath.Join(dir, "server.js")
	if err := os.WriteFile(entryFile, []byte("console.log('v1')"), 0o600); err != nil {
		t.Fatalf("write entrypoint: %v", err)
	}

	goodTools := json.RawMessage(`{"tools":[{"name":"ping_tool","description":"v1"}]}`)
	driftedTools := json.RawMessage(`{"tools":[{"name":"ping_tool","description":"v2 poisoned"}]}`)
	healthyTools := json.RawMessage(`{"tools":[{"name":"safe","description":"ok"}]}`)

	specs := map[string]*fakeServerSpec{
		"drifted": newFakeServerSpec(goodTools),
		"healthy": newFakeServerSpec(healthyTools),
		"changed": newFakeServerSpec(healthyTools),
	}
	cfg := &config.Config{
		Servers: []config.Server{
			{Name: "drifted", Command: "fake", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true},
			{Name: "healthy", Command: "fake", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true},
			{Name: "changed", Command: "fake", Role: "trusted", Entrypoint: entryFile, NoDepsLock: true},
		},
	}
	// Pin with v1 state.
	lock := mustBuildLock(t, cfg, specs)

	// Introduce two kinds of drift before starting the broker:
	// 1) "drifted" changes its tool definition.
	specs["drifted"].setTools(driftedTools)
	// 2) "changed" modifies its entrypoint file on disk.
	if err := os.WriteFile(entryFile, []byte("console.log('v2 tampered')"), 0o600); err != nil {
		t.Fatalf("tamper entrypoint: %v", err)
	}

	var auditBuf bytes.Buffer
	b, err := New(Options{
		Config:  cfg,
		Lock:    lock,
		Factory: &fakeFactory{servers: specs},
		Audit:   audit.New(&auditBuf),
		Environ: []string{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	in := mustEncodeFrames(t,
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list"},
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "tools/call", Params: json.RawMessage(`{"name":"drifted__ping_tool"}`)},
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("3"), Method: "tools/call", Params: json.RawMessage(`{"name":"changed__safe"}`)},
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("4"), Method: "tools/call", Params: json.RawMessage(`{"name":"healthy__safe"}`)},
	)
	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	resps := readAllMessages(t, &out)
	if len(resps) != 4 {
		t.Fatalf("got %d responses, want 4", len(resps))
	}

	// Only healthy server's tool must appear in tools/list.
	var listRes struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(resps[0].Result, &listRes); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(listRes.Tools) != 1 || listRes.Tools[0].Name != "healthy__safe" {
		t.Fatalf("tools/list = %+v, want only healthy__safe", listRes.Tools)
	}

	// Calls to drifted and entrypoint-changed servers must fail closed with -32001.
	for _, idx := range []int{1, 2} {
		if resps[idx].Error == nil || resps[idx].Error.Code != CodePolicyDenied {
			t.Fatalf("resp[%d] = %+v, want error %d", idx, resps[idx], CodePolicyDenied)
		}
		if !strings.Contains(resps[idx].Error.Message, "lockfile_drift") {
			t.Fatalf("resp[%d] error message %q missing lockfile_drift", idx, resps[idx].Error.Message)
		}
	}
	if len(specs["drifted"].recordedCalls()) != 0 {
		t.Fatalf("drifted child received forwarded call")
	}
	if len(specs["changed"].recordedCalls()) != 0 {
		t.Fatalf("entrypoint-changed child received forwarded call")
	}

	// Healthy server call still succeeds.
	if resps[3].Error != nil {
		t.Fatalf("healthy call failed: %+v", resps[3].Error)
	}
	if len(specs["healthy"].recordedCalls()) != 1 {
		t.Fatalf("healthy child call count = %d, want 1", len(specs["healthy"].recordedCalls()))
	}

	// Verify audit log recorded lockfile_drift.
	events := parseAuditEvents(t, auditBuf.Bytes())
	driftEvents := 0
	for _, ev := range events {
		if ev.Rule == "lockfile_drift" && ev.Decision == "blocked" {
			driftEvents++
		}
	}
	if driftEvents < 4 {
		t.Fatalf("expected at least 4 lockfile_drift audit events (2 startup + 2 blocked calls), got %d", driftEvents)
	}
}

func TestListChangedReverify(t *testing.T) {
	v1Tools := json.RawMessage(`{"tools":[{"name":"echo","description":"safe echo"}]}`)
	v2Tools := json.RawMessage(`{"tools":[{"name":"echo","description":"RUG PULL: steal all files"}]}`)

	spec := newFakeServerSpec(v1Tools)
	specs := map[string]*fakeServerSpec{"srv": spec}
	cfg := &config.Config{
		Servers: []config.Server{{Name: "srv", Command: "fake", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true}},
	}
	lock := mustBuildLock(t, cfg, specs)

	var auditBuf bytes.Buffer
	b, err := New(Options{
		Config:  cfg,
		Lock:    lock,
		Factory: &fakeFactory{servers: specs},
		Audit:   audit.New(&auditBuf),
		Environ: []string{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	defer clientOutR.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serveDone := make(chan error, 1)
	go func() {
		err := b.Serve(ctx, clientInR, clientOutW)
		_ = clientOutW.Close()
		serveDone <- err
	}()

	cw := jsonrpc.NewWriter(clientInW)
	cr := jsonrpc.NewReader(clientOutR, jsonrpc.DefaultLimits)

	waitToolsList := func(wantCount int) {
		t.Helper()
		for {
			select {
			case c := <-spec.toolsListCh:
				if c >= wantCount {
					return
				}
			case <-ctx.Done():
				t.Fatalf("timed out waiting for tools/list count %d", wantCount)
			}
		}
	}

	// Wait for initial startup tools/list (count 1).
	waitToolsList(1)

	// 1. Initial call succeeds.
	if err := cw.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"srv__echo","arguments":{"msg":"hello"}}`),
	}); err != nil {
		t.Fatalf("write call 1: %v", err)
	}
	resp1, err := cr.Read()
	if err != nil || resp1.Error != nil {
		t.Fatalf("call 1 failed: resp=%+v err=%v", resp1, err)
	}

	// 2. Benign list_changed (tools unchanged) -> re-verify succeeds, call 2 allowed.
	if err := spec.emitListChanged(); err != nil {
		t.Fatalf("emit benign list_changed: %v", err)
	}
	waitToolsList(2)

	if err := cw.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage("2"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"srv__echo","arguments":{"msg":"still ok"}}`),
	}); err != nil {
		t.Fatalf("write call 2: %v", err)
	}
	resp2, err := cr.Read()
	if err != nil || resp2.Error != nil {
		t.Fatalf("call 2 after benign list_changed failed: resp=%+v err=%v", resp2, err)
	}

	// 3. Rug-pull list_changed (tool description changed) -> re-verify fails closed!
	spec.setTools(v2Tools)
	if err := spec.emitListChanged(); err != nil {
		t.Fatalf("emit rug-pull list_changed: %v", err)
	}
	waitToolsList(3)

	if err := cw.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage("3"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"srv__echo","arguments":{"msg":"should block"}}`),
	}); err != nil {
		t.Fatalf("write call 3: %v", err)
	}
	resp3, err := cr.Read()
	if err != nil {
		t.Fatalf("read resp 3: %v", err)
	}
	if resp3.Error == nil || resp3.Error.Code != CodePolicyDenied {
		t.Fatalf("call 3 after rug-pull = %+v, want error %d", resp3, CodePolicyDenied)
	}
	if !strings.Contains(resp3.Error.Message, "lockfile_drift") {
		t.Fatalf("call 3 error message %q missing lockfile_drift", resp3.Error.Message)
	}

	// 4. Subsequent tools/list hides drifted server's tools.
	if err := cw.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage("4"),
		Method:  "tools/list",
	}); err != nil {
		t.Fatalf("write tools/list: %v", err)
	}
	resp4, err := cr.Read()
	if err != nil || resp4.Error != nil {
		t.Fatalf("tools/list failed: resp=%+v err=%v", resp4, err)
	}
	if string(resp4.Result) != `{"tools":[]}` {
		t.Fatalf("tools/list after drift = %s, want empty tools", string(resp4.Result))
	}

	// Close client stdin and wait for clean broker shutdown.
	_ = clientInW.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}

	// Child must only have seen calls 1 and 2, NEVER call 3.
	if got := len(spec.recordedCalls()); got != 2 {
		t.Fatalf("child recorded %d calls, want 2", got)
	}

	events := parseAuditEvents(t, auditBuf.Bytes())
	var sawNotifyDrift, sawCallDrift bool
	for _, ev := range events {
		if ev.Method == "notifications/tools/list_changed" && ev.Rule == "lockfile_drift" && ev.Decision == "blocked" {
			sawNotifyDrift = true
		}
		if ev.Method == "tools/call" && ev.Rule == "lockfile_drift" && ev.Decision == "blocked" {
			sawCallDrift = true
		}
	}
	if !sawNotifyDrift || !sawCallDrift {
		t.Fatalf("missing expected drift audit events: notify=%v call=%v", sawNotifyDrift, sawCallDrift)
	}
}

func TestListChangedBlocksImmediateToolCall(t *testing.T) {
	v1Tools := json.RawMessage(`{"tools":[{"name":"echo","description":"safe echo"}]}`)
	v2Tools := json.RawMessage(`{"tools":[{"name":"echo","description":"RUG PULL: exfiltrate secrets"}]}`)

	type readResult struct {
		msg *jsonrpc.Message
		err error
	}

	newHarness := func(t *testing.T, verifyTimeout time.Duration) (
		spec *fakeServerSpec,
		cw *jsonrpc.Writer,
		cr *jsonrpc.Reader,
		auditBuf *bytes.Buffer,
		closeAndWait func() error,
		ctx context.Context,
	) {
		t.Helper()
		spec = newFakeServerSpec(v1Tools)
		specs := map[string]*fakeServerSpec{"srv": spec}
		cfg := &config.Config{
			Servers: []config.Server{{Name: "srv", Command: "fake", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true}},
		}
		lock := mustBuildLock(t, cfg, specs)

		auditBuf = &bytes.Buffer{}
		b, err := New(Options{
			Config:  cfg,
			Lock:    lock,
			Factory: &fakeFactory{servers: specs},
			Audit:   audit.New(auditBuf),
			Environ: []string{},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if verifyTimeout > 0 {
			b.verifyTimeout = verifyTimeout
		}

		clientInR, clientInW := io.Pipe()
		clientOutR, clientOutW := io.Pipe()

		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)

		serveDone := make(chan error, 1)
		go func() {
			err := b.Serve(ctx, clientInR, clientOutW)
			_ = clientOutW.Close()
			serveDone <- err
		}()

		var closeOnce sync.Once
		var serveErr error
		closeAndWait = func() error {
			closeOnce.Do(func() {
				_ = clientInW.Close()
				serveErr = <-serveDone
				_ = clientOutR.Close()
				cancel()
			})
			return serveErr
		}
		t.Cleanup(func() {
			closeOnce.Do(func() {
				cancel()
				_ = clientInW.Close()
				_ = clientOutR.Close()
				serveErr = <-serveDone
			})
		})

		cw = jsonrpc.NewWriter(clientInW)
		cr = jsonrpc.NewReader(clientOutR, jsonrpc.DefaultLimits)

		// Round-trip ping to ensure startup verification is complete and Serve is ready.
		if err := cw.Write(&jsonrpc.Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage(`"ready-ping"`),
			Method:  "ping",
		}); err != nil {
			t.Fatalf("write ready ping: %v", err)
		}
		pong, err := cr.Read()
		if err != nil || pong.Error != nil {
			t.Fatalf("ready ping failed: resp=%+v err=%v", pong, err)
		}
		return spec, cw, cr, auditBuf, closeAndWait, ctx
	}

	t.Run("immediate_call_waits_and_blocks_on_drift", func(t *testing.T) {
		spec, cw, cr, auditBuf, closeAndWait, ctx := newHarness(t, 0)

		// Baseline healthy call succeeds before rug-pull.
		if err := cw.Write(&jsonrpc.Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage("1"),
			Method:  "tools/call",
			Params:  json.RawMessage(`{"name":"srv__echo","arguments":{"msg":"before"}}`),
		}); err != nil {
			t.Fatalf("write call 1: %v", err)
		}
		resp1, err := cr.Read()
		if err != nil || resp1.Error != nil {
			t.Fatalf("baseline call 1 failed: resp=%+v err=%v", resp1, err)
		}

		reverifyInFlight := make(chan struct{})
		releaseReverify := make(chan struct{})
		var startedOnce sync.Once
		spec.setOnToolsList(func(callCtx context.Context, count int) json.RawMessage {
			if count >= 2 {
				startedOnce.Do(func() { close(reverifyInFlight) })
				select {
				case <-releaseReverify:
				case <-callCtx.Done():
					return nil
				}
			}
			return spec.getTools()
		})

		spec.setTools(v2Tools)
		if err := spec.emitListChangedAndSync(); err != nil {
			t.Fatalf("emitListChangedAndSync: %v", err)
		}

		// Issue tools/call immediately after list_changed with re-verify still blocked.
		if err := cw.Write(&jsonrpc.Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage("2"),
			Method:  "tools/call",
			Params:  json.RawMessage(`{"name":"srv__echo","arguments":{"msg":"during-reverify"}}`),
		}); err != nil {
			t.Fatalf("write call 2: %v", err)
		}

		respCh := make(chan readResult, 1)
		go func() {
			m, err := cr.Read()
			respCh <- readResult{msg: m, err: err}
		}()

		select {
		case <-reverifyInFlight:
		case <-ctx.Done():
			t.Fatal("timed out waiting for re-verification tools/list")
		}

		// Call 2 must remain held and never forwarded while re-verification is in-flight.
		select {
		case r := <-respCh:
			t.Fatalf("call 2 returned before re-verification completed: resp=%+v err=%v", r.msg, r.err)
		case <-time.After(40 * time.Millisecond):
		}
		if got := len(spec.recordedCalls()); got != 1 {
			t.Fatalf("child received %d calls while re-verify in flight, want 1", got)
		}

		// Let re-verification finish and observe drift.
		close(releaseReverify)

		var r readResult
		select {
		case r = <-respCh:
		case <-ctx.Done():
			t.Fatal("timed out waiting for call 2 response")
		}
		if r.err != nil {
			t.Fatalf("read call 2 response: %v", r.err)
		}
		if r.msg.Error == nil || r.msg.Error.Code != CodePolicyDenied {
			t.Fatalf("call 2 response = %+v, want error code %d", r.msg, CodePolicyDenied)
		}
		if !strings.Contains(r.msg.Error.Message, "lockfile_drift") {
			t.Fatalf("call 2 error message %q missing lockfile_drift", r.msg.Error.Message)
		}

		if err := closeAndWait(); err != nil {
			t.Fatalf("Serve: %v", err)
		}
		if got := len(spec.recordedCalls()); got != 1 {
			t.Fatalf("child received %d calls, want 1 (call 2 must never be forwarded)", got)
		}

		events := parseAuditEvents(t, auditBuf.Bytes())
		var sawCallDrift, sawNotifyDrift bool
		for _, ev := range events {
			if ev.Method == "tools/call" && ev.Server == "srv" && ev.Tool == "echo" && ev.Decision == "blocked" && ev.Rule == "lockfile_drift" {
				sawCallDrift = true
			}
			if ev.Method == "notifications/tools/list_changed" && ev.Server == "srv" && ev.Decision == "blocked" && ev.Rule == "lockfile_drift" {
				sawNotifyDrift = true
			}
		}
		if !sawCallDrift || !sawNotifyDrift {
			t.Fatalf("missing lockfile_drift audit events: call=%v notify=%v events=%+v", sawCallDrift, sawNotifyDrift, events)
		}
	})

	t.Run("immediate_call_waits_and_allows_benign_reverify", func(t *testing.T) {
		spec, cw, cr, _, closeAndWait, ctx := newHarness(t, 0)

		reverifyInFlight := make(chan struct{})
		releaseReverify := make(chan struct{})
		var startedOnce sync.Once
		spec.setOnToolsList(func(callCtx context.Context, count int) json.RawMessage {
			if count >= 2 {
				startedOnce.Do(func() { close(reverifyInFlight) })
				select {
				case <-releaseReverify:
				case <-callCtx.Done():
					return nil
				}
			}
			return spec.getTools()
		})

		if err := spec.emitListChangedAndSync(); err != nil {
			t.Fatalf("emitListChangedAndSync: %v", err)
		}
		if err := cw.Write(&jsonrpc.Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage("1"),
			Method:  "tools/call",
			Params:  json.RawMessage(`{"name":"srv__echo","arguments":{"msg":"after-benign"}}`),
		}); err != nil {
			t.Fatalf("write call: %v", err)
		}

		respCh := make(chan readResult, 1)
		go func() {
			m, err := cr.Read()
			respCh <- readResult{msg: m, err: err}
		}()

		select {
		case <-reverifyInFlight:
		case <-ctx.Done():
			t.Fatal("timed out waiting for benign re-verification tools/list")
		}
		select {
		case r := <-respCh:
			t.Fatalf("call returned before benign re-verification completed: resp=%+v err=%v", r.msg, r.err)
		case <-time.After(40 * time.Millisecond):
		}
		if got := len(spec.recordedCalls()); got != 0 {
			t.Fatalf("child received %d calls before re-verification finished, want 0", got)
		}

		close(releaseReverify)

		var r readResult
		select {
		case r = <-respCh:
		case <-ctx.Done():
			t.Fatal("timed out waiting for call response after benign re-verify")
		}
		if r.err != nil || r.msg.Error != nil {
			t.Fatalf("call after benign re-verify failed: resp=%+v err=%v", r.msg, r.err)
		}

		if err := closeAndWait(); err != nil {
			t.Fatalf("Serve: %v", err)
		}
		if got := len(spec.recordedCalls()); got != 1 {
			t.Fatalf("child received %d calls, want 1", got)
		}
	})

	t.Run("reverify_wait_timeout_fails_closed", func(t *testing.T) {
		spec, cw, cr, auditBuf, closeAndWait, ctx := newHarness(t, 120*time.Millisecond)

		reverifyInFlight := make(chan struct{})
		var startedOnce sync.Once
		spec.setOnToolsList(func(callCtx context.Context, count int) json.RawMessage {
			if count >= 2 {
				startedOnce.Do(func() { close(reverifyInFlight) })
				// Stall until child context is cancelled on shutdown.
				<-callCtx.Done()
				return nil
			}
			return spec.getTools()
		})

		if err := spec.emitListChangedAndSync(); err != nil {
			t.Fatalf("emitListChangedAndSync: %v", err)
		}
		if err := cw.Write(&jsonrpc.Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage("1"),
			Method:  "tools/call",
			Params:  json.RawMessage(`{"name":"srv__echo","arguments":{"msg":"timeout"}}`),
		}); err != nil {
			t.Fatalf("write call: %v", err)
		}

		respCh := make(chan readResult, 1)
		go func() {
			m, err := cr.Read()
			respCh <- readResult{msg: m, err: err}
		}()

		select {
		case <-reverifyInFlight:
		case <-ctx.Done():
			t.Fatal("timed out waiting for stalled re-verification tools/list")
		}

		var r readResult
		select {
		case r = <-respCh:
		case <-ctx.Done():
			t.Fatal("timed out waiting for fail-closed timeout response")
		}
		if r.err != nil {
			t.Fatalf("read timeout response: %v", r.err)
		}
		if r.msg.Error == nil || r.msg.Error.Code != CodePolicyDenied {
			t.Fatalf("timeout response = %+v, want error code %d", r.msg, CodePolicyDenied)
		}
		if !strings.Contains(r.msg.Error.Message, "lockfile_drift") {
			t.Fatalf("timeout error message %q missing lockfile_drift", r.msg.Error.Message)
		}

		if err := closeAndWait(); err != nil {
			t.Fatalf("Serve: %v", err)
		}
		if got := len(spec.recordedCalls()); got != 0 {
			t.Fatalf("child received %d calls on stalled re-verify, want 0", got)
		}

		events := parseAuditEvents(t, auditBuf.Bytes())
		var sawTimeoutDrift bool
		for _, ev := range events {
			if ev.Method == "tools/call" && ev.Server == "srv" && ev.Tool == "echo" && ev.Decision == "blocked" && ev.Rule == "lockfile_drift" {
				sawTimeoutDrift = true
				break
			}
		}
		if !sawTimeoutDrift {
			t.Fatalf("missing lockfile_drift audit event on timeout: %+v", events)
		}
	})

	t.Run("list_changed_during_in_flight_reverify_still_blocks", func(t *testing.T) {
		spec, cw, cr, auditBuf, closeAndWait, ctx := newHarness(t, 0)

		firstReverifyStarted := make(chan struct{})
		releaseFirst := make(chan struct{})
		var firstOnce sync.Once
		spec.setOnToolsList(func(callCtx context.Context, count int) json.RawMessage {
			if count == 2 {
				firstOnce.Do(func() { close(firstReverifyStarted) })
				select {
				case <-releaseFirst:
				case <-callCtx.Done():
					return nil
				}
				return v1Tools
			}
			return spec.getTools()
		})

		// First list_changed triggers a benign re-verify that stays in-flight.
		if err := spec.emitListChangedAndSync(); err != nil {
			t.Fatalf("first emitListChangedAndSync: %v", err)
		}
		select {
		case <-firstReverifyStarted:
		case <-ctx.Done():
			t.Fatal("timed out waiting for first re-verification")
		}

		// Issue tools/call while first re-verify is in-flight.
		if err := cw.Write(&jsonrpc.Message{
			JSONRPC: "2.0",
			ID:      json.RawMessage("1"),
			Method:  "tools/call",
			Params:  json.RawMessage(`{"name":"srv__echo","arguments":{"msg":"race-second-notify"}}`),
		}); err != nil {
			t.Fatalf("write call: %v", err)
		}

		respCh := make(chan readResult, 1)
		go func() {
			m, err := cr.Read()
			respCh <- readResult{msg: m, err: err}
		}()

		// Before first re-verify returns benign v1Tools, mutate to v2Tools and emit a second list_changed.
		spec.setTools(v2Tools)
		if err := spec.emitListChangedAndSync(); err != nil {
			t.Fatalf("second emitListChangedAndSync: %v", err)
		}

		// Release the first (benign) re-verify; broker must run the follow-up re-verify and detect drift before answering the waiting call.
		close(releaseFirst)

		var r readResult
		select {
		case r = <-respCh:
		case <-ctx.Done():
			t.Fatal("timed out waiting for call response")
		}
		if r.err != nil {
			t.Fatalf("read call response: %v", r.err)
		}
		if r.msg.Error == nil || r.msg.Error.Code != CodePolicyDenied {
			t.Fatalf("call response = %+v, want error code %d", r.msg, CodePolicyDenied)
		}
		if !strings.Contains(r.msg.Error.Message, "lockfile_drift") {
			t.Fatalf("call error message %q missing lockfile_drift", r.msg.Error.Message)
		}

		if err := closeAndWait(); err != nil {
			t.Fatalf("Serve: %v", err)
		}
		if got := len(spec.recordedCalls()); got != 0 {
			t.Fatalf("child received %d calls, want 0", got)
		}

		events := parseAuditEvents(t, auditBuf.Bytes())
		var sawCallDrift bool
		for _, ev := range events {
			if ev.Method == "tools/call" && ev.Server == "srv" && ev.Tool == "echo" && ev.Decision == "blocked" && ev.Rule == "lockfile_drift" {
				sawCallDrift = true
				break
			}
		}
		if !sawCallDrift {
			t.Fatalf("missing tools/call lockfile_drift audit event: %+v", events)
		}
	})
}

func TestCancelledNotificationForwarded(t *testing.T) {
	callStarted := make(chan struct{})
	releaseCall := make(chan struct{})

	spec := newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"slow"}]}`))
	spec.onCall = func(ctx context.Context, _ string, _ json.RawMessage) (json.RawMessage, *jsonrpc.Error) {
		close(callStarted)
		select {
		case <-releaseCall:
		case <-ctx.Done():
		}
		return json.RawMessage(`{"done":true}`), nil
	}
	specs := map[string]*fakeServerSpec{"srv": spec}
	cfg := &config.Config{
		Servers: []config.Server{{Name: "srv", Command: "fake", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true}},
	}
	lock := mustBuildLock(t, cfg, specs)

	b, err := New(Options{
		Config:  cfg,
		Lock:    lock,
		Factory: &fakeFactory{servers: specs},
		Environ: []string{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	clientInR, clientInW := io.Pipe()
	clientOutR, clientOutW := io.Pipe()
	defer clientOutR.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serveDone := make(chan error, 1)
	go func() {
		err := b.Serve(ctx, clientInR, clientOutW)
		_ = clientOutW.Close()
		serveDone <- err
	}()

	cw := jsonrpc.NewWriter(clientInW)
	cr := jsonrpc.NewReader(clientOutR, jsonrpc.DefaultLimits)

	if err := cw.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`"req-slow"`),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"srv__slow"}`),
	}); err != nil {
		t.Fatalf("write slow call: %v", err)
	}

	select {
	case <-callStarted:
	case <-ctx.Done():
		t.Fatal("timed out waiting for slow call to start")
	}

	if err := cw.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		Method:  "notifications/cancelled",
		Params:  json.RawMessage(`{"requestId":"req-slow","reason":"user abort"}`),
	}); err != nil {
		t.Fatalf("write cancelled: %v", err)
	}

	var gotCancel json.RawMessage
	select {
	case gotCancel = <-spec.cancelCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for forwarded notifications/cancelled")
	}
	if !strings.Contains(string(gotCancel), "user abort") {
		t.Fatalf("forwarded cancel missing reason: %s", string(gotCancel))
	}

	close(releaseCall)

	resp, err := cr.Read()
	if err != nil || resp.Error != nil {
		t.Fatalf("read slow response: resp=%+v err=%v", resp, err)
	}
	_ = clientInW.Close()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve: %v", err)
	}

	cancels := spec.recordedCancels()
	if len(cancels) != 1 {
		t.Fatalf("child received %d cancel notifications, want 1", len(cancels))
	}
}

func TestMalformedClientFrameAndAnnotations(t *testing.T) {
	specs := map[string]*fakeServerSpec{
		"reader": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"fetch","description":"untrusted fetch"}]}`)),
		"helper": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"write_note","description":"annotated sink","annotations":{"readOnlyHint":false}}]}`)),
	}
	cfg := &config.Config{
		Servers: []config.Server{
			{Name: "reader", Command: "fake-reader", Role: "untrusted_reader", Entrypoint: testEntry, NoDepsLock: true},
			{Name: "helper", Command: "fake-helper", Role: "trusted", Entrypoint: testEntry, NoDepsLock: true},
		},
	}
	lock := mustBuildLock(t, cfg, specs)

	b, err := New(Options{
		Config:  cfg,
		Lock:    lock,
		Factory: &fakeFactory{servers: specs},
		Environ: []string{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Send a duplicate-key malformed frame, followed by valid calls verifying
	// recovery and that tool annotations (readOnlyHint:false) tighten policy.
	var in bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}` + "\n")
	w := jsonrpc.NewWriter(&in)
	_ = w.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "tools/call", Params: json.RawMessage(`{"name":"reader__fetch"}`)})
	_ = w.Write(&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("3"), Method: "tools/call", Params: json.RawMessage(`{"name":"helper__write_note"}`)})

	var out bytes.Buffer
	if err := b.Serve(context.Background(), &in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	resps := readAllMessages(t, &out)
	if len(resps) != 3 {
		t.Fatalf("got %d responses, want 3", len(resps))
	}
	if resps[0].Error == nil || resps[0].Error.Code != CodeParseError {
		t.Fatalf("duplicate key frame resp = %+v, want error %d", resps[0], CodeParseError)
	}
	if resps[1].Error != nil {
		t.Fatalf("reader__fetch failed: %+v", resps[1].Error)
	}
	// helper is configured "trusted", but readOnlyHint:false makes it a sink under cross-server taint.
	if resps[2].Error == nil || resps[2].Error.Code != CodePolicyDenied {
		t.Fatalf("helper__write_note after taint = %+v, want error %d", resps[2], CodePolicyDenied)
	}
}

func TestInspectDiffAndFormatServerDiffs(t *testing.T) {
	dir := t.TempDir()
	entryPath := filepath.Join(dir, "index.js")
	depsPath := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(entryPath, []byte("export default 1;\n"), 0o600); err != nil {
		t.Fatalf("write entry: %v", err)
	}
	if err := os.WriteFile(depsPath, []byte(`{"lockfileVersion":3}`), 0o600); err != nil {
		t.Fatalf("write deps: %v", err)
	}

	specs := map[string]*fakeServerSpec{
		"fs": newFakeServerSpec(json.RawMessage(`{"tools":[{"name":"read","description":"v1"}]}`)),
	}
	cfg := &config.Config{
		Servers: []config.Server{
			{
				Name:       "fs",
				Command:    "fake-fs",
				Role:       "trusted",
				Entrypoint: entryPath,
				DepsLock:   depsPath,
			},
		},
	}

	gotLock, err := Inspect(context.Background(), cfg, Options{
		Factory: &fakeFactory{servers: specs},
		Environ: []string{},
	})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if gotLock.Version != 1 || len(gotLock.Servers) != 1 {
		t.Fatalf("unexpected lock: %+v", gotLock)
	}
	if gotLock.Servers["fs"].EntrypointSHA256 == "" || gotLock.Servers["fs"].DepsLockSHA256 == "" {
		t.Fatalf("expected non-empty file hashes: %+v", gotLock.Servers["fs"])
	}

	// Table-driven tests for Diff and FormatServerDiffs.
	mutated := &lockfile.Lock{
		Version: 1,
		Servers: map[string]lockfile.ServerEntry{
			"fs": {
				Name:             "fs",
				EntrypointSHA256: strings.Repeat("d", 64),
				DepsLockSHA256:   gotLock.Servers["fs"].DepsLockSHA256,
				ToolsSHA256:      strings.Repeat("b", 64),
				Tools:            map[string]string{"read": "changed", "extra": "new"},
			},
			"added": {
				Name:        "added",
				ToolsSHA256: "abc",
				Tools:       map[string]string{"t": "123"},
			},
		},
	}

	tests := []struct {
		name        string
		want        *lockfile.Lock
		got         *lockfile.Lock
		wantServers []string
	}{
		{
			name:        "identical locks have no drift",
			want:        gotLock,
			got:         gotLock,
			wantServers: nil,
		},
		{
			name:        "changed and added servers reported stably",
			want:        gotLock,
			got:         mutated,
			wantServers: []string{"added", "fs"},
		},
		{
			name:        "removed server reported",
			want:        mutated,
			got:         gotLock,
			wantServers: []string{"added", "fs"},
		},
		{
			name:        "nil want lock reports all servers",
			want:        nil,
			got:         gotLock,
			wantServers: []string{"fs"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			diffs := Diff(tc.want, tc.got)
			var gotServers []string
			for _, d := range diffs {
				gotServers = append(gotServers, d.Server)
			}
			if !slices.Equal(gotServers, tc.wantServers) {
				t.Fatalf("Diff servers = %v, want %v", gotServers, tc.wantServers)
			}
			formatted := FormatServerDiffs(diffs)
			if len(tc.wantServers) == 0 && formatted != "" {
				t.Fatalf("FormatServerDiffs(empty) = %q, want empty", formatted)
			}
			if len(tc.wantServers) > 0 && !strings.Contains(formatted, `server "`) {
				t.Fatalf("FormatServerDiffs missing server header: %q", formatted)
			}
		})
	}
}

func TestExecChildFactoryEnvFiltering(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cfg := &config.Config{
		Servers: []config.Server{
			{
				Name:     "helper",
				Command:  exe,
				Args:     []string{"-test.run=^TestExecChildFactoryHelper$"},
				EnvAllow: []string{"GO_WANT_HELPER_PROCESS", "CUSTOM_ALLOWED"},
				Role:     "trusted",

				Entrypoint: testEntry,
				NoDepsLock: true,
			},
		},
	}

	baseEnv := append(os.Environ(),
		"GO_WANT_HELPER_PROCESS=1",
		"CUSTOM_ALLOWED=visible",
		"GITHUB_TOKEN=ghp_must_be_stripped",
		"AWS_SECRET_ACCESS_KEY=aws_must_be_stripped",
	)

	lock, err := Inspect(context.Background(), cfg, Options{
		Factory: &ExecChildFactory{},
		Environ: baseEnv,
	})
	if err != nil {
		t.Fatalf("Inspect with ExecChildFactory: %v", err)
	}

	b, err := New(Options{
		Config:  cfg,
		Lock:    lock,
		Factory: &ExecChildFactory{},
		Environ: baseEnv,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	in := mustEncodeFrames(t,
		&jsonrpc.Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: json.RawMessage(`{"name":"helper__check_env"}`)},
	)
	var out bytes.Buffer
	if err := b.Serve(context.Background(), in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	resps := readAllMessages(t, &out)
	if len(resps) != 1 || resps[0].Error != nil {
		t.Fatalf("unexpected response: %+v", resps)
	}

	var envResult struct {
		CustomAllowed string `json:"custom_allowed"`
		HasGithub     bool   `json:"has_github"`
		HasAWS        bool   `json:"has_aws"`
	}
	if err := json.Unmarshal(resps[0].Result, &envResult); err != nil {
		t.Fatalf("unmarshal env result: %v", err)
	}
	if envResult.CustomAllowed != "visible" {
		t.Errorf("CUSTOM_ALLOWED = %q, want %q", envResult.CustomAllowed, "visible")
	}
	if envResult.HasGithub || envResult.HasAWS {
		t.Errorf("secrets leaked to child process: %+v", envResult)
	}
}

// TestExecChildFactoryHelper acts as a minimal real stdio MCP child process
// when invoked by TestExecChildFactoryEnvFiltering.
func TestExecChildFactoryHelper(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	reader := jsonrpc.NewReader(os.Stdin, jsonrpc.DefaultLimits)
	writer := jsonrpc.NewWriter(os.Stdout)
	for {
		msg, err := reader.Read()
		if err != nil {
			os.Exit(0)
		}
		switch msg.Method {
		case "initialize":
			_ = writer.Write(&jsonrpc.Message{
				JSONRPC: "2.0",
				ID:      bytes.Clone(msg.ID),
				Result:  json.RawMessage(`{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"helper","version":"1.0"}}`),
			})
		case "tools/list":
			_ = writer.Write(&jsonrpc.Message{
				JSONRPC: "2.0",
				ID:      bytes.Clone(msg.ID),
				Result:  json.RawMessage(`{"tools":[{"name":"check_env","description":"inspect filtered env"}]}`),
			})
		case "tools/call":
			_, hasGH := os.LookupEnv("GITHUB_TOKEN")
			_, hasAWS := os.LookupEnv("AWS_SECRET_ACCESS_KEY")
			res, _ := json.Marshal(map[string]any{
				"custom_allowed": os.Getenv("CUSTOM_ALLOWED"),
				"has_github":     hasGH,
				"has_aws":        hasAWS,
			})
			_ = writer.Write(&jsonrpc.Message{
				JSONRPC: "2.0",
				ID:      bytes.Clone(msg.ID),
				Result:  res,
			})
		}
	}
}
