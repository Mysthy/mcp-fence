package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
	"mcp-fence/internal/sandbox"
)

const (
	defaultCallTimeout   = 30 * time.Second
	defaultVerifyTimeout = 5 * time.Second
	childKillGrace       = 200 * time.Millisecond
)

// Child represents a running stdio MCP server process or an in-memory test double.
type Child interface {
	Stdin() io.WriteCloser
	Stdout() io.ReadCloser
	Close() error
}

// ChildFactory spawns a Child for the given server definition and filtered environment.
type ChildFactory interface {
	Spawn(ctx context.Context, srv config.Server, env []string) (Child, error)
}

// ExecChildFactory spawns real child processes directly via exec.Command without a shell.
type ExecChildFactory struct {
	// Stderr receives child stderr output. If nil, child stderr is discarded.
	Stderr io.Writer
}

// Spawn launches srv.Command with srv.Args and the explicitly filtered env.
func (f *ExecChildFactory) Spawn(ctx context.Context, srv config.Server, env []string) (Child, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrChildSpawn, srv.Name, err)
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("%w: %s: stdin pipe: %w", ErrChildSpawn, srv.Name, err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, fmt.Errorf("%w: %s: stdout pipe: %w", ErrChildSpawn, srv.Name, err)
	}

	cmdPath, cmdArgs := srv.Command, srv.Args
	var sbx *sandbox.Prepared
	if sb := srv.Sandbox; sb != nil && sb.Enabled {
		var extra []string
		if srv.Entrypoint != "" {
			extra = append(extra, srv.Entrypoint)
		}
		sbx, err = sandbox.Prepare(sandbox.Spec{
			Enabled: true, Network: sb.Network, ReadPaths: sb.ReadPaths, WritePaths: sb.WritePaths,
			BestEffort: sb.BestEffort, MaxProcesses: sb.MaxProcesses,
		}, srv.Command, srv.Args, env, extra)
		if err != nil {
			_ = inR.Close()
			_ = inW.Close()
			_ = outR.Close()
			_ = outW.Close()
			return nil, fmt.Errorf("%w: %s: %w", ErrChildSpawn, srv.Name, err)
		}
		cmdPath, cmdArgs = sbx.Path, sbx.Args
		for _, w := range sbx.Warnings {
			fmt.Fprintf(f.warnWriter(), "mcp-fence: warning: server %q: %s\n", srv.Name, w)
		}
	}

	cmd := exec.Command(cmdPath, cmdArgs...)
	sbx.Configure(cmd)
	if env == nil {
		// Never fall back to inheriting the parent's unfiltered environment.
		cmd.Env = []string{}
	} else {
		cmd.Env = append([]string(nil), env...)
	}
	cmd.Stdin = inR
	cmd.Stdout = outW
	if f != nil && f.Stderr != nil {
		cmd.Stderr = f.Stderr
	} else {
		cmd.Stderr = io.Discard
	}

	if err := cmd.Start(); err != nil {
		sbx.Release()
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("%w: %s: %w", ErrChildSpawn, srv.Name, err)
	}
	if err := sbx.Started(cmd); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		sbx.Release()
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("%w: %s: sandbox: %w", ErrChildSpawn, srv.Name, err)
	}
	// Parent closes the ends owned by the child process.
	_ = inR.Close()
	_ = outW.Close()

	c := &execChild{
		cmd:    cmd,
		inW:    inW,
		outR:   outR,
		exited: make(chan struct{}),
		sbx:    sbx,
	}
	go func() {
		c.waitErr = cmd.Wait()
		close(c.exited)
	}()
	return c, nil
}

type execChild struct {
	cmd       *exec.Cmd
	inW       *os.File
	outR      *os.File
	exited    chan struct{}
	waitErr   error
	sbx       *sandbox.Prepared // nil when unsandboxed
	closeOnce sync.Once
	closeErr  error
}

// warnWriter is where sandbox warnings go (never discarded, unlike child stderr).
func (f *ExecChildFactory) warnWriter() io.Writer {
	if f != nil && f.Stderr != nil {
		return f.Stderr
	}
	return os.Stderr
}

func (c *execChild) Stdin() io.WriteCloser { return c.inW }
func (c *execChild) Stdout() io.ReadCloser { return c.outR }

func (c *execChild) Close() error {
	c.closeOnce.Do(func() {
		_ = c.inW.Close()
		timer := time.NewTimer(childKillGrace)
		select {
		case <-c.exited:
			timer.Stop()
		case <-timer.C:
			if c.cmd.Process != nil {
				_ = c.cmd.Process.Kill()
			}
			<-c.exited
		}
		// Closing the Windows Job Object kills any surviving descendants.
		c.sbx.Release()
		_ = c.outR.Close()
		c.closeErr = c.waitErr
	})
	return c.closeErr
}

type cachedTool struct {
	Name        string
	Annotations json.RawMessage
	Raw         map[string]json.RawMessage
}

type pendingCall struct {
	ch chan callResult
}

type callResult struct {
	msg *jsonrpc.Message
	err error
}

// childConn manages JSON-RPC framing, request correlation, and tool verification
// state for a single MCP child server.
type childConn struct {
	srv         config.Server
	child       Child
	reader      *jsonrpc.Reader
	writer      *jsonrpc.Writer
	callTimeout time.Duration

	ctx    context.Context
	cancel context.CancelFunc

	nextID atomic.Int64

	pendingMu sync.Mutex
	pending   map[string]*pendingCall
	closedErr error

	// Verification and cached tool state.
	verifyExecMu sync.Mutex
	dispatchMu   sync.Mutex
	stateMu      sync.Mutex
	drifted      bool
	driftReason  string
	tools        map[string]cachedTool
	orderedTools []cachedTool
	verifying    bool
	verifyDirty  bool
	verifyGen    uint64
	verifyDone   chan struct{}

	// Callbacks set by Broker for runtime notifications and unexpected server requests.
	onListChanged   func(cc *childConn) error
	onServerRequest func(cc *childConn, msg *jsonrpc.Message)
	onProtocolError func(cc *childConn, err error)

	readDone  chan struct{}
	verifyWG  sync.WaitGroup
	closeOnce sync.Once
}

func newChildConn(
	parentCtx context.Context,
	srv config.Server,
	child Child,
	lim jsonrpc.Limits,
	callTimeout time.Duration,
) *childConn {
	if callTimeout <= 0 {
		callTimeout = defaultCallTimeout
	}
	ctx, cancel := context.WithCancel(parentCtx)
	cc := &childConn{
		srv:         srv,
		child:       child,
		reader:      jsonrpc.NewReader(child.Stdout(), lim),
		writer:      jsonrpc.NewWriter(child.Stdin()),
		callTimeout: callTimeout,
		ctx:         ctx,
		cancel:      cancel,
		pending:     make(map[string]*pendingCall),
		tools:       make(map[string]cachedTool),
		readDone:    make(chan struct{}),
	}
	return cc
}

func (cc *childConn) startReadLoop() {
	go cc.readLoop()
}

func (cc *childConn) readLoop() {
	defer close(cc.readDone)
	for {
		msg, err := cc.reader.Read()
		if err != nil {
			if errors.Is(err, io.EOF) || cc.ctx.Err() != nil {
				cc.failAllPending(fmt.Errorf("%w: %s", ErrChildClosed, cc.srv.Name))
				return
			}
			// Fail closed on any malformed/corrupted JSON-RPC frame from child.
			if isJSONRPCError(err) {
				protoErr := fmt.Errorf("%w: %s: %w", ErrProtocol, cc.srv.Name, err)
				cc.markDrifted(protoErr.Error())
				if cc.onProtocolError != nil {
					cc.onProtocolError(cc, protoErr)
				}
				cc.failAllPending(protoErr)
				return
			}
			cc.failAllPending(fmt.Errorf("%w: %s: %w", ErrChildClosed, cc.srv.Name, err))
			return
		}

		switch {
		case msg.IsResponse():
			key := canonicalIDKey(msg.ID)
			cc.pendingMu.Lock()
			p, ok := cc.pending[key]
			if ok {
				delete(cc.pending, key)
			}
			cc.pendingMu.Unlock()
			if ok {
				p.ch <- callResult{msg: msg}
			}

		case msg.IsNotification():
			if msg.Method == "notifications/tools/list_changed" && cc.onListChanged != nil {
				cc.triggerReverify()
			}

		case msg.IsRequest():
			// Fail closed on server-initiated requests (e.g. sampling/createMessage).
			if cc.onServerRequest != nil {
				cc.onServerRequest(cc, msg)
			}
			_ = cc.writer.Write(jsonrpc.NewErrorResponse(msg.ID, CodeMethodNotFound, "server-initiated requests are not allowed"))
		}
	}
}

func (cc *childConn) triggerReverify() {
	cc.stateMu.Lock()
	cc.verifyGen++
	cc.verifyDirty = true
	needSpawn := !cc.verifying
	if needSpawn {
		cc.verifying = true
		cc.verifyDone = make(chan struct{})
	}
	cc.stateMu.Unlock()

	if needSpawn {
		cc.verifyWG.Add(1)
		go cc.runReverifyLoop()
	}
}

func (cc *childConn) runReverifyLoop() {
	defer cc.verifyWG.Done()
	for {
		cc.stateMu.Lock()
		if cc.ctx.Err() != nil || !cc.verifyDirty {
			cc.verifying = false
			cc.verifyDirty = false
			if cc.verifyDone != nil {
				close(cc.verifyDone)
				cc.verifyDone = nil
			}
			cc.stateMu.Unlock()
			return
		}
		cc.verifyDirty = false
		cc.stateMu.Unlock()

		_ = cc.onListChanged(cc)
	}
}

// waitAndGetTool blocks until any pending or in-flight lockfile verification
// for this child finishes (bounded by ctx), then atomically returns the tool
// metadata, drift state, and verification generation.
func (cc *childConn) waitAndGetTool(ctx context.Context, name string) (cachedTool, bool, bool, string, uint64, error) {
	for {
		cc.stateMu.Lock()
		if cc.drifted {
			reason := cc.driftReason
			cc.stateMu.Unlock()
			return cachedTool{}, false, true, reason, 0, nil
		}
		if cc.verifying || cc.verifyDirty {
			ch := cc.verifyDone
			cc.stateMu.Unlock()
			if ch == nil {
				continue
			}
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return cachedTool{}, false, false, "", 0, ctx.Err()
			case <-cc.ctx.Done():
				return cachedTool{}, false, false, "", 0, cc.ctx.Err()
			}
		}
		if err := ctx.Err(); err != nil {
			cc.stateMu.Unlock()
			return cachedTool{}, false, false, "", 0, err
		}
		if err := cc.ctx.Err(); err != nil {
			cc.stateMu.Unlock()
			return cachedTool{}, false, false, "", 0, err
		}
		t, ok := cc.tools[name]
		gen := cc.verifyGen
		cc.stateMu.Unlock()
		return t, ok, false, "", gen, nil
	}
}

// isVerifiedGen reports whether the child remains verified at gen with no
// drift, pending re-verification, or shutdown.
func (cc *childConn) isVerifiedGen(gen uint64) bool {
	cc.stateMu.Lock()
	defer cc.stateMu.Unlock()
	return !cc.drifted && !cc.verifying && !cc.verifyDirty && cc.verifyGen == gen && cc.ctx.Err() == nil
}

// waitAndSnapshotTools blocks until any pending or in-flight lockfile
// verification finishes (bounded by ctx), then atomically returns the verified
// tool list and drift state.
func (cc *childConn) waitAndSnapshotTools(ctx context.Context) ([]cachedTool, bool, error) {
	for {
		cc.stateMu.Lock()
		if cc.drifted {
			cc.stateMu.Unlock()
			return nil, true, nil
		}
		if cc.verifying || cc.verifyDirty {
			ch := cc.verifyDone
			cc.stateMu.Unlock()
			if ch == nil {
				continue
			}
			select {
			case <-ch:
				continue
			case <-ctx.Done():
				return nil, false, ctx.Err()
			case <-cc.ctx.Done():
				return nil, false, cc.ctx.Err()
			}
		}
		if err := ctx.Err(); err != nil {
			cc.stateMu.Unlock()
			return nil, false, err
		}
		if err := cc.ctx.Err(); err != nil {
			cc.stateMu.Unlock()
			return nil, false, err
		}
		out := append([]cachedTool(nil), cc.orderedTools...)
		cc.stateMu.Unlock()
		return out, false, nil
	}
}

func (cc *childConn) markDrifted(reason string) {
	if reason == "" {
		reason = "lockfile drift detected"
	}
	cc.stateMu.Lock()
	defer cc.stateMu.Unlock()
	cc.drifted = true
	cc.verifyGen++
	if cc.driftReason == "" || reason != "" {
		cc.driftReason = reason
	}
	cc.tools = make(map[string]cachedTool)
	cc.orderedTools = nil
}

func (cc *childConn) setVerifiedTools(list []cachedTool) {
	cc.stateMu.Lock()
	defer cc.stateMu.Unlock()
	// Drift is sticky within a session (fail closed).
	if cc.drifted {
		return
	}
	byName := make(map[string]cachedTool, len(list))
	for _, t := range list {
		byName[t.Name] = t
	}
	cc.tools = byName
	cc.orderedTools = append([]cachedTool(nil), list...)
}

func (cc *childConn) isDrifted() (bool, string) {
	cc.stateMu.Lock()
	defer cc.stateMu.Unlock()
	return cc.drifted, cc.driftReason
}

func (cc *childConn) failAllPending(err error) {
	cc.pendingMu.Lock()
	if cc.closedErr == nil {
		cc.closedErr = err
	}
	pending := cc.pending
	cc.pending = make(map[string]*pendingCall)
	cc.pendingMu.Unlock()

	for _, p := range pending {
		p.ch <- callResult{err: err}
	}
}

func (cc *childConn) call(ctx context.Context, method string, params json.RawMessage) (*jsonrpc.Message, error) {
	return cc.callTracked(ctx, method, params, nil)
}

// errDispatchRefused wraps errors returned by a callTracked gate. Nothing was
// written to the child when it is returned.
var errDispatchRefused = errors.New("broker: dispatch refused")

// callTracked allocates a child request ID, registers it via onIssued before
// writing so concurrent notifications/cancelled can correlate it immediately,
// and waits for the response.
func (cc *childConn) callTracked(
	ctx context.Context,
	method string,
	params json.RawMessage,
	onIssued func(childReqID json.RawMessage),
	gate ...func() error,
) (*jsonrpc.Message, error) {
	idNum := cc.nextID.Add(1)
	idRaw := json.RawMessage(strconv.FormatInt(idNum, 10))
	key := canonicalIDKey(idRaw)

	p := &pendingCall{ch: make(chan callResult, 1)}
	cc.pendingMu.Lock()
	if cc.closedErr != nil {
		err := cc.closedErr
		cc.pendingMu.Unlock()
		return nil, err
	}
	cc.pending[key] = p
	cc.pendingMu.Unlock()

	if onIssued != nil {
		onIssued(idRaw)
	}

	req := &jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      idRaw,
		Method:  method,
		Params:  params,
	}
	// The gate (generation check, cancellation check) runs under the same lock
	// that serialises the child write, so a list_changed or drift that lands
	// after the gate cannot interleave before the call is on the wire.
	cc.dispatchMu.Lock()
	var gateErr error
	for _, g := range gate {
		if g == nil {
			continue
		}
		if gateErr = g(); gateErr != nil {
			break
		}
	}
	var werr error
	if gateErr == nil {
		werr = cc.writer.Write(req)
	}
	cc.dispatchMu.Unlock()
	if gateErr != nil {
		cc.pendingMu.Lock()
		delete(cc.pending, key)
		cc.pendingMu.Unlock()
		return nil, fmt.Errorf("%w: %w", errDispatchRefused, gateErr)
	}
	if err := werr; err != nil {
		cc.pendingMu.Lock()
		delete(cc.pending, key)
		cc.pendingMu.Unlock()
		return nil, fmt.Errorf("%w: %s: write %s: %w", ErrChildClosed, cc.srv.Name, method, err)
	}

	select {
	case res := <-p.ch:
		return res.msg, res.err
	case <-ctx.Done():
		cc.pendingMu.Lock()
		delete(cc.pending, key)
		cc.pendingMu.Unlock()
		return nil, ctx.Err()
	case <-cc.ctx.Done():
		cc.pendingMu.Lock()
		delete(cc.pending, key)
		cc.pendingMu.Unlock()
		return nil, cc.ctx.Err()
	}
}

func (cc *childConn) notify(method string, params json.RawMessage) error {
	msg := &jsonrpc.Message{
		JSONRPC: "2.0",
		Method:  method,
		Params:  params,
	}
	return cc.writer.Write(msg)
}

func (cc *childConn) handshake(ctx context.Context, clientName, clientVersion string) error {
	hCtx, cancel := context.WithTimeout(ctx, cc.callTimeout)
	defer cancel()

	initParams, err := json.Marshal(struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		ClientInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"clientInfo"`
	}{
		ProtocolVersion: DefaultProtocolVersion,
		Capabilities:    map[string]any{},
		ClientInfo: struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}{
			Name:    clientName,
			Version: clientVersion,
		},
	})
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrHandshake, cc.srv.Name, err)
	}

	resp, err := cc.call(hCtx, "initialize", initParams)
	if err != nil {
		return fmt.Errorf("%w: %s: initialize: %w", ErrHandshake, cc.srv.Name, err)
	}
	if resp.Error != nil {
		return fmt.Errorf("%w: %s: initialize rejected (%d): %s", ErrHandshake, cc.srv.Name, resp.Error.Code, resp.Error.Message)
	}
	if resp.Result == nil {
		return fmt.Errorf("%w: %s: initialize missing result", ErrHandshake, cc.srv.Name)
	}
	if err := cc.notify("notifications/initialized", nil); err != nil {
		return fmt.Errorf("%w: %s: notifications/initialized: %w", ErrHandshake, cc.srv.Name, err)
	}
	return nil
}

func (cc *childConn) fetchToolsList(ctx context.Context) (json.RawMessage, error) {
	tCtx, cancel := context.WithTimeout(ctx, cc.callTimeout)
	defer cancel()

	resp, err := cc.call(tCtx, "tools/list", json.RawMessage("{}"))
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("%w: %s: tools/list error (%d): %s", ErrProtocol, cc.srv.Name, resp.Error.Code, resp.Error.Message)
	}
	if resp.Result == nil {
		return nil, fmt.Errorf("%w: %s: tools/list missing result", ErrProtocol, cc.srv.Name)
	}
	return resp.Result, nil
}

func (cc *childConn) close() {
	cc.closeOnce.Do(func() {
		cc.cancel()
		_ = cc.child.Stdin().Close()
		_ = cc.child.Close()
		<-cc.readDone
		cc.verifyWG.Wait()
		_ = cc.child.Stdout().Close()
		cc.failAllPending(fmt.Errorf("%w: %s", ErrChildClosed, cc.srv.Name))
	})
}

// canonicalIDKey maps a JSON-RPC id to a key that is equal for equivalent
// spellings: string escapes ("a" == "a") and numeric forms (1, 1.0, 1e0).
// Strings and numbers never collide ("1" != 1).
func canonicalIDKey(id json.RawMessage) string {
	raw := bytes.TrimSpace(id)
	if len(raw) == 0 {
		return ""
	}
	switch {
	case raw[0] == '"':
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return "s:" + s
		}
	case raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9'):
		if len(raw) <= 64 {
			if exp := bytes.IndexAny(raw, "eE"); exp >= 0 {
				if e, err := strconv.Atoi(string(bytes.TrimPrefix(raw[exp+1:], []byte("+")))); err != nil || e > 1000 || e < -1000 {
					return "n:" + string(raw)
				}
			}
			if r, ok := new(big.Rat).SetString(string(raw)); ok {
				return "n:" + r.RatString()
			}
		}
	}
	return string(raw)
}

func isJSONRPCError(err error) bool {
	return errors.Is(err, jsonrpc.ErrTooLarge) ||
		errors.Is(err, jsonrpc.ErrInvalidRequest) ||
		errors.Is(err, jsonrpc.ErrTooDeep) ||
		errors.Is(err, jsonrpc.ErrInvalidUTF8) ||
		errors.Is(err, jsonrpc.ErrNUL) ||
		errors.Is(err, jsonrpc.ErrDuplicateKey) ||
		errors.Is(err, jsonrpc.ErrBadVersion) ||
		errors.Is(err, jsonrpc.ErrMalformed)
}
