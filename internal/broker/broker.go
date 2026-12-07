package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mcp-fence/internal/audit"
	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
	"mcp-fence/internal/lockfile"
	"mcp-fence/internal/opa"
	"mcp-fence/internal/policy"
)

const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	CodePolicyDenied   = -32001

	DefaultProtocolVersion = "2024-11-05"

	defaultClientName    = "mcp-fence"
	defaultClientVersion = "0.1.0"
)

var (
	ErrInvalidConfig = errors.New("broker: invalid configuration")
	ErrChildSpawn    = errors.New("broker: child spawn failed")
	ErrChildClosed   = errors.New("broker: child closed")
	ErrHandshake     = errors.New("broker: child handshake failed")
	ErrLockfileDrift = errors.New("broker: lockfile drift detected")
	ErrProtocol      = errors.New("broker: protocol error")

	errGenerationChanged = errors.New("tool list generation changed before dispatch")
	errRequestCancelled  = errors.New("request cancelled before dispatch")
)

// Options configures a Broker instance or Inspect run.
type Options struct {
	Config        *config.Config
	Lock          *lockfile.Lock
	Factory       ChildFactory
	Audit         *audit.Logger
	Counters      *audit.Counters
	Limits        jsonrpc.Limits
	Environ       []string
	BaseDir       string
	CallTimeout   time.Duration
	ClientName    string
	ClientVersion string
	// Stderr receives operational errors such as audit write failures.
	// Defaults to os.Stderr.
	Stderr io.Writer
	// OPA overrides the checker built from Config.Policy.OPA (used by tests).
	OPA opa.Checker
}

// maxTrackedRequests bounds the set of client request IDs that can still be
// cancelled. It exceeds the capacity of the work queue plus the request being
// handled, so tracking cannot grow beyond what the reader can hold.
const maxTrackedRequests = 128

type reqState struct {
	refs      int
	cancelled bool
}

type inFlightCall struct {
	child      *childConn
	childReqID json.RawMessage
}

// Broker multiplexes a single stdio MCP client across configured child servers
// while enforcing JSON-RPC framing, method allowlists, lockfile verification,
// policy checks, taint tracking, and audit logging.
type Broker struct {
	cfg           *config.Config
	lock          *lockfile.Lock
	factory       ChildFactory
	policy        *policy.Engine
	opa           opa.Checker // nil unless policy.opa is configured
	session       *policy.Session
	audit         *audit.Logger
	counters      *audit.Counters
	limits        jsonrpc.Limits
	environ       []string
	baseDir       string
	callTimeout   time.Duration
	verifyTimeout time.Duration
	clientName    string
	clientVersion string

	childrenMu  sync.RWMutex
	children    map[string]*childConn
	serverOrder []string

	inFlightMu sync.Mutex
	inFlight   map[string]*inFlightCall

	// reqMu guards tracked: client requests that were read but not yet
	// answered, with a flag set by notifications/cancelled.
	reqMu   sync.Mutex
	tracked map[string]*reqState

	queued      atomic.Int64 // messages enqueued but not yet fully handled
	stderr      io.Writer
	auditFailed atomic.Bool
}

// New validates options and builds a ready-to-serve Broker.
// Both Config and Lock are required so the broker fails closed.
func New(opts Options) (*Broker, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("%w: config is required", ErrInvalidConfig)
	}
	if err := opts.Config.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if opts.Lock == nil {
		return nil, fmt.Errorf("%w: lockfile is required", ErrInvalidConfig)
	}

	factory := opts.Factory
	if factory == nil {
		factory = &ExecChildFactory{}
	}
	counters := opts.Counters
	if counters == nil {
		counters = &audit.Counters{}
	}
	limits := opts.Limits
	if limits.MaxBytes == 0 && limits.MaxDepth == 0 {
		limits = jsonrpc.DefaultLimits
	}
	env := opts.Environ
	if env == nil {
		env = os.Environ()
	} else {
		env = append([]string(nil), env...)
	}
	callTimeout := opts.CallTimeout
	if callTimeout <= 0 {
		callTimeout = defaultCallTimeout
	}
	clientName := opts.ClientName
	if clientName == "" {
		clientName = defaultClientName
	}
	clientVersion := opts.ClientVersion
	if clientVersion == "" {
		clientVersion = defaultClientVersion
	}

	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	opaChecker := opts.OPA
	if opaChecker == nil && opts.Config.Policy.OPA != nil {
		var err error
		if opaChecker, err = opa.New(*opts.Config.Policy.OPA); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
	}
	if opaChecker != nil {
		if d := opaChecker.Digest(); d != "" {
			fmt.Fprintf(stderr, "mcp-fence: opa policy digest %s\n", d)
		}
	}

	return &Broker{
		opa:           opaChecker,
		stderr:        stderr,
		tracked:       make(map[string]*reqState),
		cfg:           opts.Config,
		lock:          opts.Lock,
		factory:       factory,
		policy:        policy.New(mapPolicyConfig(opts.Config.Policy)),
		session:       &policy.Session{},
		audit:         opts.Audit,
		counters:      counters,
		limits:        limits,
		environ:       env,
		baseDir:       opts.BaseDir,
		callTimeout:   callTimeout,
		verifyTimeout: defaultVerifyTimeout,
		clientName:    clientName,
		clientVersion: clientVersion,
		children:      make(map[string]*childConn, len(opts.Config.Servers)),
		inFlight:      make(map[string]*inFlightCall),
	}, nil
}

// Counters returns the broker's atomic audit counters.
func (b *Broker) Counters() *audit.Counters {
	return b.counters
}

// Serve spawns all configured child servers, verifies each against the lockfile,
// and serves JSON-RPC messages from in to out until EOF or context cancellation.
func (b *Broker) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if in == nil || out == nil {
		return fmt.Errorf("%w: client reader and writer are required", ErrInvalidConfig)
	}

	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	b.session = &policy.Session{}

	if err := b.startChildren(serveCtx); err != nil {
		return err
	}
	defer b.closeChildren()

	reader := jsonrpc.NewReader(in, b.limits)
	writer := jsonrpc.NewWriter(out)

	workCh := make(chan *jsonrpc.Message, 64)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for msg := range workCh {
			if serveCtx.Err() != nil {
				return
			}
			b.handleMessage(serveCtx, writer, msg)
			b.queued.Add(-1)
		}
	}()

	var readErr error
	for {
		if serveCtx.Err() != nil {
			readErr = serveCtx.Err()
			break
		}
		msg, err := reader.Read()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if isJSONRPCError(err) {
				b.handleInvalidFrame(writer, err)
				continue
			}
			readErr = err
			break
		}
		if msg.IsNotification() && msg.Method == "notifications/cancelled" {
			b.handleCancelled(msg)
			continue
		}
		if msg.IsRequest() && msg.Method == "ping" && b.queued.Load() > 0 {
			// ping is trivial and must not wait behind a slow tools/call. When
			// nothing is queued it takes the normal path so responses stay in
			// request order.
			b.handlePing(writer, msg)
			continue
		}
		if msg.IsRequest() {
			b.trackRequest(msg.ID)
		}
		b.queued.Add(1)
		select {
		case workCh <- msg:
		case <-serveCtx.Done():
			readErr = serveCtx.Err()
			goto drain
		}
	}

drain:
	close(workCh)
	<-workerDone

	if readErr != nil {
		return readErr
	}
	return serveCtx.Err()
}

func (b *Broker) startChildren(ctx context.Context) error {
	started := make(map[string]*childConn, len(b.cfg.Servers))
	order := make([]string, 0, len(b.cfg.Servers))
	cleanup := func() {
		for _, cc := range started {
			cc.close()
		}
	}

	for _, srv := range b.cfg.Servers {
		env := config.FilterEnv(b.environ, combineEnvAllow(b.cfg.Policy.EnvAllow, srv.EnvAllow))
		child, err := spawnChild(ctx, b.factory, srv, env, b.environ, b.limits, b.callTimeout)
		if err != nil {
			cleanup()
			return err
		}
		cc := newChildConn(ctx, srv, child, b.limits, b.callTimeout)
		cc.onListChanged = func(c *childConn) error {
			return b.verifyChild(c, "notifications/tools/list_changed")
		}
		cc.onServerRequest = func(c *childConn, msg *jsonrpc.Message) {
			b.logAudit(audit.Event{
				RPCID:    formatRPCID(msg.ID),
				Server:   c.srv.Name,
				Method:   msg.Method,
				Decision: "skipped",
				Rule:     "server_request_blocked",
				Reason:   "server-initiated requests are not allowed",
			})
		}
		cc.onProtocolError = func(c *childConn, protoErr error) {
			b.logAudit(audit.Event{
				Server:   c.srv.Name,
				Method:   "child/frame",
				Decision: "blocked",
				Rule:     "protocol_error",
				Reason:   protoErr.Error(),
			})
		}
		cc.startReadLoop()
		started[srv.Name] = cc
		order = append(order, srv.Name)

		if err := cc.handshake(ctx, b.clientName, b.clientVersion); err != nil {
			cleanup()
			return err
		}
		// Startup lockfile verification: fail closed on drift by marking the
		// server drifted and logging the diff so tools/call is refused.
		_ = b.verifyChild(cc, "lockfile/verify")
	}

	b.childrenMu.Lock()
	b.children = started
	b.serverOrder = order
	b.childrenMu.Unlock()
	return nil
}

func (b *Broker) closeChildren() {
	b.childrenMu.Lock()
	children := b.children
	b.children = make(map[string]*childConn)
	b.serverOrder = nil
	b.childrenMu.Unlock()

	for _, cc := range children {
		cc.close()
	}
}

func (b *Broker) verifyChild(cc *childConn, method string) error {
	cc.verifyExecMu.Lock()
	defer cc.verifyExecMu.Unlock()

	rawTools, err := cc.fetchToolsList(cc.ctx)
	if err != nil {
		if cc.ctx.Err() != nil {
			return cc.ctx.Err()
		}
		reason := fmt.Sprintf("lockfile verification failed: %v", err)
		cc.markDrifted(reason)
		b.logAudit(audit.Event{
			Server:   cc.srv.Name,
			Method:   method,
			Decision: "blocked",
			Rule:     "lockfile_drift",
			Reason:   reason,
		})
		return fmt.Errorf("%w: %s: %w", ErrLockfileDrift, cc.srv.Name, err)
	}

	entry, parsedTools, err := buildServerEntry(b.baseDir, cc.srv, rawTools)
	if err != nil {
		reason := fmt.Sprintf("lockfile verification failed: %v", err)
		cc.markDrifted(reason)
		b.logAudit(audit.Event{
			Server:   cc.srv.Name,
			Method:   method,
			Decision: "blocked",
			Rule:     "lockfile_drift",
			Reason:   reason,
		})
		return fmt.Errorf("%w: %s: %w", ErrLockfileDrift, cc.srv.Name, err)
	}

	drifts := verifyAgainstLock(b.lock, cc.srv.Name, entry)
	if len(drifts) > 0 {
		diffText := lockfile.FormatDiff(drifts)
		if diffText == "" {
			diffText = "lockfile drift detected"
		}
		cc.markDrifted(diffText)
		b.logAudit(audit.Event{
			Server:   cc.srv.Name,
			Method:   method,
			Decision: "blocked",
			Rule:     "lockfile_drift",
			Reason:   diffText,
		})
		return fmt.Errorf("%w: %s: %s", ErrLockfileDrift, cc.srv.Name, diffText)
	}

	if alreadyDrifted, reason := cc.isDrifted(); alreadyDrifted {
		b.logAudit(audit.Event{
			Server:   cc.srv.Name,
			Method:   method,
			Decision: "blocked",
			Rule:     "lockfile_drift",
			Reason:   reason,
		})
		return fmt.Errorf("%w: %s: %s", ErrLockfileDrift, cc.srv.Name, reason)
	}

	cc.setVerifiedTools(parsedTools)
	b.logAudit(audit.Event{
		Server:   cc.srv.Name,
		Method:   method,
		Decision: "allowed",
		Rule:     "lockfile_verified",
	})
	return nil
}

func (b *Broker) handleInvalidFrame(writer *jsonrpc.Writer, err error) {
	b.counters.Processed.Add(1)
	b.counters.Blocked.Add(1)
	b.logAudit(audit.Event{
		Decision: "blocked",
		Rule:     "invalid_frame",
		Reason:   err.Error(),
	})
	code := CodeInvalidRequest
	if errors.Is(err, jsonrpc.ErrMalformed) ||
		errors.Is(err, jsonrpc.ErrInvalidUTF8) ||
		errors.Is(err, jsonrpc.ErrNUL) ||
		errors.Is(err, jsonrpc.ErrDuplicateKey) {
		code = CodeParseError
	}
	_ = writer.Write(jsonrpc.NewErrorResponse(nil, code, err.Error()))
}

func (b *Broker) handleMessage(ctx context.Context, writer *jsonrpc.Writer, msg *jsonrpc.Message) {
	if msg.IsRequest() {
		key := canonicalIDKey(msg.ID)
		defer b.untrackRequest(key)
		if b.isCancelled(key) {
			// The client cancelled this request while it was still queued:
			// do not dispatch it and send no response.
			b.counters.Processed.Add(1)
			b.counters.Skipped.Add(1)
			b.logAudit(audit.Event{
				RPCID:    formatRPCID(msg.ID),
				Method:   msg.Method,
				Decision: "skipped",
				Rule:     "cancelled",
				Reason:   "request cancelled by client before dispatch",
			})
			return
		}
	}
	if msg.IsResponse() {
		b.counters.Processed.Add(1)
		b.counters.Skipped.Add(1)
		b.logAudit(audit.Event{
			RPCID:    formatRPCID(msg.ID),
			Decision: "skipped",
			Rule:     "unexpected_response",
			Reason:   "client sent unexpected JSON-RPC response",
		})
		return
	}

	switch msg.Method {
	case "initialize":
		b.handleInitialize(writer, msg)
	case "notifications/initialized":
		b.handleInitialized(writer, msg)
	case "ping":
		b.handlePing(writer, msg)
	case "tools/list":
		b.handleToolsList(ctx, writer, msg)
	case "tools/call":
		b.handleToolsCall(ctx, writer, msg)
	case "notifications/cancelled":
		// Notifications are handled immediately on the reader loop; a request
		// with an ID is malformed for a notification-only method.
		b.counters.Processed.Add(1)
		b.counters.Blocked.Add(1)
		b.logAudit(audit.Event{
			RPCID:    formatRPCID(msg.ID),
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_request",
			Reason:   "notifications/cancelled must be a notification",
		})
		_ = writer.Write(jsonrpc.NewErrorResponse(msg.ID, CodeInvalidRequest, "notifications/cancelled must be a notification"))
	default:
		b.counters.Processed.Add(1)
		b.counters.Skipped.Add(1)
		b.logAudit(audit.Event{
			RPCID:    formatRPCID(msg.ID),
			Method:   msg.Method,
			Decision: "skipped",
			Rule:     "method_not_allowed",
			Reason:   "method not in allowlist",
		})
		if msg.IsRequest() {
			_ = writer.Write(jsonrpc.NewErrorResponse(msg.ID, CodeMethodNotFound, fmt.Sprintf("method not allowed: %s", msg.Method)))
		}
	}
}

func (b *Broker) handleInitialize(writer *jsonrpc.Writer, msg *jsonrpc.Message) {
	if !msg.IsRequest() {
		b.counters.Processed.Add(1)
		b.counters.Blocked.Add(1)
		b.logAudit(audit.Event{
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_request",
			Reason:   "initialize must be a request",
		})
		return
	}

	protoVersion := DefaultProtocolVersion
	if len(msg.Params) > 0 {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(msg.Params, &p) == nil && p.ProtocolVersion != "" {
			protoVersion = p.ProtocolVersion
		}
	}

	result, err := json.Marshal(struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools map[string]any `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}{
		ProtocolVersion: protoVersion,
		Capabilities: struct {
			Tools map[string]any `json:"tools"`
		}{
			Tools: map[string]any{},
		},
		ServerInfo: struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}{
			Name:    b.clientName,
			Version: b.clientVersion,
		},
	})
	if err != nil {
		b.counters.Processed.Add(1)
		b.counters.Blocked.Add(1)
		_ = writer.Write(jsonrpc.NewErrorResponse(msg.ID, CodeInternalError, "failed to encode initialize result"))
		return
	}

	b.counters.Processed.Add(1)
	b.counters.Allowed.Add(1)
	b.logAudit(audit.Event{
		RPCID:    formatRPCID(msg.ID),
		Method:   msg.Method,
		Decision: "allowed",
	})
	_ = writer.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      bytes.Clone(msg.ID),
		Result:  result,
	})
}

func (b *Broker) handleInitialized(writer *jsonrpc.Writer, msg *jsonrpc.Message) {
	if msg.IsRequest() {
		b.counters.Processed.Add(1)
		b.counters.Blocked.Add(1)
		b.logAudit(audit.Event{
			RPCID:    formatRPCID(msg.ID),
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_request",
			Reason:   "notifications/initialized must be a notification",
		})
		_ = writer.Write(jsonrpc.NewErrorResponse(msg.ID, CodeInvalidRequest, "notifications/initialized must be a notification"))
		return
	}
	b.counters.Processed.Add(1)
	b.counters.Allowed.Add(1)
	b.logAudit(audit.Event{
		Method:   msg.Method,
		Decision: "allowed",
	})
}

func (b *Broker) handlePing(writer *jsonrpc.Writer, msg *jsonrpc.Message) {
	if !msg.IsRequest() {
		b.counters.Processed.Add(1)
		b.counters.Blocked.Add(1)
		b.logAudit(audit.Event{
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_request",
			Reason:   "ping must be a request",
		})
		return
	}
	b.counters.Processed.Add(1)
	b.counters.Allowed.Add(1)
	b.logAudit(audit.Event{
		RPCID:    formatRPCID(msg.ID),
		Method:   msg.Method,
		Decision: "allowed",
	})
	_ = writer.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      bytes.Clone(msg.ID),
		Result:  json.RawMessage("{}"),
	})
}

func (b *Broker) handleCancelled(msg *jsonrpc.Message) {
	b.counters.Processed.Add(1)
	b.counters.Allowed.Add(1)
	b.logAudit(audit.Event{
		Method:   msg.Method,
		Decision: "allowed",
	})

	if len(msg.Params) == 0 {
		return
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(msg.Params, &params) != nil || params == nil {
		return
	}
	reqID, ok := params["requestId"]
	if !ok || len(reqID) == 0 {
		return
	}

	key := canonicalIDKey(reqID)
	// Mark first: a request still queued, or one between its gate check and
	// the child write, observes the flag before it can be dispatched.
	b.markCancelled(key)
	b.inFlightMu.Lock()
	flight := b.inFlight[key]
	b.inFlightMu.Unlock()
	if flight == nil {
		return
	}

	fwd := make(map[string]json.RawMessage, len(params))
	for k, v := range params {
		fwd[k] = v
	}
	fwd["requestId"] = bytes.Clone(flight.childReqID)
	if raw, err := json.Marshal(fwd); err == nil {
		// Serialise with dispatch so the cancel cannot overtake the request
		// it refers to on the child's stdin.
		flight.child.dispatchMu.Lock()
		_ = flight.child.notify("notifications/cancelled", raw)
		flight.child.dispatchMu.Unlock()
	}
}

func (b *Broker) trackRequest(id json.RawMessage) {
	key := canonicalIDKey(id)
	b.reqMu.Lock()
	defer b.reqMu.Unlock()
	if st, ok := b.tracked[key]; ok {
		st.refs++
		return
	}
	if len(b.tracked) >= maxTrackedRequests {
		return // bounded: such a request simply cannot be cancelled early
	}
	b.tracked[key] = &reqState{refs: 1}
}

func (b *Broker) untrackRequest(key string) {
	b.reqMu.Lock()
	defer b.reqMu.Unlock()
	if st, ok := b.tracked[key]; ok {
		st.refs--
		if st.refs <= 0 {
			delete(b.tracked, key)
		}
	}
}

func (b *Broker) markCancelled(key string) {
	b.reqMu.Lock()
	defer b.reqMu.Unlock()
	if st, ok := b.tracked[key]; ok {
		st.cancelled = true
	}
}

func (b *Broker) isCancelled(key string) bool {
	b.reqMu.Lock()
	defer b.reqMu.Unlock()
	st, ok := b.tracked[key]
	return ok && st.cancelled
}

func (b *Broker) handleToolsList(ctx context.Context, writer *jsonrpc.Writer, msg *jsonrpc.Message) {
	if !msg.IsRequest() {
		b.counters.Processed.Add(1)
		b.counters.Blocked.Add(1)
		b.logAudit(audit.Event{
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_request",
			Reason:   "tools/list must be a request",
		})
		return
	}

	orderedChildren := b.snapshotChildren()
	aggregated := make([]map[string]json.RawMessage, 0)
	seenPrefixed := make(map[string]struct{})

	for _, cc := range orderedChildren {
		verifyCtx, cancelVerify := context.WithTimeout(ctx, b.verifyWaitTimeout())
		tools, drifted, err := cc.waitAndSnapshotTools(verifyCtx)
		cancelVerify()
		if err != nil {
			if ctx.Err() != nil {
				b.counters.Processed.Add(1)
				b.counters.Blocked.Add(1)
				b.logAudit(audit.Event{
					RPCID:    formatRPCID(msg.ID),
					Server:   cc.srv.Name,
					Method:   msg.Method,
					Decision: "blocked",
					Rule:     "lockfile_drift",
					Reason:   err.Error(),
				})
				_ = writer.Write(jsonrpc.NewErrorResponse(msg.ID, CodePolicyDenied, fmt.Sprintf("policy denied (lockfile_drift): server %q re-verification incomplete", cc.srv.Name)))
				return
			}
			// Fail closed for this server: omit its tools when verification times out.
			b.logAudit(audit.Event{
				RPCID:    formatRPCID(msg.ID),
				Server:   cc.srv.Name,
				Method:   msg.Method,
				Decision: "blocked",
				Rule:     "lockfile_drift",
				Reason:   fmt.Sprintf("lockfile verification wait failed: %v", err),
			})
			continue
		}
		if drifted {
			continue
		}
		for _, t := range tools {
			prefixed := cc.srv.Name + "__" + t.Name
			if _, dup := seenPrefixed[prefixed]; dup {
				// Prevent cross-server tool shadowing if server names overlap with "__".
				continue
			}
			seenPrefixed[prefixed] = struct{}{}

			cloned := make(map[string]json.RawMessage, len(t.Raw))
			for k, v := range t.Raw {
				cloned[k] = v
			}
			rawName, err := json.Marshal(prefixed)
			if err != nil {
				continue
			}
			cloned["name"] = rawName
			aggregated = append(aggregated, cloned)
		}
	}

	result, err := json.Marshal(struct {
		Tools []map[string]json.RawMessage `json:"tools"`
	}{
		Tools: aggregated,
	})
	if err != nil {
		b.counters.Processed.Add(1)
		b.counters.Blocked.Add(1)
		_ = writer.Write(jsonrpc.NewErrorResponse(msg.ID, CodeInternalError, "failed to encode tools/list"))
		return
	}

	b.counters.Processed.Add(1)
	b.counters.Allowed.Add(1)
	b.logAudit(audit.Event{
		RPCID:    formatRPCID(msg.ID),
		Method:   msg.Method,
		Decision: "allowed",
	})
	_ = writer.Write(&jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      bytes.Clone(msg.ID),
		Result:  result,
	})
}

func (b *Broker) handleToolsCall(ctx context.Context, writer *jsonrpc.Writer, msg *jsonrpc.Message) {
	if !msg.IsRequest() {
		b.counters.Processed.Add(1)
		b.counters.Blocked.Add(1)
		b.logAudit(audit.Event{
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_request",
			Reason:   "tools/call must be a request",
		})
		return
	}

	rpcID := formatRPCID(msg.ID)
	if b.auditFailed.Load() {
		b.rejectToolCall(writer, msg.ID, CodePolicyDenied, audit.Event{
			RPCID:    rpcID,
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "audit_failure",
			Reason:   "audit log write failed earlier; tool calls are denied",
		}, nil, "policy denied (audit_failure): audit log is unavailable")
		return
	}
	if len(msg.Params) == 0 {
		b.rejectToolCall(writer, msg.ID, CodeInvalidParams, audit.Event{
			RPCID:    rpcID,
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_params",
			Reason:   "tools/call requires params object",
		}, nil, "invalid params: expected object")
		return
	}

	var rawParams map[string]json.RawMessage
	if err := json.Unmarshal(msg.Params, &rawParams); err != nil || rawParams == nil {
		b.rejectToolCall(writer, msg.ID, CodeInvalidParams, audit.Event{
			RPCID:    rpcID,
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_params",
			Reason:   "tools/call params must be a JSON object",
		}, nil, "invalid params: expected object")
		return
	}

	var prefixedName string
	if rawName, ok := rawParams["name"]; !ok || json.Unmarshal(rawName, &prefixedName) != nil || prefixedName == "" {
		b.rejectToolCall(writer, msg.ID, CodeInvalidParams, audit.Event{
			RPCID:    rpcID,
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "invalid_params",
			Reason:   "tools/call requires non-empty tool name",
		}, nil, "invalid params: missing tool name")
		return
	}

	arguments := rawParams["arguments"]

	verifyCtx, cancelVerify := context.WithTimeout(ctx, b.verifyWaitTimeout())
	defer cancelVerify()

	cc, toolName, resolveDriftReason, resolveErr := b.resolveToolTarget(verifyCtx, prefixedName)
	if resolveErr != nil {
		if errors.Is(resolveErr, ErrLockfileDrift) {
			srvName := ""
			if cc != nil {
				srvName = cc.srv.Name
			}
			if errors.Is(resolveErr, context.DeadlineExceeded) || errors.Is(resolveErr, context.Canceled) {
				b.rejectVerifyError(writer, msg.ID, rpcID, srvName, toolName, msg.Method, arguments, resolveErr)
			} else {
				b.rejectLockfileDrift(writer, msg.ID, rpcID, srvName, toolName, msg.Method, arguments, resolveDriftReason)
			}
			return
		}
		b.rejectToolCall(writer, msg.ID, CodeInvalidParams, audit.Event{
			RPCID:    rpcID,
			Tool:     prefixedName,
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "unknown_tool",
			Reason:   resolveErr.Error(),
		}, arguments, resolveErr.Error())
		return
	}

	var (
		pcall      policy.Call
		fwdRaw     json.RawMessage
		childResp  *jsonrpc.Message
		callErr    error
		clientKey  = canonicalIDKey(msg.ID)
		registered *inFlightCall
		// pend reserves the policy effects (taint, egress buffer) of the call being
		// dispatched; it is committed at the dispatch gate and rolled back on any other exit.
		pend *policy.Pending
	)
	defer func() { pend.Rollback() }()
	defer func() {
		if registered == nil {
			return
		}
		b.inFlightMu.Lock()
		if b.inFlight[clientKey] == registered {
			delete(b.inFlight, clientKey)
		}
		b.inFlightMu.Unlock()
	}()
	for {
		toolMeta, found, drifted, driftReason, verifyGen, err := cc.waitAndGetTool(verifyCtx, toolName)
		if err != nil {
			b.rejectVerifyError(writer, msg.ID, rpcID, cc.srv.Name, toolName, msg.Method, arguments, err)
			return
		}
		if drifted {
			b.rejectLockfileDrift(writer, msg.ID, rpcID, cc.srv.Name, toolName, msg.Method, arguments, driftReason)
			return
		}
		if !found {
			b.rejectToolCall(writer, msg.ID, CodePolicyDenied, audit.Event{
				RPCID:    rpcID,
				Server:   cc.srv.Name,
				Tool:     toolName,
				Method:   msg.Method,
				Decision: "blocked",
				Rule:     "unknown_tool",
				Reason:   "tool is not in server's verified tool list",
			}, arguments, fmt.Sprintf("tool %q not allowed: not in verified tool list", prefixedName))
			return
		}

		pcall = policy.Call{
			Server:      cc.srv.Name,
			Tool:        toolName,
			Args:        arguments,
			Role:        policy.Role(cc.srv.Role),
			Annotations: toolMeta.Annotations,
		}
		pend.Rollback() // An earlier attempt (generation changed) is superseded.
		var decision policy.Decision
		decision, pend = b.policy.CheckCallPending(b.session, pcall)
		if !decision.Allow {
			b.rejectToolCall(writer, msg.ID, CodePolicyDenied, audit.Event{
				RPCID:    rpcID,
				Server:   cc.srv.Name,
				Tool:     toolName,
				Method:   msg.Method,
				Decision: "blocked",
				Rule:     decision.Rule,
				Reason:   decision.Reason,
			}, arguments, fmt.Sprintf("policy denied (%s): %s", decision.Rule, decision.Reason))
			return
		}

		if b.opa != nil {
			if od := b.checkOPA(ctx, pcall, pend); !od.Allow {
				b.rejectToolCall(writer, msg.ID, CodePolicyDenied, audit.Event{
					RPCID:    rpcID,
					Server:   cc.srv.Name,
					Tool:     toolName,
					Method:   msg.Method,
					Decision: "blocked",
					Rule:     od.Rule,
					Reason:   od.Reason,
				}, arguments, fmt.Sprintf("policy denied (%s): %s", od.Rule, od.Reason))
				return // the deferred pend.Rollback discards the reserved taint
			}
		}

		if fwdRaw == nil {
			fwdParams := make(map[string]json.RawMessage, len(rawParams))
			for k, v := range rawParams {
				fwdParams[k] = v
			}
			origNameRaw, err := json.Marshal(toolName)
			if err != nil {
				b.rejectToolCall(writer, msg.ID, CodeInternalError, audit.Event{
					RPCID:    rpcID,
					Server:   cc.srv.Name,
					Tool:     toolName,
					Method:   msg.Method,
					Decision: "blocked",
					Rule:     "internal_error",
					Reason:   err.Error(),
				}, arguments, "failed to encode tool name")
				return
			}
			fwdParams["name"] = origNameRaw
			fwdRaw, err = json.Marshal(fwdParams)
			if err != nil {
				b.rejectToolCall(writer, msg.ID, CodeInternalError, audit.Event{
					RPCID:    rpcID,
					Server:   cc.srv.Name,
					Tool:     toolName,
					Method:   msg.Method,
					Decision: "blocked",
					Rule:     "internal_error",
					Reason:   err.Error(),
				}, arguments, "failed to encode forwarded params")
				return
			}
		}

		// The generation check and the cancellation check run under the
		// child's dispatch lock, in the same critical section as the write, so
		// a list_changed or cancel that lands after the check cannot slip a
		// call through. On a generation mismatch the loop re-verifies and
		// re-runs policy.
		verifyGenSnapshot := verifyGen
		childResp, callErr = cc.callTracked(ctx, "tools/call", fwdRaw, func(childReqID json.RawMessage) {
			registered = &inFlightCall{
				child:      cc,
				childReqID: bytes.Clone(childReqID),
			}
			b.inFlightMu.Lock()
			b.inFlight[clientKey] = registered
			b.inFlightMu.Unlock()
		}, func() error {
			if b.isCancelled(clientKey) {
				return errRequestCancelled
			}
			if !cc.isVerifiedGen(verifyGenSnapshot) {
				return errGenerationChanged
			}
			// Verified and about to be written: the taint and egress effects of this
			// call become permanent. A call refused above leaves none.
			pend.Commit()
			return nil
		})
		if errors.Is(callErr, errGenerationChanged) {
			continue
		}
		break
	}
	err := callErr
	if errors.Is(err, errRequestCancelled) {
		b.counters.Processed.Add(1)
		b.counters.Skipped.Add(1)
		b.logAudit(audit.Event{
			RPCID:    rpcID,
			Server:   cc.srv.Name,
			Tool:     toolName,
			Method:   msg.Method,
			Decision: "skipped",
			Rule:     "cancelled",
			Reason:   "request cancelled by client before dispatch",
		})
		return
	}
	if err != nil {
		b.rejectToolCall(writer, msg.ID, CodeInternalError, audit.Event{
			RPCID:    rpcID,
			Server:   cc.srv.Name,
			Tool:     toolName,
			Method:   msg.Method,
			Decision: "blocked",
			Rule:     "child_error",
			Reason:   err.Error(),
		}, arguments, fmt.Sprintf("child server %q error", cc.srv.Name))
		return
	}

	// ObserveResult must run before returning the response so subsequent
	// client calls immediately see updated taint and secret watchsets.
	// A child error is observed too: error.message and error.data reach the
	// client, so a secret there must enter the watchset.
	if childResp.Error == nil {
		b.policy.ObserveResult(b.session, pcall, childResp.Result)
	} else if errRaw, mErr := json.Marshal(childResp.Error); mErr == nil {
		b.policy.ObserveResult(b.session, pcall, errRaw)
	} else {
		b.policy.ObserveResult(b.session, pcall, nil)
	}

	b.counters.Processed.Add(1)
	b.counters.Allowed.Add(1)
	b.logAuditArgs(audit.Event{
		RPCID:    rpcID,
		Server:   cc.srv.Name,
		Tool:     toolName,
		Method:   msg.Method,
		Decision: "allowed",
	}, arguments)

	reply := &jsonrpc.Message{
		JSONRPC: "2.0",
		ID:      bytes.Clone(msg.ID),
		Result:  childResp.Result,
		Error:   childResp.Error,
	}
	_ = writer.Write(reply)
}

func (b *Broker) verifyWaitTimeout() time.Duration {
	if b.verifyTimeout > 0 {
		return b.verifyTimeout
	}
	return defaultVerifyTimeout
}

func (b *Broker) rejectLockfileDrift(
	writer *jsonrpc.Writer,
	id json.RawMessage,
	rpcID, server, tool, method string,
	args []byte,
	reason string,
) {
	if reason == "" {
		reason = "lockfile drift detected"
	}
	b.rejectToolCall(writer, id, CodePolicyDenied, audit.Event{
		RPCID:    rpcID,
		Server:   server,
		Tool:     tool,
		Method:   method,
		Decision: "blocked",
		Rule:     "lockfile_drift",
		Reason:   reason,
	}, args, fmt.Sprintf("policy denied (lockfile_drift): server %q blocked due to lockfile drift", server))
}

func (b *Broker) rejectVerifyError(
	writer *jsonrpc.Writer,
	id json.RawMessage,
	rpcID, server, tool, method string,
	args []byte,
	err error,
) {
	clientMsg := fmt.Sprintf("policy denied (lockfile_drift): server %q re-verification incomplete", server)
	reason := fmt.Sprintf("lockfile verification did not complete: %v", err)
	if errors.Is(err, context.DeadlineExceeded) {
		clientMsg = fmt.Sprintf("policy denied (lockfile_drift): server %q re-verification timed out", server)
		reason = fmt.Sprintf("lockfile verification timed out: %v", err)
	}
	b.rejectToolCall(writer, id, CodePolicyDenied, audit.Event{
		RPCID:    rpcID,
		Server:   server,
		Tool:     tool,
		Method:   method,
		Decision: "blocked",
		Rule:     "lockfile_drift",
		Reason:   reason,
	}, args, clientMsg)
}

func (b *Broker) rejectToolCall(writer *jsonrpc.Writer, id json.RawMessage, code int, ev audit.Event, args []byte, clientMsg string) {
	b.counters.Processed.Add(1)
	b.counters.Blocked.Add(1)
	b.logAuditArgs(ev, args)
	_ = writer.Write(jsonrpc.NewErrorResponse(id, code, clientMsg))
}

func (b *Broker) snapshotChildren() []*childConn {
	b.childrenMu.RLock()
	defer b.childrenMu.RUnlock()
	out := make([]*childConn, 0, len(b.serverOrder))
	for _, name := range b.serverOrder {
		if cc, ok := b.children[name]; ok {
			out = append(out, cc)
		}
	}
	return out
}

func (b *Broker) resolveToolTarget(ctx context.Context, prefixed string) (*childConn, string, string, error) {
	type match struct {
		cc   *childConn
		tool string
	}
	var matches []match
	for _, cc := range b.snapshotChildren() {
		prefix := cc.srv.Name + "__"
		if strings.HasPrefix(prefixed, prefix) && len(prefixed) > len(prefix) {
			matches = append(matches, match{cc: cc, tool: prefixed[len(prefix):]})
		}
	}
	if len(matches) == 0 {
		return nil, "", "", fmt.Errorf("unknown server or tool %q", prefixed)
	}
	if len(matches) == 1 {
		return matches[0].cc, matches[0].tool, "", nil
	}

	// Disambiguate when one server name is a "<other>__<suffix>" prefix of another.
	var verifiedMatches []match
	for _, m := range matches {
		_, found, drifted, driftReason, _, err := m.cc.waitAndGetTool(ctx, m.tool)
		if err != nil {
			return m.cc, m.tool, "", fmt.Errorf("%w: %w", ErrLockfileDrift, err)
		}
		if drifted {
			return m.cc, m.tool, driftReason, ErrLockfileDrift
		}
		if found {
			verifiedMatches = append(verifiedMatches, m)
		}
	}
	if len(verifiedMatches) == 1 {
		return verifiedMatches[0].cc, verifiedMatches[0].tool, "", nil
	}
	return nil, "", "", fmt.Errorf("ambiguous or unknown tool %q", prefixed)
}

// logAuditArgs records ev with an args_sha fingerprint of args. A call with no
// arguments gets the fingerprint of the empty input rather than an empty field.
func (b *Broker) logAuditArgs(ev audit.Event, args []byte) {
	if b.audit == nil {
		return
	}
	b.noteAuditErr(b.audit.LogWithArgs(ev, args))
}

func (b *Broker) logAudit(ev audit.Event) {
	if b.audit != nil {
		b.noteAuditErr(b.audit.Log(ev))
	}
}

// noteAuditErr fails closed: after the first audit write error all further
// tools/call requests are denied, and the error is reported on stderr once.
func (b *Broker) noteAuditErr(err error) {
	if err == nil {
		return
	}
	if b.auditFailed.CompareAndSwap(false, true) {
		fmt.Fprintf(b.stderr, "mcp-fence: audit log write failed, denying further tool calls: %v\n", err)
	}
}

func mapPolicyConfig(p config.Policy) policy.PolicyConfig {
	var overrides map[string]policy.ToolOverride
	if len(p.ToolOverrides) > 0 {
		overrides = make(map[string]policy.ToolOverride, len(p.ToolOverrides))
		for k, v := range p.ToolOverrides {
			overrides[k] = policy.ToolOverride{Role: policy.Role(v.Role)}
		}
	}
	var allow []policy.AllowValue
	for _, av := range p.AllowValues {
		allow = append(allow, policy.AllowValue{Tool: av.Tool, Key: av.Key, Value: av.Value})
	}
	return policy.PolicyConfig{
		AllowValues:    allow,
		FSRoots:        p.FSRoots,
		AllowedHosts:   p.AllowedHosts,
		ProtectedPaths: p.ProtectedPaths,
		EnvAllow:       p.EnvAllow,
		ToolOverrides:  overrides,
	}
}

func formatRPCID(id json.RawMessage) string {
	if len(id) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(id, &s) == nil {
		return s
	}
	return string(bytes.TrimSpace(id))
}

// checkOPA asks the optional OPA hook about a call the built-in policy allowed. The
// input carries the effective role and a session summary, never secret values.
func (b *Broker) checkOPA(ctx context.Context, c policy.Call, pend *policy.Pending) opa.Decision {
	role := string(c.Role)
	if o, ok := b.cfg.Policy.ToolOverrides[c.Server+"__"+c.Tool]; ok {
		role = o.Role
	}
	origins, watched := b.session.Info(pend)
	args := c.Args
	if len(args) == 0 {
		args = json.RawMessage("null")
	}
	ann := c.Annotations
	if len(ann) == 0 {
		ann = json.RawMessage("null")
	}
	return b.opa.Check(ctx, opa.Input{
		Server:      c.Server,
		Tool:        c.Tool,
		Role:        role,
		Arguments:   args,
		Annotations: ann,
		Session:     opa.Session{TaintedOrigins: origins, SecretsWatched: watched},
	})
}
