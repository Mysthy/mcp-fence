package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"mcp-fence/internal/config"
	"mcp-fence/internal/jsonrpc"
	"mcp-fence/internal/lockfile"
)

// This file implements the MCP Streamable HTTP client transport (spec
// 2025-03-26 / 2025-06-18) behind the same Child interface used for stdio
// children. The broker keeps writing newline-delimited JSON-RPC frames to
// Stdin() and reading frames from Stdout(); everything else (framing limits,
// request correlation, list_changed re-verification, server-request refusal)
// is shared with stdio, so policy, lockfile and audit apply unchanged.
//
//   Stdin  -> each frame becomes one HTTP POST.
//   Stdout <- every JSON-RPC message found in POST responses (JSON or SSE) and
//             on the optional GET event stream, re-encoded as one line.

const (
	httpCodeUpstream  = -32000 // JSON-RPC error synthesised for transport failures
	httpMaxInflight   = 32
	httpMaxBatch      = 64
	httpDeleteTimeout = 2 * time.Second
	httpGetMaxFails   = 8
)

var (
	errHTTPStatus   = errors.New("unexpected http status")
	errHTTPSession  = errors.New("http session lost")
	errHTTPResponse = errors.New("invalid http response")
)

// spawnChild starts a stdio child through factory, or an HTTP child for
// transport "http" servers (which never go through the process factory).
func spawnChild(
	ctx context.Context,
	factory ChildFactory,
	srv config.Server,
	env []string,
	rawEnv []string,
	lim jsonrpc.Limits,
	callTimeout time.Duration,
) (Child, error) {
	if srv.Transport != config.TransportHTTP {
		return factory.Spawn(ctx, srv, env)
	}
	return newHTTPChild(ctx, srv, rawEnv, lim, callTimeout)
}

// buildHTTPServerEntry computes the lockfile entry of an http server: the URL
// and the tools hashes; there is no local entrypoint or dependency lockfile.
func buildHTTPServerEntry(srv config.Server, rawTools json.RawMessage) (lockfile.ServerEntry, []cachedTool, error) {
	total, perTool, err := lockfile.HashTools(rawTools)
	if err != nil {
		return lockfile.ServerEntry{}, nil, fmt.Errorf("hash tools for %s: %w", srv.Name, err)
	}
	parsed, err := parseTools(rawTools)
	if err != nil {
		return lockfile.ServerEntry{}, nil, err
	}
	return lockfile.ServerEntry{Name: srv.Name, URL: srv.URL, ToolsSHA256: total, Tools: perTool}, parsed, nil
}

type httpInflight struct {
	cancel context.CancelFunc
}

type httpChild struct {
	srv     config.Server
	url     string
	headers http.Header
	client  *http.Client
	lim     jsonrpc.Limits
	timeout time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	pr     *io.PipeReader
	pw     *io.PipeWriter
	stdin  *httpStdin
	sem    chan struct{}
	wg     sync.WaitGroup

	mu           sync.Mutex
	sessionID    string
	protoVersion string
	lastEventID  string
	inflight     map[string]*httpInflight
	initIDs      map[string]bool
	getStarted   bool
	closed       bool

	closeOnce sync.Once
}

func newHTTPChild(parent context.Context, srv config.Server, environ []string, lim jsonrpc.Limits, callTimeout time.Duration) (*httpChild, error) {
	if err := parent.Err(); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrChildSpawn, srv.Name, err)
	}
	if callTimeout <= 0 {
		callTimeout = defaultCallTimeout
	}
	if lim.MaxBytes == 0 {
		lim.MaxBytes = jsonrpc.DefaultLimits.MaxBytes
	}
	if lim.MaxDepth == 0 {
		lim.MaxDepth = jsonrpc.DefaultLimits.MaxDepth
	}
	headers := make(http.Header)
	for name, envName := range srv.HeadersFromEnv {
		val, ok := lookupEnv(environ, envName)
		// Error text names the variable only, never its value.
		if !ok || val == "" {
			return nil, fmt.Errorf("%w: %s: environment variable %s for header %s is not set", ErrChildSpawn, srv.Name, envName, name)
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return nil, fmt.Errorf("%w: %s: environment variable %s holds an invalid header value", ErrChildSpawn, srv.Name, envName)
		}
		headers.Set(name, val)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	client := &http.Client{
		Transport: tr,
		// Never follow redirects: they could leak auth headers or downgrade to http.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx, cancel := context.WithCancel(parent)
	pr, pw := io.Pipe()
	c := &httpChild{
		srv: srv, url: srv.URL, headers: headers, client: client, lim: lim, timeout: callTimeout,
		ctx: ctx, cancel: cancel, pr: pr, pw: pw,
		sem:      make(chan struct{}, httpMaxInflight),
		inflight: make(map[string]*httpInflight),
		initIDs:  make(map[string]bool),
	}
	c.stdin = &httpStdin{c: c}
	return c, nil
}

func lookupEnv(environ []string, name string) (string, bool) {
	for i := len(environ) - 1; i >= 0; i-- {
		k, v, ok := strings.Cut(environ[i], "=")
		if !ok {
			continue
		}
		if k == name || (runtime.GOOS == "windows" && strings.EqualFold(k, name)) {
			return v, true
		}
	}
	return "", false
}

func (c *httpChild) Stdin() io.WriteCloser { return c.stdin }
func (c *httpChild) Stdout() io.ReadCloser { return c.pr }

// Close ends the MCP session (HTTP DELETE), cancels in-flight requests and
// waits for all transport goroutines.
func (c *httpChild) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		sid := c.sessionID
		c.mu.Unlock()
		c.stdin.close()
		if sid != "" {
			c.deleteSession(sid)
		}
		c.cancel()
		_ = c.pr.Close() // unblocks writers stuck on an unread pipe
		c.wg.Wait()
		_ = c.pw.Close()
		c.client.CloseIdleConnections()
	})
	return nil
}

func (c *httpChild) deleteSession(sid string) {
	ctx, cancel := context.WithTimeout(context.Background(), httpDeleteTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return
	}
	c.applyHeaders(req, sid, c.currentProto())
	if resp, err := c.client.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}
}

func (c *httpChild) currentProto() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.protoVersion
}

func (c *httpChild) applyHeaders(req *http.Request, sid, proto string) {
	for k, vs := range c.headers {
		req.Header[k] = append([]string(nil), vs...)
	}
	req.Header.Set("User-Agent", "mcp-fence")
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	if proto != "" {
		req.Header.Set("MCP-Protocol-Version", proto)
	}
}

// fail ends the stdout stream with err so the broker's read loop sees it
// exactly like a corrupted stdio frame (protocol errors) or a dead child.
func (c *httpChild) fail(err error) {
	_ = c.pw.CloseWithError(err)
}

// emit writes one message to the broker as a single line.
func (c *httpChild) emit(msg *jsonrpc.Message) error {
	line, err := jsonrpc.Encode(msg)
	if err != nil {
		return err
	}
	_, err = c.pw.Write(append(line, '\n'))
	return err
}

func (c *httpChild) syntheticError(id json.RawMessage, cause error) {
	_ = c.emit(jsonrpc.NewErrorResponse(id, httpCodeUpstream, "upstream http transport error: "+sanitizeErr(cause)))
}

func sanitizeErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// httpStdin turns the frames the broker writes into HTTP requests.
type httpStdin struct {
	c      *httpChild
	mu     sync.Mutex
	buf    []byte
	closed bool
}

func (s *httpStdin) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

func (s *httpStdin) Close() error {
	s.close()
	return nil
}

func (s *httpStdin) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	s.buf = append(s.buf, p...)
	for {
		i := bytes.IndexByte(s.buf, '\n')
		if i < 0 {
			break
		}
		line := bytes.Clone(bytes.TrimSuffix(s.buf[:i], []byte{'\r'}))
		s.buf = s.buf[i+1:]
		if err := s.c.send(line); err != nil {
			return len(p), err
		}
	}
	if len(s.buf) > s.c.lim.MaxBytes+2 {
		return len(p), jsonrpc.ErrTooLarge
	}
	return len(p), nil
}

func (c *httpChild) send(line []byte) error {
	msg, err := jsonrpc.Decode(line, c.lim)
	if err != nil {
		return err
	}
	switch {
	case msg.IsRequest():
		key := canonicalIDKey(msg.ID)
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return io.ErrClosedPipe
		}
		if msg.Method == "initialize" {
			c.initIDs[key] = true
		}
		c.wg.Add(1)
		c.mu.Unlock()
		go c.doRequest(msg, key, line)
	case msg.IsNotification():
		if msg.Method == "notifications/cancelled" {
			c.cancelInflight(msg.Params)
		}
		if err := c.postOnly(msg, line); err != nil {
			return fmt.Errorf("%w: %s: %s: %s", ErrChildClosed, c.srv.Name, msg.Method, sanitizeErr(err))
		}
		if msg.Method == "notifications/initialized" {
			c.startGET()
		}
	default:
		// A response to a server-initiated request (our refusal): best effort.
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return io.ErrClosedPipe
		}
		c.wg.Add(1)
		c.mu.Unlock()
		go func() {
			defer c.wg.Done()
			_ = c.postOnly(msg, line)
		}()
	}
	return nil
}

func (c *httpChild) cancelInflight(params json.RawMessage) {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(params, &p) != nil || len(p.RequestID) == 0 {
		return
	}
	c.mu.Lock()
	f := c.inflight[canonicalIDKey(p.RequestID)]
	c.mu.Unlock()
	if f != nil {
		f.cancel()
	}
}

func (c *httpChild) newPost(ctx context.Context, body []byte) *http.Request {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	c.mu.Lock()
	sid, proto := c.sessionID, c.protoVersion
	c.mu.Unlock()
	c.applyHeaders(req, sid, proto)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	return req
}

// postOnly sends a notification or client response; the server must answer 202.
func (c *httpChild) postOnly(msg *jsonrpc.Message, body []byte) error {
	ctx, cancel := context.WithTimeout(c.ctx, c.timeout)
	defer cancel()
	req := c.newPost(ctx, body)
	if req == nil {
		return errHTTPResponse
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusNotFound && c.hasSession() {
		return errHTTPSession
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%w: %d", errHTTPStatus, resp.StatusCode)
	}
	return nil
}

func (c *httpChild) hasSession() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionID != ""
}

func (c *httpChild) doRequest(msg *jsonrpc.Message, key string, body []byte) {
	defer c.wg.Done()
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-c.ctx.Done():
		return
	}
	ctx, cancel := context.WithTimeout(c.ctx, c.timeout)
	defer cancel()
	c.mu.Lock()
	c.inflight[key] = &httpInflight{cancel: cancel}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.inflight, key)
		c.mu.Unlock()
	}()

	got, err := c.roundTrip(ctx, msg, key, body)
	if err == nil && got {
		return
	}
	if err == nil {
		err = fmt.Errorf("%w: no response for request", errHTTPResponse)
	}
	switch {
	case isJSONRPCError(err):
		c.fail(err) // corrupt/oversized upstream data: same as a bad stdio frame
	case errors.Is(err, errHTTPSession):
		c.fail(fmt.Errorf("%w: %s: %s", ErrChildClosed, c.srv.Name, sanitizeErr(err)))
	case c.ctx.Err() != nil:
	default:
		c.syntheticError(msg.ID, err)
	}
}

func (c *httpChild) roundTrip(ctx context.Context, msg *jsonrpc.Message, key string, body []byte) (bool, error) {
	req := c.newPost(ctx, body)
	if req == nil {
		return false, errHTTPResponse
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound && c.hasSession() {
		return false, errHTTPSession
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false, fmt.Errorf("%w: %d", errHTTPStatus, resp.StatusCode)
	}
	if msg.Method == "initialize" {
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			if !validSessionID(sid) {
				return false, fmt.Errorf("%w: invalid Mcp-Session-Id", errHTTPResponse)
			}
			c.mu.Lock()
			c.sessionID = sid
			c.mu.Unlock()
		}
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch ct {
	case "application/json":
		data, err := io.ReadAll(io.LimitReader(resp.Body, int64(c.lim.MaxBytes)+1))
		if err != nil {
			return false, err
		}
		if len(data) > c.lim.MaxBytes {
			return false, fmt.Errorf("%w: http response body", jsonrpc.ErrTooLarge)
		}
		return c.handlePayload(data, key)
	case "text/event-stream":
		got := false
		err := c.readSSE(resp.Body, func(data []byte, _ string) (bool, error) {
			g, err := c.handlePayload(data, key)
			if g {
				got = true
			}
			return got, err
		})
		if got {
			return true, nil
		}
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return false, err
	}
	return false, fmt.Errorf("%w: unsupported content type", errHTTPResponse)
}

func validSessionID(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// handlePayload decodes one JSON-RPC message or batch and forwards each
// message to the broker. It reports whether a response to key was delivered.
func (c *httpChild) handlePayload(data []byte, key string) (bool, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return false, nil
	}
	var items [][]byte
	if data[0] == '[' {
		var raws []json.RawMessage
		if err := json.Unmarshal(data, &raws); err != nil {
			return false, fmt.Errorf("%w: batch: %w", jsonrpc.ErrMalformed, err)
		}
		if len(raws) > httpMaxBatch {
			return false, fmt.Errorf("%w: batch too large", jsonrpc.ErrTooLarge)
		}
		for _, r := range raws {
			items = append(items, r)
		}
	} else {
		items = [][]byte{data}
	}
	got := false
	for _, item := range items {
		m, err := jsonrpc.Decode(item, c.lim)
		if err != nil {
			return got, err
		}
		if m.IsResponse() {
			k := canonicalIDKey(m.ID)
			if m.Result != nil {
				c.noteInitialize(k, m)
			}
			if key != "" && k == key {
				got = true
			}
		}
		if err := c.emit(m); err != nil {
			return got, err
		}
	}
	return got, nil
}

// noteInitialize records the negotiated protocol version from the initialize
// result so later requests carry MCP-Protocol-Version.
func (c *httpChild) noteInitialize(key string, m *jsonrpc.Message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.initIDs[key] {
		return
	}
	delete(c.initIDs, key)
	var r struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(m.Result, &r) == nil && validSessionID(r.ProtocolVersion) && len(r.ProtocolVersion) <= 32 {
		c.protoVersion = r.ProtocolVersion
	}
}

// readSSE parses a text/event-stream body. Comments and unknown fields are
// ignored; each event's data is capped at the JSON-RPC byte limit. fn returns
// stop=true to end reading early.
func (c *httpChild) readSSE(r io.Reader, fn func(data []byte, id string) (bool, error)) error {
	br := bufio.NewReaderSize(r, 4096)
	max := c.lim.MaxBytes
	var data []byte
	hasData := false
	var evType, evID string
	for {
		line, err := readSSELine(br, max+64)
		if err != nil {
			if errors.Is(err, errSSELineTooLong) {
				return fmt.Errorf("%w: sse line", jsonrpc.ErrTooLarge)
			}
			return err
		}
		if line == "" {
			if hasData && (evType == "" || evType == "message") {
				if evID != "" {
					c.mu.Lock()
					c.lastEventID = evID
					c.mu.Unlock()
				}
				stop, err := fn(data, evID)
				if err != nil || stop {
					return err
				}
			}
			data, hasData, evType = nil, false, ""
			continue
		}
		if line[0] == ':' {
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "data":
			if len(data)+len(value)+1 > max {
				return fmt.Errorf("%w: sse event", jsonrpc.ErrTooLarge)
			}
			if hasData {
				data = append(data, '\n')
			}
			data = append(data, value...)
			hasData = true
		case "event":
			evType = value
		case "id":
			if !strings.ContainsRune(value, 0) && len(value) <= 256 {
				evID = value
			}
		}
	}
}

var errSSELineTooLong = errors.New("sse line too long")

// readSSELine reads one line terminated by LF, CRLF or a lone CR.
func readSSELine(br *bufio.Reader, limit int) (string, error) {
	var sb []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			if err == io.EOF && len(sb) > 0 {
				return string(sb), nil
			}
			return "", err
		}
		switch b {
		case '\n':
			return string(sb), nil
		case '\r':
			if nb, err := br.Peek(1); err == nil && nb[0] == '\n' {
				_, _ = br.ReadByte()
			}
			return string(sb), nil
		}
		if len(sb) >= limit {
			return "", errSSELineTooLong
		}
		sb = append(sb, b)
	}
}

// startGET opens the optional server->client SSE stream once the session is
// initialised. Servers that do not offer it (405) are simply not streamed.
func (c *httpChild) startGET() {
	c.mu.Lock()
	if c.getStarted || c.closed {
		c.mu.Unlock()
		return
	}
	c.getStarted = true
	c.wg.Add(1)
	c.mu.Unlock()
	go c.getLoop()
}

func (c *httpChild) getLoop() {
	defer c.wg.Done()
	backoff := 250 * time.Millisecond
	fails := 0
	for c.ctx.Err() == nil {
		connected, stop := c.getOnce()
		if stop {
			return
		}
		if connected {
			fails, backoff = 0, 250*time.Millisecond
		} else if fails++; fails >= httpGetMaxFails {
			return
		}
		select {
		case <-time.After(backoff):
		case <-c.ctx.Done():
			return
		}
		if backoff < 5*time.Second {
			backoff *= 2
		}
	}
}

// getOnce runs one GET stream. stop means the stream is unavailable or the
// data was corrupt (already reported through fail).
func (c *httpChild) getOnce() (connected, stop bool) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return false, true
	}
	c.mu.Lock()
	sid, proto, last := c.sessionID, c.protoVersion, c.lastEventID
	c.mu.Unlock()
	c.applyHeaders(req, sid, proto)
	req.Header.Set("Accept", "text/event-stream")
	if last != "" {
		req.Header.Set("Last-Event-ID", last)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
		return false, true // 405 etc.: no server-initiated stream offered
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK {
		return false, false
	}
	if ct != "text/event-stream" {
		return false, true
	}
	err = c.readSSE(resp.Body, func(data []byte, _ string) (bool, error) {
		_, err := c.handlePayload(data, "")
		return false, err
	})
	if err != nil && isJSONRPCError(err) {
		c.fail(err)
		return true, true
	}
	return true, false
}
