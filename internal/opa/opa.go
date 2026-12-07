package opa

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"
)

// Rule names reported to the audit log.
const (
	RuleDenied = "opa_denied"
	RuleError  = "opa_error"
)

const (
	maxReasonBytes   = 256
	maxResponseBytes = 1 << 20
)

// Session is the policy-session summary handed to OPA. It never carries secret values.
type Session struct {
	TaintedOrigins []string `json:"tainted_origins"`
	SecretsWatched bool     `json:"secrets_watched"`
}

// Input is the document OPA evaluates as `input`.
type Input struct {
	Server      string          `json:"server"`
	Tool        string          `json:"tool"`
	Role        string          `json:"role"`
	Arguments   json.RawMessage `json:"arguments"`
	Annotations json.RawMessage `json:"annotations"`
	Session     Session         `json:"session"`
}

// Decision is the mapped outcome. Allow false carries Rule (opa_denied or opa_error) and
// a sanitized Reason of at most 256 bytes.
type Decision struct {
	Allow  bool
	Rule   string
	Reason string
}

// Checker evaluates one call. Implementations must be safe for concurrent use.
type Checker interface {
	Check(ctx context.Context, in Input) Decision
	// Digest describes the policy source for the startup log ("" when unknown).
	Digest() string
}

// New builds a checker from a validated Config. Binary mode resolves the executable and
// reads the policy files now so a missing file fails startup rather than the first call.
func New(c Config) (Checker, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	timeout := time.Duration(c.timeoutMS()) * time.Millisecond
	if c.URL != "" {
		return &httpChecker{
			url: c.URL,
			client: &http.Client{
				Timeout:       timeout,
				Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
			timeout: timeout,
		}, nil
	}
	bin, err := exec.LookPath(c.Binary)
	if err != nil {
		return nil, fmt.Errorf("%w: opa binary: %w", ErrInvalidConfig, err)
	}
	digest, err := hashFiles(c.PolicyFiles)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	q := c.Query
	if q == "" {
		q = DefaultQuery
	}
	return &cliChecker{bin: bin, files: append([]string(nil), c.PolicyFiles...), query: q, timeout: timeout, digest: digest}, nil
}

func hashFiles(files []string) (string, error) {
	h := sha256.New()
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("read policy file: %w", err)
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(h, "%d:%s:%x\n", len(f), f, sum)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func errDecision(format string, a ...any) Decision {
	return Decision{Rule: RuleError, Reason: truncate(fmt.Sprintf(format, a...))}
}

// parseResult maps OPA's value for the decision rule: a bare boolean, or an object with a
// boolean "allow" and an optional string "reason". Anything else is opa_error.
func parseResult(raw json.RawMessage) Decision {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return errDecision("opa returned no decision (undefined rule)")
	}
	if raw[0] == 't' || raw[0] == 'f' {
		var b bool
		if json.Unmarshal(raw, &b) != nil {
			return errDecision("opa returned a malformed decision")
		}
		if b {
			return Decision{Allow: true}
		}
		return Decision{Rule: RuleDenied, Reason: "denied by OPA policy"}
	}
	var obj struct {
		Allow  *bool           `json:"allow"`
		Reason json.RawMessage `json:"reason"`
	}
	if raw[0] != '{' || json.Unmarshal(raw, &obj) != nil || obj.Allow == nil {
		return errDecision("opa decision must be a boolean or an object with boolean allow")
	}
	if *obj.Allow {
		return Decision{Allow: true}
	}
	reason := "denied by OPA policy"
	if len(obj.Reason) > 0 && string(obj.Reason) != "null" {
		var s string
		if json.Unmarshal(obj.Reason, &s) != nil {
			return errDecision("opa decision reason must be a string")
		}
		if s = strings.TrimSpace(sanitize(s)); s != "" {
			reason = s
		}
	}
	return Decision{Rule: RuleDenied, Reason: truncate(reason)}
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return ' '
		}
		return r
	}, s)
}

// truncate cuts to 256 bytes on a rune boundary.
func truncate(s string) string {
	s = sanitize(s)
	if len(s) <= maxReasonBytes {
		return s
	}
	s = s[:maxReasonBytes]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// ---- REST mode ----

type httpChecker struct {
	url     string
	client  *http.Client
	timeout time.Duration
}

func (h *httpChecker) Digest() string { return "" }

func (h *httpChecker) Check(ctx context.Context, in Input) Decision {
	body, err := json.Marshal(struct {
		Input Input `json:"input"`
	}{in})
	if err != nil {
		return errDecision("encode input: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
	if err != nil {
		return errDecision("build request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return errDecision("opa request timed out or was cancelled")
		}
		return errDecision("opa request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errDecision("opa returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return errDecision("opa response unreadable or too large")
	}
	var doc struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return errDecision("opa response is not valid JSON")
	}
	return parseResult(doc.Result)
}

// ---- CLI mode ----

type cliChecker struct {
	bin     string
	files   []string
	query   string
	timeout time.Duration
	digest  string
}

func (c *cliChecker) Digest() string { return c.digest }

// cliEnv passes only what a child process needs to start.
func cliEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func (c *cliChecker) Check(ctx context.Context, in Input) Decision {
	input, err := json.Marshal(in)
	if err != nil {
		return errDecision("encode input: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	args := []string{"eval", "--format", "json", "--stdin-input"}
	for _, f := range c.files {
		args = append(args, "-d", f)
	}
	args = append(args, c.query)
	cmd := exec.CommandContext(ctx, c.bin, args...)
	cmd.Env = cliEnv()
	cmd.Stdin = bytes.NewReader(input)
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.WaitDelay = 200 * time.Millisecond
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return errDecision("opa eval timed out or was cancelled")
		}
		return errDecision("opa eval failed")
	}
	if out.over {
		return errDecision("opa output too large")
	}
	var doc struct {
		Result []struct {
			Expressions []struct {
				Value json.RawMessage `json:"value"`
			} `json:"expressions"`
		} `json:"result"`
	}
	if json.Unmarshal(out.buf.Bytes(), &doc) != nil {
		return errDecision("opa output is not valid JSON")
	}
	if len(doc.Result) != 1 || len(doc.Result[0].Expressions) != 1 {
		return errDecision("opa returned no decision (undefined rule)")
	}
	return parseResult(doc.Result[0].Expressions[0].Value)
}

type limitedBuffer struct {
	buf  bytes.Buffer
	over bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > maxResponseBytes {
		l.over = true
		return len(p), nil
	}
	return l.buf.Write(p)
}
