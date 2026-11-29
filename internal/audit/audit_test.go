package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestFingerprint(t *testing.T) {
	for _, tc := range []struct {
		input, want string
	}{
		{"", "e3b0c44298fc1c14"},
		{"abc", "ba7816bf8f01cfea"},
		{"hello", "2cf24dba5fb0a30e"},
	} {
		if got := Fingerprint([]byte(tc.input)); got != tc.want {
			t.Errorf("Fingerprint(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestLogger(t *testing.T) {
	const (
		args      = `{"password":"private-value"}`
		hexSecret = "0123456789abcdef"
	)
	fixed := time.Date(2025, 1, 1, 2, 3, 4, 0, time.UTC)
	for _, tc := range []struct {
		name, input string
		timestamp   time.Time
	}{
		{"drops 16-hex secret supplied in ArgsSHA", hexSecret, fixed},
		{"drops raw args supplied in ArgsSHA", args, fixed},
		{"drops nonhex of digest length", "secret-token-123", fixed},
		{"drops precomputed digest passed to Log", Fingerprint([]byte(args)), fixed},
		{"no args or timestamp", "", time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			e := Event{
				Time: tc.timestamp, RPCID: "42", Server: "filesystem", Tool: "read", Method: "tools/call",
				Decision: "deny", Rule: "test", Reason: "line one\nline two", ArgsSHA: tc.input,
			}
			if err := New(&buf).Log(e); err != nil {
				t.Fatal(err)
			}
			line := buf.String()
			if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") ||
				strings.Contains(line, "private-value") || strings.Contains(line, "secret-token-123") ||
				strings.Contains(line, hexSecret) {
				t.Fatal("expected a single JSONL record without raw arguments or caller ArgsSHA")
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(buf.Bytes(), &fields); err != nil {
				t.Fatal(err)
			}
			if len(fields) != 9 || fields["rpc_id"] == nil || fields["args_sha"] == nil {
				t.Fatalf("unexpected event schema: %v", fields)
			}
			var got Event
			if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if e.Time.IsZero() {
				if got.Time.IsZero() || got.Time.Location() != time.UTC {
					t.Fatalf("missing UTC event time: %v", got.Time)
				}
				e.Time = got.Time
			}
			e.Reason = `line one\u000aline two`
			e.ArgsSHA = ""
			if got != e {
				t.Fatalf("got %+v, want %+v", got, e)
			}
		})
	}
}

func TestLogWithArgs(t *testing.T) {
	fixed := time.Date(2025, 1, 1, 2, 3, 4, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		presetSHA string
		args      []byte
		forbid    string
	}{
		{"hashes json arguments", "", []byte(`{"password":"private-value"}`), "private-value"},
		{"hashes 16-hex secret instead of passing through", "", []byte("0123456789abcdef"), "0123456789abcdef"},
		{"ignores caller ArgsSHA", "deadbeefcafebabe", []byte("abc"), "deadbeefcafebabe"},
		{"hashes empty slice", "deadbeefcafebabe", []byte{}, "deadbeefcafebabe"},
		{"hashes nil slice", "deadbeefcafebabe", nil, "deadbeefcafebabe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			e := Event{
				Time: fixed, RPCID: "7", Server: "fetch", Tool: "get", Method: "tools/call",
				Decision: "allow", Rule: "ok", Reason: "allowed", ArgsSHA: tc.presetSHA,
			}
			if err := New(&buf).LogWithArgs(e, tc.args); err != nil {
				t.Fatal(err)
			}
			line := buf.String()
			if tc.forbid != "" && strings.Contains(line, tc.forbid) {
				t.Fatalf("output leaked forbidden value %q: %s", tc.forbid, line)
			}
			var got Event
			if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			wantSHA := Fingerprint(tc.args)
			if got.ArgsSHA != wantSHA {
				t.Fatalf("ArgsSHA = %q, want %q", got.ArgsSHA, wantSHA)
			}
			if string(tc.args) == "0123456789abcdef" && got.ArgsSHA == "0123456789abcdef" {
				t.Fatal("16-hex secret was logged verbatim")
			}
		})
	}
}

func TestSanitizeAndCap(t *testing.T) {
	fixed := time.Date(2025, 1, 1, 2, 3, 4, 0, time.UTC)

	t.Run("escapes C0 C1 DEL bidi and invalid UTF-8 in all string fields", func(t *testing.T) {
		dangerous := "a\x00\n\x1b\x7f\u0085\u009b\u202a\u202eb\xffc"
		wantEscaped := `a\u0000\u000a\u001b\u007f\u0085\u009b\u202a\u202eb\xffc`
		allBidiAndControls := "\x00\x07\t\n\r\x1b\x7f\u0080\u0085\u009b\u009f\u061c\u200e\u200f\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"

		var buf bytes.Buffer
		e := Event{
			Time:     fixed,
			RPCID:    dangerous,
			Server:   allBidiAndControls,
			Tool:     dangerous,
			Method:   allBidiAndControls,
			Decision: dangerous,
			Rule:     allBidiAndControls,
			Reason:   dangerous,
		}
		if err := New(&buf).LogWithArgs(e, []byte("x")); err != nil {
			t.Fatal(err)
		}
		line := buf.String()
		if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
			t.Fatalf("expected single JSONL line, got %q", line)
		}
		raw := strings.TrimSuffix(line, "\n")
		for _, r := range raw {
			if needsEscape(r) {
				t.Fatalf("raw JSONL line contains unescaped control/bidi rune %U", r)
			}
		}
		var got Event
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.RPCID != wantEscaped || got.Tool != wantEscaped || got.Decision != wantEscaped || got.Reason != wantEscaped {
			t.Fatalf("unexpected escaped fields: %+v", got)
		}
		for _, field := range []string{got.RPCID, got.Server, got.Tool, got.Method, got.Decision, got.Rule, got.Reason, got.ArgsSHA} {
			if !utf8.ValidString(field) {
				t.Fatalf("field is not valid UTF-8: %q", field)
			}
			if len(field) > maxFieldBytes {
				t.Fatalf("field exceeds %d bytes: len=%d", maxFieldBytes, len(field))
			}
			for _, r := range field {
				if needsEscape(r) {
					t.Fatalf("decoded field contains raw control/bidi rune %U", r)
				}
			}
		}
	})

	t.Run("caps all string fields at 512 bytes", func(t *testing.T) {
		long := strings.Repeat("x", 1000)
		var buf bytes.Buffer
		e := Event{
			Time:     fixed,
			RPCID:    long,
			Server:   long,
			Tool:     long,
			Method:   long,
			Decision: long,
			Rule:     long,
			Reason:   long,
		}
		if err := New(&buf).Log(e); err != nil {
			t.Fatal(err)
		}
		var got Event
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		for name, field := range map[string]string{
			"RPCID": got.RPCID, "Server": got.Server, "Tool": got.Tool, "Method": got.Method,
			"Decision": got.Decision, "Rule": got.Rule, "Reason": got.Reason,
		} {
			if len(field) != maxFieldBytes {
				t.Errorf("%s len = %d, want %d", name, len(field), maxFieldBytes)
			}
		}
	})

	t.Run("cap applies after escaping and respects UTF-8 boundaries", func(t *testing.T) {
		var buf bytes.Buffer
		e := Event{
			Time:   fixed,
			Server: strings.Repeat("a", 510) + "😀",
			Reason: strings.Repeat("\x1b", 200),
		}
		if err := New(&buf).Log(e); err != nil {
			t.Fatal(err)
		}
		var got Event
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !utf8.ValidString(got.Server) || got.Server != strings.Repeat("a", 510) {
			t.Fatalf("Server UTF-8 boundary cap failed: len=%d valid=%v", len(got.Server), utf8.ValidString(got.Server))
		}
		wantReason := strings.Repeat(`\u001b`, 85) // 85 * 6 = 510 <= 512
		if got.Reason != wantReason {
			t.Fatalf("Reason len=%d, want %d", len(got.Reason), len(wantReason))
		}
	})
}

func TestNilLoggerAndUTCTime(t *testing.T) {
	var nilLogger *Logger
	for _, tc := range []struct {
		name string
		fn   func() error
	}{
		{"New(nil).Log", func() error { return New(nil).Log(Event{}) }},
		{"New(nil).LogWithArgs", func() error { return New(nil).LogWithArgs(Event{}, []byte("a")) }},
		{"nil Logger.Log", func() error { return nilLogger.Log(Event{}) }},
		{"nil Logger.LogWithArgs", func() error { return nilLogger.LogWithArgs(Event{}, []byte("a")) }},
		{"zero Logger.Log", func() error { return (&Logger{}).Log(Event{}) }},
		{"zero Logger.LogWithArgs", func() error { return (&Logger{}).LogWithArgs(Event{}, []byte("a")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.fn(); !errors.Is(err, ErrWrite) {
				t.Fatalf("err = %v, want ErrWrite", err)
			}
		})
	}

	t.Run("normalizes non-UTC Time to UTC", func(t *testing.T) {
		tzPos := time.FixedZone("UTC+3", 3*3600)
		tsPos := time.Date(2025, 1, 1, 5, 3, 4, 0, tzPos)
		var buf bytes.Buffer
		if err := New(&buf).Log(Event{Time: tsPos}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `"time":"2025-01-01T02:03:04Z"`) {
			t.Fatalf("expected UTC timestamp, got %s", buf.String())
		}
		var got Event
		if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Time.Location() != time.UTC || !got.Time.Equal(tsPos) {
			t.Fatalf("got time %v (%v), want UTC %v", got.Time, got.Time.Location(), tsPos.UTC())
		}

		tzNeg := time.FixedZone("UTC-5", -5*3600)
		tsNeg := time.Date(2025, 1, 1, 20, 0, 0, 0, tzNeg)
		buf.Reset()
		if err := New(&buf).LogWithArgs(Event{Time: tsNeg}, []byte("abc")); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `"time":"2025-01-02T01:00:00Z"`) {
			t.Fatalf("expected UTC timestamp, got %s", buf.String())
		}
	})
}

func TestLoggerError(t *testing.T) {
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	err := New(writer).Log(Event{})
	if !errors.Is(err, ErrWrite) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Log() = %v, want audit and writer errors", err)
	}
}

func TestConcurrentLog(t *testing.T) {
	const n = 128
	var buf bytes.Buffer
	logger := New(&buf)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				err = logger.Log(Event{RPCID: strconv.Itoa(i)})
			} else {
				err = logger.LogWithArgs(Event{RPCID: strconv.Itoa(i)}, []byte(strconv.Itoa(i)))
			}
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != n {
		t.Fatalf("got %d lines, want %d", len(lines), n)
	}
	seen := make(map[string]bool)
	for _, line := range lines {
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		seen[e.RPCID] = true
	}
	for i := range n {
		if !seen[strconv.Itoa(i)] {
			t.Errorf("missing RPC ID %d", i)
		}
	}
}
