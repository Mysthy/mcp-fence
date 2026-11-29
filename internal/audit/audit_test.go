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
	const args = `{"password":"private-value"}`
	fixed := time.Date(2025, 1, 1, 2, 3, 4, 0, time.UTC)
	for _, tc := range []struct {
		name, input, want string
		timestamp         time.Time
	}{
		{"valid fingerprint", Fingerprint([]byte(args)), Fingerprint([]byte(args)), fixed},
		{"raw args supplied by mistake", args, Fingerprint([]byte(args)), fixed},
		{"nonhex of digest length", "secret-token-123", Fingerprint([]byte("secret-token-123")), fixed},
		{"no args or timestamp", "", "", time.Time{}},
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
				strings.Contains(line, "private-value") || strings.Contains(line, "secret-token-123") {
				t.Fatal("expected a single JSONL record without raw arguments")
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
			e.ArgsSHA = tc.want
			if got != e {
				t.Fatal("logged metadata or fingerprint differs from expected event")
			}
		})
	}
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
			if err := logger.Log(Event{RPCID: strconv.Itoa(i)}); err != nil {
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
