package jsonrpc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

func TestReader(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","method":"ping"}`
	const pong = `{"jsonrpc":"2.0","method":"pong"}`
	// Put CR at the last byte of the default bufio.Reader buffer.
	padded := strings.Repeat(" ", 4095-len(ping)) + ping
	large := strings.Repeat(" ", 70000) + ping
	type read struct {
		method string
		err    error
	}
	for _, tc := range []struct {
		name string
		wire string
		max  int
		want []read
	}{
		{"empty stream", "", 0, nil},
		{"multiple frames", ping + "\n" + pong + "\r\n" + ping, len(ping), []read{{"ping", nil}, {"pong", nil}, {"ping", nil}}},
		{"blank line", "\n" + pong + "\n", len(pong), []read{{"", ErrMalformed}, {"pong", nil}}},
		{"invalid frame", "{\n" + ping + "\n", 0, []read{{"", ErrMalformed}, {"ping", nil}}},
		{"oversized then valid", large + "\n" + ping + "\n", len(ping), []read{{"", ErrTooLarge}, {"ping", nil}}},
		{"oversized at EOF", large, len(ping), []read{{"", ErrTooLarge}}},
		{"large within limit", large + "\n", len(large), []read{{"ping", nil}}},
		{"split CRLF at limit", padded + "\r\n", len(padded), []read{{"ping", nil}}},
		{"CR without LF counts", padded + "\r", len(padded), []read{{"", ErrTooLarge}}},
		{"CR inside oversized payload", padded + "\r \n" + pong, len(padded), []read{{"", ErrTooLarge}, {"pong", nil}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewReader(strings.NewReader(tc.wire), Limits{MaxBytes: tc.max})
			for i, want := range tc.want {
				m, err := r.Read()
				if !errors.Is(err, want.err) {
					t.Fatalf("frame %d: got %v; want %v", i, err, want.err)
				}
				if (err != nil && m != nil) || (err == nil && (m == nil || m.Method != want.method)) {
					t.Fatalf("frame %d: unexpected message %#v", i, m)
				}
			}
			if m, err := r.Read(); m != nil || err != io.EOF {
				t.Errorf("end of stream = %#v, %v", m, err)
			}
		})
	}
}

func TestReaderIOError(t *testing.T) {
	failure := errors.New("transport failed")
	for _, partial := range []string{"", "{", `{"jsonrpc":"2.0","method":"ping"}`} {
		r := NewReader(io.MultiReader(strings.NewReader(partial), iotest.ErrReader(failure)), DefaultLimits)
		if m, err := r.Read(); m != nil || !errors.Is(err, failure) {
			t.Errorf("partial frame: got %#v, %v; want transport error", m, err)
		}
	}
}

type writeFunc func([]byte) (int, error)

func (fn writeFunc) Write(p []byte) (int, error) { return fn(p) }

func TestWriter(t *testing.T) {
	failure := errors.New("transport failed")
	for _, tc := range []struct {
		name string
		msg  *Message
		dst  writeFunc
		want error
	}{
		{"notification", &Message{JSONRPC: "2.0", Method: "ping"}, nil, nil},
		{"invalid message", &Message{}, nil, ErrBadVersion},
		{"short write", &Message{JSONRPC: "2.0", Method: "ping"}, func(p []byte) (int, error) { return len(p) - 1, nil }, io.ErrShortWrite},
		{"failed write", &Message{JSONRPC: "2.0", Method: "ping"}, func([]byte) (int, error) { return 0, failure }, failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			var dst io.Writer = &buf
			if tc.dst != nil {
				dst = tc.dst
			}
			err := NewWriter(dst).Write(tc.msg)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Write = %v; want %v", err, tc.want)
			}
			if tc.want == nil && buf.String() != `{"jsonrpc":"2.0","method":"ping"}`+"\n" {
				t.Errorf("unexpected wire frame %q", buf.Bytes())
			}
			if tc.want != nil && buf.Len() != 0 {
				t.Error("invalid frame was written")
			}
		})
	}
}

func TestConcurrentWriter(t *testing.T) {
	for _, count := range []int{2, 64} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			var buf bytes.Buffer
			var mu sync.Mutex
			// A destination that yields mid-write makes frame interleaving
			// observable even without the race detector.
			w := NewWriter(writeFunc(func(p []byte) (int, error) {
				for _, b := range p {
					mu.Lock()
					buf.WriteByte(b)
					mu.Unlock()
					runtime.Gosched()
				}
				return len(p), nil
			}))
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < count; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					if err := w.Write(&Message{JSONRPC: "2.0", Method: fmt.Sprintf("ping-%d", i)}); err != nil {
						t.Errorf("Write: %v", err)
					}
				}(i)
			}
			close(start)
			wg.Wait()

			r := NewReader(&buf, DefaultLimits)
			seen := make(map[string]bool)
			for i := 0; i < count; i++ {
				m, err := r.Read()
				if err != nil {
					t.Fatalf("frame %d: %v", i, err)
				}
				seen[m.Method] = true
			}
			for i := 0; i < count; i++ {
				if !seen[fmt.Sprintf("ping-%d", i)] {
					t.Errorf("missing frame %d", i)
				}
			}
			if _, err := r.Read(); err != io.EOF {
				t.Errorf("end of stream = %v", err)
			}
		})
	}
}
