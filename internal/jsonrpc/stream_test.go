package jsonrpc

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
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
		{"oversized within drain then valid", strings.Repeat(" ", 10000) + "\n" + ping + "\n", 8192, []read{{"", ErrTooLarge}, {"ping", nil}}},
		{"oversized multi-chunk within drain", strings.Repeat(" ", 14000) + "\n" + ping + "\n", 8192, []read{{"", ErrTooLarge}, {"ping", nil}}},
		{"oversized at EOF within drain", strings.Repeat(" ", len(ping)+10), len(ping), []read{{"", ErrTooLarge}}},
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

type countingRepeatReader struct {
	b     byte
	bytes int
}

func (r *countingRepeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	r.bytes += len(p)
	return len(p), nil
}

func TestReaderOversizedBoundedAndSticky(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","method":"ping"}`
	large := strings.Repeat(" ", 70000) + ping

	t.Run("beyond drain bound latches sticky error", func(t *testing.T) {
		r := NewReader(strings.NewReader(large+"\n"+ping+"\n"), Limits{MaxBytes: len(ping)})
		if m, err := r.Read(); m != nil || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("first Read = %#v, %v; want nil, %v", m, err, ErrTooLarge)
		}
		if m, err := r.Read(); m != nil || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("second Read = %#v, %v; want sticky %v", m, err, ErrTooLarge)
		}
	})

	t.Run("beyond drain bound at EOF latches sticky error", func(t *testing.T) {
		r := NewReader(strings.NewReader(large), Limits{MaxBytes: len(ping)})
		if m, err := r.Read(); m != nil || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("first Read = %#v, %v; want nil, %v", m, err, ErrTooLarge)
		}
		if m, err := r.Read(); m != nil || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("second Read = %#v, %v; want sticky %v", m, err, ErrTooLarge)
		}
	})

	for _, tc := range []struct {
		name      string
		lim       Limits
		maxBudget int
	}{
		{"newline-less small limit", Limits{MaxBytes: 64}, 64 + 64 + 8192},
		{"newline-less default limit", DefaultLimits, DefaultLimits.MaxBytes + maxOversizeDrain + 8192},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &countingRepeatReader{b: 'a'}
			r := NewReader(src, tc.lim)
			if m, err := r.Read(); m != nil || !errors.Is(err, ErrTooLarge) {
				t.Fatalf("first Read = %#v, %v; want nil, %v", m, err, ErrTooLarge)
			}
			if src.bytes > tc.maxBudget {
				t.Fatalf("unbounded drain: read %d bytes; want <= %d", src.bytes, tc.maxBudget)
			}
			afterFirst := src.bytes
			if m, err := r.Read(); m != nil || !errors.Is(err, ErrTooLarge) {
				t.Fatalf("second Read = %#v, %v; want sticky %v", m, err, ErrTooLarge)
			}
			if src.bytes != afterFirst {
				t.Fatalf("sticky reader kept reading: %d -> %d bytes", afterFirst, src.bytes)
			}
		})
	}
}

func TestReaderNegativeLimits(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","method":"ping"}`
	for _, tc := range []struct {
		name string
		wire string
		lim  Limits
		want error
	}{
		{"negative max bytes", ping + "\n", Limits{MaxBytes: -1}, ErrTooLarge},
		{"negative max bytes empty line", "\n", Limits{MaxBytes: -1}, ErrTooLarge},
		{"negative max bytes empty stream", "", Limits{MaxBytes: -1}, io.EOF},
		{"min int max bytes", ping + "\n", Limits{MaxBytes: math.MinInt}, ErrTooLarge},
		{"negative max depth", ping + "\n", Limits{MaxDepth: -1}, ErrTooDeep},
		{"min int max depth", ping + "\n", Limits{MaxDepth: math.MinInt}, ErrTooDeep},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewReader(strings.NewReader(tc.wire), tc.lim)
			if m, err := r.Read(); m != nil || !errors.Is(err, tc.want) {
				t.Fatalf("Read = %#v, %v; want nil, %v", m, err, tc.want)
			}
		})
	}

	t.Run("negative max bytes newline-less bounded", func(t *testing.T) {
		src := &countingRepeatReader{b: 'a'}
		r := NewReader(src, Limits{MaxBytes: -1})
		if m, err := r.Read(); m != nil || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("first Read = %#v, %v; want nil, %v", m, err, ErrTooLarge)
		}
		if src.bytes > 8192 {
			t.Fatalf("read %d bytes; want <= 8192", src.bytes)
		}
		afterFirst := src.bytes
		if m, err := r.Read(); m != nil || !errors.Is(err, ErrTooLarge) {
			t.Fatalf("second Read = %#v, %v; want sticky %v", m, err, ErrTooLarge)
		}
		if src.bytes != afterFirst {
			t.Fatalf("sticky reader kept reading: %d -> %d bytes", afterFirst, src.bytes)
		}
	})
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
			// No inner mutex: Writer must serialize all calls to dst.Write.
			// Yielding mid-write makes both data races (-race) and frame
			// interleaving observable if synchronization breaks.
			w := NewWriter(writeFunc(func(p []byte) (int, error) {
				for _, b := range p {
					buf.WriteByte(b)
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

func TestWriterPartialWritePoisoning(t *testing.T) {
	ping := &Message{JSONRPC: "2.0", Method: "ping"}
	pong := &Message{JSONRPC: "2.0", Method: "pong"}
	failure := errors.New("broken pipe")

	t.Run("short write without error poisons", func(t *testing.T) {
		var buf bytes.Buffer
		calls := 0
		w := NewWriter(writeFunc(func(p []byte) (int, error) {
			calls++
			n := len(p) / 2
			buf.Write(p[:n])
			return n, nil
		}))
		if err := w.Write(ping); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("first Write = %v; want %v", err, io.ErrShortWrite)
		}
		truncated := buf.Len()
		if calls != 1 || truncated == 0 {
			t.Fatalf("after partial write: calls=%d len=%d", calls, truncated)
		}
		if err := w.Write(pong); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("second Write = %v; want %v", err, io.ErrShortWrite)
		}
		if calls != 1 || buf.Len() != truncated {
			t.Fatalf("poisoned writer wrote again: calls=%d len=%d (want 1, %d)", calls, buf.Len(), truncated)
		}
	})

	t.Run("partial write with error poisons", func(t *testing.T) {
		var buf bytes.Buffer
		calls := 0
		w := NewWriter(writeFunc(func(p []byte) (int, error) {
			calls++
			buf.Write(p[:5])
			return 5, failure
		}))
		if err := w.Write(ping); !errors.Is(err, failure) {
			t.Fatalf("first Write = %v; want %v", err, failure)
		}
		if err := w.Write(pong); !errors.Is(err, failure) {
			t.Fatalf("second Write = %v; want %v", err, failure)
		}
		if calls != 1 || buf.Len() != 5 {
			t.Fatalf("poisoned writer spliced onto truncated frame: calls=%d len=%d", calls, buf.Len())
		}
	})

	t.Run("zero byte error does not poison", func(t *testing.T) {
		var buf bytes.Buffer
		calls := 0
		w := NewWriter(writeFunc(func(p []byte) (int, error) {
			calls++
			if calls == 1 {
				return 0, failure
			}
			return buf.Write(p)
		}))
		if err := w.Write(ping); !errors.Is(err, failure) {
			t.Fatalf("first Write = %v; want %v", err, failure)
		}
		if err := w.Write(pong); err != nil {
			t.Fatalf("second Write = %v; want nil", err)
		}
		if buf.String() != `{"jsonrpc":"2.0","method":"pong"}`+"\n" {
			t.Fatalf("unexpected wire frame %q", buf.Bytes())
		}
	})

	t.Run("concurrent writes after partial write fail closed", func(t *testing.T) {
		var buf bytes.Buffer
		calls := 0
		w := NewWriter(writeFunc(func(p []byte) (int, error) {
			calls++
			if calls == 1 {
				buf.Write(p[:5])
				return 5, failure
			}
			return buf.Write(p)
		}))
		const workers = 16
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				errs[i] = w.Write(&Message{JSONRPC: "2.0", Method: fmt.Sprintf("ping-%d", i)})
			}(i)
		}
		close(start)
		wg.Wait()
		if calls != 1 || buf.Len() != 5 {
			t.Fatalf("concurrent write spliced after partial write: calls=%d len=%d", calls, buf.Len())
		}
		for i, err := range errs {
			if !errors.Is(err, failure) {
				t.Errorf("worker %d: err = %v; want %v", i, err, failure)
			}
		}
	})
}
