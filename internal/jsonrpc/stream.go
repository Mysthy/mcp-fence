package jsonrpc

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"sync"
)

const maxOversizeDrain = 64 << 10

type Reader struct {
	src *bufio.Reader
	lim Limits
	err error
}

func NewReader(r io.Reader, lim Limits) *Reader {
	return &Reader{src: bufio.NewReader(r), lim: lim.withDefaults()}
}

// Read consumes one LF- or CRLF-delimited frame. A final frame may end at
// EOF. Oversized frames are drained up to a bounded budget to reach the next
// newline; if the budget is exhausted mid-frame, Reader latches a sticky
// ErrTooLarge so later reads fail closed.
func (r *Reader) Read() (*Message, error) {
	if r.err != nil {
		return nil, r.err
	}
	drainLimit := r.lim.MaxBytes
	if drainLimit < 0 {
		drainLimit = 0
	} else if drainLimit > maxOversizeDrain {
		drainLimit = maxOversizeDrain
	}
	var line []byte
	tooLarge := false
	drained := 0
	for {
		part, err := r.src.ReadSlice('\n')
		if err != nil && err != bufio.ErrBufferFull && err != io.EOF {
			if tooLarge {
				r.err = err
			}
			return nil, err
		}
		if err == io.EOF && len(part) == 0 && len(line) == 0 && !tooLarge {
			return nil, io.EOF
		}
		if err == nil {
			part = part[:len(part)-1] // LF
		}
		if !tooLarge {
			if len(part) > 0 {
				// Only a possible CR delimiter may occupy one byte past the
				// limit. It can arrive in a different fragment from the LF.
				if r.lim.MaxBytes < 0 {
					tooLarge = true
					line = nil
					drained = len(part)
				} else {
					space := r.lim.MaxBytes - len(line)
					if len(part) <= space || (len(part)-1 == space && part[len(part)-1] == '\r') {
						line = append(line, part...)
					} else {
						tooLarge = true
						line = nil
						if space > 0 {
							drained = len(part) - space
						} else {
							drained = len(part)
						}
					}
				}
			}
		} else {
			drained += len(part)
		}
		if err == bufio.ErrBufferFull {
			if tooLarge && drained > drainLimit {
				r.err = ErrTooLarge
				return nil, r.err
			}
			continue
		}
		if tooLarge {
			return nil, ErrTooLarge
		}
		if err == nil {
			line = bytes.TrimSuffix(line, []byte{'\r'})
		}
		return Decode(line, r.lim)
	}
}

type Writer struct {
	dst io.Writer
	mu  sync.Mutex
	err error
}

func NewWriter(w io.Writer) *Writer {
	return &Writer{dst: w}
}

// Write emits a whole frame under one lock even if the destination is shared
// by many goroutines using this Writer. A partial write poisons the Writer so
// later writes fail closed instead of splicing onto a truncated frame.
func (w *Writer) Write(m *Message) error {
	line, err := Encode(m)
	if err != nil {
		return err
	}
	frame := append(line, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return w.err
	}
	n, err := w.dst.Write(frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	if n > 0 && n < len(frame) {
		w.err = fmt.Errorf("jsonrpc: writer poisoned after partial write: %w", err)
	}
	return err
}
