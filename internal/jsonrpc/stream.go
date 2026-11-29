package jsonrpc

import (
	"bufio"
	"bytes"
	"io"
	"sync"
)

type Reader struct {
	src *bufio.Reader
	lim Limits
}

func NewReader(r io.Reader, lim Limits) *Reader {
	return &Reader{src: bufio.NewReader(r), lim: lim.withDefaults()}
}

// Read consumes one LF- or CRLF-delimited frame. A final frame may end at
// EOF. Oversized frames are drained so the next Read starts at a boundary.
func (r *Reader) Read() (*Message, error) {
	var line []byte
	tooLarge := false
	for {
		part, err := r.src.ReadSlice('\n')
		if err != nil && err != bufio.ErrBufferFull && err != io.EOF {
			return nil, err
		}
		if err == io.EOF && len(part) == 0 && len(line) == 0 && !tooLarge {
			return nil, io.EOF
		}
		if err == nil {
			part = part[:len(part)-1] // LF
		}
		if !tooLarge && len(part) > 0 {
			// Only a possible CR delimiter may occupy one byte past the
			// limit. It can arrive in a different fragment from the LF.
			space := r.lim.MaxBytes - len(line)
			if len(part) <= space || (len(part)-1 == space && part[len(part)-1] == '\r') {
				line = append(line, part...)
			} else {
				tooLarge = true
			}
		}
		if err == bufio.ErrBufferFull {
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
}

func NewWriter(w io.Writer) *Writer {
	return &Writer{dst: w}
}

// Write emits a whole frame under one lock even if the destination is shared
// by many goroutines using this Writer.
func (w *Writer) Write(m *Message) error {
	line, err := Encode(m)
	if err != nil {
		return err
	}
	frame := append(line, '\n')
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.dst.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}
