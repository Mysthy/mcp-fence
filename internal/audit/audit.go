package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxFieldBytes = 512
	hexDigits     = "0123456789abcdef"
)

// Event contains audit metadata. Reason is a policy explanation, and ArgsSHA
// is the Fingerprint of the argument bytes. Raw arguments have no event field.
type Event struct {
	Time     time.Time `json:"time"`
	RPCID    string    `json:"rpc_id"`
	Server   string    `json:"server"`
	Tool     string    `json:"tool"`
	Method   string    `json:"method"`
	Decision string    `json:"decision"`
	Rule     string    `json:"rule"`
	Reason   string    `json:"reason"`
	ArgsSHA  string    `json:"args_sha"`
}

var ErrWrite = errors.New("write audit event")

type Logger struct {
	mu  sync.Mutex
	enc *json.Encoder
}

// New creates a JSONL logger. All goroutines sharing a writer should use the same logger.
// Passing a nil writer produces a logger whose writes fail closed with ErrWrite.
func New(w io.Writer) *Logger {
	if w == nil {
		return &Logger{}
	}
	return &Logger{enc: json.NewEncoder(w)}
}

// Log writes one event without argument bytes, clearing any caller-supplied ArgsSHA
// so raw secrets (including 16-hex values) cannot pass through verbatim.
// Use LogWithArgs to record a hashed argument fingerprint.
func (l *Logger) Log(e Event) error {
	e.ArgsSHA = ""
	return l.write(e)
}

// LogWithArgs writes one event with ArgsSHA always computed from args via Fingerprint.
func (l *Logger) LogWithArgs(e Event, args []byte) error {
	e.ArgsSHA = Fingerprint(args)
	return l.write(e)
}

func (l *Logger) write(e Event) error {
	if l == nil || l.enc == nil {
		return fmt.Errorf("%w: logger has no writer", ErrWrite)
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	} else {
		e.Time = e.Time.UTC()
	}
	e.RPCID = sanitizeField(e.RPCID)
	e.Server = sanitizeField(e.Server)
	e.Tool = sanitizeField(e.Tool)
	e.Method = sanitizeField(e.Method)
	e.Decision = sanitizeField(e.Decision)
	e.Rule = sanitizeField(e.Rule)
	e.Reason = sanitizeField(e.Reason)
	e.ArgsSHA = sanitizeField(e.ArgsSHA)

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.enc.Encode(e); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	return nil
}

// Fingerprint returns the first 16 lowercase hexadecimal characters of SHA-256.
func Fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func needsEscape(r rune) bool {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	switch r {
	case 0x061c, 0x200e, 0x200f, 0x2028, 0x2029:
		return true
	}
	return (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

func sanitizeField(s string) string {
	if len(s) <= maxFieldBytes {
		clean := true
		for i := 0; i < len(s); {
			r, size := utf8.DecodeRuneInString(s[i:])
			if (r == utf8.RuneError && size == 1) || needsEscape(r) {
				clean = false
				break
			}
			i += size
		}
		if clean {
			return s
		}
	}
	var b strings.Builder
	if len(s) < maxFieldBytes {
		b.Grow(len(s))
	} else {
		b.Grow(maxFieldBytes)
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			if b.Len()+4 > maxFieldBytes {
				break
			}
			b.WriteByte('\\')
			b.WriteByte('x')
			b.WriteByte(hexDigits[s[i]>>4])
			b.WriteByte(hexDigits[s[i]&0x0f])
			i++
			continue
		}
		if needsEscape(r) {
			esc := fmt.Sprintf(`\u%04x`, r)
			if b.Len()+len(esc) > maxFieldBytes {
				break
			}
			b.WriteString(esc)
		} else {
			if b.Len()+size > maxFieldBytes {
				break
			}
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}
