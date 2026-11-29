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
func New(w io.Writer) *Logger {
	return &Logger{enc: json.NewEncoder(w)}
}

// Log writes one event. If the caller omits the timestamp, Log supplies the current UTC time.
func (l *Logger) Log(e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	// Hash malformed fingerprint input in case it contains the arguments themselves.
	if e.ArgsSHA != "" && (len(e.ArgsSHA) != 16 || strings.Trim(e.ArgsSHA, "0123456789abcdef") != "") {
		e.ArgsSHA = Fingerprint([]byte(e.ArgsSHA))
	}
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
