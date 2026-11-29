package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

var (
	ErrTooLarge     = errors.New("jsonrpc: frame too large")
	ErrTooDeep      = errors.New("jsonrpc: nesting too deep")
	ErrInvalidUTF8  = errors.New("jsonrpc: invalid UTF-8")
	ErrNUL          = errors.New("jsonrpc: NUL byte")
	ErrDuplicateKey = errors.New("jsonrpc: duplicate object key")
	ErrBadVersion   = errors.New("jsonrpc: expected version 2.0")
	ErrMalformed    = errors.New("jsonrpc: malformed message")
)

// Limits counts bytes in the frame payload and containers including the root.
// A zero field uses the corresponding default.
type Limits struct {
	MaxBytes int
	MaxDepth int
}

var DefaultLimits = Limits{MaxBytes: 1 << 20, MaxDepth: 64}

func (l Limits) withDefaults() Limits {
	if l.MaxBytes == 0 {
		l.MaxBytes = DefaultLimits.MaxBytes
	}
	if l.MaxDepth == 0 {
		l.MaxDepth = DefaultLimits.MaxDepth
	}
	return l
}

type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (m *Message) IsRequest() bool {
	return m != nil && m.Method != "" && m.ID != nil
}

func (m *Message) IsNotification() bool {
	return m != nil && m.Method != "" && m.ID == nil
}

func (m *Message) IsResponse() bool {
	return m != nil && m.Method == "" && m.ID != nil && ((m.Result != nil) != (m.Error != nil))
}

// NewErrorResponse uses a null ID when the original request ID is unknown.
func NewErrorResponse(id json.RawMessage, code int, msg string) *Message {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &Message{JSONRPC: "2.0", ID: bytes.Clone(id), Error: &Error{Code: code, Message: msg}}
}

// Decode validates one frame before interpreting its envelope. Raw fields
// retain number precision and distinguish an absent member from explicit null.
func Decode(line []byte, lim Limits) (*Message, error) {
	lim = lim.withDefaults()
	if len(line) > lim.MaxBytes {
		return nil, ErrTooLarge
	}
	if !utf8.Valid(line) {
		return nil, ErrInvalidUTF8
	}
	if bytes.IndexByte(line, 0) >= 0 {
		return nil, ErrNUL
	}
	if err := checkTokens(line, lim.MaxDepth); err != nil {
		return nil, err
	}

	// A map gives exact, case-sensitive member lookup. Unmarshaling into a
	// struct would also bind names such as "METHOD" to the method field.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(line, &fields); err != nil || fields == nil {
		return nil, fmt.Errorf("%w: expected an object", ErrMalformed)
	}
	m := &Message{ID: fields["id"], Params: fields["params"], Result: fields["result"]}
	if json.Unmarshal(fields["jsonrpc"], &m.JSONRPC) != nil || m.JSONRPC != "2.0" {
		return nil, ErrBadVersion
	}
	if m.ID != nil {
		// Only strings, numbers and null are valid JSON-RPC IDs.
		switch m.ID[0] {
		case '{', '[', 't', 'f':
			return nil, fmt.Errorf("%w: invalid id", ErrMalformed)
		}
	}
	if method, ok := fields["method"]; ok {
		if json.Unmarshal(method, &m.Method) != nil || m.Method == "" {
			return nil, fmt.Errorf("%w: invalid method", ErrMalformed)
		}
		if m.Result != nil || fields["error"] != nil {
			return nil, fmt.Errorf("%w: response member on request", ErrMalformed)
		}
		if p := m.Params; p != nil && p[0] != '{' && p[0] != '[' {
			return nil, fmt.Errorf("%w: invalid params", ErrMalformed)
		}
		return m, nil
	}
	rawError := fields["error"]
	if m.ID == nil || m.Params != nil || (m.Result == nil) == (rawError == nil) {
		return nil, fmt.Errorf("%w: invalid response", ErrMalformed)
	}
	if rawError != nil {
		var obj map[string]json.RawMessage
		if json.Unmarshal(rawError, &obj) != nil || obj == nil {
			return nil, fmt.Errorf("%w: invalid error object", ErrMalformed)
		}
		e := &Error{Data: obj["data"]}
		if code := obj["code"]; string(code) == "null" || json.Unmarshal(code, &e.Code) != nil {
			return nil, fmt.Errorf("%w: invalid error code", ErrMalformed)
		}
		if msg := obj["message"]; len(msg) == 0 || msg[0] != '"' || json.Unmarshal(msg, &e.Message) != nil {
			return nil, fmt.Errorf("%w: invalid error message", ErrMalformed)
		}
		m.Error = e
	}
	return m, nil
}

// checkTokens tracks keys per open object, including objects in arrays and
// unknown members. Decoder.Token decodes escapes before we compare keys.
func checkTokens(line []byte, maxDepth int) error {
	type container struct {
		keys    map[string]struct{}
		wantKey bool
	}
	var stack []container
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	for {
		tok, err := dec.Token()
		if err != nil {
			return ErrMalformed
		}
		delim, _ := tok.(json.Delim)
		if delim == '}' || delim == ']' {
			// Token checks matching delimiters and object key/value syntax.
			stack = stack[:len(stack)-1]
		} else {
			if len(stack) > 0 {
				parent := &stack[len(stack)-1]
				if parent.wantKey {
					key, ok := tok.(string)
					if !ok {
						return ErrMalformed
					}
					if _, exists := parent.keys[key]; exists {
						return ErrDuplicateKey
					}
					parent.keys[key] = struct{}{}
					parent.wantKey = false
					continue
				}
				parent.wantKey = parent.keys != nil
			}
			if delim == '{' || delim == '[' {
				if len(stack) >= maxDepth {
					return ErrTooDeep
				}
				var next container
				if delim == '{' {
					next.keys = make(map[string]struct{})
					next.wantKey = true
				}
				stack = append(stack, next)
			}
		}
		if len(stack) == 0 {
			if _, err := dec.Token(); err != io.EOF {
				return fmt.Errorf("%w: trailing input", ErrMalformed)
			}
			return nil
		}
	}
}

// Encode produces compact JSON with deterministic member ordering, including
// nested raw fields. UseNumber preserves the spelling of wire numbers.
func Encode(m *Message) ([]byte, error) {
	if m == nil {
		return nil, ErrMalformed
	}
	if !utf8.ValidString(m.JSONRPC) || !utf8.ValidString(m.Method) || (m.Error != nil && !utf8.ValidString(m.Error.Message)) {
		return nil, ErrInvalidUTF8
	}
	wire, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid raw JSON field", ErrMalformed)
	}
	// Encode has no configured transport limits. The wire length bounds both
	// bytes and possible nesting while reusing Decode's envelope checks.
	if _, err := Decode(wire, Limits{MaxBytes: len(wire), MaxDepth: len(wire)}); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(wire))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, ErrMalformed
	}
	return json.Marshal(v)
}
