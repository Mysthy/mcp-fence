package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestDecodeAndEncode(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire string
		want Message
		kind string
	}{
		{"request", `{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"name":"example"}}`,
			Message{JSONRPC: "2.0", ID: json.RawMessage(`"abc"`), Method: "tools/call", Params: json.RawMessage(`{"name":"example"}`)}, "request"},
		{"numeric id", `{"jsonrpc":"2.0","id":9007199254740993,"method":"ping","params":[]}`,
			Message{JSONRPC: "2.0", ID: json.RawMessage("9007199254740993"), Method: "ping", Params: json.RawMessage("[]")}, "request"},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`,
			Message{JSONRPC: "2.0", ID: json.RawMessage("null"), Method: "ping"}, "request"},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			Message{JSONRPC: "2.0", Method: "notifications/initialized"}, "notification"},
		{"result", `{"jsonrpc":"2.0","id":0,"result":null}`,
			Message{JSONRPC: "2.0", ID: json.RawMessage("0"), Result: json.RawMessage("null")}, "response"},
		{"independent scopes", `{"jsonrpc":"2.0","id":1,"result":[{"x":1},{"x":{"x":2}}]}`,
			Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: json.RawMessage(`[{"x":1},{"x":{"x":2}}]`)}, "response"},
		{"error", `{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"blocked","data":{"rule":"deny"}}}`,
			Message{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &Error{Code: -32001, Message: "blocked", Data: json.RawMessage(`{"rule":"deny"}`)}}, "response"},
		{"escaped nul and large exponent", `{"jsonrpc":"2.0","id":1,"result":["\u0000",1e999]}`,
			Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: json.RawMessage(`["\u0000",1e999]`)}, "response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Decode([]byte(tc.wire), DefaultLimits)
			if err != nil || !reflect.DeepEqual(m, &tc.want) {
				t.Fatalf("Decode = %#v, %v; want %#v", m, err, tc.want)
			}
			if m.IsRequest() != (tc.kind == "request") || m.IsNotification() != (tc.kind == "notification") || m.IsResponse() != (tc.kind == "response") {
				t.Errorf("wrong classification for %s", tc.kind)
			}
			wire, err := Encode(m)
			if err != nil || bytes.ContainsRune(wire, '\n') {
				t.Fatalf("Encode = %q, %v", wire, err)
			}
			got, err := Decode(wire, DefaultLimits)
			if err != nil || !reflect.DeepEqual(got, m) {
				t.Errorf("round trip = %#v, %v; want %#v", got, err, m)
			}
		})
	}
}

func TestDecodeRejections(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","method":"ping"}`
	for _, tc := range []struct {
		name string
		wire string
		lim  Limits
		want error
	}{
		{"oversize", ping, Limits{MaxBytes: len(ping) - 1}, ErrTooLarge},
		{"array depth", `{"jsonrpc":"2.0","method":"ping","params":[[[]]]}`, Limits{MaxDepth: 3}, ErrTooDeep},
		{"object depth", `{"jsonrpc":"2.0","method":"ping","params":{"a":{}}}`, Limits{MaxDepth: 2}, ErrTooDeep},
		{"utf8", "{\"jsonrpc\":\"2.0\",\"method\":\"\xff\"}", Limits{}, ErrInvalidUTF8},
		{"nul", ping + "\x00", Limits{}, ErrNUL},
		{"duplicate root", `{"jsonrpc":"2.0","method":"ping","method":"other"}`, Limits{}, ErrDuplicateKey},
		{"duplicate escaped key", `{"jsonrpc":"2.0","method":"ping","params":{"name":1,"n\u0061me":2}}`, Limits{}, ErrDuplicateKey},
		{"duplicate in arrays", `{"jsonrpc":"2.0","id":0,"result":[[[{"a":1,"a":2}]]]}`, Limits{}, ErrDuplicateKey},
		{"duplicate in error data", `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"","data":{"x":{"y":1,"y":0}}}}`, Limits{}, ErrDuplicateKey},
		{"duplicate in extension", `{"jsonrpc":"2.0","method":"ping","extra":[{"x":1,"x":2}]}`, Limits{}, ErrDuplicateKey},
		{"missing version", `{"method":"ping"}`, Limits{}, ErrBadVersion},
		{"wrong version", `{"jsonrpc":"1.0","method":"ping"}`, Limits{}, ErrBadVersion},
		{"numeric version", `{"jsonrpc":2.0,"method":"ping"}`, Limits{}, ErrBadVersion},
		{"wrong case", `{"JSONRPC":"2.0","method":"ping"}`, Limits{}, ErrBadVersion},
		{"empty", "", Limits{}, ErrMalformed},
		{"truncated", ping[:len(ping)-1], Limits{}, ErrMalformed},
		{"two values", ping + ping, Limits{}, ErrMalformed},
		{"trailing garbage", ping + "!", Limits{}, ErrMalformed},
		{"trailing comma", `{"jsonrpc":"2.0","method":"ping",}`, Limits{}, ErrMalformed},
		{"unbalanced", `{"jsonrpc":"2.0","method":"ping","params":[}}`, Limits{}, ErrMalformed},
		{"top level array", "[" + ping + "]", Limits{}, ErrMalformed},
		{"top level null", "null", Limits{}, ErrMalformed},
		{"missing method", `{"jsonrpc":"2.0"}`, Limits{}, ErrMalformed},
		{"null method", `{"jsonrpc":"2.0","method":null}`, Limits{}, ErrMalformed},
		{"boolean id", `{"jsonrpc":"2.0","id":true,"method":"ping"}`, Limits{}, ErrMalformed},
		{"object id", `{"jsonrpc":"2.0","id":{},"method":"ping"}`, Limits{}, ErrMalformed},
		{"scalar params", `{"jsonrpc":"2.0","method":"ping","params":42}`, Limits{}, ErrMalformed},
		{"method with result", `{"jsonrpc":"2.0","method":"ping","result":null}`, Limits{}, ErrMalformed},
		{"method with error", `{"jsonrpc":"2.0","method":"ping","error":null}`, Limits{}, ErrMalformed},
		{"response without id", `{"jsonrpc":"2.0","result":1}`, Limits{}, ErrMalformed},
		{"missing outcome", `{"jsonrpc":"2.0","id":0}`, Limits{}, ErrMalformed},
		{"two outcomes", `{"jsonrpc":"2.0","id":0,"result":1,"error":null}`, Limits{}, ErrMalformed},
		{"response with params", `{"jsonrpc":"2.0","id":0,"result":1,"params":[]}`, Limits{}, ErrMalformed},
		{"null error", `{"jsonrpc":"2.0","id":1,"error":null}`, Limits{}, ErrMalformed},
		{"missing code", `{"jsonrpc":"2.0","id":1,"error":{"message":"x"}}`, Limits{}, ErrMalformed},
		{"null code", `{"jsonrpc":"2.0","id":1,"error":{"code":null,"message":"x"}}`, Limits{}, ErrMalformed},
		{"fractional code", `{"jsonrpc":"2.0","id":1,"error":{"code":0.5,"message":"x"}}`, Limits{}, ErrMalformed},
		{"missing message", `{"jsonrpc":"2.0","id":1,"error":{"code":0}}`, Limits{}, ErrMalformed},
		{"null message", `{"jsonrpc":"2.0","id":1,"error":{"code":0,"message":null}}`, Limits{}, ErrMalformed},
		{"lone high surrogate key", `{"jsonrpc":"2.0","method":"ping","params":{"\uD800":1}}`, Limits{}, ErrInvalidUTF8},
		{"lone low surrogate key", `{"jsonrpc":"2.0","method":"ping","params":{"\uDC00":1}}`, Limits{}, ErrInvalidUTF8},
		{"lone high surrogate value", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uDBFF"}}`, Limits{}, ErrInvalidUTF8},
		{"lone low surrogate value", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uDFFF"}}`, Limits{}, ErrInvalidUTF8},
		{"misordered surrogates key", `{"jsonrpc":"2.0","method":"ping","params":{"\uDC00\uD800":1}}`, Limits{}, ErrInvalidUTF8},
		{"misordered surrogates value", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uDC00\uD800"}}`, Limits{}, ErrInvalidUTF8},
		{"two high surrogates", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uD800\uD800"}}`, Limits{}, ErrInvalidUTF8},
		{"high surrogate then non-surrogate", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uD800\u0041"}}`, Limits{}, ErrInvalidUTF8},
		{"high surrogate then char", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uD800x"}}`, Limits{}, ErrInvalidUTF8},
		{"high surrogate then valid pair", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uD800\uD83D\uDE00"}}`, Limits{}, ErrInvalidUTF8},
		{"valid pair then lone low surrogate", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uD83D\uDE00\uDE00"}}`, Limits{}, ErrInvalidUTF8},
		{"escaped backslash then lone surrogate", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\\\uD800"}}`, Limits{}, ErrInvalidUTF8},
		{"lowercase lone surrogate", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\ud800"}}`, Limits{}, ErrInvalidUTF8},
		{"distinct lone surrogates not duplicate", `{"\uD800":1,"\uD801":2}`, Limits{}, ErrInvalidUTF8},
		{"distinct lone surrogates in params", `{"jsonrpc":"2.0","method":"ping","params":{"\uD800":1,"\uD801":2}}`, Limits{}, ErrInvalidUTF8},
		{"malformed unicode escape", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uZZZZ"}}`, Limits{}, ErrMalformed},
		{"high surrogate then malformed escape", `{"jsonrpc":"2.0","method":"ping","params":{"a":"\uD800\uZZZZ"}}`, Limits{}, ErrMalformed},
		{"duplicate valid surrogate pair key", `{"jsonrpc":"2.0","id":1,"result":{"😀":1,"\uD83D\uDE00":2}}`, Limits{}, ErrDuplicateKey},
		{"duplicate valid surrogate pair reversed", `{"jsonrpc":"2.0","id":1,"result":{"\uD83D\uDE00":1,"😀":2}}`, Limits{}, ErrDuplicateKey},
		{"duplicate lowercase surrogate pair key", `{"jsonrpc":"2.0","method":"ping","params":{"😀":1,"\ud83d\ude00":2}}`, Limits{}, ErrDuplicateKey},
		{"escaped nul in method", `{"jsonrpc":"2.0","method":"ping\u0000"}`, Limits{}, ErrNUL},
		{"escaped nul only method", `{"jsonrpc":"2.0","method":"\u0000"}`, Limits{}, ErrNUL},
		{"escaped nul in request method", `{"jsonrpc":"2.0","id":1,"method":"tools/\u0000call"}`, Limits{}, ErrNUL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Decode([]byte(tc.wire), tc.lim)
			if m != nil || !errors.Is(err, tc.want) {
				t.Fatalf("Decode = %#v, %v; want nil, %v", m, err, tc.want)
			}
		})
	}
}

func TestLimits(t *testing.T) {
	if DefaultLimits != (Limits{MaxBytes: 1 << 20, MaxDepth: 64}) {
		t.Fatalf("unexpected defaults: %+v", DefaultLimits)
	}
	for _, tc := range []struct {
		depth int
		limit int
		want  error
	}{
		{1, 1, nil}, {2, 1, ErrTooDeep}, {64, 0, nil}, {65, 0, ErrTooDeep}, {65, 65, nil},
	} {
		wire := `{"jsonrpc":"2.0","id":1,"result":` + strings.Repeat("[", tc.depth-1) + "0" + strings.Repeat("]", tc.depth-1) + "}"
		_, err := Decode([]byte(wire), Limits{MaxBytes: len(wire), MaxDepth: tc.limit})
		if !errors.Is(err, tc.want) {
			t.Errorf("depth %d limit %d: got %v; want %v", tc.depth, tc.limit, err, tc.want)
		}
	}
}

func TestEncodeCanonical(t *testing.T) {
	const want = `{"id":9007199254740993,"jsonrpc":"2.0","result":{"a":0,"z":[{"a":1,"b":2}]}}`
	for _, wire := range []string{
		want,
		`{ "result": { "z": [{ "b":2, "a":1 }], "a":0 }, "jsonrpc":"2.0", "id":9007199254740993 }`,
	} {
		m, err := Decode([]byte(wire), DefaultLimits)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Encode(m)
		if err != nil || string(got) != want {
			t.Errorf("Encode = %s, %v; want %s", got, err, want)
		}
	}
}

func TestEncodeRejections(t *testing.T) {
	for _, tc := range []struct {
		m    *Message
		want error
	}{
		{nil, ErrMalformed},
		{&Message{JSONRPC: "1.0", Method: "ping"}, ErrBadVersion},
		{&Message{JSONRPC: "2.0", Method: "\xff"}, ErrInvalidUTF8},
		{&Message{JSONRPC: "2.0", Method: "ping", Params: json.RawMessage("{")}, ErrMalformed},
		{&Message{JSONRPC: "2.0", Method: "ping", Params: json.RawMessage(`[{"x":0,"x":1}]`)}, ErrDuplicateKey},
		{&Message{JSONRPC: "2.0", Method: "ping\x00"}, ErrNUL},
		{&Message{JSONRPC: "2.0", Method: "ping", Params: json.RawMessage(`{"a":"\uD800"}`)}, ErrInvalidUTF8},
	} {
		wire, err := Encode(tc.m)
		if wire != nil || !errors.Is(err, tc.want) {
			t.Errorf("Encode = %q, %v; want nil, %v", wire, err, tc.want)
		}
	}
}

func TestNewErrorResponse(t *testing.T) {
	for _, tc := range []struct {
		id   json.RawMessage
		want string
	}{
		{nil, "null"}, {json.RawMessage("0"), "0"}, {json.RawMessage(`"abc"`), `"abc"`},
	} {
		m := NewErrorResponse(tc.id, -32001, "denied")
		if len(tc.id) > 0 {
			tc.id[0] = 'x'
		}
		if !m.IsResponse() || m.JSONRPC != "2.0" || string(m.ID) != tc.want || m.Error == nil || m.Error.Code != -32001 || m.Error.Message != "denied" {
			t.Errorf("unexpected error response: %#v", m)
		}
	}
}

func TestDecodeValidSurrogates(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire string
		want string
	}{
		{"valid surrogate pair value", `{"jsonrpc":"2.0","id":1,"result":"\uD83D\uDE00"}`, `{"id":1,"jsonrpc":"2.0","result":"😀"}`},
		{"valid surrogate pair distinct keys", `{"jsonrpc":"2.0","id":1,"result":{"\uD83D\uDE00":1,"\uD83D\uDE01":2}}`, `{"id":1,"jsonrpc":"2.0","result":{"😀":1,"😁":2}}`},
		{"escaped backslash before uD800", `{"jsonrpc":"2.0","id":1,"result":"\\uD800"}`, `{"id":1,"jsonrpc":"2.0","result":"\\uD800"}`},
		{"non-surrogate boundary escapes", `{"jsonrpc":"2.0","id":1,"result":"\uD7FF\uE000"}`, "{\"id\":1,\"jsonrpc\":\"2.0\",\"result\":\"\uD7FF\uE000\"}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Decode([]byte(tc.wire), DefaultLimits)
			if err != nil {
				t.Fatalf("Decode = %v; want nil", err)
			}
			got, err := Encode(m)
			if err != nil || string(got) != tc.want {
				t.Fatalf("Encode = %s, %v; want %s", got, err, tc.want)
			}
		})
	}
}

func TestMessageClassification(t *testing.T) {
	for _, tc := range []struct {
		name  string
		msg   *Message
		req   bool
		notif bool
		resp  bool
	}{
		{"nil message", nil, false, false, false},
		{"empty non-nil id with method", &Message{JSONRPC: "2.0", ID: json.RawMessage{}, Method: "ping"}, false, true, false},
		{"nil id with method", &Message{JSONRPC: "2.0", Method: "ping"}, false, true, false},
		{"null id with method", &Message{JSONRPC: "2.0", ID: json.RawMessage("null"), Method: "ping"}, true, false, false},
		{"empty non-nil id with result", &Message{JSONRPC: "2.0", ID: json.RawMessage{}, Result: json.RawMessage("1")}, false, false, false},
		{"empty non-nil result without error", &Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: json.RawMessage{}}, false, false, false},
		{"empty non-nil result with error", &Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: json.RawMessage{}, Error: &Error{Code: -1, Message: "x"}}, false, false, true},
		{"non-empty result and error", &Message{JSONRPC: "2.0", ID: json.RawMessage("1"), Result: json.RawMessage("null"), Error: &Error{Code: -1, Message: "x"}}, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.msg.IsRequest(); got != tc.req {
				t.Errorf("IsRequest = %v; want %v", got, tc.req)
			}
			if got := tc.msg.IsNotification(); got != tc.notif {
				t.Errorf("IsNotification = %v; want %v", got, tc.notif)
			}
			if got := tc.msg.IsResponse(); got != tc.resp {
				t.Errorf("IsResponse = %v; want %v", got, tc.resp)
			}
		})
	}
}

func TestDecodeDeeplyNested1MiB(t *testing.T) {
	t.Run("nested arrays", func(t *testing.T) {
		wire := strings.Repeat("[", 1<<19) + strings.Repeat("]", 1<<19)
		if len(wire) != DefaultLimits.MaxBytes {
			t.Fatalf("unexpected input length %d", len(wire))
		}
		m, err := Decode([]byte(wire), DefaultLimits)
		if m != nil || !errors.Is(err, ErrTooDeep) {
			t.Fatalf("Decode = %#v, %v; want nil, %v", m, err, ErrTooDeep)
		}
	})

	t.Run("nested objects in params", func(t *testing.T) {
		const prefix = `{"jsonrpc":"2.0","method":"ping","params":`
		levels := (DefaultLimits.MaxBytes - len(prefix) - 2) / 6
		var b strings.Builder
		b.Grow(DefaultLimits.MaxBytes)
		b.WriteString(prefix)
		for i := 0; i < levels; i++ {
			b.WriteString(`{"a":`)
		}
		b.WriteByte('0')
		for i := 0; i < levels; i++ {
			b.WriteByte('}')
		}
		b.WriteByte('}')
		for b.Len() < DefaultLimits.MaxBytes {
			b.WriteByte(' ')
		}
		m, err := Decode([]byte(b.String()), DefaultLimits)
		if m != nil || !errors.Is(err, ErrTooDeep) {
			t.Fatalf("Decode = %#v, %v; want nil, %v", m, err, ErrTooDeep)
		}
	})

	t.Run("valid 1 MiB at max depth", func(t *testing.T) {
		d := DefaultLimits.MaxDepth - 1
		body := `{"jsonrpc":"2.0","id":1,"result":` + strings.Repeat("[", d) + "0" + strings.Repeat("]", d) + "}"
		wire := body + strings.Repeat(" ", DefaultLimits.MaxBytes-len(body))
		m, err := Decode([]byte(wire), DefaultLimits)
		if err != nil || m == nil || !m.IsResponse() {
			t.Fatalf("Decode = %#v, %v; want valid response", m, err)
		}
	})
}

func TestNegativeLimits(t *testing.T) {
	const ping = `{"jsonrpc":"2.0","method":"ping"}`
	for _, tc := range []struct {
		name string
		wire string
		lim  Limits
		want error
	}{
		{"negative max bytes", ping, Limits{MaxBytes: -1}, ErrTooLarge},
		{"min int max bytes", ping, Limits{MaxBytes: math.MinInt}, ErrTooLarge},
		{"negative max bytes empty", "", Limits{MaxBytes: -1}, ErrTooLarge},
		{"negative max depth", ping, Limits{MaxDepth: -1}, ErrTooDeep},
		{"min int max depth", ping, Limits{MaxDepth: math.MinInt}, ErrTooDeep},
		{"both negative", ping, Limits{MaxBytes: -1, MaxDepth: -1}, ErrTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Decode([]byte(tc.wire), tc.lim)
			if m != nil || !errors.Is(err, tc.want) {
				t.Fatalf("Decode = %#v, %v; want nil, %v", m, err, tc.want)
			}
		})
	}
}

func FuzzDecode(f *testing.F) {
	for _, seed := range []string{
		`{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"q":"<&>"}}`,
		`{"jsonrpc":"2.0","method":"ping"}`,
		`{"jsonrpc":"2.0","id":9007199254740993,"result":null}`,
		`{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"denied"}}`,
		`{"jsonrpc":"2.0","method":"ping","params":[{"x":1,"\u0078":2}]}`,
		`{"jsonrpc":"2.0","id":1,"result":"\uD83D\uDE00"}`,
		`{"jsonrpc":"2.0","id":1,"result":{"😀":1,"\uD83D\uDE00":2}}`,
		`{"jsonrpc":"2.0","id":1,"result":"\uD800"}`,
		`{"jsonrpc":"2.0","id":1,"result":"\uDC00\uD800"}`,
		`{"jsonrpc":"2.0","method":"ping\u0000"}`,
		"\x00\xff", "}", "",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		m, err := Decode(line, DefaultLimits)
		if err != nil {
			if m != nil {
				t.Fatal("rejected input returned a message")
			}
			return
		}
		if !json.Valid(line) || !(m.IsRequest() || m.IsNotification() || m.IsResponse()) {
			t.Fatal("accepted invalid message")
		}
		wire, err := Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Decode(wire, Limits{MaxBytes: len(wire), MaxDepth: DefaultLimits.MaxDepth})
		if err != nil {
			t.Fatal(err)
		}
		stable, err := Encode(again)
		if err != nil || !bytes.Equal(wire, stable) {
			t.Fatalf("unstable round trip: %v", err)
		}
	})
}
