package lockfile

import (
	"bytes"
	"errors"
	"math"
	"strconv"
	"testing"
)

func TestCanonicalize(t *testing.T) {
	// Section 3.2.4 specifies the exact bytes for the primitives example.
	const primitives = `{
		"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
		"string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
		"literals": [null, true, false]
	}`
	for _, tc := range []struct{ name, input, want string }{
		{"RFC primitives", primitives, `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`},
		{"RFC UTF-16 order", `{"\u20ac":4,"\r":0,"\ufb33":6,"1":1,"\ud83d\ude00":5,"\u0080":2,"\u00f6":3}`,
			"{\"\\r\":0,\"1\":1,\"\u0080\":2,\"ö\":3,\"€\":4,\"😀\":5,\"דּ\":6}"},
		{"nested keys and arrays", `[{"aa":2,"":0,"a":1},[false,null,true],{}]`, `[{"":0,"a":1,"aa":2},[false,null,true],{}]`},
		{"no normalization", `{"\u00e9":1,"e\u0301":2}`, "{\"e\u0301\":2,\"é\":1}"},
		{"minimal escapes", `"\u0000\u001F\u0008\u0009\u000a\u000c\u000d\u0022\u005c\/<>&\u2028\u2029"`,
			`"\u0000\u001f\b\t\n\f\r\"\\/<>&` + "\u2028\u2029\""},
		{"escaped backslash", `"\\uD800"`, `"\\uD800"`},
		{"replacement character", `"\uFFFD"`, `"�"`},
		{"underflow", `-1e-999`, `0`},
		{"negative zero", `-0`, `0`},
		{"negative 1e21", `-1e21`, `-1e+21`},
		{"negative 1e-7", `-1e-7`, `-1e-7`},
		{"UTF-16 boundary order", `{"\ue000":4,"\udbff\udfff":3,"\ud800\udc00":2,"\ud7ff":1}`,
			"{\"\ud7ff\":1,\"\U00010000\":2,\"\U0010ffff\":3,\"\ue000\":4}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonicalize([]byte(tc.input))
			if err != nil || string(got) != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
			again, err := Canonicalize(got)
			if err != nil || !bytes.Equal(again, got) {
				t.Fatalf("canonicalizing twice gave %q, %v", again, err)
			}
		})
	}
}

func TestCanonicalizeRFC8785AppendixB(t *testing.T) {
	for _, tc := range []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"},
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0xbecbf647612f3696, "-0.0000033333333333333333"},
		{0x43143ff3c1cb0959, "1424953923781206.2"},
	} {
		t.Run(strconv.FormatUint(tc.bits, 16), func(t *testing.T) {
			input := strconv.FormatFloat(math.Float64frombits(tc.bits), 'e', 17, 64)
			got, err := Canonicalize([]byte(input))
			if err != nil || string(got) != tc.want {
				t.Fatalf("%s: got %q, %v; want %s", input, got, err, tc.want)
			}
		})
	}
}

func TestCanonicalizeInvalid(t *testing.T) {
	for _, input := range []string{
		``, `null null`, `[1,]`, `01`, `"\x40"`, `NaN`, `Infinity`, `-Infinity`, `1e309`,
		`{"a":[{"x":null,"\u0078":1}]}`, `{"😀":1,"\uD83D\uDE00":2}`,
		`"\udc00"`, `"\ud800"`, `"\ud800\u0000"`, `{"\ud800\\udc00":1}`,
		"\"\xff\"", "\"\xed\xa0\x80\"",
	} {
		t.Run(strconv.QuoteToASCII(input), func(t *testing.T) {
			got, err := Canonicalize([]byte(input))
			if got != nil || !errors.Is(err, ErrCanonical) {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}
