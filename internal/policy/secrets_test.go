package policy

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestSecretEgress(t *testing.T) {
	const secret = "\uffff +/token?x" // Its base64 contains both '+' and '/' and needs padding.
	e := New(PolicyConfig{ToolOverrides: map[string]ToolOverride{"vault__get": {Role: RoleSensitiveReader}}})
	s := &Session{}
	reader := Call{Server: "vault", Tool: "get", Role: RoleTrusted, Annotations: json.RawMessage(`{"readOnlyHint":true}`)}
	e.ObserveResult(s, reader, raw(t, map[string]any{
		"metadata-key": []any{map[string]string{"text": secret}, "1234567", "12345678", 987654321},
	}))
	for _, tc := range []struct {
		name, value string
		rule        string
	}{
		{"literal", secret, "secret_egress"},
		{"std", base64.StdEncoding.EncodeToString([]byte(secret)), "secret_egress"},
		{"raw std", base64.RawStdEncoding.EncodeToString([]byte(secret)), "secret_egress"},
		{"url", base64.URLEncoding.EncodeToString([]byte(secret)), "secret_egress"},
		{"raw url", base64.RawURLEncoding.EncodeToString([]byte(secret)), "secret_egress"},
		{"query escape", url.QueryEscape(secret), "secret_egress"},
		{"path escape", url.PathEscape(secret), "secret_egress"},
		{"mixed escapes", strings.ReplaceAll(url.QueryEscape(secret), "%2F", "%2f"), "secret_egress"},
		{"eight bytes", "12345678", "secret_egress"},
		{"seven bytes", "1234567", ""},
		{"short encoded", base64.StdEncoding.EncodeToString([]byte("1234567")), ""},
		{"result key", "metadata-key", ""},
		{"result number", "987654321", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := raw(t, map[string]any{"data": []string{"prefix 100% " + tc.value + " suffix"}})
			c := Call{Server: "vault", Role: RoleTrusted, Args: args}
			check(t, e, s, c, tc.rule)
			d := e.CheckCall(s, c)
			if strings.Contains(d.Reason, secret) || strings.Contains(d.Reason, tc.value) {
				t.Fatal("reason disclosed a watched value")
			}
		})
	}
	for _, args := range []json.RawMessage{
		raw(t, map[string]bool{secret: true}),
		json.RawMessage(`{"value":"\u0031\u0032345678"}`),
		json.RawMessage(`{"value":12345678}`),
	} {
		check(t, e, s, Call{Server: "other", Role: RoleSink, Args: args}, "secret_egress")
	}
	check(t, e, &Session{}, Call{Server: "other", Role: RoleSink, Args: raw(t, map[string]string{"text": secret})}, "")
}

func TestSecretEgressBypasses(t *testing.T) {
	e := New(PolicyConfig{})

	t.Run("multiline KEY=VALUE and whitespace tokens", func(t *testing.T) {
		s := &Session{}
		envContent := "KEY=secret12345\nX=1\nQUOTED=\"quotedSecret99\"\nAuthorization: Bearer bearerToken1234\n"
		e.ObserveResult(s, Call{Server: "vault", Role: RoleSensitiveReader}, raw(t, map[string]any{
			"content": []any{map[string]string{"text": envContent}},
		}))
		for _, tc := range []struct {
			name string
			val  string
			rule string
		}{
			{"extracted env value", "secret12345", "secret_egress"},
			{"extracted env line", "KEY=secret12345", "secret_egress"},
			{"extracted quoted env value", "quotedSecret99", "secret_egress"},
			{"extracted whitespace token", "bearerToken1234", "secret_egress"},
			{"short line not watched", "X=1", ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: raw(t, map[string]string{"body": tc.val})}, tc.rule)
			})
		}
	})

	t.Run("encodings nested escapes and cross-field chunking", func(t *testing.T) {
		const secret = "secret12345"
		const specialSecret = "sec/ret+1234 5?"
		s := &Session{}
		e.ObserveResult(s, Call{Server: "vault", Role: RoleSensitiveReader}, raw(t, map[string]any{
			"content": []any{
				map[string]string{"text": "KEY=" + secret + "\nX=1"},
				map[string]string{"text": specialSecret},
			},
		}))

		b64Std := base64.StdEncoding.EncodeToString([]byte(secret))
		hexLower := hex.EncodeToString([]byte(secret))
		specialHexLower := hex.EncodeToString([]byte(specialSecret))
		specialHexUpper := strings.ToUpper(specialHexLower)
		specialHexMixed := specialHexUpper[:12] + specialHexLower[12:]

		for _, tc := range []struct {
			name string
			args json.RawMessage
			rule string
		}{
			{"base64 offset 1 std", raw(t, map[string]string{"v": base64.StdEncoding.EncodeToString([]byte("A" + secret))}), "secret_egress"},
			{"base64 offset 2 std", raw(t, map[string]string{"v": base64.StdEncoding.EncodeToString([]byte("AB" + secret))}), "secret_egress"},
			{"base64 offset 1 raw std with suffix", raw(t, map[string]string{"v": base64.RawStdEncoding.EncodeToString([]byte("A" + secret + "Z"))}), "secret_egress"},
			{"base64 offset 2 raw url with suffix", raw(t, map[string]string{"v": base64.RawURLEncoding.EncodeToString([]byte("AB" + secret + "Z"))}), "secret_egress"},
			{"base64 offset 0 with suffix", raw(t, map[string]string{"v": base64.StdEncoding.EncodeToString([]byte(secret + "Z"))}), "secret_egress"},
			{"hex lowercase", raw(t, map[string]string{"v": hexLower}), "secret_egress"},
			{"hex uppercase", raw(t, map[string]string{"v": specialHexUpper}), "secret_egress"},
			{"hex mixed case", raw(t, map[string]string{"v": specialHexMixed}), "secret_egress"},
			{"double url-encoded percent", raw(t, map[string]string{"v": "%2573%2565%2563%2572%2565%257412345"}), "secret_egress"},
			{"triple url-encoded percent", raw(t, map[string]string{"v": "%252573%252565%252563%252572%252565%25257412345"}), "secret_egress"},
			{"double query-escaped special", raw(t, map[string]string{"v": url.QueryEscape(url.QueryEscape(specialSecret))}), "secret_egress"},
			{"double path-escaped special", raw(t, map[string]string{"v": url.PathEscape(url.PathEscape(specialSecret))}), "secret_egress"},
			{"nested json unicode escape", json.RawMessage(`{"payload":"{\"token\":\"\\u0073\\u0065\\u0063\\u0072\\u0065\\u007412345\"}"}`), "secret_egress"},
			{"double-nested json unicode escape", json.RawMessage(`{"payload":"\"\\\"\\\\u0073ecret12345\\\"\""}`), "secret_egress"},
			{"free-text unicode escape", json.RawMessage(`{"body":"prefix \\u0073\\u0065cret12345 suffix"}`), "secret_egress"},
			{"nested json duplicate key hiding secret", json.RawMessage(`{"payload":"{\"k\":\"\\u0073ecret12345\",\"k\":\"benign\"}"}`), "secret_egress"},
			{"cross-field chunking alphabetical", json.RawMessage(`{"a":"sec","b":"ret","c":"12345"}`), "secret_egress"},
			{"cross-field chunking reverse wire order", json.RawMessage(`{"z":"secret","a":"12345"}`), "secret_egress"},
			{"cross-field chunking nested and array", json.RawMessage(`{"x":{"p1":"secr"},"y":["et12","345"]}`), "secret_egress"},
			{"cross-field chunking base64", raw(t, map[string]string{"a": b64Std[:6], "b": b64Std[6:]}), "secret_egress"},
			{"cross-field chunking hex", raw(t, map[string]string{"a": hexLower[:8], "b": hexLower[8:]}), "secret_egress"},
			{"key-value chunking", json.RawMessage(`{"secret":"12345"}`), "secret_egress"},
			{"benign multi-field call allowed", json.RawMessage(`{"a":"hello","b":"world"}`), ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				check(t, e, s, Call{Server: "other", Role: RoleTrusted, Args: tc.args}, tc.rule)
			})
		}
	})
}

func FuzzContainsSecret(f *testing.F) {
	f.Add("short", "public")
	f.Add("12345678", "")
	f.Add("\uffff +/token?x", "prefix 100% ")
	f.Add("a\x00b?c+d/e", "雪")
	f.Fuzz(func(t *testing.T, secret, prefix string) {
		var w secretSet
		w.observe(secret)
		for _, s := range []string{
			secret,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.RawStdEncoding.EncodeToString([]byte(secret)),
			base64.URLEncoding.EncodeToString([]byte(secret)),
			base64.RawURLEncoding.EncodeToString([]byte(secret)),
			base64.StdEncoding.EncodeToString([]byte("A" + secret)),
			base64.StdEncoding.EncodeToString([]byte("AB" + secret)),
			hex.EncodeToString([]byte(secret)),
			strings.ToUpper(hex.EncodeToString([]byte(secret))),
			url.PathEscape(secret),
			url.QueryEscape(secret),
			url.QueryEscape(url.QueryEscape(secret)),
		} {
			if w.containsSecret(prefix+" "+s+"!") != (len(secret) >= 8) {
				t.Fatal("watchset did not respect the length threshold or encoding")
			}
		}
	})
}
