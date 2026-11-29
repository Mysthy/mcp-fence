package policy

import (
	"encoding/base64"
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

func FuzzContainsSecret(f *testing.F) {
	f.Add("short", "public")
	f.Add("12345678", "")
	f.Add("\uffff +/token?x", "prefix 100% ")
	f.Add("a\x00b?c+d/e", "雪")
	f.Fuzz(func(t *testing.T, secret, prefix string) {
		w := make(secretSet)
		w.observe(secret)
		for _, s := range []string{
			secret,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.RawStdEncoding.EncodeToString([]byte(secret)),
			base64.URLEncoding.EncodeToString([]byte(secret)),
			base64.RawURLEncoding.EncodeToString([]byte(secret)),
			url.PathEscape(secret),
			url.QueryEscape(secret),
		} {
			if w.containsSecret(prefix+" "+s+"!") != (len(secret) >= 8) {
				t.Fatal("watchset did not respect the length threshold or encoding")
			}
		}
	})
}
