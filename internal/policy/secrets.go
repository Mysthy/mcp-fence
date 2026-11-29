package policy

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// Patterns are derived once at observation time and never included in decisions.
type secretSet map[string]struct{}

func (w secretSet) observe(v any) {
	switch v := v.(type) {
	case map[string]any:
		for _, item := range v {
			w.observe(item)
		}
	case []any:
		for _, item := range v {
			w.observe(item)
		}
	case string:
		if len(v) < 8 {
			return
		}
		w[v] = struct{}{}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
		} {
			w[enc.EncodeToString([]byte(v))] = struct{}{}
		}
	}
}

var percentEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

func unescape(s string) string {
	if decoded, err := url.PathUnescape(s); err == nil {
		return decoded
	}
	// Arguments can contain free text. An unrelated literal '%' must not
	// prevent valid escapes elsewhere in the same string from being inspected.
	return percentEscape.ReplaceAllStringFunc(s, func(escape string) string {
		decoded, _ := url.PathUnescape(escape)
		return decoded
	})
}

func (w secretSet) containsSecret(s string) bool {
	path, query := s, s
	if strings.ContainsAny(s, "%+") {
		path = unescape(s)
		query = path
		if strings.Contains(s, "+") {
			query = unescape(strings.ReplaceAll(s, "+", " "))
		}
	}
	for pattern := range w {
		if strings.Contains(s, pattern) || (path != s && strings.Contains(path, pattern)) ||
			(query != path && strings.Contains(query, pattern)) {
			return true
		}
	}
	return false
}

func (w secretSet) inArgs(v any) bool {
	if len(w) == 0 {
		return false
	}
	switch v := v.(type) {
	case map[string]any:
		for key, item := range v {
			if w.containsSecret(key) || w.inArgs(item) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if w.inArgs(item) {
				return true
			}
		}
	case string:
		return w.containsSecret(v)
	case json.Number:
		return w.containsSecret(v.String())
	}
	return false
}
