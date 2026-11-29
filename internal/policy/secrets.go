package policy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	minSecretLen         = 8
	maxSecretDecodeDepth = 4
	maxURLUnescapeRounds = 3
)

// Patterns are derived once at observation time and never included in decisions.
type secretSet struct {
	patterns    map[string]struct{}
	hexPatterns map[string]struct{}
}

func (w *secretSet) empty() bool {
	return len(w.patterns) == 0 && len(w.hexPatterns) == 0
}

func (w *secretSet) observe(v any) {
	w.observeDepth(v, 0)
}

func (w *secretSet) observeDepth(v any, depth int) {
	if depth > maxSecretDecodeDepth {
		return
	}
	switch v := v.(type) {
	case map[string]any:
		for _, item := range v {
			w.observeDepth(item, depth)
		}
	case []any:
		for _, item := range v {
			w.observeDepth(item, depth)
		}
	case string:
		w.observeString(v, depth)
	}
}

func (w *secretSet) observeString(s string, depth int) {
	if len(s) < minSecretLen {
		return
	}
	w.addSecret(s)

	normalized := s
	if strings.Contains(normalized, "\r") {
		normalized = strings.ReplaceAll(normalized, "\r\n", "\n")
		normalized = strings.ReplaceAll(normalized, "\r", "\n")
	}
	for _, line := range strings.Split(normalized, "\n") {
		w.addSecret(line)
		trimmed := strings.TrimSpace(line)
		w.addSecret(trimmed)
		if _, rhs, ok := strings.Cut(trimmed, "="); ok {
			rhs = strings.TrimSpace(rhs)
			w.addSecret(rhs)
			w.addSecret(stripMatchingQuotes(rhs))
		}
		for _, tok := range strings.Fields(line) {
			w.addSecret(tok)
			w.addSecret(stripMatchingQuotes(tok))
			if _, rhs, ok := strings.Cut(tok, "="); ok {
				w.addSecret(rhs)
				w.addSecret(stripMatchingQuotes(rhs))
			}
		}
	}

	if depth < maxSecretDecodeDepth {
		trimmed := strings.TrimSpace(s)
		if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '"') &&
			utf8.ValidString(trimmed) && json.Valid([]byte(trimmed)) {
			var nested any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if dec.Decode(&nested) == nil {
				w.observeDepth(nested, depth+1)
			}
		}
	}
}

func stripMatchingQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func (w *secretSet) addSecret(s string) {
	if len(s) < minSecretLen {
		return
	}
	raw := []byte(s)
	hexKey := hex.EncodeToString(raw)
	if w.hexPatterns != nil {
		if _, exists := w.hexPatterns[hexKey]; exists {
			return
		}
	}
	if w.patterns == nil {
		w.patterns = make(map[string]struct{})
	}
	if w.hexPatterns == nil {
		w.hexPatterns = make(map[string]struct{})
	}
	w.hexPatterns[hexKey] = struct{}{}
	w.patterns[s] = struct{}{}

	// Add the invariant base64 substring for all 3 byte alignments (offset 0, 1, 2)
	// across both standard and URL-safe alphabets. Slicing to complete 6-bit groups
	// strictly inside the secret matches regardless of surrounding prefix or suffix bytes.
	for offset := 0; offset < 3; offset++ {
		buf := make([]byte, offset+len(raw))
		copy(buf[offset:], raw)
		start := (offset*8 + 5) / 6 // 0, 2, 3
		end := (len(buf) * 8) / 6
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			encoded := enc.EncodeToString(buf)
			w.patterns[encoded[start:end]] = struct{}{}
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

func unescapeJSONUnicode(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); {
		if i+6 <= len(s) && s[i] == '\\' && s[i+1] == 'u' {
			if v1, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
				r1 := rune(v1)
				if utf16.IsSurrogate(r1) && i+12 <= len(s) && s[i+6] == '\\' && s[i+7] == 'u' {
					if v2, err := strconv.ParseUint(s[i+8:i+12], 16, 16); err == nil {
						if combined := utf16.DecodeRune(r1, rune(v2)); combined != unicode.ReplacementChar {
							b.WriteRune(combined)
							i += 12
							changed = true
							continue
						}
					}
				}
				b.WriteRune(r1)
				i += 6
				changed = true
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	if !changed {
		return s
	}
	return b.String()
}

func (w *secretSet) matchText(s string) bool {
	for pattern := range w.patterns {
		if strings.Contains(s, pattern) {
			return true
		}
	}
	if len(w.hexPatterns) > 0 {
		lower := strings.Map(lowerASCII, s)
		for hp := range w.hexPatterns {
			if strings.Contains(lower, hp) {
				return true
			}
		}
	}
	return false
}

func (w *secretSet) containsSecret(s string) bool {
	if w.empty() {
		return false
	}
	return w.containsSecretDepth(s, 0)
}

func (w *secretSet) containsSecretDepth(s string, depth int) bool {
	if w.checkStringVariant(s, depth) {
		return true
	}
	curPath, curQuery := s, s
	for round := 0; round < maxURLUnescapeRounds; round++ {
		changed := false
		if strings.Contains(curPath, "%") {
			nextPath := unescape(curPath)
			if nextPath != curPath {
				curPath = nextPath
				changed = true
				if w.checkStringVariant(curPath, depth) {
					return true
				}
				if strings.Contains(curPath, "+") {
					if w.checkStringVariant(strings.ReplaceAll(curPath, "+", " "), depth) {
						return true
					}
				}
			}
		}
		if strings.ContainsAny(curQuery, "%+") {
			nextQuery := unescape(strings.ReplaceAll(curQuery, "+", " "))
			if nextQuery != curQuery {
				curQuery = nextQuery
				changed = true
				if curQuery != curPath && w.checkStringVariant(curQuery, depth) {
					return true
				}
				if strings.Contains(curQuery, "+") {
					if w.checkStringVariant(strings.ReplaceAll(curQuery, "+", " "), depth) {
						return true
					}
				}
			}
		}
		if !changed {
			break
		}
	}
	return false
}

func (w *secretSet) checkStringVariant(s string, depth int) bool {
	if w.matchText(s) {
		return true
	}
	if depth >= maxSecretDecodeDepth {
		return false
	}
	if strings.Contains(s, `\u`) {
		if u := unescapeJSONUnicode(s); u != s && w.containsSecretDepth(u, depth+1) {
			return true
		}
	}
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[' || trimmed[0] == '"') &&
		utf8.ValidString(trimmed) && json.Valid([]byte(trimmed)) {
		raw := []byte(trimmed)
		wireKeys, wireVals, wireAll := collectWireStrings(raw)
		for _, tok := range wireAll {
			if tok != s && w.containsSecretDepth(tok, depth+1) {
				return true
			}
		}
		if w.checkWireConcats(wireKeys, wireVals, wireAll, depth+1) {
			return true
		}
		var nested any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&nested) == nil {
			var sortedVals []string
			collectSortedValues(nested, &sortedVals)
			if w.checkJoined(sortedVals, depth+1) {
				return true
			}
		}
	}
	return false
}

func (w *secretSet) checkJoined(parts []string, depth int) bool {
	if len(parts) < 2 {
		return false
	}
	if w.containsSecretDepth(strings.Join(parts, ""), depth) {
		return true
	}
	return w.containsSecretDepth(strings.Join(parts, " "), depth)
}

func (w *secretSet) checkWireConcats(wireKeys, wireVals, wireAll []string, depth int) bool {
	if w.checkJoined(wireVals, depth) {
		return true
	}
	if w.checkJoined(wireKeys, depth) {
		return true
	}
	if len(wireKeys) > 0 && len(wireVals) > 0 && w.checkJoined(wireAll, depth) {
		return true
	}
	return false
}

func (w *secretSet) inArgs(args map[string]any, raw json.RawMessage) bool {
	if w.empty() {
		return false
	}
	if w.inValue(args, 0) {
		return true
	}
	var sortedVals []string
	collectSortedValues(args, &sortedVals)
	if w.checkJoined(sortedVals, 1) {
		return true
	}
	if len(raw) > 0 {
		wireKeys, wireVals, wireAll := collectWireStrings(raw)
		if w.checkWireConcats(wireKeys, wireVals, wireAll, 1) {
			return true
		}
	}
	return false
}

func (w *secretSet) inValue(v any, depth int) bool {
	switch v := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, key := range keys {
			if w.containsSecretDepth(key, depth) || w.inValue(v[key], depth) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if w.inValue(item, depth) {
				return true
			}
		}
	case string:
		return w.containsSecretDepth(v, depth)
	case json.Number:
		return w.containsSecretDepth(v.String(), depth)
	}
	return false
}

func collectSortedValues(v any, out *[]string) {
	switch v := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, key := range keys {
			collectSortedValues(v[key], out)
		}
	case []any:
		for _, item := range v {
			collectSortedValues(item, out)
		}
	case string:
		*out = append(*out, v)
	case json.Number:
		*out = append(*out, v.String())
	}
}

type jsonContainerState struct {
	isObj     bool
	expectKey bool
}

func collectWireStrings(raw []byte) (keys, vals, all []string) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var stack []jsonContainerState
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if n := len(stack); n > 0 && stack[n-1].isObj {
					stack[n-1].expectKey = true
				}
				stack = append(stack, jsonContainerState{
					isObj:     delim == '{',
					expectKey: delim == '{',
				})
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
			continue
		}
		isKey := false
		if n := len(stack); n > 0 && stack[n-1].isObj {
			isKey = stack[n-1].expectKey
			stack[n-1].expectKey = !isKey
		}
		var s string
		hasStr := false
		switch v := tok.(type) {
		case string:
			s = v
			hasStr = true
		case json.Number:
			s = v.String()
			hasStr = true
		}
		if !hasStr {
			continue
		}
		all = append(all, s)
		if isKey {
			keys = append(keys, s)
		} else {
			vals = append(vals, s)
		}
	}
	return keys, vals, all
}
