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
	// Decoding runs to a fixed point. A string still changing after this many rounds is
	// treated as carrying a secret (fail closed) instead of being inspected further.
	maxURLUnescapeRounds = 16
)

// Patterns are derived once at observation time and never included in decisions.
type secretSet struct {
	patterns    map[string]struct{}
	hexPatterns map[string]struct{}
	// encPatterns holds the base64 substrings of patterns. Unlike patterns they are also
	// matched after whitespace, colons and commas are stripped from the text.
	encPatterns map[string]struct{}
	// chunkPatterns are the normalized forms (see normalizeChunk) used by chunk detection.
	chunkPatterns map[string]struct{}
	// incomplete is set when observation could not inspect all of a result (embedded JSON
	// candidates beyond the attempt limit). The session then treats the result as unreadable.
	incomplete bool
	// b64Budget and b64Bytes bound the base64 decoding of one observe call.
	b64Budget int
	b64Bytes  int
}

func (w *secretSet) empty() bool {
	return len(w.patterns) == 0 && len(w.hexPatterns) == 0
}

const (
	maxBase64Decodes    = 256
	maxBase64DecodeSize = 4 << 20
	minBase64Candidate  = 12
)

func (w *secretSet) observe(v any) {
	w.b64Budget, w.b64Bytes = maxBase64Decodes, maxBase64DecodeSize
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
		// Secrets are often embedded as key:value, KEY="value";, scheme://user:value@host
		// or inside quoted/escaped JSON, so every token between delimiters is watched too.
		for _, tok := range strings.FieldsFunc(line, isSecretDelimiter) {
			w.addSecret(tok)
		}
	}

	if depth < maxSecretDecodeDepth {
		w.observeEmbeddedJSON(s, depth)
		w.observeBase64(s, depth)
	}
}

// observeBase64 decodes valid standard or URL-safe base64 (padded or not, optionally
// wrapped by whitespace) found in s, either as the whole value or as a token, and observes
// the decoded text so a secret inside an MCP resource blob or image/audio data is watched.
// Decoded data that is not valid UTF-8 cannot be a text secret and is skipped.
func (w *secretSet) observeBase64(s string, depth int) {
	try := func(c string) {
		if len(c) < minBase64Candidate {
			return
		}
		dec, ok := decodeBase64(c)
		if !ok || len(dec) < minSecretLen || !utf8.Valid(dec) {
			return
		}
		if w.b64Budget <= 0 || len(dec) > w.b64Bytes {
			w.incomplete = true // Decoding budget exhausted: the rest was not inspected.
			return
		}
		w.b64Budget--
		w.b64Bytes -= len(dec)
		w.observeString(string(dec), depth+1)
	}
	whole := strings.Join(strings.Fields(s), "")
	try(whole)
	for _, tok := range strings.Fields(s) {
		if tok != whole {
			try(tok)
		}
	}
}

func decodeBase64(c string) ([]byte, bool) {
	c = strings.TrimRight(c, "=")
	if len(c)%4 == 1 {
		return nil, false
	}
	for i := 0; i < len(c); i++ {
		ch := c[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			ch == '+' || ch == '/' || ch == '-' || ch == '_') {
			return nil, false
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if dec, err := enc.DecodeString(c); err == nil {
			return dec, true
		}
	}
	return nil, false
}

func isSecretDelimiter(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(`:=,;'"()[]{}<>@#\&`, r)
}

const maxEmbeddedJSONAttempts = 128

// observeEmbeddedJSON decodes a JSON value starting at any '{' or '[' of s (and a whole
// quoted string), so JSON wrapped in prefixed or suffixed text is still inspected.
func (w *secretSet) observeEmbeddedJSON(s string, depth int) {
	if trimmed := strings.TrimSpace(s); len(trimmed) >= 2 && trimmed[0] == '"' &&
		utf8.ValidString(trimmed) && json.Valid([]byte(trimmed)) {
		var nested any
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if dec.Decode(&nested) == nil {
			w.observeDepth(nested, depth+1)
		}
	}
	attempts := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '{' && s[i] != '[' {
			continue
		}
		if attempts >= maxEmbeddedJSONAttempts {
			// Candidates remain that were never decoded: the secret may sit behind them.
			w.incomplete = true
			return
		}
		attempts++
		dec := json.NewDecoder(strings.NewReader(s[i:]))
		dec.UseNumber()
		var nested any
		if dec.Decode(&nested) == nil {
			w.observeDepth(nested, depth+1)
			// Brackets inside the decoded value were observed with it.
			i += int(dec.InputOffset()) - 1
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
	w.addChunk(s)
	w.addChunk(hexKey)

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
			if w.encPatterns == nil {
				w.encPatterns = make(map[string]struct{})
			}
			w.encPatterns[encoded[start:end]] = struct{}{}
			w.addChunk(encoded[start:end])
		}
	}
}

var percentEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

func unescape(s string) string {
	if strings.Contains(s, "%") {
		if decoded, err := url.PathUnescape(s); err == nil {
			s = decoded
		} else {
			// Arguments can contain free text. An unrelated literal '%' must not
			// prevent valid escapes elsewhere in the same string from being inspected.
			s = percentEscape.ReplaceAllStringFunc(s, func(escape string) string {
				decoded, _ := url.PathUnescape(escape)
				return decoded
			})
		}
	}
	return s
}

// unescapeBackslash removes the escapes that JSON-in-text and shell quoting add around
// otherwise ordinary characters: \/ \" \' and \\.
func unescapeBackslash(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '/' || s[i+1] == '"' || s[i+1] == '\'' || s[i+1] == '\\') {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// stripEncodingDelimiters drops whitespace, colons, commas and semicolons, and 0x/\x prefixes,
// so hex or base64 text split by delimiters ("73:65:63", wrapped base64) still matches.
func stripEncodingDelimiters(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ':' || c == ',' || c == ';' || c == ' ' || c == '\t' || c == '\r' || c == '\n':
			continue
		case (c == '0' || c == '\\') && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') && (c == '\\' || i == 0 || !isHexDigit(s[i-1])):
			i++
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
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

// matchEncoded matches hex and base64 forms of a secret that were split by delimiters
// (colon-separated hex, 0x-prefixed bytes, line-wrapped base64).
func (w *secretSet) matchEncoded(s string) bool {
	if len(w.hexPatterns) == 0 && len(w.encPatterns) == 0 {
		return false
	}
	stripped := stripEncodingDelimiters(s)
	if stripped == s {
		return false
	}
	lower := strings.Map(lowerASCII, stripped)
	for hp := range w.hexPatterns {
		if strings.Contains(lower, hp) {
			return true
		}
	}
	for ep := range w.encPatterns {
		if strings.Contains(stripped, ep) {
			return true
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
	for round := 0; round <= maxURLUnescapeRounds; round++ {
		changed := false
		// Percent-decoding and backslash-unescaping are separate steps so that the
		// intermediate text (e.g. %5C%22 decoding to \") is inspected too.
		for _, step := range []func(string) string{unescape, unescapeBackslash} {
			if next := step(curPath); next != curPath {
				curPath = next
				changed = true
				if w.checkStringVariant(curPath, depth) {
					return true
				}
				if strings.Contains(curPath, "+") && w.checkStringVariant(strings.ReplaceAll(curPath, "+", " "), depth) {
					return true
				}
			}
			if next := step(strings.ReplaceAll(curQuery, "+", " ")); next != curQuery {
				curQuery = next
				changed = true
				if curQuery != curPath && w.checkStringVariant(curQuery, depth) {
					return true
				}
				if strings.Contains(curQuery, "+") && w.checkStringVariant(strings.ReplaceAll(curQuery, "+", " "), depth) {
					return true
				}
			}
		}
		if !changed {
			return false
		}
	}
	// Still decoding after the round limit: it cannot be cleared, so fail closed.
	return true
}

func (w *secretSet) checkStringVariant(s string, depth int) bool {
	if w.matchText(s) || w.matchEncoded(s) {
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

// inArgs reports whether the call's arguments carry a watched secret. fields are the
// call's normalized strings (callFields) and buffered the session's recent egress data.
func (w *secretSet) inArgs(args map[string]any, raw json.RawMessage, fields, buffered []string) bool {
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
	all := make([]string, 0, len(fields)+len(buffered))
	all = append(all, fields...)
	all = append(all, buffered...)
	return w.chunked(all)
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
