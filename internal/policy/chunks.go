package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"unicode"
)

// Chunked-exfiltration detection.
//
// A caller can split a watched secret over several argument fields, in any order, with
// delimiters in between, or over several consecutive calls. Plain substring matching
// cannot see that, so for every watched pattern this file asks whether the pattern can be
// assembled from the strings the call supplies:
//
//   - chain cover: the normalized pattern is a suffix of one field, followed by whole
//     fields, followed by a prefix of another field (fields may be used in any order);
//   - shingle cover: every 6-byte shingle of the normalized pattern occurs somewhere in
//     the fields.
//
// Normalization lowercases ASCII and drops everything but letters and digits, so
// delimiters inserted between chunks do not help.
//
// Cross-call splitting is bounded by a per-session egress buffer holding the last
// egressBufferBytes of normalized string data from allowed sink calls; those fields are
// checked together with the current call's fields.
//
// Residual limits (documented in README.md): data split over more calls than fit in the
// buffer window, chunks transformed individually (for example each chunk encoded with a
// different scheme), secrets whose normalized form exceeds maxChunkPatternLen and sessions
// holding more than maxChunkPatterns patterns (the result is then unreadable and every
// later sink call is denied) are only checked by the exact-match and wire-order checks. A call whose string data (with the egress buffer) exceeds
// maxChunkFieldBytes is denied as secret_egress while any secret is being watched.
const (
	egressBufferBytes   = 4096
	maxChunkPatterns    = 65536 // ~8 patterns per distinct token: fits protected files of several thousand lines
	maxChunkPatternLen  = 64 << 10
	maxChainLen         = 512
	maxChunkFieldBytes  = 64 << 10
	maxAffixLen         = 512
	shingleLen          = 6
	minNormalizedSecret = minSecretLen
)

// normalizeChunk lowercases ASCII and keeps only letters, digits and non-ASCII bytes.
func normalizeChunk(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == unicode.ReplacementChar:
			b.WriteRune(r)
		case r < 0x80:
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
				b.WriteByte(byte(r))
			case r >= 'A' && r <= 'Z':
				b.WriteByte(byte(r) + ('a' - 'A'))
			}
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (w *secretSet) addChunk(p string) {
	if len(p) > maxChunkPatternLen*2 {
		return
	}
	n := normalizeChunk(p)
	if len(n) < minNormalizedSecret || len(n) > maxChunkPatternLen {
		return
	}
	if _, dup := w.chunkPatterns[n]; dup {
		return
	}
	if len(w.chunkPatterns) >= maxChunkPatterns {
		// A pattern was dropped, so chunked egress of it can no longer be detected: the
		// result is treated as unreadable (fail closed).
		w.incomplete = true
		return
	}
	if w.chunkPatterns == nil {
		w.chunkPatterns = make(map[string]struct{})
	}
	w.chunkPatterns[n] = struct{}{}
}

// callFields returns the normalized string data of a call: every key and value, plus the
// normalized form of each after decoding to a fixed point.
func callFields(args map[string]any) []string {
	var out []string
	var walk func(v any, depth int)
	add := func(s string) {
		if s == "" {
			return
		}
		if n := normalizeChunk(s); n != "" {
			out = append(out, n)
		}
		if strings.ContainsAny(s, `%+\`) {
			cur := s
			for i := 0; i < maxURLUnescapeRounds; i++ {
				next := unescapeBackslash(unescape(strings.ReplaceAll(cur, "+", " ")))
				if next == cur {
					break
				}
				cur = next
			}
			if cur != s {
				if n := normalizeChunk(cur); n != "" {
					out = append(out, n)
				}
			}
		}
	}
	walk = func(v any, depth int) {
		if depth > maxJSONDepth+1 {
			return
		}
		switch v := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			slices.Sort(keys) // Stable order: the scan budget must cut the same fields every time.
			for _, k := range keys {
				add(k)
				walk(v[k], depth+1)
			}
		case []any:
			for _, item := range v {
				walk(item, depth+1)
			}
		case string:
			add(v)
		case json.Number:
			add(v.String())
		}
	}
	walk(args, 0)
	return out
}

type fieldIndex struct {
	whole    map[string]struct{}
	lens     []int
	prefixes map[string]struct{}
	suffixes map[string]struct{}
	shingles map[string]struct{}
	bytes    [256]bool
	// lastBytes marks the final byte of every field: a chain can only start with a pattern
	// whose first byte is one of them.
	lastBytes [256]bool
	// lastPairs holds the last two bytes of every field and tailTriples every 3-byte window
	// in the last maxAffixLen bytes of a field (see chunkIndex).
	lastPairs   map[uint16]struct{}
	tailTriples map[uint32]struct{}
}

// newFieldIndex indexes fields until maxChunkFieldBytes is spent. complete is false when a
// field had to be skipped, in which case the index cannot clear anything.
func newFieldIndex(fields []string) (ix *fieldIndex, complete bool) {
	ix = &fieldIndex{
		whole:    make(map[string]struct{}),
		prefixes: make(map[string]struct{}),
		suffixes: make(map[string]struct{}),
		shingles: make(map[string]struct{}),

		lastPairs:   make(map[uint16]struct{}),
		tailTriples: make(map[uint32]struct{}),
	}
	complete = true
	seenLen := make(map[int]struct{})
	budget := maxChunkFieldBytes
	for _, f := range fields {
		if _, dup := ix.whole[f]; dup {
			continue
		}
		if len(f) > budget {
			complete = false
			break
		}
		budget -= len(f)
		if len(f) <= maxAffixLen {
			ix.whole[f] = struct{}{}
			if _, ok := seenLen[len(f)]; !ok {
				seenLen[len(f)] = struct{}{}
				ix.lens = append(ix.lens, len(f))
			}
		}
		for i := 0; i < len(f); i++ {
			ix.bytes[f[i]] = true
		}
		if len(f) > 0 {
			ix.lastBytes[f[len(f)-1]] = true
		}
		if len(f) >= 2 {
			ix.lastPairs[k2(f, len(f)-2)] = struct{}{}
		}
		for i := max(0, len(f)-maxAffixLen); i+3 <= len(f); i++ {
			ix.tailTriples[k3(f, i)] = struct{}{}
		}
		for r := 1; r <= len(f) && r <= maxAffixLen; r++ {
			ix.prefixes[f[:r]] = struct{}{}
			ix.suffixes[f[len(f)-r:]] = struct{}{}
		}
		for i := 0; i+shingleLen <= len(f); i++ {
			ix.shingles[f[i:i+shingleLen]] = struct{}{}
		}
	}
	return ix, complete
}

func (ix *fieldIndex) covers(s string) bool {
	for i := 0; i < len(s); i++ {
		if !ix.bytes[s[i]] {
			return false
		}
	}
	all := true
	for i := 0; i+shingleLen <= len(s); i++ {
		if _, ok := ix.shingles[s[i:i+shingleLen]]; !ok {
			all = false
			break
		}
	}
	if all {
		return true
	}
	n := len(s)
	if n > maxChainLen {
		return false
	}
	reach := make([]bool, n+1)
	started := false
	for r := 1; r <= n && r <= maxAffixLen; r++ {
		if _, ok := ix.suffixes[s[:r]]; ok {
			reach[r] = true
			started = true
		}
	}
	if !started {
		return false
	}
	for p := 1; p < n; p++ {
		if !reach[p] {
			continue
		}
		if _, ok := ix.prefixes[s[p:]]; ok {
			return true
		}
		for _, l := range ix.lens {
			if p+l <= n {
				if _, ok := ix.whole[s[p:p+l]]; ok {
					reach[p+l] = true
				}
			}
		}
	}
	return reach[n]
}

// chunked reports whether a watched secret can be assembled from fields. It also reports
// true when the fields exceed the scan budget and could not be fully inspected.
func (w *secretSet) chunked(fields []string) bool {
	if len(w.chunkPatterns) == 0 || len(fields) == 0 {
		return false
	}
	ix, complete := newFieldIndex(fields)
	if !complete {
		// The scan budget ran out before every field was indexed: the call cannot be
		// cleared, so fail closed (secret_egress).
		return true
	}
	if ci := w.idxChunk(); ci != nil {
		return ci.anyCovered(ix)
	}
	for p := range w.chunkPatterns {
		if ix.covers(p) {
			return true
		}
	}
	return false
}

// chunkIndex groups chunk patterns by their first shingle and by their first 1, 2 and 3
// bytes, so that only patterns that can possibly be covered by the fields are examined.
//
// A pattern is covered either by shingles (then its first shingle occurs in the fields) or
// by a chain, which starts with a suffix of some field equal to pattern[:r], r >= 1:
//   - r == 1: the first byte is the last byte of a field;
//   - r == 2: the first two bytes are the last two bytes of a field;
//   - r >= 3: the first three bytes occur inside the last maxAffixLen bytes of a field.
type chunkIndex struct {
	n         int
	byShingle map[string][]string
	short     []string
	first1    [256][]string
	first2    map[uint16][]string
	first3    map[uint32][]string
}

func k2(s string, i int) uint16 { return uint16(s[i]) | uint16(s[i+1])<<8 }
func k3(s string, i int) uint32 {
	return uint32(s[i]) | uint32(s[i+1])<<8 | uint32(s[i+2])<<16
}

func buildChunkIndex(set map[string]struct{}) *chunkIndex {
	ci := &chunkIndex{
		n:         len(set),
		byShingle: make(map[string][]string, len(set)),
		first2:    make(map[uint16][]string),
		first3:    make(map[uint32][]string, len(set)),
	}
	for p := range set {
		if len(p) < shingleLen {
			// Cannot happen (patterns are at least minNormalizedSecret long); keep the
			// pattern checkable regardless.
			ci.short = append(ci.short, p)
			continue
		}
		ci.byShingle[p[:shingleLen]] = append(ci.byShingle[p[:shingleLen]], p)
		ci.first1[p[0]] = append(ci.first1[p[0]], p)
		ci.first2[k2(p, 0)] = append(ci.first2[k2(p, 0)], p)
		ci.first3[k3(p, 0)] = append(ci.first3[k3(p, 0)], p)
	}
	return ci
}

// anyCovered reports whether some indexed pattern is covered by the fields.
func (ci *chunkIndex) anyCovered(ix *fieldIndex) bool {
	for _, p := range ci.short {
		if ix.covers(p) {
			return true
		}
	}
	for sh := range ix.shingles {
		for _, p := range ci.byShingle[sh] {
			if ix.covers(p) {
				return true
			}
		}
	}
	for b := 0; b < 256; b++ {
		if !ix.lastBytes[b] {
			continue
		}
		for _, p := range ci.first1[b] {
			if ix.covers(p) {
				return true
			}
		}
	}
	for k := range ix.lastPairs {
		for _, p := range ci.first2[k] {
			if ix.covers(p) {
				return true
			}
		}
	}
	for k := range ix.tailTriples {
		for _, p := range ci.first3[k] {
			if ix.covers(p) {
				return true
			}
		}
	}
	return false
}

// recordEgress appends the call's fields to the session's bounded egress buffer.
// The caller holds s.mu for writing.
func (s *Session) recordEgress(fields []string) {
	for _, f := range fields {
		if len(f) > egressBufferBytes {
			f = f[len(f)-egressBufferBytes:]
		}
		s.egress = append(s.egress, f)
		s.egressBytes += len(f)
	}
	// Trim only the excess from the oldest fields: a fragment still inside the window
	// must survive even when its field started before it.
	excess := s.egressBytes - egressBufferBytes
	drop := 0
	for excess > 0 && drop < len(s.egress) {
		oldest := s.egress[drop]
		if len(oldest) <= excess {
			excess -= len(oldest)
			s.egressBytes -= len(oldest)
			drop++
			continue
		}
		s.egress[drop] = oldest[excess:]
		s.egressBytes -= excess
		excess = 0
	}
	if drop > 0 {
		s.egress = append([]string(nil), s.egress[drop:]...)
	}
}
