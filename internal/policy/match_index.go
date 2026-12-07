package policy

import "strings"

// Multi-pattern substring matching. A session can watch tens of thousands of patterns, and
// testing each with strings.Contains on every text variant dominated the cost of a call.
// The index keys every pattern by its first 4 bytes, so a text needs one lookup per
// position (behind a bitmap that rejects almost every position without touching a map).
//
// An index is built once after observation, under the session's write lock, and is only
// read afterwards. It records the size of the set it was built from; if the set has grown
// since (a direct addSecret call), the matchers fall back to the plain scan, so a stale
// index can never hide a pattern.

const (
	indexKeyLen   = 4
	indexBitsLog  = 16
	indexBitWords = (1 << indexBitsLog) / 64
)

type substrIndex struct {
	n     int // size of the source set at build time
	bits  [indexBitWords]uint64
	byKey map[uint32][]string
	short []string // patterns shorter than indexKeyLen
}

func keyAt(s string, i int) uint32 {
	return uint32(s[i]) | uint32(s[i+1])<<8 | uint32(s[i+2])<<16 | uint32(s[i+3])<<24
}

func keyBit(k uint32) uint32 { return (k * 2654435761) >> (32 - indexBitsLog) }

func buildSubstrIndex(set map[string]struct{}) *substrIndex {
	ix := &substrIndex{n: len(set), byKey: make(map[uint32][]string, len(set))}
	for p := range set {
		if len(p) < indexKeyLen {
			ix.short = append(ix.short, p)
			continue
		}
		k := keyAt(p, 0)
		ix.byKey[k] = append(ix.byKey[k], p)
		h := keyBit(k)
		ix.bits[h>>6] |= 1 << (h & 63)
	}
	return ix
}

// contains reports whether s contains any indexed pattern.
func (ix *substrIndex) contains(s string) bool {
	for _, p := range ix.short {
		if strings.Contains(s, p) {
			return true
		}
	}
	for i := 0; i+indexKeyLen <= len(s); i++ {
		k := keyAt(s, i)
		h := keyBit(k)
		if ix.bits[h>>6]&(1<<(h&63)) == 0 {
			continue
		}
		for _, p := range ix.byKey[k] {
			if strings.HasPrefix(s[i:], p) {
				return true
			}
		}
	}
	return false
}

type secretIndexes struct {
	patterns, hex, enc *substrIndex
	chunk              *chunkIndex
}

// reindex rebuilds the match indexes. The caller holds the session write lock (or owns the
// set exclusively).
func (w *secretSet) reindex() {
	w.idx = &secretIndexes{
		patterns: buildSubstrIndex(w.patterns),
		hex:      buildSubstrIndex(w.hexPatterns),
		enc:      buildSubstrIndex(w.encPatterns),
		chunk:    buildChunkIndex(w.chunkPatterns),
	}
}

func (w *secretSet) idxPatterns() *substrIndex {
	if w.idx != nil && w.idx.patterns.n == len(w.patterns) {
		return w.idx.patterns
	}
	return nil
}

func (w *secretSet) idxHex() *substrIndex {
	if w.idx != nil && w.idx.hex.n == len(w.hexPatterns) {
		return w.idx.hex
	}
	return nil
}

func (w *secretSet) idxEnc() *substrIndex {
	if w.idx != nil && w.idx.enc.n == len(w.encPatterns) {
		return w.idx.enc
	}
	return nil
}

func (w *secretSet) idxChunk() *chunkIndex {
	if w.idx != nil && w.idx.chunk.n == len(w.chunkPatterns) {
		return w.idx.chunk
	}
	return nil
}

func containsAny(ix *substrIndex, set map[string]struct{}, s string) bool {
	if ix != nil {
		return ix.contains(s)
	}
	for p := range set {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}
