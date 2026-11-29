package lockfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

var ErrCanonical = errors.New("invalid JCS input")

// Canonicalize returns the RFC 8785 representation of a single JSON value.
func Canonicalize(v []byte) ([]byte, error) {
	value, err := parseJSON(v)
	if err != nil {
		return nil, err
	}
	return appendCanonical(nil, value), nil
}

func parseJSON(data []byte) (any, error) {
	if !json.Valid(data) {
		return nil, fmt.Errorf("%w: invalid JSON syntax", ErrCanonical)
	}
	if !utf8.Valid(data) || !validSurrogates(data) {
		return nil, fmt.Errorf("%w: invalid Unicode", ErrCanonical)
	}
	return readValue(json.NewDecoder(bytes.NewReader(data)))
}

// encoding/json replaces unpaired surrogates with U+FFFD. Check escapes before
// decoding. json.Valid has already checked the length and digits of each escape.
func validSurrogates(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if data[i] != 'u' {
			continue
		}
		unit, _ := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		i += 4
		switch {
		case unit >= 0xd800 && unit <= 0xdbff:
			if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
				return false
			}
			low, _ := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
			if low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		case unit >= 0xdc00 && unit <= 0xdfff:
			return false
		}
	}
	return true
}

// Reading object members as tokens lets us reject duplicate decoded keys.
func readValue(dec *json.Decoder) (any, error) {
	token, err := dec.Token()
	if err != nil {
		// Syntax was checked earlier. A numeric token can still overflow binary64.
		return nil, fmt.Errorf("%w: value outside binary64 range", ErrCanonical)
	}
	switch token {
	case json.Delim('{'):
		obj := make(map[string]any)
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("%w: invalid property name", ErrCanonical)
			}
			key := keyToken.(string)
			if _, exists := obj[key]; exists {
				return nil, fmt.Errorf("%w: duplicate property name", ErrCanonical)
			}
			obj[key], err = readValue(dec)
			if err != nil {
				return nil, err
			}
		}
		_, _ = dec.Token() // closing brace, checked by json.Valid
		return obj, nil
	case json.Delim('['):
		var items []any
		for dec.More() {
			item, err := readValue(dec)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		_, _ = dec.Token() // closing bracket
		return items, nil
	default:
		return token, nil
	}
}

func appendCanonical(dst []byte, value any) []byte {
	switch v := value.(type) {
	case nil:
		return append(dst, "null"...)
	case bool:
		return strconv.AppendBool(dst, v)
	case string:
		return appendString(dst, v)
	case float64:
		return appendNumber(dst, v)
	case []any:
		dst = append(dst, '[')
		for i, item := range v {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendCanonical(dst, item)
		}
		return append(dst, ']')
	case map[string]any:
		type property struct {
			name  string
			units []uint16
		}
		keys := make([]property, 0, len(v))
		for key := range v {
			keys = append(keys, property{key, utf16.Encode([]rune(key))})
		}
		slices.SortFunc(keys, func(a, b property) int {
			return slices.Compare(a.units, b.units)
		})
		dst = append(dst, '{')
		for i, key := range keys {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendString(dst, key.name)
			dst = append(dst, ':')
			dst = appendCanonical(dst, v[key.name])
		}
		return append(dst, '}')
	default:
		panic("unexpected JSON token type")
	}
}

func appendNumber(dst []byte, n float64) []byte {
	if n == 0 {
		return append(dst, '0') // includes negative zero
	}
	magnitude := math.Abs(n)
	if magnitude >= 1e-6 && magnitude < 1e21 {
		return strconv.AppendFloat(dst, n, 'f', -1, 64)
	}
	dst = strconv.AppendFloat(dst, n, 'e', -1, 64)
	// strconv pads a one-digit exponent to two digits; ECMAScript does not.
	end := len(dst)
	if dst[end-4] == 'e' && dst[end-2] == '0' {
		dst[end-2] = dst[end-1]
		dst = dst[:end-1]
	}
	return dst
}

func appendString(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			dst = append(dst, '\\', c)
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\t':
			dst = append(dst, '\\', 't')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\r':
			dst = append(dst, '\\', 'r')
		default:
			if c < 0x20 {
				dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&15])
			} else {
				dst = append(dst, c)
			}
		}
	}
	return append(dst, '"')
}
