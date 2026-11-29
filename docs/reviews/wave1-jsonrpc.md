# Review findings: internal/jsonrpc (wave 1)
1. HIGH stream.go Reader.Read: on frame > MaxBytes it drains forever until '\n'/EOF; newline-less stream hangs. Fix: return ErrTooLarge after bounded drain and latch a sticky error so later reads fail closed; release the buffer (line=nil) immediately.
2. HIGH message.go: lone/misordered UTF-16 surrogate escapes (\uD800, \uDC00\uD800) accepted; encoding/json coerces to U+FFFD -> parser differential; {"\uD800":1,"\uD801":2} misreported as duplicate. Fix: scan \uXXXX escapes in strings and reject lone surrogates with ErrInvalidUTF8.
3. MEDIUM stream.go Writer: partial write (0<n<len) lets next concurrent Write splice onto truncated frame. Fix: poison Writer with sticky error on partial write.
4. LOW IsRequest/IsNotification/IsResponse use != nil; empty non-nil RawMessage misclassified. Fix: len()>0.
5. LOW escaped \u0000 in method decodes to NUL. Fix: reject NUL in decoded Method.
Missing tests: lone surrogates in keys/values; valid surrogate-pair duplicate key {"😀":1,"\uD83D\uDE00":2} must be duplicate; newline-less oversized stream bounded; concurrent writer test without inner mutex; partial-write poisoning; deeply nested 1 MiB input; negative Limits.
