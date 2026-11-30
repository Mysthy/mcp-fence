# Codex review of the policy fixes (commit 335b430)

Reviewer: Codex GPT-6.2 Sol High (agent-team role `code-review`), job 1015bf4e.
Scope: only the 335b430 diff in `internal/policy/` (chunks.go, secrets.go, paths.go, policy.go).
Static review; the reviewer ran no tests.

## Findings
1. `internal/policy/policy.go:581` **high.** A glob inside `fs_roots` is checked as a literal path. The server can expand it to a symlink that resolves outside the roots. Fix: reject glob patterns, or constrain the expansion and check every match.
2. `internal/policy/paths.go:188` **high.** On a case-sensitive volume, `EqualFold` treats the lexical path and the path through a symlink as equal when the directory names differ only by case. The lexical target can then be outside `fs_roots`. Fix: require exact canonical equality, or check that both paths point at the same file.
3. `internal/policy/policy.go:598` **high.** A single-label hostname in `endpoint`, such as `intranet`, is not checked against `allowed_hosts` or for cross-server taint. Fix: treat declared network destinations as sinks.
4. `internal/policy/chunks.go:151` **high.** When the scan budget runs out, the remaining fields are silently skipped, and Go map order changes which fields those are. Fix: use a stable order and deny when the scan is incomplete.
5. `internal/policy/policy.go:579` **medium.** With separate `host` and `port` arguments, a call can reach an unapproved port on an allowlisted host. Fix: check host and port together.
6. `internal/policy/paths.go:30` **medium.** A Windows path with a drive letter that looks like a `\uXXXX` escape skips path detection under an untyped key. Fix: send ambiguous rooted strings through path validation.
7. `internal/policy/secrets.go:122` **medium.** The scan of embedded JSON can run out of candidates before it reaches the secret. Fix: when the scan cannot finish, treat the sensitive result as unreadable and deny.
8. `internal/policy/chunks.go:253` **medium.** The egress buffer evicts whole fields, so it can drop a fragment that is still within the last 4 KiB. Fix: trim only the excess bytes from the oldest field.

## Missing regression tests
- An in-root glob that matches a symlink pointing out of the root; case-sensitive paths; ambiguous Windows rooted names.
- A single-label endpoint after cross-server taint; separate host and port arguments.
- Scan budget exhaustion; partial-field eviction; embedded-JSON candidate exhaustion.
- Concurrent fragment calls with `ObserveResult` under `-race`.
