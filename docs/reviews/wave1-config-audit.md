# Review findings: internal/config, internal/audit (wave 1)
1. HIGH config Validate: tool_overrides keys unvalidated (typos, unknown server, malformed) fail open. Fix: split on "__", require known server and non-empty tool.
2. HIGH FilterEnv emits duplicate entries (PATH twice, Path/PATH on Windows) -> env shadowing. Fix: dedupe by key, keep last, deterministic order.
3. HIGH audit: U+0085, U+009B, U+007F, bidi U+202A-U+202E left raw; fields unbounded. Fix: escape/strip C0/C1/bidi in all string fields, cap each at 512 bytes.
4. MEDIUM Validate: no checks on fs_roots/protected_paths ("" = CWD), allowed_hosts (schemes, paths, "*", blanks), env_allow ("", "=", "*", NUL), NUL/control in command/args/entrypoint/deps_lock. Fix: reject.
5. MEDIUM server names may contain "__" -> <server>__<tool> ambiguity. Fix: reject "__" in names (contract updated).
6. MEDIUM Load: no size cap, duplicate/case-folded keys accepted (role/Role). Fix: io.LimitReader 1 MiB and reject duplicate keys (case-insensitive).
7. MEDIUM audit ArgsSHA passes through caller value; a 16-hex secret would log verbatim. Fix: add LogWithArgs(Event, args []byte) that always hashes; Log should drop ArgsSHA that is not produced by Fingerprint? Simplest: LogWithArgs is the only path broker uses.
8. LOW New(nil)/nil Logger panic; normalize Time to UTC.
