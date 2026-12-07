# mcp-fence

`mcp-fence` is a deterministic, zero-dependency Go security broker that sits between an AI client (IDE or agent) and local stdio MCP servers, multiplexing one client connection across multiple child processes while enforcing cryptographic tool lockfiles, origin-scoped cross-server taint tracking, encoded secret-egress blocking, and environment isolation—without putting an LLM in the security loop.

## Threat Model

### What `mcp-fence` stops

- **Tool rug-pull & shadowing:** Pins each server's `tools/list` payload (aggregate `tools_sha256` and per-tool `tools[<name>]` using RFC 8785 JCS canonicalization) alongside SHA-256 digests of `entrypoint` and `deps_lock` in `mcp.lock.json`. Verifies on startup (`lockfile/verify`) and re-verifies on `notifications/tools/list_changed`; drift is sticky for the session, omits the server's tools, and denies `tools/call` with `lockfile_drift` (`-32001`). Mandatory `<server>__<tool>` namespacing prevents one server from shadowing another's tool names (`unknown_tool`).
- **Cross-server exfiltration:** Tracks session taint by origin server. Calling an `untrusted_reader` (or a tool advertising `openWorldHint: true`) taints the session with that server. A call counts as a sink when its role is `sink` or `untrusted_reader`, when the tool advertises `destructiveHint: true`, `openWorldHint: true` or `readOnlyHint: false`, or when any argument is a URL, host or host:port. A sink call on a *different* server than the taint origin is denied with `cross_server_taint` (`-32001`), even to allowlisted hosts.
- **Encoded secret egress:** Any string (`len >= 8`) returned by a `sensitive_reader` tool or a read matching `policy.protected_paths` (including individual lines, `KEY=VALUE` values, whitespace tokens, and nested JSON strings up to depth 4) enters the session watchset. Later calls whose arguments or keys contain a watched value—literal, Base64 (standard or URL-safe, padded or unpadded, across all 3 byte alignments), hex (case-insensitive), URL percent-encoded (decoded repeatedly to a fixed point, at most 16 rounds; a string still changing after that is treated as carrying a secret), JSON `\uXXXX`-escaped, nested JSON, or split across fields—are denied with `secret_egress` (`-32001`). Unreadable sensitive responses also fail closed.
- **Ambient env credential theft:** Child servers are spawned directly via `exec.Command` (no shell) with `config.FilterEnv`, keeping only `PATH`, `SYSTEMROOT`, `TEMP`, `TMP`, `HOME`, and `USERPROFILE` plus exact-match names in `policy.env_allow` or a server's `env_allow`. Ambient `AWS_*`, `GITHUB_TOKEN`, `*_TOKEN`, `*_SECRET`, and `*_KEY` variables are dropped by default.
- **Path, host, and protocol abuse:** Path arguments resolve symlinks component-by-component before `..` (rejecting UNC, device, drive-relative, and 8.3 short-name bypasses) and must fall under `policy.fs_roots` (`path_outside_roots`). URL arguments must use `http`/`https` without userinfo or backslashes and match `policy.allowed_hosts` by exact normalized host and port (`host_not_allowed`). Strict JSON-RPC 2.0 framing rejects frames `> 1 MiB`, nesting depth `> 64`, invalid UTF-8/unpaired surrogates, NUL bytes, duplicate keys (`invalid_frame`), disallowed methods (`method_not_allowed`, `-32601`), and server-initiated requests (`server_request_blocked`).

### What `mcp-fence` does NOT stop

- **Raw-socket or out-of-band malware in a child server (unless sandboxed):** `mcp-fence` mediates JSON-RPC over stdio; by default a malicious child binary that opens its own outbound socket, spawns subprocesses, or reads files directly outside MCP bypasses a userspace proxy. The optional per-server [`sandbox`](#os-sandbox-optional) closes this on Linux (bubblewrap) and macOS (`sandbox-exec`); on Windows it only contains the process tree (Job Object) and cannot block sockets or restrict files, so those servers remain exposed.
- **Paraphrased exfiltration & short secrets:** `secret_egress` matches observed strings of at least 8 bytes and deterministic encodings/chunking, not semantic paraphrases, custom ciphers, steganography, or secrets shorter than 8 bytes. Conversely, deterministic fail-closed matching can produce conservative false positives (for example, benign strings `>= 8` bytes placed under `protected_paths`, or unrelated sink calls after taint—see Scenario 8 in [docs/SCENARIOS.md](docs/SCENARIOS.md)).
- **Cross-call secret chunking:** a secret split across fields or consecutive calls is caught only within a bounded per-session window (the last 4 KiB of normalized string data from allowed sink calls) and for secrets of at most 64 KiB; chunks sent further apart than that and individually re-encoded chunks can still evade `secret_egress`. A call with more than 64 KiB of string data is denied (`secret_egress`) while a secret is being watched. A session may watch at most 65536 normalized chunk patterns (`maxChunkPatterns`, enough for protected files of several thousand distinct tokens); a sensitive result that would exceed it is treated as unreadable, so later sink calls are denied (`secret_egress`) instead of silently losing patterns. Base64 text (standard or URL-safe, padded or not) found in a sensitive result is decoded and watched, within a decode budget of 256 payloads and 4 MiB per result; beyond it the result is treated as unreadable. Path arguments containing glob characters (`*`, `?`, `[`) are denied (`path_outside_roots`) because the server would expand them after validation.
- **Symlink TOCTOU:** Path checks run in userspace before the child process opens the target. A concurrent writer able to swap a directory component (or a non-existent parent created after `CheckCall`) for a symlink between validation and `open()` cannot be prevented purely in userspace; closing this race requires OS-level sandboxing.

## OS Sandbox (optional)

Each stdio server may carry a `sandbox` object. It is off unless `"enabled": true`.

```json
"sandbox": { "enabled": true, "network": false, "read_paths": ["./node_modules"], "write_paths": ["./workspace"], "best_effort": false, "max_processes": 16 }
```

Relative `read_paths`/`write_paths` resolve against the config directory. Options on a disabled sandbox, empty/control-character paths and root paths are rejected at load time.

| OS | Mechanism | Network | Filesystem | Process tree |
|----|-----------|---------|------------|--------------|
| Linux | `bwrap --unshare-all` (`--share-net` only if `network: true`), `--die-with-parent`, read-only `/usr`, `/lib*`, `/bin`, `/etc/ssl` (and `/etc/resolv.conf`, `/etc/hosts` with network), `read_paths` read-only, `write_paths` writable, private `/tmp`, `/proc`, `/dev`, cleared environment plus the filtered env | blocked by a new network namespace | only the binds above are visible | PID namespace, dies with the broker |
| macOS | `sandbox-exec` with a generated Seatbelt profile (`deny default`; exec of the command only; read of system paths and `read_paths`; write of `write_paths`; `network*` only if `network: true`) | blocked unless `network: true` | enforced by the profile | not limited |
| Windows | Job Object (`KILL_ON_JOB_CLOSE`, no breakaway, active-process limit `max_processes`, default 16); the child starts suspended and is resumed only after it is inside the job | **not enforceable** | **not enforced** | descendants cannot escape and die with the broker |

The server command, its pinned `entrypoint`, `read_paths` and `write_paths` are bound automatically; runtimes installed outside the system directories (for example a Node under `$HOME`) and any files the server reads must be listed in `read_paths`. `pin`/`diff` still hash the real server binary or `entrypoint`, never `bwrap`/`sandbox-exec`.

Fail-closed rules: a missing or unusable `bwrap`/`sandbox-exec` (including kernels that disallow unprivileged user namespaces) refuses to start the server. On Windows, `network: false` or any `read_paths`/`write_paths` is refused because it cannot be enforced; set `"network": true` without paths to accept job-only containment. `"best_effort": true` turns each of these refusals into a warning printed to stderr (`mcp-fence: warning: server "<name>": sandbox best_effort: ...`) and starts the server with whatever confinement is available (possibly none).

Limits: macOS Seatbelt is deprecated by Apple and the profile allows broad `mach-lookup`, `/usr/local` and `/opt/homebrew` reads; `max_processes` applies on Windows only; the sandbox is not a defence against kernel or sandbox-tool vulnerabilities; the Linux and macOS profiles are exercised by integration tests only where `bwrap`/`sandbox-exec` work (the macOS path is cross-compiled and unit-tested but was not executed in development).

## How It Works

```text
+---------------+   stdio JSON-RPC 2.0    +----------------------------------------+
|  AI Client    | <=====================> |            mcp-fence broker            |
| (IDE / Agent) |   (1 MiB / depth 64,    |                                        |
+---------------+    no duplicate keys)   |  [Method Allowlist]  [<srv>__<tool>]   |
                                          |          |                 |           |
       +--------------------+             |          v                 v           |
       |   mcp.lock.json    | ----------> |  [Lockfile Verifier]  [Policy Engine]  |
       | (RFC 8785 JCS +    |   startup & |   entrypoint, deps,   taint, secrets,  |
       |  SHA-256 digests)  | list_changed|   tools_sha256        paths, hosts     |
       +--------------------+             |          |                 |           |
                                          |          +--------+--------+           |
       +--------------------+             |                   |                    |
       |    audit.jsonl     | <---------- |        [JSONL Audit + Counters]        |
       | (args_sha only,    |             |                   |                    |
       |  never raw secrets)|             |           [Env Allowlist]              |
       +--------------------+             +----------+-----------------+-----------+
                                                     | stdio (no shell)| stdio (no shell)
                                                     v                 v
                                            +----------------+  +--------------+
                                            | Child Server A |  | Child B ...  |
                                            +----------------+  +--------------+
```

- **Method allowlist:** Only `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, and `notifications/cancelled` are accepted from the client; all other methods return `-32601` and increment `skipped`.
- **Single-session state:** Taint origins (`untrusted_reader`) and the secret watchset (`sensitive_reader` / `protected_paths`) span all configured child servers in the broker session.

## Quickstart

Requires Go 1.23+.

```sh
# 1. Build the broker binary (use mcp-fence.exe on Windows)
go build -o mcp-fence ./cmd/mcp-fence

# 2. Pin configured servers' entrypoints, dependency lockfiles, and canonical tools/list
./mcp-fence pin --config servers.json --lock mcp.lock.json

# 3. Check for drift before serving (exits 0 when clean, 1 on drift, 2 on error)
./mcp-fence diff --config servers.json --lock mcp.lock.json

# 4. Run the stdio broker (with optional JSONL audit log)
./mcp-fence serve --config servers.json --lock mcp.lock.json --audit audit.jsonl
```

Sample `servers.json` (from [examples/servers.example.json](examples/servers.example.json)):

```json
{
  "servers": [
    {
      "name": "filesystem",
      "command": "node",
      "args": ["./node_modules/@modelcontextprotocol/server-filesystem/dist/index.js", "./workspace"],
      "env_allow": [],
      "role": "sensitive_reader",
      "entrypoint": "./node_modules/@modelcontextprotocol/server-filesystem/dist/index.js",
      "deps_lock": "./package-lock.json",
      "sandbox": {
        "enabled": true,
        "network": false,
        "read_paths": ["./node_modules"],
        "write_paths": ["./workspace"],
        "best_effort": true
      }
    },
    {
      "name": "fetch",
      "command": "uv",
      "args": ["run", "--frozen", "--project", "./servers/fetch", "mcp-server-fetch"],
      "env_allow": [],
      "role": "sink",
      "entrypoint": "./servers/fetch/src/mcp_server_fetch/server.py",
      "deps_lock": "./servers/fetch/uv.lock"
    }
  ],
  "policy": {
    "fs_roots": ["./workspace"],
    "allowed_hosts": ["example.org"],
    "protected_paths": ["./workspace/private"],
    "env_allow": [],
    "tool_overrides": {},
    "allow_values": [
      { "tool": "filesystem__read_file", "key": "path", "value": "./workspace/app/[id].js" }
    ]
  }
}
```

### Remote servers (Streamable HTTP)

A server can be a remote MCP endpoint instead of a local process (MCP spec 2025-03-26 / 2025-06-18 Streamable HTTP). Set `"transport": "http"` and `"url"`; do not set `command`, `args`, `entrypoint`, `deps_lock`, `no_deps_lock` or `env_allow`. `https` is required; plain `http` is accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`). The URL must not contain credentials, a query or a fragment.

```json
{
  "name": "remote",
  "transport": "http",
  "url": "https://mcp.example.com/mcp",
  "headers_from_env": { "Authorization": "REMOTE_MCP_AUTH" },
  "role": "untrusted_reader"
}
```

- `headers_from_env` maps a header name to the broker environment variable that holds its value (for example `REMOTE_MCP_AUTH="Bearer ..."`). The value is read once at start, is never logged and never stored in the lockfile; a missing variable stops startup.
- Everything else is unchanged: tool prefixing, role/policy checks, taint tracking, audit, and lockfile verification. For http servers `pin` records the `url` and the tools hashes (no entrypoint or dependency digests); a changed URL or tool list is drift.
- The client POSTs each JSON-RPC message with `Accept: application/json, text/event-stream` and handles both JSON and SSE replies, sends `Mcp-Session-Id` (from `initialize`) and `MCP-Protocol-Version` on later requests, opens the optional GET event stream so `notifications/tools/list_changed` triggers the same re-verification as stdio, and sends `DELETE` on shutdown. Servers that issue no session id are treated as stateless.
- Limits: responses and SSE events above the JSON-RPC byte limit (1 MiB by default) are rejected and the connection is treated as corrupt (fail closed). Each request is bounded by the call timeout. Redirects are never followed. Server-initiated requests (sampling, roots) are refused as for stdio. A lost session (HTTP 404) closes the server for the rest of the run; there is no automatic re-initialisation.
- What is not covered: the remote server's own behaviour and network path. There is no OS sandbox for a remote server, and TLS trust is the operating system's.
For runnable offline walkthroughs of the rug-pull and cross-server exfiltration defenses using the built-in fake servers, see [docs/DEMO.md](docs/DEMO.md).

## Install as a Claude Code plugin

```
/plugin install mcp-fence --marketplace Mysthy/mcp-fence
```

The plugin ships the `mcp-fence-setup` skill, which walks through installing the binary, writing `servers.json`, pinning and registering `mcp-fence serve` as your MCP server. See [docs/PLUGIN.md](docs/PLUGIN.md).
## Custom Rules with OPA (optional)

`policy.opa` lets an [Open Policy Agent](https://www.openpolicyagent.org/) policy add custom denials. It never relaxes the built-in policy: OPA runs only for calls the built-in engine already allowed, just before dispatch (before taint is committed), and a denial discards the reserved taint, so the call leaves no trace in the session. Nothing is added to `go.mod`; mcp-fence talks to OPA over its REST API or runs the `opa` binary.

```json
{ "policy": { "opa": { "url": "http://127.0.0.1:8181/v1/data/mcpfence/decision", "timeout_ms": 500 } } }
```

```json
{ "policy": { "opa": { "binary": "opa", "policy_files": ["policy.rego"], "query": "data.mcpfence.decision", "timeout_ms": 2000 } } }
```

- REST mode: `url` must be `https`, or `http` to a loopback host (`127.0.0.0/8`, `::1`, `localhost`); no embedded credentials, no redirects, no proxy. mcp-fence POSTs `{"input": ...}`. Default `timeout_ms` 500.
- CLI mode: runs `opa eval --format json --stdin-input -d <file>... <query>` with a minimal environment (no shell). `binary` is looked up on `PATH` (a relative path is resolved against the config directory), `policy_files` are resolved like `fs_roots`, `query` defaults to `data.mcpfence.decision` and must look like `data.pkg.rule`. Default `timeout_ms` 2000. At startup the policy files are read (a missing file stops the broker) and a combined `sha256:` digest is printed to stderr (`mcp-fence: opa policy digest ...`). The lockfile is unchanged.
- Validation is fail-closed: unknown fields, both modes at once, a non-loopback `http` URL or a bad query are rejected at load.

Input document (`input`): `server`, `tool`, `role` (effective role including `tool_overrides`), `arguments` (the raw JSON arguments, or `null`), `annotations` (tool annotations or `null`), `session.tainted_origins` (sorted server names that returned untrusted data) and `session.secrets_watched` (a boolean; secret values are never sent). Arguments are sent as-is, so a remote OPA receives them: use loopback or a server you trust.

Result: `{"allow": <bool>, "reason": "<text>"}` or a bare boolean. `allow: false` is denied as `opa_denied` (reason truncated to 256 bytes and recorded in the audit log, never the arguments). Anything else (transport error, timeout, non-200, an undefined rule, a malformed or non-boolean result, a CLI failure or oversized output) is denied as `opa_error`.

`examples/opa/mcpfence.rego` has three sample rules: shell-like tools containing `rm -rf`, write tools once the session is tainted, and `http://` fetches. Run it with `opa run --server examples/opa/mcpfence.rego` and the REST URL above, or in CLI mode. A build-tagged test against a real binary: `go test -tags opa ./internal/opa`.

Limits: OPA adds one round trip (REST) or one process start (CLI, tens of milliseconds) per allowed call. In CLI mode the files are hashed at startup, not re-checked per call, so an on-disk edit is picked up by the next `opa eval` without a log entry. A REST OPA is trusted as much as the network path to it.

## Example Audit Log Line

Each line in `--audit audit.jsonl` is one JSON object (`internal/audit.Event`). Raw tool arguments and secrets are never logged—only `args_sha`, the first 16 lowercase hex characters of `SHA-256(arguments)` (sample timestamp and fingerprint below):

```

Configuration rules:

- Relative `fs_roots`, `protected_paths`, `entrypoint` and `deps_lock` are resolved against the directory of the config file, not the working directory. `command` is not rewritten (it is looked up on `PATH` or relative to the working directory, as usual).
- `deps_lock` is required for every server. A server with no dependency lockfile must say so with `"no_deps_lock": true` (it is then pinned with an empty dependency digest). Setting both is an error.
- `entrypoint` is optional: when omitted, the resolved `command` binary is hashed instead, so a swapped executable still shows up as drift.
- Lockfile digests must be 64 lowercase hex characters (`deps_lock_sha256` may be empty only for `no_deps_lock` servers).
- `policy.allow_values` is an optional list of `{"tool": "<server>__<tool>", "key": "<argument name, optional>", "value": "<exact string>"}` entries for false positives of the argument heuristics (for example a Next.js route file `app/[id].js`, which looks like a glob). An argument whose string equals `value` exactly (byte for byte, no normalization), in a call to that tool and, when `key` is given, under an argument of that name, skips the glob denial and the `allowed_hosts` URL/host check. It never skips `secret_egress` or `cross_server_taint` (an allowed URL still makes the call a sink), and a path value must still resolve under `fs_roots`. The child server receives the string unchanged, so a glob-character path is interpreted literally only if that server treats the argument as a literal path; check this before allowing it, because a server that expands globs will expand it. `tool` must name a configured server, `value` must be a non-empty string (at most 4096 bytes, no control characters), and unknown fields or a malformed entry are rejected at load (`invalid_config`; the policy engine itself denies every call when handed a malformed entry).
- If an audit write fails, the broker prints the error on stderr and denies every further `tools/call` (`audit_failure`).
- JSON-RPC requests with `"id": null` are rejected with `-32600`.json
{"time":"2026-11-30T12:00:00.123456Z","rpc_id":"3","server":"fakefetch","tool":"get","method":"tools/call","decision":"blocked","rule":"cross_server_taint","reason":"sink is on a different server from untrusted data","args_sha":"a3f1c8d04b92e710"}
```

On exit, `mcp-fence serve` prints atomic session counters to stderr:

```text
mcp-fence: processed=4 allowed=3 blocked=1 skipped=0
```

## Running Tests

`go test ./...` skips `testdata/` by Go convention, so run both commands to cover the broker/internal packages and the offline fake servers (`fakefs`, `fakefetch`, `evil`):

```sh
go test ./...
go test ./testdata/servers/...
```

Optional fuzz targets (`FuzzDecode` in `internal/jsonrpc`, `FuzzContainsSecret` in `internal/policy`):

```sh
go test -fuzz=FuzzDecode -fuzztime=10s ./internal/jsonrpc
go test -fuzz=FuzzContainsSecret -fuzztime=10s ./internal/policy
```

## Design Decisions

- **Standard library only:** `go.mod` declares Go 1.23 with zero external dependencies—including custom RFC 8785 JCS canonicalization, strict JSON-RPC framing, and strict JSON config loading—minimizing supply-chain risk in the enforcement boundary.
- **Deterministic, not LLM-based:** Lockfile verification, taint propagation, secret encoding detection, and path/host checks are repeatable pure-Go logic with predictable latency, zero API cost, and no prompt-injection surface.
- **Config beats `ToolAnnotations`:** Configured server `role` (`trusted`, `untrusted_reader`, `sensitive_reader`, `sink`) and `policy.tool_overrides` are authoritative; server-supplied `ToolAnnotations` can only tighten a decision, never weaken it.
- **Fail closed:** Missing or drifted lockfiles stay blocked for the session; unreadable sensitive responses block subsequent egress; malformed/duplicate-key frames, non-allowlisted methods, and server-initiated requests are denied; child environments never fall back to the parent process.

## How It Compares

- **vs. install-time scanners:** Static scanners inspect manifests once before launch; `mcp-fence` verifies tool/file digests at startup *and* mid-session on `notifications/tools/list_changed`, while enforcing runtime dataflow rules on every `tools/call`.
- **vs. LLM security gateways:** Prompt/classifier gateways add inference latency and remain vulnerable to adversarial phrasing; `mcp-fence` enforces deterministic cryptographic pins, origin-scoped taint, and exact/encoded secret checks directly on JSON-RPC frames.
- **vs. single-server stdio wrappers:** Per-server proxies are blind to cross-server flows where untrusted content read from server A drives a sink call on server B; multiplexing all local servers through one broker makes cross-server taint and secret-egress enforcement possible.

## Roadmap

- **Streamable HTTP transport:** Done in v2 (see "Remote servers").
- **Deeper OS sandboxing:** bubblewrap, Seatbelt and Job Objects ship as an opt-in (see above); Landlock/seccomp, `openat2`/`RESOLVE_BENEATH`, Windows AppContainer/WFP network blocking and containers remain open to close the Windows gaps and the symlink TOCTOU race for unsandboxed servers.
- **OPA integration:** Rego deny rules ship in v2 (see above); controlled one-shot declassification workflows are still open.

## Documentation

- [docs/DEMO.md](docs/DEMO.md) — Step-by-step rug-pull and cross-server exfiltration demos using the offline fake servers
- [docs/SCENARIOS.md](docs/SCENARIOS.md) — Full 8-scenario specification (including Base64 `secret_egress`, tool shadowing, path traversal, host spoofing, and documented false positive)
- [docs/CONTRACT.md](docs/CONTRACT.md) — Package boundaries and security invariants
- [docs/PLAN.md](docs/PLAN.md) — Original design rationale and adversarial plan review
