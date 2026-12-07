# mcp-fence v1 contract (shared by all workers)

Read docs/PLAN.md (section "Итоговый план") for the product. This file fixes package boundaries so packages can be built in parallel.

## Global rules
- Go 1.23, module `mcp-fence`. **Standard library only** (no third-party deps: no YAML, no JCS lib). Config is JSON.
- Each package owns only its directory. Do not edit other packages; if you need something from another package, depend only on the API below (or define a tiny local interface).
- Every exported function has table-driven tests in the same package (`_test.go`). Fuzz tests (`testing.F`) where noted.
- Errors are values with stable sentinel vars (`var ErrX = errors.New(...)`), wrapped with `%w`.
- Security posture: fail closed. Never log raw secret values; log SHA-256 hex fingerprints (first 16 hex chars).
- Windows and Linux must both work (paths via `filepath`, no shell).

## internal/jsonrpc
- `type Message struct { JSONRPC string; ID json.RawMessage; Method string; Params json.RawMessage; Result json.RawMessage; Error *Error }` + `type Error struct { Code int; Message string; Data json.RawMessage }`. Helpers `IsRequest()`, `IsNotification()`, `IsResponse()`.
- `type Limits struct { MaxBytes int; MaxDepth int }`, `DefaultLimits` = 1 MiB, depth 64.
- `func Decode(line []byte, lim Limits) (*Message, error)`: rejects oversize, depth overflow, invalid UTF-8, NUL bytes, **duplicate object keys at any depth**, non-"2.0" version. Sentinels: `ErrTooLarge, ErrTooDeep, ErrInvalidUTF8, ErrNUL, ErrDuplicateKey, ErrBadVersion, ErrMalformed`.
- `func Encode(m *Message) ([]byte, error)`: canonical re-serialization (no trailing newline).
- `type Reader` (`NewReader(io.Reader, Limits)`, `Read() (*Message, error)`) for newline-delimited frames; `type Writer` (`NewWriter(io.Writer)`, `Write(*Message) error`, goroutine-safe).
- `func NewErrorResponse(id json.RawMessage, code int, msg string) *Message`. Code for policy deny: `-32001`. Requests with `"id": null` fail decoding with `ErrInvalidRequest` (broker replies `-32600`). Sink conditions (`internal/policy`): role `sink` or `untrusted_reader`, annotations `destructiveHint`/`openWorldHint` true or `readOnlyHint` false, or any URL/host/host:port argument.
- Fuzz: `FuzzDecode`.

## internal/lockfile
- `func Canonicalize(v []byte) ([]byte, error)`: RFC 8785 JCS (sorted keys by UTF-16 code units, ES6 number formatting, minimal escaping). Tests include RFC 8785 examples.
- `type ServerEntry struct { Name string; EntrypointSHA256 string; DepsLockSHA256 string; ToolsSHA256 string; Tools map[string]string /* tool name -> sha256 of canonical tool JSON */ }`
- `type Lock struct { Version int; Servers map[string]ServerEntry }`; `Load(path) (*Lock, error)`, `(*Lock) Save(path) error` (canonical JSON, 0600).
- `func HashFile(path string) (string, error)`; `func HashTools(toolsListResult json.RawMessage) (total string, perTool map[string]string, err error)`.
- `func Verify(want, got ServerEntry) []Drift` where `type Drift struct { Field, Tool, Want, Got string }`; `func FormatDiff([]Drift) string` (human-readable, stable order). Empty slice = ok.

## internal/config
- JSON file `servers.json`: `{ "servers": [ { "name", "command", "args", "env_allow": [], "role": "trusted|untrusted_reader|sink|sensitive_reader", "entrypoint", "deps_lock", "no_deps_lock" } ], "policy": { "fs_roots": [], "allowed_hosts": [], "protected_paths": [], "env_allow": [] , "tool_overrides": { "<server>__<tool>": { "role": "..." } }, "allow_values": [ { "tool": "<server>__<tool>", "key": "<optional arg name>", "value": "<exact string>" } ] } }`. `allow_values` (optional, at most 1024 entries; `tool` must reference a configured server, `value` non-empty, at most 4096 bytes, no control characters; unknown fields rejected) lists exact argument values that skip only the path-glob denial and the `allowed_hosts` URL/host check for that tool (matched byte for byte; `key` restricts to the argument of that name). They never bypass `secret_egress`, `cross_server_taint` (an allowed URL/host still makes the call a sink) or `fs_roots` (a path value must still resolve under the roots). The child receives the value unchanged: a glob-character path is only literal if the server treats it so. A malformed entry is `invalid_config` (config) and denies every call (engine).
- `type Config`, `Load(path) (*Config, error)`, `Validate() error` (`deps_lock` required unless `no_deps_lock: true`; unique names matching `^[a-z0-9_-]{1,32}$` and not containing `"__"`, command required, known roles). `ResolvePaths(baseDir)` makes relative `fs_roots`, `protected_paths`, `entrypoint` and `deps_lock` absolute against the config file directory; the CLI calls it before building the broker. `entrypoint` empty means the resolved `command` binary is hashed. Lockfile digests must match `^[0-9a-f]{64}$`.
- `func FilterEnv(environ []string, allow []string) []string`: keep only allowlisted names (case-insensitive on Windows), always keep `PATH, SYSTEMROOT, TEMP, TMP, HOME, USERPROFILE`; always drop `AWS_*`, `GITHUB_TOKEN`, `*_TOKEN`, `*_SECRET`, `*_KEY` unless explicitly allowlisted by exact name.

### v2 addition: Streamable HTTP upstream transport
- Config: a server may set `"transport":"http"`, `"url"` and optional `"headers_from_env": {"<Header>":"<ENV_NAME>"}` instead of `command`/`args`. Fail-closed validation: http servers must not set `command`, `args`, `entrypoint`, `deps_lock`, `no_deps_lock`, `env_allow` (nor `sandbox`); stdio servers (default, or `"transport":"stdio"`) must not set `url` or `headers_from_env`. `url` must be `https`, or `http` for loopback hosts only; no credentials, query or fragment. Reserved headers (`Accept`, `Content-Type`, `Mcp-Session-Id`, `MCP-Protocol-Version`, ...) cannot be set. Header values come from the broker's environment at start (missing/empty variable = startup error); they are never logged or stored.
- Lockfile: `ServerEntry` gains `URL string` (`json:"url,omitempty"`, last field). An entry with a `url` has empty `entrypoint_sha256` and `deps_lock_sha256` (an empty entrypoint digest is valid only with a `url`) and `Verify` reports `url` drift.
- Broker: `internal/broker/httpchild.go` implements `Child` for http servers (`spawnChild` picks it by `srv.Transport`); stdin frames become POSTs, JSON/SSE response messages (and the optional GET stream) are re-emitted as newline-delimited frames on stdout, so framing limits, request correlation, `list_changed` re-verification, refusal of server-initiated requests and audit are shared with stdio. Oversized or malformed upstream data marks the server drifted (same as a bad stdio frame); per-request transport failures become JSON-RPC error `-32000`; HTTP 404 on an established session closes the server. Redirects are not followed.

## internal/policy
- `type Role string` consts: `RoleTrusted, RoleUntrustedReader, RoleSensitiveReader, RoleSink`.
- `type Call struct { Server, Tool string; Args json.RawMessage; Role Role; Annotations json.RawMessage }`; `type Decision struct { Allow bool; Rule, Reason string }`.
- `type Engine` built by `New(cfg PolicyConfig)` where PolicyConfig mirrors config.policy (define it locally in policy; broker maps it).
- **Config role always wins over Annotations**; annotations may only make a decision stricter.
- `type Session` (goroutine-safe) tracks: taint origins (set of servers that returned untrusted data), secret watchset.
- `func (e *Engine) CheckCall(s *Session, c Call) Decision`: path args must resolve (EvalSymlinks on existing parent) under fs_roots; URL args host must be in allowed_hosts; if session tainted by server X and call is to a sink on a different server -> deny `cross_server_taint`; if args contain any watched secret (literal, std/url base64, URL-encoded) -> deny `secret_egress`.
- `func (e *Engine) CheckCallPending(s *Session, c Call) (Decision, *Pending)`: same evaluation as `CheckCall`, but taint and the egress buffer are only *reserved* (visible to concurrent checks) until `Pending.Commit()`; `Pending.Rollback()` discards them. Both are idempotent and nil-safe; a denied call returns a nil `*Pending`. The broker commits inside the child's dispatch gate (after the lockfile generation check, immediately before the write) and rolls back on any other exit, so a call refused with `lockfile_drift`, cancelled or re-verified leaves no taint. `CheckCall` keeps committing immediately.
- `func (e *Engine) ObserveResult(s *Session, c Call, result json.RawMessage)`: untrusted_reader taints session with origin; sensitive_reader or reads of protected_paths add string values (len>=8) to the watchset.
- Secret detection lives in `internal/policy/secrets.go` with its own tests and a fuzz test.

## internal/opa (v2)
- Optional `policy.opa` section: `{ "url" | "binary" + "policy_files" [+ "query"], "timeout_ms" }`; validated by `opa.Config.Validate` (called from `config.Validate`): `url` is `https` or loopback `http`, exactly one mode, fail closed.
- `Checker.Check(ctx, Input) Decision`. Input: `{server, tool, role, arguments, annotations, session: {tainted_origins, secrets_watched}}`; never secret values. Result `{"allow": bool, "reason": string}` or a bare bool.
- The broker calls it only for calls the built-in policy allowed, before `Pending.Commit`; a denial rolls the reservation back. OPA can only add denials.
- New audit rules: `opa_denied` (policy said no; reason truncated to 256 bytes, no arguments) and `opa_error` (transport error, timeout, non-200, undefined or malformed result, CLI failure). Both are `decision: "blocked"`, error code `-32001`.

## internal/audit
- `type Event struct { Time time.Time; RPCID string; Server, Tool, Method, Decision, Rule, Reason string; ArgsSHA string }`.
- `type Logger` (`New(io.Writer)`), `Log(Event)` (drops caller-supplied `ArgsSHA`) and `LogWithArgs(Event, []byte)` (always hashes args via `Fingerprint`) write one JSON line; goroutine-safe.
- `type Counters` with atomic `Processed, Allowed, Blocked, Skipped`; `Snapshot()`; `Summary() string`.
- `func Fingerprint(b []byte) string` = first 16 hex of sha256.

## internal/broker (wave 2)
- Spawns children (`exec.Command`, no shell, env via config.FilterEnv), runs `initialize` + `notifications/initialized` with each, aggregates `tools/list` with `<server>__<tool>` prefixes, routes `tools/call`, applies lockfile verify on startup and on `notifications/tools/list_changed`, method allowlist: `initialize, notifications/initialized, ping, tools/list, tools/call, notifications/cancelled`; everything else -> error -32601 + audit Skipped.

## cmd/mcp-fence (wave 2)
- `mcp-fence serve --config servers.json --lock mcp.lock.json [--audit audit.jsonl]`, `mcp-fence pin --config ... --lock ...`, `mcp-fence diff --config ... --lock ...` (exit 1 on drift).

## internal/sandbox (v2)
- Optional per-server `"sandbox": { "enabled", "network", "read_paths", "write_paths", "best_effort", "max_processes" }` (`config.Sandbox`; unknown keys rejected; options on a disabled sandbox rejected; `ResolvePaths` makes relative `read_paths`/`write_paths` absolute against the config directory).
- `sandbox.Spec{Enabled, Network, ReadPaths, WritePaths, BestEffort, MaxProcesses}`; `Spec.Validate()` requires absolute, non-root paths. Pure, OS-independent generators: `BwrapArgs(spec, command, args, env, extraRead) []string`, `SBPLProfile(spec, command, extraRead) string`, `Requirements(spec, goos) (warnings, error)`.
- `sandbox.Prepare(spec, command, args, env, extraRead) (*Prepared, error)` returns the real `Path`/`Args` to exec (bwrap / sandbox-exec wrapper on Linux/macOS, unchanged on Windows) plus `Configure(cmd)`, `Started(cmd)`, `Release()` hooks (Windows Job Object; `Release` kills any remaining descendants). `Warnings` must reach stderr.
- Errors: `ErrInvalidSpec`, `ErrUnsupported` (platform cannot enforce a requested restriction), `ErrUnavailable` (tool missing/unusable). Without `best_effort` the broker refuses to start the server (`ErrChildSpawn` wrapping them); with it the server starts and a warning is written to stderr.
- `ExecChildFactory.Spawn` is the only caller. The lockfile (`pin`/`diff`) is unaffected: it hashes `entrypoint` or the resolved `command`, never the wrapper.
