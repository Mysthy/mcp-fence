---
name: mcp-fence-setup
description: Use when setting up, configuring, pinning, registering, or troubleshooting mcp-fence in front of local stdio MCP servers in Claude Code.
---

# Setting Up and Troubleshooting `mcp-fence`

`mcp-fence` is a deterministic stdio security broker that sits between Claude Code (or another MCP client) and your local stdio MCP servers. It enforces cryptographic tool lockfiles, origin-scoped cross-server taint tracking, encoded secret-egress blocking, path/host restrictions, and child environment isolation.

Follow these steps in order to place `mcp-fence` in front of your MCP servers.

---

## 1. Install the `mcp-fence` Binary

**Primary method — download a prebuilt release binary:**

1. Open the GitHub Releases page at `https://github.com/Mysthy/mcp-fence/releases` and download the binary matching your OS and architecture:
   - Linux: `mcp-fence_linux_amd64` or `mcp-fence_linux_arm64`
   - macOS: `mcp-fence_darwin_amd64` or `mcp-fence_darwin_arm64`
   - Windows: `mcp-fence_windows_amd64.exe` or `mcp-fence_windows_arm64.exe`
2. Also download `SHA256SUMS` and verify the checksum before running the binary:
   ```sh
   sha256sum -c --ignore-missing SHA256SUMS
   ```
3. Rename the binary to `mcp-fence` (or `mcp-fence.exe` on Windows), make it executable (`chmod +x mcp-fence` on Linux/macOS), and move it to a directory on your `PATH` (or note its absolute path).

**Alternative — build from source (Go 1.23+):**

```sh
git clone https://github.com/Mysthy/mcp-fence.git
cd mcp-fence
go build -o mcp-fence ./cmd/mcp-fence
```

> **Note on `go install`:** The module path in `go.mod` is currently `mcp-fence` rather than `github.com/Mysthy/mcp-fence`, so `go install github.com/Mysthy/mcp-fence/cmd/mcp-fence@latest` will only work once the module path is published under that import path. Until then, download a release binary or build from a local clone.

---

## 2. Write `servers.json`

Create a `servers.json` configuration file (for example at `~/.config/mcp-fence/servers.json` or in your project's config directory), modeled on `examples/servers.example.json`:

```json
{
  "servers": [
    {
      "name": "filesystem",
      "command": "node",
      "args": ["/abs/path/to/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js", "/abs/path/to/workspace"],
      "env_allow": [],
      "role": "sensitive_reader",
      "entrypoint": "./node_modules/@modelcontextprotocol/server-filesystem/dist/index.js",
      "deps_lock": "./package-lock.json"
    },
    {
      "name": "fetch",
      "command": "uv",
      "args": ["run", "--frozen", "--project", "/abs/path/to/servers/fetch", "mcp-server-fetch"],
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
    "tool_overrides": {}
  }
}
```

### Configuration Rules to Keep in Mind

- **Dependency lockfile required:** Every server must specify either `"deps_lock": "<path>"` or `"no_deps_lock": true` (which opts out explicitly and pins an empty dependency digest). Setting neither or setting both is a validation error.
- **Relative path resolution:** Relative `fs_roots`, `protected_paths`, `entrypoint`, and `deps_lock` paths are resolved against the **directory containing `servers.json`**, not the process working directory. `command` and `args` are **not** rewritten (`command` is resolved via `PATH` or CWD as usual), so use absolute paths in `args` when running under Claude Code.
- **Optional `entrypoint`:** If `entrypoint` is omitted, `mcp-fence` hashes the resolved `command` binary so a swapped executable still triggers drift.
- **Server names and tool prefixing:** Each `name` must be unique, match `^[a-z0-9_-]{1,32}$`, and must not contain `"__"`. Tools are exposed to the client as `<server>__<tool>`.
- **Roles (`trusted`, `untrusted_reader`, `sensitive_reader`, `sink`):** Configured server roles and `policy.tool_overrides` (`{"<server>__<tool>": {"role": "..."}}`) always win over server-supplied `ToolAnnotations`; annotations can only tighten a decision, never weaken it.
- **Environment isolation:** Child processes receive only `PATH`, `SYSTEMROOT`, `TEMP`, `TMP`, `HOME`, and `USERPROFILE` plus exact-match variable names listed in `policy.env_allow` or that server's `env_allow`. Ambient `AWS_*`, `GITHUB_TOKEN`, `*_TOKEN`, `*_SECRET`, and `*_KEY` variables are dropped by default.
- **Strict JSON:** Unknown fields and duplicate object keys are rejected.

---

## 3. Pin Servers into `mcp.lock.json`

Run `mcp-fence pin` to start each server, hash its `entrypoint` and `deps_lock`, and record RFC 8785 canonical SHA-256 digests of its `tools/list` response and each tool definition:

```sh
mcp-fence pin --config /abs/path/to/servers.json --lock /abs/path/to/mcp.lock.json
```

Verify the lockfile is clean before serving (exits `0` when clean, `1` on drift, `2` on error):

```sh
mcp-fence diff --config /abs/path/to/servers.json --lock /abs/path/to/mcp.lock.json
```

Re-run `mcp-fence diff` after upgrading a server or its dependencies, inspect the reported changes, and re-run `mcp-fence pin` only when the changes are expected.

---

## 4. Register `mcp-fence` in Claude Code and Remove Direct Servers

Register `mcp-fence serve` as a single stdio MCP server using absolute paths for `--config`, `--lock`, and (recommended) `--audit`:

```sh
claude mcp add mcp-fence -- mcp-fence serve \
  --config /abs/path/to/servers.json \
  --lock /abs/path/to/mcp.lock.json \
  --audit /abs/path/to/audit.jsonl
```

- `--audit` is optional; omit it if you do not want a JSONL audit log, or point it to a writable file (created with mode `0600`).
- If `mcp-fence` is not on your `PATH`, replace the second `mcp-fence` with its full path (for example `/usr/local/bin/mcp-fence` or `C:\tools\mcp-fence.exe`).

### Remove Direct MCP Server Entries

Check which MCP servers are currently configured in Claude Code:

```sh
claude mcp list
```

Remove every server that you moved behind `mcp-fence`:

```sh
claude mcp remove <server-name>
```

Also remove those direct entries from any project `.mcp.json` or user Claude config if they were defined there. Keeping direct entries alongside `mcp-fence` lets the client bypass lockfile verification, cross-server taint tracking, and secret-egress blocking.

Restart or reconnect Claude Code and confirm that tools are now exposed with `<server>__<tool>` names (for example `filesystem__read_file`, `fetch__get`).

---

## 5. Reading the Audit Log and Rule Reference

When `--audit <path>` is passed to `mcp-fence serve`, every mediated event is appended as one JSON object per line (JSONL):

```json
{"time":"2026-11-30T12:00:00.123456Z","rpc_id":"3","server":"fetch","tool":"get","method":"tools/call","decision":"blocked","rule":"cross_server_taint","reason":"sink is on a different server from untrusted data","args_sha":"a3f1c8d04b92e710"}
```

- **`time`**: UTC RFC 3339 timestamp.
- **`rpc_id`**: JSON-RPC request ID (empty for notifications or startup verification).
- **`server` / `tool` / `method`**: Target server, unprefixed tool name, and JSON-RPC method (including `lockfile/verify` and `notifications/tools/list_changed`).
- **`decision`**: `allowed`, `blocked`, or `skipped`.
- **`rule` / `reason`**: Enforcement rule name and sanitized explanation.
- **`args_sha`**: First 16 lowercase hex characters of `SHA-256(arguments)`. Raw tool arguments and secret values are never written to the audit log.

On shutdown, `mcp-fence serve` also writes atomic session totals to stderr:

```text
mcp-fence: processed=4 allowed=3 blocked=1 skipped=0
```

Quick ways to filter blocked calls:

```sh
grep '"decision":"blocked"' /abs/path/to/audit.jsonl
jq 'select(.decision == "blocked") | {time, server, tool, rule, reason}' /abs/path/to/audit.jsonl
```

### Rule Names

| Rule | Meaning and Remediation |
|---|---|
| `cross_server_taint` | The session read from an `untrusted_reader` (or a tool with `openWorldHint: true`) on server A and then called a sink (`role: "sink"` or `"untrusted_reader"`, tightening annotation `destructiveHint: true` / `openWorldHint: true` / `readOnlyHint: false`, or any URL/host/host:port argument) on a different server B. Denied (`-32001`) even for allowlisted hosts. Start a fresh session for trusted sink work, or review whether the server/tool `role` (or `policy.tool_overrides`) is stricter than intended. |
| `secret_egress` | A string (`len >= 8`) returned by a `sensitive_reader` or a `protected_paths` read appeared in a later call's arguments or keys—literally, Base64-encoded, hex-encoded, URL-encoded, JSON `\uXXXX`-escaped, nested in JSON, or split across fields/consecutive calls—or a sensitive response was unreadable or exceeded decode/pattern budgets (fail closed). Denied (`-32001`). Check `protected_paths` if a benign file triggered a false positive. |
| `opa_denied` | The optional OPA policy (`policy.opa`) denied a call the built-in policy allowed. The audit `reason` is the (256-byte) reason from the Rego `decision`. Denied (`-32001`). Edit the Rego rule or the call; OPA can only add denials. |
| `opa_error` | The OPA hook failed: unreachable, timeout, non-200, undefined rule, malformed result, or `opa eval` failed. Fail closed (`-32001`). Check that OPA is running, `url`/`binary`/`query` are right, and the rule always returns `{"allow": bool}`; raise `timeout_ms` if it is slow. |
| `path_outside_roots` | A path argument resolved outside `policy.fs_roots`, failed symlink resolution, used blocked Windows/UNC/device/drive-relative/8.3 syntax, or contained glob metacharacters (`*`, `?`, `[`). Denied (`-32001`). Add the intended directory to `policy.fs_roots` or pass an exact path inside existing roots. |
| `host_not_allowed` | A URL, host, or host:port argument was malformed, used a scheme other than `http`/`https`, included userinfo or backslashes, or did not match an exact normalized host (and port, if configured) in `policy.allowed_hosts`. Denied (`-32001`). Add the exact `host` or `host:port` to `policy.allowed_hosts` if legitimate. |
| `lockfile_drift` | A server's `entrypoint`, `deps_lock`, aggregate `tools_sha256`, or per-tool hash did not match `mcp.lock.json` on startup or after `notifications/tools/list_changed` (or verification timed out). Quarantine is sticky for the session: the server's tools are omitted from `tools/list` and its calls fail closed (`-32001`). Run `mcp-fence diff --config ... --lock ...` to inspect what changed, and re-run `mcp-fence pin` only after verifying the change is legitimate. |
| `invalid_config` | Policy configuration could not be applied faithfully (for example, a `policy.tool_overrides` key not formatted as `<server>__<tool>`). Fails closed and denies tool calls (`-32001`). Fix `servers.json` and restart `mcp-fence serve`. |
| `invalid_arguments` | Tool call `arguments` was not a JSON object, contained duplicate keys, or passed a non-string/invalid value for a path or URL argument. Denied (`-32001`). Inspect the client call shape and retry with valid arguments. |
| `audit_failure` | Writing to the `--audit` file failed (for example disk full or permissions changed). The broker logs the error to stderr and fails closed, denying every further `tools/call` (`-32001`). Fix disk space or file permissions on the audit path and restart `mcp-fence serve`. |
| `cancelled` | The client sent `notifications/cancelled` for a pending request before dispatch; the broker skipped forwarding it (`decision: "skipped"`). Normal when a user cancels an in-progress tool call. |

Other broker-level rules you may see in `audit.jsonl`: `lockfile_verified` (startup/re-verify passed), `unknown_tool` (missing `<server>__<tool>` prefix or tool not in verified list), `method_not_allowed` (JSON-RPC method outside the allowlist, `decision: "skipped"`), and `invalid_params` / `invalid_frame` (malformed JSON-RPC request).
