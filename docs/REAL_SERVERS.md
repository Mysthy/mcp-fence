# Running against real MCP servers

`e2e/realservers_test.go` runs the broker against two unmodified OSS reference servers:

| server | source | pinned version |
|---|---|---|
| filesystem | npm `@modelcontextprotocol/server-filesystem` | 2.4.2 |
| fetch | PyPI `mcp-server-fetch` (via `uvx`) | 2026.12.5 |

The tests are behind the `realservers` build tag, so `go test ./...` skips them. They need `node`, `npm` and `uvx` on PATH (otherwise they `t.Skip`) and network access to npm and PyPI the first time.

```
go test -tags realservers -count=1 -v ./e2e -run Real
```

## What is checked

| test | scenario |
|---|---|
| `TestRealFilesystemServer` | `pin` works, two pins produce a byte-identical lockfile, `diff` reports no drift; read and list inside the root allowed; read outside the root, `..` escape and `list_directory root/..` denied with `path_outside_roots`; the protected file is readable (the secret enters the watchset); audit shows the denials. |
| `TestRealFetchServer` | `pin` stable twice; URLs with a host not in `allowed_hosts` (other host, `localhost` vs `127.0.0.1:port`, userinfo trick) denied with `host_not_allowed` and never reach the network; a fetch to a local `httptest` server listed in `allowed_hosts` succeeds through the real server. |
| `TestRealSecretEgressAcrossServers` | read `secrets/api_key.txt` through the filesystem server, then fetch a URL carrying the secret (plain and base64) is denied (`secret_egress` or `cross_server_taint`), nothing reaches the local server, no leak in the error text or audit log. |

## Behaviours worth knowing

- `allowed_hosts` matches host **and port**. A local test server must be listed as `127.0.0.1:<port>`; a bare `127.0.0.1` only matches the default port.
- `mcp-server-fetch` refuses loopback and private addresses unless started with `--allow-private-ips`. The test passes that flag (it is a test-only setting; do not use it in production). It also uses `--ignore-robots-txt` so the local test server needs no robots.txt.
- uvx 0.5.9 does not accept `uvx pkg==version`; use `uvx --from pkg==version <command>`.
- Both servers advertise `annotations`; the filesystem server marks write tools `destructiveHint: true`, which the policy treats as a sink condition.
- The fetch server also advertises `prompts` and `resources` capabilities. The broker only allows tools methods, so those are not reachable through it.
- No broker bugs were found by these tests.

## Pinning npx / uvx servers: the entrypoint problem

`entrypoint` is the file whose SHA-256 goes in the lockfile; if it is empty the broker hashes the resolved `command` binary. With `command: "npx"` that hashes **npx itself**, not the server code that npx downloads and runs, so a compromised package (or a moved dist-tag if the version is not exact) would not change the pin. The same holds for `uvx`. The tool schema hash still catches changed tool descriptions, but not changed behaviour behind unchanged descriptions. Treat `npx -y pkg@x` as a weak pin.

Recommended: install the server locally, pin the exact version with its lockfile, and run it with `node` directly.

```
mkdir -p ~/mcp/fs && cd ~/mcp/fs
npm init -y
npm install --save-exact @modelcontextprotocol/server-filesystem@2.4.2
# creates package-lock.json (integrity hashes of the whole dependency tree)
```

```json
{
  "name": "fs",
  "command": "node",
  "args": ["/home/me/mcp/fs/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js", "/home/me/work"],
  "role": "trusted",
  "entrypoint": "/home/me/mcp/fs/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js",
  "deps_lock": "/home/me/mcp/fs/package-lock.json"
}
```

Then `mcp-fence pin`. The entrypoint hash covers the server's main file, `deps_lock` covers every transitive dependency by integrity hash. Install with `npm ci` in CI so the lock is honoured. `TestRealFilesystemServer` does exactly this (npm install into a temp prefix).

For Python servers do the equivalent: create a venv, `pip install` or `uv pip install` from a hash-pinned requirements file (`uv pip compile --generate-hashes`), run `<venv>/bin/python -m mcp_server_fetch`, and set `entrypoint` to the module file and `deps_lock` to the hashed requirements file. The fetch test uses the weaker form (`uvx --from mcp-server-fetch==2026.12.5`, `entrypoint` = `testdata/real/fetch.pin`, `no_deps_lock: true`) to keep the test short; the pin file only records the intended spec and does not protect against a tampered wheel.

Also remember `env_allow`: on Windows, node/uv need `APPDATA`/`LOCALAPPDATA` (and optionally `UV_CACHE_DIR`) to be allowed explicitly because the broker filters the child environment.
