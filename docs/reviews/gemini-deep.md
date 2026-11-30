# Gemini deep review (HEAD 50a0fee)

Reviewer: Gemini 4 Carbon High, agent-team role `deep-review`, job 88539196. Static review only: the reviewer ran no tests.
Claude checked findings 1, 2 and 8 by grep, and they hold: `equivalentPaths` is never called, the CLI never sets `BaseDir`, and `ObserveResult` sees only `Result`.

## Findings
1. **high** `internal/broker/broker.go:902`: a child's JSON-RPC `error` skips `ObserveResult`. A secret in `error.message` or `error.data` reaches the client but is not added to `Session.secrets`, so it can then be sent out without a `secret_egress` block.
2. **high** `internal/policy/paths.go:172`: `equivalentPaths` from 50a0fee is never called. `resolvePath` still uses `EqualFold`, and `within` relies on `filepath.Rel`, which ignores case.
3. **high** `internal/policy/secrets.go:66`: base64 `blob`/`data` in sensitive results (MCP resource, image or audio content) is not decoded. The plaintext secret is not watched.
4. **medium** `config.go:126`, `inspect.go:201`, `lockfile.go:67`: `entrypoint` and `deps_lock` are optional, so a server can swap its binary or dependencies without causing drift. Digest format is not checked either.
5. **medium** `policy.go:588`: `siblingPort` depends on map iteration order. `endpoint`/`hosts[]` plus `port`, and a non-scalar `port`, skip the check.
6. **medium** `chunks.go:68,160`: when `maxChunkPatterns` overflows, patterns are dropped silently instead of the result being marked incomplete. `newFieldIndex` lets a single field larger than 64 KiB through.
7. **medium** `broker.go:181,564`: a `notifications/cancelled` for a request that is still queued is lost, and that call runs anyway. One slow call blocks `ping` and the other servers.
8. **medium** `cmd/mcp-fence/main.go:115,167`: the CLI does not set `BaseDir`. Relative `fs_roots` and `protected_paths` are resolved against the CWD instead of the config's directory.
9. **low** `broker.go:812`, `child.go:349`: `CheckCall` taints the session before the generation check. There is a narrow window between `isVerifiedGen` and the write to the child.
10. **low** `broker.go:1038`: audit write errors are ignored, and a call without `arguments` gets an empty `args_sha`.
11. **low** `jsonrpc/message.go:57`, `child.go:584`: `"id": null` is accepted in requests, and `canonicalIDKey` does not canonicalize IDs. The docs disagree with the code: "3 rounds" against an actual 16; sink conditions are not documented; SCENARIOS says -32602 where the code returns -32001.

Missing tests: listed in the job log; the main ones are noted next to each finding.
