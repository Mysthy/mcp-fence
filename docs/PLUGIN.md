# Claude Code Plugin

This repository packages `mcp-fence` as a Claude Code plugin containing the `mcp-fence-setup` skill ([skills/mcp-fence-setup/SKILL.md](../skills/mcp-fence-setup/SKILL.md)).

The plugin intentionally does not ship a `.mcp.json` file because the `mcp-fence` binary path, `servers.json`, and `mcp.lock.json` are per-user. Instead, the `mcp-fence-setup` skill walks you through installing the binary, writing `servers.json`, running `mcp-fence pin`, and registering `mcp-fence serve` with `claude mcp add`.

## Install

In Claude Code, add the marketplace and install the plugin:

```text
/plugin marketplace add Mysthy/mcp-fence
/plugin install mcp-fence@mcp-fence-market
```

Once installed, ask Claude Code to set up or troubleshoot `mcp-fence` in front of your MCP servers to invoke the `mcp-fence-setup` skill.

## Validate Locally

From the repository root, run Claude Code's strict plugin validator against [plugin.json](../.claude-plugin/plugin.json), [marketplace.json](../.claude-plugin/marketplace.json), and the bundled skill:

```sh
claude plugin validate . --strict
```
