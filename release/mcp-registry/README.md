# MCP registry metadata

`server.json` describes the optional local MCP adapter (`ref/mcp/server.js`, stdio, no hosted service) for the MCP server registry. It points to the npm package `aezero`, whose `package.json` carries the matching `mcpName`.

To submit: publish the npm package first, sign in to the registry with the GitHub account `kiselevby` (namespace `io.github.kiselevby`), and publish this file.

A registry entry is one optional discovery channel. The adapter never contacts any registry.

## Client configuration (local)

```json
{
  "mcpServers": {
    "aezero": { "command": "npx", "args": ["-y", "aezero", "mcp"], "env": { "AEZERO_HOME": "/path/to/agent-home" } }
  }
}
```
