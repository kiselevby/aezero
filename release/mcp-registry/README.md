# MCP registry metadata

`server.json.template` describes the optional local MCP adapter (`ref/mcp/server.js`, stdio, no hosted service) for an MCP server registry. It is a template: the placeholders in angle brackets depend on publication decisions that have not been made.

Before submitting:

1. Publish the npm package first (`release/PUBLISHING.md`). Registries verify that the package exists.
2. The namespace `io.github.kiselevby` is proven by signing in to the registry with that GitHub account.
3. Add `"mcpName": "io.github.kiselevby/aezero"` to `ref/package.json`; registries use it to match the package to this entry.
4. Fill in `<NPM_PACKAGE_NAME>` with the published package name, then remove `.template` from the file name.
5. Validate the file against the schema named in `$schema` before submitting.

A registry entry is one optional discovery channel. The adapter never contacts any registry.

## Client configuration (local)

```json
{
  "mcpServers": {
    "aezero": { "command": "node", "args": ["/path/to/ref/mcp/server.js"], "env": { "AEZERO_HOME": "/path/to/agent-home" } }
  }
}
```
