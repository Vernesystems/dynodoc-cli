# Dynodoc MCP for Windsurf

Connect Windsurf (Cascade) to Dynodoc documents, spreadsheets, and presentations over stdio MCP.
**Read-only by default** — Windsurf can read, outline, search, and diff project documents without editing anything live.

## One-Command Setup

```sh
dynodoc login --agent
dynodoc agent connect windsurf
dynodoc doctor
```

To opt in to edit proposals (always requires human confirmation and review before merging):

```sh
dynodoc agent connect windsurf --write
```

## Manual Configuration (`~/.codeium/windsurf/mcp_config.json`)

Merge [mcp_config.json](./mcp_config.json) into `~/.codeium/windsurf/mcp_config.json` and refresh MCP servers in Windsurf:

```json
{
  "mcpServers": {
    "dynodoc": {
      "command": "dynodoc",
      "args": ["mcp", "serve"]
    }
  }
}
```

To disconnect at any time:

```sh
dynodoc agent disconnect windsurf
```
