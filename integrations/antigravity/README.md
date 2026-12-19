# Dynodoc MCP for Antigravity

Connect Antigravity to Dynodoc documents, spreadsheets, and presentations over stdio MCP.
**Read-only by default** — Antigravity can list, outline, read, search, and diff project documents without modifying anything live.

## One-Command Setup

```sh
dynodoc login --agent
dynodoc agent connect antigravity
dynodoc doctor
```

To opt in to edit proposals (always requires human confirmation and review before merging):

```sh
dynodoc agent connect antigravity --write
```

## Manual Configuration (`~/.gemini/antigravity/mcp_config.json`)

Merge [mcp_config.json](./mcp_config.json) into `~/.gemini/antigravity/mcp_config.json`:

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
dynodoc agent disconnect antigravity
```
