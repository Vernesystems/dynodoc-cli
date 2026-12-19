# Dynodoc MCP for Cursor

Connect Cursor to Dynodoc documents, spreadsheets, and presentations over stdio MCP.
**Read-only by default** — Cursor can inspect, search, outline, and diff documents without editing anything live.

## One-Command Setup

```sh
dynodoc login --agent
dynodoc agent connect cursor
dynodoc doctor
```

To connect a single workspace instead of your global `~/.cursor/mcp.json`:

```sh
dynodoc agent connect cursor --project-dir .
```

To opt in to edit proposals (still requires human confirmation and review before merging):

```sh
dynodoc agent connect cursor --write
```

## Manual Configuration (`~/.cursor/mcp.json`)

Copy [mcp.json](./mcp.json) into `~/.cursor/mcp.json` (or `.cursor/mcp.json` in your project) and reload Cursor:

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
dynodoc agent disconnect cursor
```
