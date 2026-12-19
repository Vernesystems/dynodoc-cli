# Dynodoc MCP for VS Code

Connect Visual Studio Code (Copilot / MCP clients) to Dynodoc over stdio MCP.
**Read-only by default** — agents can read, outline, search, and diff project documents without modifying live versions.

## One-Command Setup

```sh
dynodoc login --agent
dynodoc agent connect vscode --project-dir .
dynodoc doctor
```

To opt in to edit proposals (always requires human confirmation and review before merging):

```sh
dynodoc agent connect vscode --project-dir . --write
```

## Manual Configuration (`.vscode/mcp.json`)

Copy [mcp.json](./mcp.json) into `.vscode/mcp.json` in your workspace:

```json
{
  "servers": {
    "dynodoc": {
      "type": "stdio",
      "command": "dynodoc",
      "args": ["mcp", "serve"]
    }
  }
}
```

To disconnect at any time:

```sh
dynodoc agent disconnect vscode --project-dir .
```
