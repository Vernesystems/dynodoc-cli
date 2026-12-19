# Dynodoc MCP for OpenAI Codex

Connect OpenAI Codex CLI / App to Dynodoc documents, spreadsheets, and presentations over stdio MCP.
**Read-only by default** — Codex can inspect, search, outline, and diff documents without changing anything live.

## One-Command Setup

```sh
dynodoc login --agent
dynodoc agent connect codex
dynodoc doctor
```

To opt in to edit proposals (always requires human confirmation and review before merging):

```sh
dynodoc agent connect codex --write
```

## Manual Configuration (`~/.codex/config.toml`)

Append [config.toml](./config.toml) to `~/.codex/config.toml`:

```toml
[mcp_servers.dynodoc]
command = "dynodoc"
args = ["mcp", "serve"]
```

To disconnect at any time:

```sh
dynodoc agent disconnect codex
```
