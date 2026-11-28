# Connect Claude to Dynodoc: Setup Guide (Read-Only, with Optional Proposals)

Written for teams using Dynodoc with Claude Code or Claude Desktop. By default every MCP
connection is **read-only**: it lists 7 read tools (`files`, `outline`, `read`, `find`, `diff`,
`status`, `memory`) and cannot edit or merge any document. When opt-in proposals are enabled
(`--write` or `DYNODOC_WRITE=on`), 10 tools are offered (`propose`, `submit`, and `remember`
added), and **every non-dry-run write pauses for an explicit human confirmation popup** in the
Dynodoc desktop app (or native OS dialog).

---

## Quick Setup (`dynodoc mcp setup` + `doctor`)

1. **Create an encrypted agent key** (stored in your OS keystore so no passphrase prompt blocks MCP):

   ```sh
   dynodoc device keygen --keystore --out agent.key
   ```

2. **Enrol the key in Dynodoc:**
   - Open **Profile > Signing keys > Connect a local signing key**.
   - Select **This key is for an AI agent**, paste the 64-hex public key printed above, download
     the enrollment challenge, run `dynodoc device prove ...`, and upload the proof.
   - Click **Grant a project**, select your project, and enable **Read documents**
     (`content:read`).

3. **Turn AI agents on for the project (Owner / Manager):**
   - Open the project's **Settings > AI agents** tab and enable **Let AI agents read this project**.

4. **Generate the client config and verify everything works:**

   ```sh
   dynodoc mcp setup claude-code --remote /path/remote.json --project <project-uuid> --key /path/agent.key
   dynodoc mcp setup claude-desktop --remote /path/remote.json --project <project-uuid> --key /path/agent.key
   dynodoc mcp doctor --remote /path/remote.json --project <project-uuid> --key /path/agent.key
   ```

   (`DYNODOC_REMOTE`, `DYNODOC_PROJECT`, `DYNODOC_KEY`, or `.dynodoc/config.toml` supply defaults automatically.)

---

## What Claude Can and Cannot Do

| Claude can | Claude cannot |
|---|---|
| List files, view outlines, search, read blocks, diff revisions, read project memory (7 read tools) | Open any other project |
| Show what the connection itself can access (`status`) | Approve, merge, or alter member permissions / settings |
| With `--write` (10 tools): propose edits (`propose`), submit/withdraw drafts (`submit`), propose memories (`remember`) | Edit anything live without a person reviewing and merging |

---

## Step-by-Step Client Configuration

### Option A: Claude Code (Plugin or `claude mcp add`)

Set your environment variables (or configure `.dynodoc/config.toml`) and launch with the plugin:

```sh
export DYNODOC_REMOTE="$HOME/dynodoc/remote.json"
export DYNODOC_PROJECT="11111111-2222-4333-8444-555555555555"
export DYNODOC_KEY="$HOME/dynodoc/agent.key"
claude --plugin-dir integrations/claude-code/dynodoc
```

Or register directly with `claude mcp add`:

```sh
claude mcp add dynodoc -- dynodoc mcp --remote "$HOME/dynodoc/remote.json" --project 11111111-2222-4333-8444-555555555555 --key "$HOME/dynodoc/agent.key"
```

To enable proposals (`propose`, `submit`, `remember`), set `DYNODOC_WRITE=on` (or pass `--write`):
`DYNODOC_WRITE` defaults to `${DYNODOC_WRITE:-off}` in `.mcp.json`.

### Option B: Claude Desktop (`claude_desktop_config.json`)

Add the output of `dynodoc mcp setup claude-desktop` to `%APPDATA%\Claude\claude_desktop_config.json` (Windows) or `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "dynodoc": {
      "command": "dynodoc",
      "args": [
        "mcp",
        "--remote", "C:/Users/you/dynodoc/remote.json",
        "--project", "11111111-2222-4333-8444-555555555555",
        "--key", "C:/Users/you/dynodoc/agent.key"
      ]
    }
  }
}
```

Pass `--write` after `"mcp"` only if you want Claude to propose edits. Quit and reopen Claude Desktop after saving.

---

## Letting the Agent Propose Changes (`--write`, Off by Default)

Three settings must all allow proposals:

1. **Project setting:** In **Project Settings > AI agents**, set the project's agent write policy
   to allow drafts or change requests (`write_mode` != `none`), and ensure the user's project
   role can draft.
2. **Key permissions:** In **Profile > Signing keys**, grant the agent key both
   `content:propose` and `content:submit` (alongside `content:read`) for the project.
3. **Launch switch:** Start the MCP server with `--write` or `DYNODOC_WRITE=on`.

Every non-dry-run `propose`, `submit`, and `remember` pauses and shows a **human confirmation
popup** in the Dynodoc desktop app (or native OS dialog if the desktop app is closed; default
**Decline**, 120-second timeout). Approving stages a proposal only — nothing changes in the
team version until a person reviews and merges it in Dynodoc.

---

## Revoking Access

- **Profile > Signing keys:** Click **Revoke grant** (one project) or **Revoke key** (all
  projects immediately).
- **Project Settings > AI agents:** Click **Stop all AI agents now** to disable AI agent access
  for everyone in the project immediately.

---

## Troubleshooting

Run `dynodoc mcp doctor` to diagnose `remote.json`, `/capabilities` reachability, key unlock,
write scopes, and confirmation dialog availability.

- Encrypted keys not bound to `--keystore` require `DYNODOC_KEY_PASSPHRASE_FILE` (or `--passphrase-file`), because MCP stdio cannot prompt interactively.
- Write calls failing with `code=forbidden policy=write_scope` mean the key lacks `content:propose` / `content:submit`.
- Write calls failing with `code=policy_denied policy=confirmation` mean the desktop/OS confirmation popup was declined or timed out.
