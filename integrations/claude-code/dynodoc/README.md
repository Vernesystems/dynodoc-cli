# Dynodoc plugin for Claude Code

Lets Claude Code read Dynodoc documents, spreadsheets and presentations through a
connection you control. **By default it is read-only: nothing in this plugin can change a
file.** An opt-in switch (below) also lets Claude *propose* edits. A proposal is a draft that
a person reviews and merges in Dynodoc; Claude cannot approve or merge anything, and nothing
it proposes is live before a person does.

What is in it, all plain text (no hooks, no scripts):

| File | Purpose |
|---|---|
| `.claude-plugin/plugin.json` | The plugin's name and description |
| `.mcp.json` | Starts `dynodoc mcp` over standard input and output |
| `skills/dynodoc/SKILL.md` | How to read Dynodoc answers and how to propose well; loads only when needed |

It needs the `dynodoc` program on your PATH, an AI agent key (`dynodoc login --agent`
enrols one and saves it with the connection file in `~/.config/dynodoc/config.toml`), and the
project id: `DYNODOC_PROJECT`, or `project` in `.dynodoc/config.toml`. `DYNODOC_REMOTE` (the
connection file) and `DYNODOC_KEY` (the agent key file) override the saved ones. The key plain
`dynodoc login` enrols is your own and never reads through MCP. Creating the key, running
`dynodoc mcp setup` and
`dynodoc mcp doctor`, giving it access to one project, and revoking it are in
[docs/AI-AGENT-CLAUDE-SETUP.md](../../../docs/AI-AGENT-CLAUDE-SETUP.md).

## Letting Claude propose edits (off by default)

Set `DYNODOC_WRITE=on` in the environment you start Claude Code from. `.mcp.json` passes it
to the program as `${DYNODOC_WRITE:-off}`, so with the variable unset it is off, and any value
other than `on`, `yes`, `true` or `1` leaves it off. The program then lists `propose`,
`submit`, and `remember` besides the seven reading tools (10 tools total) and asks for the
write permissions when it signs in.

Three things must also be true: the key was granted **both** `content:propose` and
`content:submit` for this project, the project's owner set `write_mode` to something other
than `none`, and your project role may draft. Every proposal waits for your explicit human
confirmation popup in the Dynodoc desktop app (or system dialog). If any prerequisite is
missing, the server keeps reading and write calls answer with a plain refusal.

To try it from a checkout, start Claude Code with `claude --plugin-dir <this folder>`.
