<div align="center">

# Dynodoc CLI

**Version control, block-level diffs, interactive Terminal UI, and read-only AI agent MCP for structured documents — in one standalone binary.**

[![CI](https://github.com/Vernesystems/dynodoc-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Vernesystems/dynodoc-cli/actions/workflows/ci.yml)
[![Pre-alpha Release](https://img.shields.io/github/v/release/Vernesystems/dynodoc-cli?include_prereleases&label=release&color=1d56a8)](https://github.com/Vernesystems/dynodoc-cli/releases)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-5a636e)](https://github.com/Vernesystems/dynodoc-cli/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-106938.svg)](LICENSE)

[Website](https://dynodoc.online) · [Hosted Pilot](https://app.dynodoc.online) · [Prebuilt Binaries](https://github.com/Vernesystems/dynodoc-cli/releases) · [Engine](https://github.com/Vernesystems/dynodoc-engine)

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/tui-overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/tui-overview-light.png" />
  <img alt="Dynodoc built-in interactive Terminal UI showing Workspace overview and staged Office documents with document-family chips" src="docs/screenshots/tui-overview-dark.png" width="920" />
</picture>

*Run bare `dynodoc` (or `dynodoc tui`) to launch the built-in interactive Terminal UI. Press `t` anytime to switch between **Restrained Slate (dark)** and **Paper & Ink (light)**.*

</div>

---

## Visual Tour

<table>
  <tr>
    <td width="50%">
      <img alt="Block-level split diff viewer comparing Word document paragraphs" src="docs/screenshots/tui-diff-split.png" />
      <p align="center"><sub><b>Block-Level Split &amp; Unified Diff (<code>3 Diff</code>)</b> — in-process semantic paragraph diffs with <code>s</code> split/unified toggle</sub></p>
    </td>
    <td width="50%">
      <img alt="Floating Ctrl+K Command Palette over AI Agent Connectors table" src="docs/screenshots/tui-command-palette.png" />
      <p align="center"><sub><b>Command Palette (<code>Ctrl+K</code>) &amp; 7 AI Agent Connectors</b> — connect local coding agents in one keypress</sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <p align="center">
        <img alt="Beautified non-TUI CLI output for dynodoc status, agent list, and doctor" src="docs/screenshots/cli-commands.png" width="840" />
      </p>
      <p align="center"><sub><b>Styled CLI Output</b> — rounded workspace cards, document-family chips (<code>W</code>/<code>X</code>/<code>P</code>/<code>O</code>/<code>M</code>), and tinted pills. Honors <code>NO_COLOR=1</code>, non-TTY pipes, and <code>--json</code>.</sub></p>
    </td>
  </tr>
</table>

---

## Why one binary?

`dynodoc` operates standalone with **no local database server, no Python helper scripts, and no separate TUI install** (`dynodoc-tui` has been consolidated into this binary and archived):

- **OS Keystore Auth (`dynodoc login`):** 1-click browser sign-in enrolls your Ed25519 device key in Windows DPAPI, macOS Keychain, or Linux Secret Service by default (`--passphrase` opt-out supported).
- **Multi-Format Staging (`dynodoc add`):** Reads `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.rtf`, `.html`, `.csv`, `.tsv`, `.md`, `.txt`, and `.json` into verifiable block trees inside `.dynodoc/repo.sqlite`.
- **Signed History & Receipts (`dynodoc sync`):** Pulls remote updates and pushes signed commits with ref-receipt verification against your local trust journal.
- **Built-In Interactive TUI (`dynodoc`):** Six full screens (`Overview`, `History`, `Diff`, `Projects`, `AI Agents`, `Doctor`), interactive workspace file picker (`a`), live server files & activity (`f`), `Ctrl+K` command palette, `?` shortcut help, and adaptive Paper & Ink / Slate themes.
- **One-Command AI Agent MCP (`dynodoc agent connect`):** Configures read-only MCP across 7 local coding agents (`claude-code`, `claude-desktop`, `codex`, `cursor`, `vscode`, `windsurf`, `antigravity`) without touching sibling servers (creates `.bak` backups + atomic writes).

> Server/database operator commands (`migrate`, `grant-runtime`, `auth`, `kms`, `verify`, `openapi`) live separately in `engine-admin` inside [Vernesystems/dynodoc-engine](https://github.com/Vernesystems/dynodoc-engine).

---

## 30-Second Quickstart

```sh
# 1. Launch the built-in interactive Terminal UI (or run subcommands below)
dynodoc

# 2. Sign in with your browser (defaults to https://app.dynodoc.online; OS keystore by default)
dynodoc login

# 3. Verify keystore, keys, server reachability, repository, and detected AI agents
dynodoc doctor

# 4. Initialize or clone a project, stage documents, commit, and sync
dynodoc init
dynodoc add report.docx budget.xlsx slides.pptx
dynodoc commit -m "Update Q4 payment terms"
dynodoc sync

# 5. Connect local AI coding agents over read-only MCP
dynodoc login --agent
dynodoc agent connect all
```

### Security Boundary: Person Key vs. AI Agent Key

- Your personal device key (`dynodoc login`) signs commits and syncs history, and **can never read documents through MCP**.
- An AI agent key (`dynodoc login --agent`, stored as `agent_key`) starts **read-only**, reads nothing until you explicitly grant it a project in the browser (**Profile → Signing keys → Grant a project**), can never push history, and can never approve or merge a review.

---

## Interactive TUI Shortcuts

| Key | Action |
| --- | --- |
| `1` – `6` / `Tab` | Switch tabs: **Overview**, **History**, **Diff**, **Projects**, **AI Agents**, **Doctor** |
| `Ctrl+K` or `:` | Open floating **Command Palette** |
| `a` / `u` / `c` / `s` | Open interactive **File Picker**, unstage all, commit, or sync *(Overview)* |
| `d` or `Enter` | Open in-process block-level **Diff** for selected commit *(History)* |
| `s` / `f` / `[` `]` | Toggle **Split vs. Unified** diff / cycle files *(Diff)* |
| `f` / `C` | Load live server files & team activity / Clone project by UUID *(Projects)* |
| `Enter` / `A` / `x` | Connect agent (RO) / Connect all detected / Disconnect *(AI Agents)* |
| `t` / `?` / `q` | Cycle theme (`auto` / `dark` / `light`) / Help / Quit |

---

## Supported AI Coding Agents (`dynodoc agent`)

| Slug | Client | Default Mode | Config Handled |
| --- | --- | --- | --- |
| `claude-code` | Claude Code | Read-only (`dynodoc mcp serve`) | `~/.claude.json` or `.mcp.json` |
| `claude-desktop` | Claude Desktop | Read-only | `claude_desktop_config.json` |
| `codex` | OpenAI Codex | Read-only | `~/.codex/config.toml` |
| `cursor` | Cursor | Read-only | `~/.cursor/mcp.json` or `.cursor/mcp.json` |
| `vscode` | VS Code | Read-only | `.vscode/mcp.json` |
| `windsurf` | Windsurf | Read-only | `~/.codeium/windsurf/mcp_config.json` |
| `antigravity` | Antigravity | Read-only | `~/.gemini/antigravity/mcp_config.json` |

A plain-text Claude Code plugin also ships in [`integrations/claude-code/dynodoc`](integrations/claude-code/dynodoc). See [docs/AI-AGENT-CLAUDE-SETUP.md](docs/AI-AGENT-CLAUDE-SETUP.md).

---

## Command Reference

### Everyday Version Control & TUI
| Command | Purpose |
| --- | --- |
| `dynodoc` / `dynodoc tui` | Launch the built-in full-screen interactive Terminal UI |
| `dynodoc init` | Initialize or verify the local repository (`.dynodoc/repo.sqlite`) |
| `dynodoc clone <url> <uuid>` | Connect a local folder to a remote project and write its documents into it (a file that is already there is never replaced) |
| `dynodoc add <files...>` | Stage documents (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.rtf`, `.html`, `.csv`, `.tsv`, `.md`, `.txt`, `.json`) |
| `dynodoc commit -m "..."` | Sign and store a commit, advancing the current branch |
| `dynodoc status` | Show repository, branch/head, files edited since they were added, staged files, remote, and keys |
| `dynodoc log` / `show` | Inspect first-parent signed commit history and commit contents |
| `dynodoc diff` | Show what you changed in your files since they were added or committed |
| `dynodoc diff <from> <to>` | Compare semantic document revisions (or against an offline `.dynoarc` archive) |
| `dynodoc branch` / `merge` | List branches or sign a two-parent merge |

### Connecting, Syncing & AI Setup
| Command | Purpose |
| --- | --- |
| `dynodoc login [url]` | Browser sign-in (defaults to `https://app.dynodoc.online`; `--agent` for AI key) |
| `dynodoc doctor` | One-command health check across CLI, keystore, keys, server, repo & AI agents |
| `dynodoc sync` | Pull remote updates and push local commits on the current branch |
| `dynodoc fetch` / `pull` / `push` | Explicit signed history transfers (`push --dry-run` previews safely) |
| `dynodoc agent list\|connect\|disconnect` | Auto-detect and wire local AI coding agents to read-only Dynodoc MCP |
| `dynodoc mcp` | MCP server over stdio (`serve`, `setup`, `doctor`; 7 read tools by default, 10 with `--write`) |
| `dynodoc api get <path>` | One signed read-only API `GET` (`project:read`, `history:read`, `events:read`, or `content:read`) |
| `dynodoc remote` / `config` / `device` | Manage remotes, layered config, and Ed25519 keys (`keygen`, `protect`, `rotate`) |

### Advanced & Offline Verification
| Command | Purpose |
| --- | --- |
| `dynodoc repo` | Storage maintenance (`compact`, `archive`, `horizon`, `gc`, `relocate`, `plumbing`) |
| `dynodoc sync <subcommand>` | Selected-history `plan`, `tracking`, `compare`, `horizons`, `monitor`, `release` |
| `dynodoc e2ee` | Encrypted projects: keys, members, epochs, and `escrow` (`create`, `verify`, `set`, `recover`) |
| `dynodoc verify` | Offline verification (`archive`, `state-export`, `attestation`, `anchor`, `bundle`) |
| `dynodoc receipt` / `export-token` | Client trust journal, signed ref-receipts, and export node identity tokens |

**Configuration precedence:** CLI flag > `DYNODOC_*` env var (`DYNODOC_REPO`, `DYNODOC_PROJECT`, `DYNODOC_REMOTE`, `DYNODOC_JOURNAL`, `DYNODOC_BRANCH`, `DYNODOC_KEY`, `DYNODOC_KEY_PASSPHRASE_FILE`, `DYNODOC_THEME`) > `.dynodoc/config.toml` > `~/.config/dynodoc/config.toml` > built-in defaults. Everyday commands (`init`, `branch`, `show`, `merge`, `diff`, `sync`) answer in words; pass `--json` for machine-readable JSON in scripts. `dynodoc repo ...` always prints JSON.

---

## Installation & Local Build

### Prebuilt Releases (Recommended)
Download unsigned pre-alpha binaries for **Linux, macOS, and Windows (`x86_64` & `aarch64`)** plus `SHA256SUMS` from [GitHub Releases](https://github.com/Vernesystems/dynodoc-cli/releases):

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

### Build From Source
Requires Rust (pinned via `rust-toolchain.toml`):

```sh
cargo install --git https://github.com/Vernesystems/dynodoc-cli --locked
```

Or from a local checkout:

```sh
cargo build --release --locked
cargo test --locked
```

## License

MIT — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
