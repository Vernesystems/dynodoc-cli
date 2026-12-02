# Dynodoc CLI

[![CI](https://github.com/Vernesystems/dynodoc-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Vernesystems/dynodoc-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Command-line client and MCP server for [Dynodoc](https://github.com/Vernesystems/dynodoc-engine),
a semantic version-control system for structured documents, spreadsheets, and presentations.

`dynodoc` operates standalone without any local database server or backend dependencies.
Server/database operator commands (`migrate`, `grant-runtime`, `auth`, `kms`, `verify`,
`openapi`) live separately in `engine-admin` inside [dynodoc-engine](https://github.com/Vernesystems/dynodoc-engine).

## Quickstart

```sh
# 1. Connect your CLI to a Dynodoc server (1-click browser sign-in + device key setup).
#    Compare the pairing code and key fingerprint with the browser page, then approve.
dynodoc login https://app.dynodoc.online

# 2. Initialize a local repository (.dynodoc/repo.sqlite) and check status
dynodoc init
dynodoc status

# 3. View local history
dynodoc log

# 4. Preview and push synced history to your connected server
dynodoc push --dry-run
dynodoc push

# 5. For an AI assistant (MCP), enrol a separate AI agent key, then grant it a project in the
#    browser: Profile > Signing keys > Grant a project > Read documents.
dynodoc login --agent --keystore https://app.dynodoc.online
dynodoc mcp setup claude-code --project <project-uuid>
dynodoc mcp doctor --project <project-uuid>
```

The URL is the address you open Dynodoc with in the browser. `login` finds the server's API for
command-line clients behind it (`<origin>/api/device/` on hosted and self-hosted servers) and
pins it in `~/.config/dynodoc/remote.json`. Running `login` again with the same key confirms it
(nothing new is enrolled); a revoked key, or one enrolled to another account, is refused with
what to do.

Your own key (plain `login`) syncs history but can never read documents through MCP; an AI agent
key (`login --agent`, saved as `agent_key`) can only read and propose, reads nothing until you
grant it a project, and never pushes history. `dynodoc mcp doctor` tells you which key it has and
what is missing.

## Commands

### Everyday Version Control
| Command | Purpose |
| --- | --- |
| `dynodoc init` | Initialize or verify the local repository (`.dynodoc/repo.sqlite`) |
| `dynodoc status` | Show local repository, current branch/head, pinned remote, and device key |
| `dynodoc log` | View first-parent commit history |
| `dynodoc show <commit>` | Inspect a verified signed commit |
| `dynodoc diff <from> <to>` | Compare two revisions (or against an offline `.dynoarc` archive) |
| `dynodoc commit <manifest>` | Sign and store a commit |
| `dynodoc branch [name]` | List local branches, or inspect a single branch head |
| `dynodoc merge <left> <right>` | Merge two commits or branches (`-m "..."`) |

### Connecting, Syncing & Setup
| Command | Purpose |
| --- | --- |
| `dynodoc login <url>` | 1-click browser sign-in (pins server authority, creates & enrolls device key; `--agent` for an AI agent key) |
| `dynodoc remote` | Manage pinned remote servers (`add`, `show`, `remove`) |
| `dynodoc fetch` / `pull` / `push` | Transfer signed history (`push --dry-run` previews without changing remote) |
| `dynodoc config` | View or update settings (`show`, `set`, `unset` on local or `--global` config) |
| `dynodoc device` | Manage encrypted Ed25519 signing keys (`keygen`, `public-key`, `protect`, `rotate`) |
| `dynodoc mcp` | MCP server over stdio (7 read tools by default; 10 with `--write`), `setup`, `doctor` |
| `dynodoc api get <path>` | One signed read of the server API (`--scope project:read`, `history:read`, or `content:read` with the agent key); prints the JSON, never the token |

### Advanced & Offline Verification
| Command | Purpose |
| --- | --- |
| `dynodoc repo` | Storage maintenance, `compact`, `archive`, `horizon`, `gc`, `relocate`, `plumbing` |
| `dynodoc sync` | Advanced selected-history `plan`, `tracking`, `compare`, `horizons`, `monitor`, `release` |
| `dynodoc e2ee` | Encrypted projects: keys, members, epochs, `escrow` (`create`, `verify`, `set`, `recover`) |
| `dynodoc verify` | Offline verification (`archive`, `state-export`, `attestation`, `anchor`, `bundle`) |
| `dynodoc receipt` | Local client trust journal, signed ref-receipts, and checkpoint exchange |
| `dynodoc export-token` | Mint, inspect, resolve, and revoke per-export node identity tokens |

Defaults resolve in order: **CLI flag > `DYNODOC_*` env var > `.dynodoc/config.toml` > `~/.config/dynodoc/config.toml` > built-in defaults** (`DYNODOC_REPO`, `DYNODOC_PROJECT`, `DYNODOC_REMOTE`, `DYNODOC_JOURNAL`, `DYNODOC_BRANCH`, `DYNODOC_KEY`, `DYNODOC_KEY_PASSPHRASE_FILE`).

Pass `--json` globally for machine-readable JSON output or `-v` / `-q` to control diagnostic logs.

## Installation & local build

Install Rust (pinned via `rust-toolchain.toml`):

```sh
cargo install --git https://github.com/Vernesystems/dynodoc-cli --locked
```

Or from a local checkout:

```sh
cargo build --release --locked
cargo test --locked
```

Prebuilt release binaries for Linux, macOS, and Windows (x86-64 and aarch64) are
published on [GitHub Releases](https://github.com/Vernesystems/dynodoc-cli/releases) with `SHA256SUMS`.

## Claude Code MCP plugin

A plain-text Claude Code plugin ships in [`integrations/claude-code/dynodoc`](integrations/claude-code/dynodoc).
See [docs/AI-AGENT-CLAUDE-SETUP.md](docs/AI-AGENT-CLAUDE-SETUP.md) for setup instructions.

## License

MIT; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
