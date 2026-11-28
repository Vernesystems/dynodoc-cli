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
# 1. Generate an encrypted signing key (protected by passphrase or --keystore)
dynodoc device keygen --out ~/.config/dynodoc/keys/device.key

# 2. Initialize a local repository (.dynodoc/repo.sqlite)
dynodoc repo init

# 3. View local history
dynodoc repo log

# 4. Plan and push synced history to a remote Dynodoc server
dynodoc sync plan main --remote remote.json --key ~/.config/dynodoc/keys/device.key --out plan.json
dynodoc sync push --plan plan.json

# 5. Configure and verify your AI assistant MCP connection
dynodoc mcp setup claude-code
dynodoc mcp doctor
```

## Commands

| Command | Purpose |
| --- | --- |
| `dynodoc repo` | Durable local SQLite history, branches, merges, `archive`, `horizon`, `gc`, and `plumbing` |
| `dynodoc sync` | Selected-history `plan`, `push`, `fetch`, `pull`, `compare`, `log`, and `release` against a server |
| `dynodoc mcp` | MCP server over stdio (7 read tools by default; 10 with `--write`), plus `setup` and `doctor` |
| `dynodoc device` | Encrypted Ed25519 signing keys (`dynodoc-key-v2`), `protect`, `rotate`, OS keystore & PKCS#11 |
| `dynodoc e2ee` / `escrow` | Encrypted project keys, members, epochs, recovery, and offline Shamir escrow |
| `dynodoc receipt` | Local client trust journal and signed ref-receipt verification |
| `dynodoc export-token` | Mint, inspect, resolve, and revoke per-export node identity tokens |
| `dynodoc verify` | Offline verification of `.dynoarc` archives, state exports (`.dynoattest`), and transparency bundles |
| `dynodoc transparency` | Offline transparency bundle verification and checkpoint journal exchange |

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
