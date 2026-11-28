# Dynodoc CLI

[![CI](https://github.com/Vernesystems/dynodoc-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Vernesystems/dynodoc-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Command-line client and MCP server for [Dynodoc](https://github.com/Vernesystems/dynodoc-engine),
a semantic version-control system for structured documents, spreadsheets, and presentations.

`dynodoc` operates standalone without any local database server or backend dependencies.
Server/database operator commands (`migrate`, `grant-runtime`, `auth`, `kms`, `verify`,
`openapi`) live separately in `engine-admin` inside [dynodoc-engine](https://github.com/Vernesystems/dynodoc-engine).

## Commands

| Command | Purpose |
| --- | --- |
| `dynodoc repo` / `repository` | Durable local SQLite project history, commits, branches, merges, and recovery |
| `dynodoc sync` | Selected-history push/fetch/pull/release against a Dynodoc server |
| `dynodoc mcp` | Read-only (by default) MCP server over stdio for Claude Code / Claude Desktop |
| `dynodoc device` | Ed25519 signing key generation, encrypted key containers (`dynodoc-key-v1/v2`), OS keystore & PKCS#11 |
| `dynodoc e2ee` / `escrow` | Encrypted project keys, members, epochs, recovery, and offline Shamir escrow |
| `dynodoc receipt` | Local client trust journal and signed ref-receipt verification |
| `dynodoc export-token` | Mint, inspect, resolve, and revoke per-export node identity tokens |
| `dynodoc transparency` | Offline transparency bundle and anchor verification |
| `dynodoc historical-diff` | Compare file revisions across commits or `.dynoarc` archives without extracting |
| `dynodoc archive-verify` | Offline verification of `.dynoarc` history archives |
| `dynodoc state-export-verify` / `state-export-attest` | Verify and sign normalized state exports and `.dynoattest` provenance files |

Environment variable defaults when flags are omitted: `DYNODOC_REPO`, `DYNODOC_PROJECT`,
`DYNODOC_REMOTE`, `DYNODOC_JOURNAL`, `DYNODOC_BRANCH`, `DYNODOC_KEY`, `DYNODOC_KEY_PASSPHRASE_FILE`.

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
