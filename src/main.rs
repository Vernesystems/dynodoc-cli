//! Dynodoc user-facing CLI, interactive TUI, and MCP server.
//!
//! Everyday version control & interactive TUI:
//! - `tui` (or bare `dynodoc` on a TTY), `init`, `clone`, `add`, `commit`, `status`, `log`, `show`, `diff`, `branch`, `merge`
//!
//! Connecting & syncing:
//! - `login`, `sync`, `remote`, `fetch`, `pull`, `push`
//!
//! Setup, keys & AI:
//! - `doctor`, `agent`, `config`, `device`, `mcp`
//!
//! Advanced & offline verification:
//! - `repo`, `e2ee`, `verify`, `receipt`, `export-token`

use anyhow::Context as _;
use clap::{CommandFactory as _, Parser, Subcommand};
use engine_shared::DocumentId;
use std::io::IsTerminal as _;
use std::path::PathBuf;
use uuid::Uuid;

mod agent;
mod api;
mod config;
mod content;
mod device;
mod doctor;
mod e2ee;
mod escrow;
mod export_token;
mod keyfile;
mod keystore;
mod login;
mod mcp;
mod passphrase;
mod privacy;
mod private_file;
mod receipt;
mod remote;
mod repository;
mod signing;
mod stage;
mod sync;
mod token;
mod transparency;
mod tui;
mod ui;

#[derive(Parser)]
#[command(
    name = "dynodoc",
    version,
    about = "Dynodoc document version control CLI & interactive TUI",
    after_help = "\
Quickstart:
  dynodoc                          (launch interactive TUI on a terminal)
  dynodoc login                    (browser sign-in; defaults to https://app.dynodoc.online)
  dynodoc doctor                   (verify keystore, keys, server, repo & AI agents)
  dynodoc init
  dynodoc add report.docx notes.md sheet.xlsx
  dynodoc commit -m \"Initial draft\"
  dynodoc sync                     (pull + push current branch)
  dynodoc agent connect all        (connect Claude Code, Cursor, Codex, VS Code, Windsurf, Antigravity)"
)]
struct Cli {
    /// Local SQLite repository path (defaults to discovering .dynodoc/repo.sqlite, config, or DYNODOC_REPO).
    #[arg(long, global = true, env = "DYNODOC_REPO")]
    repo: Option<PathBuf>,
    /// Project UUID (auto-detected from the repository, config, or DYNODOC_PROJECT).
    #[arg(long, global = true, env = "DYNODOC_PROJECT")]
    project: Option<Uuid>,
    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    json: bool,
    /// Show diagnostic log messages on stderr (equivalent to RUST_LOG=info).
    #[arg(long, short = 'v', global = true, conflicts_with = "quiet")]
    verbose: bool,
    /// Suppress non-essential stderr notices.
    #[arg(long, short = 'q', global = true, conflicts_with = "verbose")]
    quiet: bool,
    /// Accept a signing-key or token file whose access cannot be restricted to the
    /// current user (Windows: the access list could not be applied; Unix: a key
    /// file readable by group or others). Off by default.
    #[arg(long, global = true)]
    allow_insecure_key_file: bool,
    /// File holding the passphrase of an encrypted key file (one trailing newline
    /// is ignored). Without it the DYNODOC_KEY_PASSPHRASE_FILE environment variable
    /// (a file path) and then a hidden terminal prompt are tried. A passphrase is
    /// never accepted as an argument.
    #[arg(long, global = true, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Launch the built-in interactive terminal UI (also launched by bare `dynodoc` on a TTY).
    Tui {
        /// Synthetic local tests only. HTTPS is required for non-loopback addresses.
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Run a one-command health check across CLI, keystore, keys, server, repo, and AI agents.
    Doctor {
        /// Synthetic local tests only. HTTPS is required for non-loopback addresses.
        #[arg(long)]
        allow_loopback_http: bool,
        /// Skip network probes to `/healthz` and `/capabilities`.
        #[arg(long)]
        offline: bool,
    },
    /// Detect, connect, and disconnect local AI agent MCP configs (`list`, `connect`, `disconnect`).
    Agent {
        #[command(subcommand)]
        action: agent::AgentAction,
    },
    /// Initialize or verify the local repository (`.dynodoc/repo.sqlite`).
    Init,
    /// Initialize a local workspace folder connected to a server and project UUID.
    Clone {
        /// Dynodoc server URL (e.g. `https://app.dynodoc.online`).
        url: String,
        /// Project UUID to connect.
        project: Uuid,
        /// Destination folder (defaults to `dynodoc-<project-prefix>`).
        dir: Option<PathBuf>,
        /// Branch name (defaults to `main`).
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
        /// Print the verification URL instead of opening the browser automatically.
        #[arg(long = "no-open", visible_alias = "no-browser")]
        no_browser: bool,
        /// Synthetic local tests only. HTTPS is required for non-loopback addresses.
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Stage document files (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, `.rtf`, `.html`, `.csv`, `.tsv`, `.md`, `.txt`, `.json`) for commit.
    Add {
        /// File paths to stage (omit to list currently staged files).
        paths: Vec<PathBuf>,
        /// Unstage all currently staged files.
        #[arg(long)]
        reset: bool,
        /// List currently staged files.
        #[arg(long)]
        list: bool,
    },
    /// Show local repository, branch head, staged files, pinned remote, and device key status.
    Status,
    /// View first-parent commit history from the local repository.
    Log {
        /// Starting commit address or branch name (defaults to `DYNODOC_BRANCH` or `"main"`).
        commit: Option<String>,
        /// Page limit (1..=50, default 20).
        #[arg(long)]
        limit: Option<usize>,
        /// Continuation cursor (the next first-parent commit address to continue from).
        #[arg(long)]
        cursor: Option<String>,
        /// Retrieve all remaining first-parent commits across pages under budgets.
        #[arg(long)]
        all: bool,
    },
    /// Inspect a verified signed commit.
    Show {
        /// Commit address or branch name.
        commit: String,
    },
    /// Show what you changed in your files, or compare two saved versions (or an offline archive).
    Diff {
        /// First commit address or branch name; without one, your edited files are compared with what is saved.
        from: Option<String>,
        /// Second commit address or branch name (defaults to the current branch).
        to: Option<String>,
        /// Common document path in both commits.
        #[arg(long)]
        path: Option<String>,
        /// Document path in the first commit (when renamed).
        #[arg(long = "from-path")]
        from_path: Option<String>,
        /// Document path in the second commit (when renamed).
        #[arg(long = "to-path")]
        to_path: Option<String>,
        /// Optional offline archive file (`.dynoarc`) to diff against.
        #[arg(long)]
        archive: Option<PathBuf>,
    },
    /// Commit staged files (`-m "message"`) or sign a raw Commit JSON manifest (`--manifest` / `<manifest.json>`).
    Commit {
        /// Commit message when committing staged files (automatically advances the current branch).
        #[arg(short = 'm', long = "message", conflicts_with = "manifest_flag")]
        message: Option<String>,
        /// Path to a raw Commit JSON manifest (advanced plumbing mode).
        #[arg(long = "manifest", value_name = "FILE")]
        manifest_flag: Option<PathBuf>,
        /// With `-m`: extra files to stage and commit; without `-m`: path to a Commit JSON manifest.
        paths: Vec<PathBuf>,
        /// Ed25519 key file (defaults to `DYNODOC_KEY`, config, or `~/.config/dynodoc/keys/device.key`).
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        /// Atomically advance `--branch` (default `main`) when using a raw JSON manifest (on by default with `-m`).
        #[arg(long)]
        update_branch: bool,
        /// With `-m`, store the signed commit without advancing the current branch head.
        #[arg(long, conflicts_with = "update_branch")]
        no_update_branch: bool,
        /// Branch to advance (defaults to `DYNODOC_BRANCH` or `main`).
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
    },
    /// List local branches, or inspect a single branch head.
    Branch {
        /// Optional branch name to inspect (omit to list all branches).
        name: Option<String>,
    },
    /// Sign and store a two-parent merge of LEFT (first parent) and RIGHT.
    Merge {
        left: String,
        right: String,
        /// Merge clean same-file edits automatically (off when omitted).
        #[arg(long, value_enum)]
        same_file_merge: Option<repository::SameFileMerge>,
        /// JSON object mapping each remaining conflict path to FileEntry or null.
        #[arg(long)]
        resolutions: Option<PathBuf>,
        /// Ed25519 key file (defaults to `DYNODOC_KEY`, config, or `~/.config/dynodoc/keys/device.key`).
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(short = 'm', long)]
        message: String,
        /// Authored timestamp in UTC milliseconds (defaults to now).
        #[arg(long)]
        authored_at_ms: Option<i64>,
        /// Explain how each automatically merged path was decided.
        #[arg(long)]
        explain: bool,
        /// Merge by document identity (commit format v4).
        #[arg(long, value_enum, conflicts_with_all = ["same_file_merge", "resolutions"])]
        project_merge: Option<repository::SameFileMerge>,
        /// The `dynodoc.merge-policy.v1` file a project merge decides under.
        #[arg(long, requires = "project_merge")]
        merge_policy: Option<PathBuf>,
        /// Resolution file v2: `{"version":2,"choices":[{"conflict":ID,"take":"left|right|delete"}]}`.
        #[arg(long, requires = "project_merge")]
        choices: Option<PathBuf>,
        /// Atomically advance `--branch` (default `main`) from `left` to the new merge commit.
        #[arg(long)]
        update_branch: bool,
        /// Branch to advance when `--update-branch` is passed (defaults to `DYNODOC_BRANCH` or `main`).
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
        /// Write a starter conflict-resolution JSON template when conflicts block the merge.
        #[arg(long)]
        write_template: Option<PathBuf>,
    },
    /// One read of the server's API with a project device session (`get <path>`); the token is
    /// never printed. Read scopes and GET only.
    Api {
        #[command(subcommand)]
        action: api::ApiAction,
    },
    /// Sign in to a Dynodoc server via browser (1-click device key enrollment + remote pin;
    /// `--agent` enrols a separate key for an AI agent).
    Login(login::Options),
    /// Manage the pinned remote server (`add`, `show`, `remove`).
    Remote {
        #[command(subcommand)]
        action: remote::RemoteAction,
    },
    /// Fetch signed history from the remote server and advance its tracking pin.
    Fetch {
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
        #[arg(long, env = "DYNODOC_JOURNAL")]
        journal: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Fetch and fast-forward a local branch from the remote server.
    Pull {
        /// Local branch to fast-forward (defaults to `--branch` or `"main"`).
        local_branch: Option<String>,
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
        #[arg(long, env = "DYNODOC_JOURNAL")]
        journal: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
        #[arg(long, requires = "expected_generation")]
        expected: Option<String>,
        #[arg(long, requires = "expected")]
        expected_generation: Option<i64>,
    },
    /// Publish local commits to the remote server (auto-plans unless `--plan` or `--dry-run` is given).
    Push {
        /// Target commit address or branch name.
        #[arg(conflicts_with = "plan")]
        target: Option<String>,
        /// Reviewed plan file from `sync plan` (optional; auto-plans directly when omitted).
        #[arg(long)]
        plan: Option<PathBuf>,
        /// Preview what would be published without modifying the remote server.
        #[arg(long, conflicts_with = "plan")]
        dry_run: bool,
        /// Write the preview plan JSON to a new file (with `--dry-run`).
        #[arg(long, requires = "dry_run")]
        out: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
        #[arg(long, env = "DYNODOC_JOURNAL")]
        journal: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// View or update configuration (`.dynodoc/config.toml` or `~/.config/dynodoc/config.toml`).
    Config {
        #[command(subcommand)]
        action: config::ConfigAction,
    },
    /// Create and manage device signing keys (`keygen`, `public-key`, `prove`, `protect`, `rotate`, `unprotect`).
    Device {
        #[command(subcommand)]
        action: device::Action,
    },
    /// MCP server over stdio for AI assistants (Claude Code, Claude Desktop), plus `setup` and `doctor`.
    Mcp(mcp::Options),
    /// Advanced local repository operations (storage, compact, archive, horizon, gc, relocate, plumbing).
    Repo {
        #[command(subcommand)]
        action: repository::Action,
    },
    /// Everyday one-command sync (`pull` + auto-plan & `push`), or advanced sync subcommands (`plan`, `tracking`, `log`, `compare`, `export-file`, `horizons`, `monitor`, `authority-proof`, `release`).
    Sync(sync::Options),
    /// Encrypted projects (pre-release, not independently reviewed): keys, members, epochs, escrow, sealed files and delegation.
    E2ee(e2ee::Options),
    /// Link your local original file so only encrypted changes sync online (alias: `bind`).
    #[command(visible_alias = "bind")]
    Link {
        /// Local original document file to keep on this computer only.
        file: PathBuf,
        /// Optional file ID in the project (auto-matched when omitted).
        #[arg(long)]
        document: Option<Uuid>,
        /// Optional expected starting file proof (auto-checked against branch head when available).
        #[arg(long)]
        expect_root: Option<String>,
        /// Show technical verification details.
        #[arg(long)]
        details: bool,
    },
    /// Send or receive a private copy with a teammate (disappears after one download or 1 hour; alias: `relay`).
    #[command(visible_alias = "relay")]
    ShareCopy {
        #[command(subcommand)]
        action: privacy::ShareCopyAction,
    },
    /// Approve changes with a verified device or hardware key signature.
    Approve {
        /// Version address or branch name (defaults to current branch head).
        candidate: Option<String>,
        /// Branch name (defaults to `DYNODOC_BRANCH` or `main`).
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
        /// Request changes instead of approving.
        #[arg(long)]
        request_changes: bool,
        /// Optional private encrypted note attached to this approval.
        #[arg(long)]
        note: Option<String>,
        /// Optional automatic resolution-set fingerprint to bind.
        #[arg(long)]
        resolution_set: Option<String>,
        /// Device key file or hardware security key (`pkcs11:token=...;object=...`).
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        /// Remote server config (`remote.json`).
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<PathBuf>,
        /// Synthetic local tests only.
        #[arg(long)]
        allow_loopback_http: bool,
        /// Show technical signature details.
        #[arg(long)]
        details: bool,
    },
    /// Manage local-originals-only protection, team access keys, and hardware security keys.
    Privacy {
        #[command(subcommand)]
        action: privacy::PrivacyAction,
    },
    /// Run a local AI helper on this computer (reads private files locally; `--allow-drafts` saves uncommitted draft suggestions for your review).
    AiHelper {
        /// Optional local document file to open directly (omit when using `--commit` & `--document`).
        file: Option<PathBuf>,
        /// Delegated commit address (when opening a remote private file).
        #[arg(long)]
        commit: Option<String>,
        /// File UUID (required with `--commit`).
        #[arg(long)]
        document: Option<Uuid>,
        /// Display name shown to the local AI helper.
        #[arg(long)]
        name: Option<String>,
        /// Opt-in: let the local AI helper save uncommitted draft suggestions on disk for your review (never commits, signs, approves, or syncs).
        #[arg(long)]
        allow_drafts: bool,
        /// Folder for uncommitted local drafts (defaults to `.dynodoc/ai-drafts`).
        #[arg(long)]
        draft_dir: Option<PathBuf>,
        /// Server URL or remote.json path (for delegated remote files).
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        /// Account bearer token file (for delegated remote files).
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Agent key file (for delegated remote files).
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        /// Synthetic local tests only.
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Offline verification of archives, state exports, attestations, approvals, and transparency bundles.
    Verify {
        #[command(subcommand)]
        action: VerifyAction,
    },
    /// Signed ref receipts, client trust journal, and transparency checkpoint exchange (offline).
    Receipt {
        /// Client trust journal SQLite path (defaults to `<repo-dir>/receipts.sqlite` or `DYNODOC_JOURNAL`).
        #[arg(long, global = true, env = "DYNODOC_JOURNAL")]
        journal: Option<PathBuf>,
        /// Authority UUID anchoring the ref receipts (not needed for checkpoint exchange).
        #[arg(long, global = true)]
        authority: Option<Uuid>,
        /// Branch name (defaults to config, `DYNODOC_BRANCH`, or `"main"`).
        #[arg(long, global = true, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
        #[command(subcommand)]
        action: receipt::Action,
    },
    /// Private export-carrier actions (`mint`, `status`, `resolve`, `revoke`).
    ExportToken(export_token::Options),
}

#[derive(Subcommand)]
enum VerifyAction {
    /// Offline history archive verification (no repository required).
    Archive {
        /// History archive file (`.dynoarc`) to verify.
        file: PathBuf,
        /// Expected project id (UUID).
        #[arg(long, env = "DYNODOC_PROJECT")]
        project: Uuid,
        /// Expected head commit address.
        #[arg(long)]
        expect_head: String,
    },
    /// Offline normalized state export verification (no repository required).
    StateExport {
        /// Normalized state export JSON file (`.json`) to verify.
        file: PathBuf,
        /// Expected project id (UUID).
        #[arg(long, env = "DYNODOC_PROJECT")]
        project: Uuid,
        /// Expected commit address (lowercase hex SHA-256).
        #[arg(long)]
        expect_commit: String,
        /// Expected document file path in commit manifest.
        #[arg(long, visible_alias = "expect-path")]
        path: String,
        /// Companion `.dynoattest` provenance attestation file to verify (optional, defaults to `<file>.dynoattest`).
        #[arg(long)]
        attestation: Option<PathBuf>,
        /// Trusted signer public key (hex-encoded Ed25519; repeatable).
        #[arg(long)]
        trusted_key: Vec<String>,
        /// Minimum allowed authority epoch.
        #[arg(long)]
        min_epoch: Option<u32>,
        /// Maximum allowed authority epoch.
        #[arg(long)]
        max_epoch: Option<u32>,
        /// Check only that the embedded key signed these bytes, trusting nobody: the result is
        /// labelled `signature_only`. Cannot be combined with `--trusted-key`.
        #[arg(long)]
        signature_only: bool,
    },
    /// Offline verification of a `.dynoattest` provenance attestation companion file.
    Attestation {
        /// Exported normalized state JSON file (`.json`) to verify.
        #[arg(long)]
        state: PathBuf,
        /// Companion attestation file (defaults to `<state>.dynoattest`).
        #[arg(long)]
        attestation: Option<PathBuf>,
        /// Expected project id (UUID).
        #[arg(long, env = "DYNODOC_PROJECT")]
        project: Uuid,
        /// Expected commit address (optional).
        #[arg(long)]
        commit: Option<String>,
        /// Trusted public key (hex-encoded Ed25519; repeatable).
        #[arg(long)]
        trusted_key: Vec<String>,
        /// Minimum allowed authority epoch.
        #[arg(long)]
        min_epoch: Option<u32>,
        /// Maximum allowed authority epoch.
        #[arg(long)]
        max_epoch: Option<u32>,
        /// Check only that the embedded key signed these bytes, trusting nobody.
        #[arg(long)]
        signature_only: bool,
    },
    /// Offline auditor check of a transparency anchor proof against an inclusion bundle and policy.
    Anchor {
        proof: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        policy: PathBuf,
    },
    /// Offline assurance check of a transparency inclusion bundle under a policy.
    Bundle {
        bundle: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, env = "DYNODOC_JOURNAL")]
        journal: PathBuf,
        /// Exit non-zero below this level.
        #[arg(long, value_enum)]
        require: Option<sync::RequiredLevel>,
    },
    /// Verify reviewer approval signatures locally (offline file or remote).
    #[command(visible_alias = "approvals")]
    Reviews {
        /// Optional local JSON file containing signed approvals (fetches from remote when omitted).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Expected project UUID.
        #[arg(long, env = "DYNODOC_PROJECT")]
        project: Uuid,
        /// Version commit address whose approvals to check.
        #[arg(long, visible_alias = "commit")]
        candidate: String,
        /// Optional trusted reviewer public key (repeatable).
        #[arg(long)]
        trusted_key: Vec<String>,
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
        /// Show technical key and signature details.
        #[arg(long)]
        details: bool,
    },
}

/// Stack of the thread that runs the CLI. In a debug build the derived argument
/// parser and the command futures need room beyond the 1 MiB Windows main thread stack.
const CLI_STACK_BYTES: usize = 32 * 1024 * 1024;

fn main() -> anyhow::Result<()> {
    let worker = std::thread::Builder::new()
        .name("dynodoc".into())
        .stack_size(CLI_STACK_BYTES)
        .spawn(run)?;
    worker
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::main]
async fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let default_filter = if cli.verbose {
        "info"
    } else if cli.quiet {
        "error"
    } else {
        "warn"
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| default_filter.into()),
        )
        .with_writer(std::io::stderr)
        .init();
    private_file::allow_insecure(cli.allow_insecure_key_file);
    passphrase::set_file(cli.passphrase_file);
    let quiet_output = cli.quiet;
    let json_output = cli.json;
    let global_repo = cli.repo;
    let global_project = cli.project;

    let Some(command) = cli.command else {
        if !json_output && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            return tui::run(global_repo, global_project, false).await;
        }
        Cli::command().print_help()?;
        println!();
        return Ok(());
    };

    match command {
        Command::Tui {
            allow_loopback_http,
        } => tui::run(global_repo, global_project, allow_loopback_http).await,
        Command::Doctor {
            allow_loopback_http,
            offline,
        } => {
            doctor::run(
                global_repo,
                global_project,
                allow_loopback_http,
                offline,
                json_output,
            )
            .await
        }
        Command::Agent { action } => agent::run(action, json_output),
        Command::Init => {
            repository::run_everyday(
                global_repo,
                global_project,
                repository::Action::Init,
                json_output,
            )
            .await
        }
        Command::Clone {
            url,
            project,
            dir,
            branch,
            no_browser,
            allow_loopback_http,
        } => {
            stage::run_clone(
                url,
                project,
                dir,
                branch,
                allow_loopback_http,
                no_browser,
                quiet_output,
                json_output,
            )
            .await
        }
        Command::Add { paths, reset, list } => {
            stage::run_add(global_repo, global_project, paths, reset, list, json_output).await
        }
        Command::Status => repository::run_status(global_repo, global_project, json_output).await,
        Command::Log {
            commit,
            limit,
            cursor,
            all,
        } => {
            repository::run_repo_with_options(
                global_repo,
                global_project,
                repository::Action::Log {
                    commit,
                    limit,
                    cursor,
                    all,
                },
                json_output,
            )
            .await
        }
        Command::Show { commit } => {
            repository::run_everyday(
                global_repo,
                global_project,
                repository::Action::Show { commit },
                json_output,
            )
            .await
        }
        Command::Diff {
            from,
            to,
            path,
            from_path,
            to_path,
            archive,
        } => {
            let Some(from) = from else {
                anyhow::ensure!(
                    from_path.is_none() && to_path.is_none() && archive.is_none(),
                    "give the two versions to compare, such as `dynodoc diff <from> <to>`"
                );
                return stage::run_edited_diff(global_repo, global_project, path, json_output)
                    .await;
            };
            let to = match to {
                Some(to) => to,
                None => stage::current_branch()?,
            };
            repository::run_repo_with_options(
                global_repo,
                global_project,
                repository::Action::HistoricalDiff {
                    commit_a: from,
                    path_a: from_path,
                    commit_b: to,
                    path_b: to_path,
                    path,
                    archive,
                },
                json_output,
            )
            .await
        }
        Command::Commit {
            message,
            manifest_flag,
            paths,
            key,
            update_branch,
            no_update_branch,
            branch,
        } => {
            if let Some(msg) = message {
                stage::run_message_commit(
                    global_repo,
                    global_project,
                    msg,
                    paths,
                    key,
                    !no_update_branch,
                    branch,
                    json_output,
                )
                .await
            } else {
                let manifest = match manifest_flag {
                    Some(m) => m,
                    None if paths.len() == 1 => paths.into_iter().next().unwrap(),
                    None => anyhow::bail!(
                        "provide `-m \"<message>\"` to commit staged files, or `--manifest <file>` for a raw Commit JSON manifest"
                    ),
                };
                repository::run_repo_with_options(
                    global_repo,
                    global_project,
                    repository::Action::Commit {
                        manifest,
                        key_flag: key,
                        update_branch,
                        branch,
                    },
                    json_output,
                )
                .await
            }
        }
        Command::Branch { name } => {
            let action = match name {
                Some(b) => repository::Action::Head { branch: Some(b) },
                None => repository::Action::Branches,
            };
            repository::run_everyday(global_repo, global_project, action, json_output).await
        }
        Command::Merge {
            left,
            right,
            same_file_merge,
            resolutions,
            key,
            message,
            authored_at_ms,
            explain,
            project_merge,
            merge_policy,
            choices,
            update_branch,
            branch,
            write_template,
        } => {
            repository::run_everyday(
                global_repo,
                global_project,
                repository::Action::Merge {
                    left,
                    right,
                    same_file_merge,
                    resolutions,
                    key,
                    message,
                    authored_at_ms,
                    explain,
                    project_merge,
                    merge_policy,
                    choices,
                    update_branch,
                    branch,
                    write_template,
                },
                json_output,
            )
            .await
        }
        Command::Login(options) => login::run(options, json_output).await,
        Command::Remote { action } => remote::run(action, json_output),
        Command::Api { action } => api::run(action, global_project).await,
        Command::Fetch {
            remote,
            key,
            branch,
            journal,
            allow_loopback_http,
        } => {
            sync::run_with_options(
                sync::Options {
                    repo: global_repo,
                    project: global_project,
                    remote,
                    token_file: None,
                    refresh_token_file: None,
                    key,
                    journal,
                    branch,
                    allow_loopback_http,
                    accept_authority_break: None,
                    transparency_policy: None,
                    require_level: None,
                    action: Some(sync::Action::Fetch),
                },
                quiet_output,
                json_output,
            )
            .await
        }
        Command::Pull {
            local_branch,
            remote,
            key,
            branch,
            journal,
            allow_loopback_http,
            expected,
            expected_generation,
        } => {
            sync::run_with_options(
                sync::Options {
                    repo: global_repo,
                    project: global_project,
                    remote,
                    token_file: None,
                    refresh_token_file: None,
                    key,
                    journal,
                    branch,
                    allow_loopback_http,
                    accept_authority_break: None,
                    transparency_policy: None,
                    require_level: None,
                    action: Some(sync::Action::Pull {
                        local_branch,
                        expected,
                        expected_generation,
                    }),
                },
                quiet_output,
                json_output,
            )
            .await
        }
        Command::Push {
            target,
            plan,
            dry_run,
            out,
            remote,
            key,
            branch,
            journal,
            allow_loopback_http,
        } => {
            if dry_run {
                let candidate = target
                    .or_else(|| branch.clone())
                    .unwrap_or_else(|| "main".to_owned());
                let (plan_path, temp_cleanup) = match out {
                    Some(p) => (p, false),
                    None => (
                        std::env::temp_dir()
                            .join(format!("dynodoc-dry-run-{}.json", Uuid::new_v4())),
                        true,
                    ),
                };
                let res = sync::run_with_options(
                    sync::Options {
                        repo: global_repo,
                        project: global_project,
                        remote,
                        token_file: None,
                        refresh_token_file: None,
                        key,
                        journal,
                        branch,
                        allow_loopback_http,
                        accept_authority_break: None,
                        transparency_policy: None,
                        require_level: None,
                        action: Some(sync::Action::Plan {
                            candidate,
                            out: plan_path.clone(),
                            publish_only: false,
                        }),
                    },
                    quiet_output,
                    json_output,
                )
                .await;
                if temp_cleanup {
                    let _ = std::fs::remove_file(&plan_path);
                }
                res
            } else {
                sync::run_with_options(
                    sync::Options {
                        repo: global_repo,
                        project: global_project,
                        remote,
                        token_file: None,
                        refresh_token_file: None,
                        key,
                        journal,
                        branch,
                        allow_loopback_http,
                        accept_authority_break: None,
                        transparency_policy: None,
                        require_level: None,
                        action: Some(sync::Action::Push { plan, target }),
                    },
                    quiet_output,
                    json_output,
                )
                .await
            }
        }
        Command::Config { action } => config::run(action, json_output),
        Command::Device { action } => device::run(action),
        Command::Mcp(options) => mcp::run(options, json_output).await,
        Command::Repo { action } => {
            repository::run_repo_with_options(global_repo, global_project, action, json_output)
                .await
        }
        Command::Sync(mut options) => {
            if options.repo.is_none() {
                options.repo = global_repo;
            }
            if options.project.is_none() {
                options.project = global_project;
            }
            sync::run_with_options(options, quiet_output, json_output).await
        }
        Command::E2ee(options) => e2ee::run(options).await,
        Command::Link {
            file,
            document,
            expect_root,
            details,
        } => {
            privacy::run_link(
                global_repo,
                global_project,
                file,
                document,
                expect_root,
                details,
                json_output,
            )
            .await
        }
        Command::ShareCopy { action } => privacy::run_share_copy(action, json_output).await,
        Command::Approve {
            candidate,
            branch,
            request_changes,
            note,
            resolution_set,
            key,
            remote,
            allow_loopback_http,
            details,
        } => {
            privacy::run_approve(
                global_repo,
                global_project,
                candidate,
                branch,
                request_changes,
                note,
                resolution_set,
                key,
                remote,
                allow_loopback_http,
                details,
                json_output,
            )
            .await
        }
        Command::Privacy { action } => {
            privacy::run_privacy(global_repo, global_project, action, json_output).await
        }
        Command::AiHelper {
            file,
            commit,
            document,
            name,
            allow_drafts,
            draft_dir,
            remote,
            token_file,
            key,
            allow_loopback_http,
        } => {
            privacy::run_ai_helper(
                global_repo,
                global_project,
                file,
                commit,
                document,
                name,
                allow_drafts,
                draft_dir,
                remote,
                token_file,
                key,
                allow_loopback_http,
            )
            .await
        }
        Command::ExportToken(options) => export_token::run_with_options(options, json_output).await,
        Command::Receipt {
            journal,
            authority,
            branch,
            action,
        } => {
            let cwd = std::env::current_dir().context("reading current working directory")?;
            let cfg = config::Config::load_for(&cwd)?;
            let discovered_repo = global_repo
                .or(cfg.repo)
                .or_else(|| repository::discover_repo().ok().flatten());
            let resolved_journal = journal
                .or(cfg.journal)
                .or_else(|| discovered_repo.as_deref().map(config::default_journal_for))
                .unwrap_or_else(|| PathBuf::from(".dynodoc/receipts.sqlite"));
            let authority_id = match action {
                receipt::Action::ExportCheckpoint { .. }
                | receipt::Action::ImportCheckpoint { .. } => authority.unwrap_or_else(Uuid::nil),
                _ => authority.ok_or_else(|| anyhow::anyhow!("--authority is required"))?,
            };
            let resolved_project = match global_project.or(cfg.project) {
                Some(p) => p,
                None => match discovered_repo.as_deref() {
                    Some(path) if path.is_file() => repository::inspect_project(path).await?,
                    _ if matches!(
                        action,
                        receipt::Action::ExportCheckpoint { .. }
                            | receipt::Action::ImportCheckpoint { .. }
                    ) =>
                    {
                        Uuid::nil()
                    }
                    _ => anyhow::bail!(
                        "--project (or DYNODOC_PROJECT / .dynodoc/repo.sqlite) is required for receipt commands"
                    ),
                },
            };
            let resolved_branch = branch.or(cfg.branch).unwrap_or_else(|| "main".to_string());
            receipt::run(
                resolved_journal,
                engine_core::repository::attestation::Scope {
                    authority: authority_id,
                    project: resolved_project,
                    branch: resolved_branch,
                },
                action,
            )
            .await
        }
        Command::Verify { action } => match action {
            VerifyAction::Archive {
                file,
                project,
                expect_head,
            } => archive_verify(file, project, expect_head).await,
            VerifyAction::StateExport {
                file,
                project,
                expect_commit,
                path,
                attestation,
                trusted_key,
                min_epoch,
                max_epoch,
                signature_only,
            } => {
                state_export_verify_full(
                    file,
                    project,
                    expect_commit,
                    path,
                    attestation,
                    trusted_key,
                    min_epoch,
                    max_epoch,
                    signature_only,
                )
                .await
            }
            VerifyAction::Attestation {
                state,
                attestation,
                project,
                commit,
                trusted_key,
                min_epoch,
                max_epoch,
                signature_only,
            } => {
                attestation_verify(
                    state,
                    attestation,
                    project,
                    commit,
                    trusted_key,
                    min_epoch,
                    max_epoch,
                    signature_only,
                )
                .await
            }
            VerifyAction::Anchor {
                proof,
                bundle,
                policy,
            } => {
                transparency::run(transparency::Action::VerifyAnchor {
                    proof,
                    bundle,
                    policy,
                })
                .await
            }
            VerifyAction::Bundle {
                bundle,
                policy,
                journal,
                require,
            } => {
                transparency::run(transparency::Action::VerifyBundle {
                    bundle,
                    policy,
                    journal,
                    require,
                })
                .await
            }
            VerifyAction::Reviews {
                file,
                project,
                candidate,
                trusted_key,
                remote,
                key,
                allow_loopback_http,
                details,
            } => {
                privacy::run_verify_reviews(
                    file,
                    project,
                    candidate,
                    trusted_key,
                    remote,
                    key,
                    allow_loopback_http,
                    details,
                    json_output,
                )
                .await
            }
        },
    }
}

/// Verify an offline history archive without any database or target repository.
async fn archive_verify(file: PathBuf, project: Uuid, expect_head: String) -> anyhow::Result<()> {
    anyhow::ensure!(
        file.is_file(),
        "archive file not found at {}",
        file.display()
    );
    let expect_head_addr = engine_core::shared_checkpoint::Address::try_from(expect_head)
        .context("invalid expect_head address")?;
    let file_handle = std::fs::File::open(&file)
        .with_context(|| format!("failed to open archive at {}", file.display()))?;

    let summary = engine_core::repository::archive::verify_archive(
        file_handle,
        engine_core::repository::archive::ArchiveLimits::default(),
        Some(&expect_head_addr),
        Some(DocumentId(project)),
    )
    .await
    .map_err(|e| anyhow::anyhow!("archive verification failed: {e}"))?;

    let output = serde_json::json!({
        "file": file.display().to_string(),
        "head": summary.head,
        "project": summary.project.0,
        "objects": summary.objects,
        "commits": summary.commits,
        "bytes_before_footer": summary.bytes_before_footer,
        "total_bytes": summary.total_bytes,
        "sha256": summary.sha256,
    });
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

/// Verify an offline provenance attestation companion (`.dynoattest`).
#[allow(clippy::too_many_arguments)]
async fn attestation_verify(
    state: PathBuf,
    attestation: Option<PathBuf>,
    project: Uuid,
    commit: Option<String>,
    trusted_key: Vec<String>,
    min_epoch: Option<u32>,
    max_epoch: Option<u32>,
    signature_only: bool,
) -> anyhow::Result<()> {
    let mut policy = engine_core::repository::state_export::AttestationVerificationPolicy::new()
        .with_project(project)
        .with_trusted_keys(trusted_key);
    if signature_only {
        policy = policy.with_signature_only();
    }
    if let Some(c) = commit {
        let addr = engine_core::shared_checkpoint::Address::try_from(c)
            .context("invalid commit address")?;
        policy = policy.with_commit(addr);
    }
    if let Some(min) = min_epoch {
        policy = policy.with_min_epoch(min);
    }
    if let Some(max) = max_epoch {
        policy = policy.with_max_epoch(max);
    }
    let (verified, trust) =
        engine_core::repository::state_export::verify_state_export_attestation_file(
            &state,
            attestation.as_ref(),
            &policy,
        )?;
    let output = serde_json::json!({
        "verified": true,
        "trust": trust,
        "state": state.display().to_string(),
        "project": verified.project,
        "commit": verified.commit.as_str(),
        "authority_epoch": verified.authority_epoch,
        "signer_key": verified.signer_key,
        "state_digest": verified.state_digest,
    });
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

/// Verify an offline normalized state export file without any database or target repository.
#[cfg(test)]
#[allow(dead_code)]
pub async fn state_export_verify(
    file: PathBuf,
    project: Uuid,
    expect_commit: String,
    path: String,
) -> anyhow::Result<()> {
    state_export_verify_full(
        file,
        project,
        expect_commit,
        path,
        None,
        Vec::new(),
        None,
        None,
        false,
    )
    .await
}

/// Verify an offline normalized state export file.
#[allow(clippy::too_many_arguments)]
pub async fn state_export_verify_full(
    file: PathBuf,
    project: Uuid,
    expect_commit: String,
    path: String,
    attestation: Option<PathBuf>,
    trusted_key: Vec<String>,
    min_epoch: Option<u32>,
    max_epoch: Option<u32>,
    signature_only: bool,
) -> anyhow::Result<()> {
    use engine_core::repository::state_export;
    anyhow::ensure!(
        file.is_file(),
        "state export file not found at {}",
        file.display()
    );
    let expect_commit_addr = engine_core::shared_checkpoint::Address::try_from(expect_commit)
        .context("invalid expect_commit address")?;

    let attestation_requested = attestation.is_some()
        || !trusted_key.is_empty()
        || min_epoch.is_some()
        || max_epoch.is_some()
        || signature_only;
    let companion = state_export::companion_attestation_path(&file);

    let (report, attested) = if attestation_requested {
        let mut policy =
            state_export::AttestationVerificationPolicy::new().with_trusted_keys(trusted_key);
        if signature_only {
            policy = policy.with_signature_only();
        }
        if let Some(min) = min_epoch {
            policy = policy.with_min_epoch(min);
        }
        if let Some(max) = max_epoch {
            policy = policy.with_max_epoch(max);
        }
        let (report, attest, trust) = state_export::verify_state_export_and_attestation_file(
            &file,
            attestation.as_ref(),
            project,
            &expect_commit_addr,
            &path,
            &policy,
        )
        .await
        .map_err(|e| anyhow::anyhow!("state export attestation verification failed: {e}"))?;
        let mut value = serde_json::to_value(&attest)?;
        value["trust"] = serde_json::to_value(trust)?;
        (report, Some(value))
    } else {
        let report =
            state_export::verify_state_export_file(&file, project, &expect_commit_addr, &path)
                .await
                .map_err(|e| anyhow::anyhow!("state export verification failed: {e}"))?;
        (report, None)
    };

    let mut output = serde_json::json!({
        "file": file.display().to_string(),
        "project": report.project,
        "commit": report.commit.as_str(),
        "path": report.path,
        "document": report.document.0,
        "root": report.root.as_str(),
    });
    match attested {
        Some(value) => output["attestation"] = value,
        None if companion.is_file() => {
            output["attestation_not_checked"] = serde_json::json!(companion.display().to_string());
        }
        None => {}
    }

    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::ffi::OsStr;

    #[test]
    fn top_level_commands_parse_with_global_flags_in_any_position() {
        let project = "11111111-1111-4111-8111-111111111111";

        // `dynodoc init` works at top level
        assert!(Cli::try_parse_from(["dynodoc", "init"]).is_ok());

        // Flags work both before and after subcommands
        assert!(Cli::try_parse_from([
            "dynodoc",
            "repo",
            "--repo",
            "local.sqlite",
            "--project",
            project,
            "storage",
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["dynodoc", "--repo", "local.sqlite", "storage",]).is_err());
        assert!(Cli::try_parse_from([
            "dynodoc",
            "sync",
            "plan",
            "main",
            "--remote",
            "remote.json",
            "--out",
            "plan.json",
        ])
        .is_ok());

        // Legacy `repository`, `escrow`, `transparency` top-level commands are gone
        assert!(Cli::try_parse_from(["dynodoc", "repository", "storage"]).is_err());
        assert!(Cli::try_parse_from(["dynodoc", "escrow", "verify"]).is_err());
        assert!(Cli::try_parse_from(["dynodoc", "transparency", "verify-anchor"]).is_err());

        // `verify` groups offline archive, state-export, attestation, anchor, bundle, and review checks
        assert!(Cli::try_parse_from([
            "dynodoc",
            "verify",
            "archive",
            "hist.dynoarc",
            "--project",
            project,
            "--expect-head",
            &"a".repeat(64),
        ])
        .is_ok());

        // Plain-English zero-knowledge privacy commands & aliases
        assert!(Cli::try_parse_from(["dynodoc", "link", "report.docx"]).is_ok());
        assert!(Cli::try_parse_from(["dynodoc", "bind", "report.docx"]).is_ok());
        assert!(Cli::try_parse_from([
            "dynodoc",
            "share-copy",
            "send",
            "report.docx",
            "--document",
            project
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "dynodoc",
            "relay",
            "get",
            "--document",
            project,
            "--out",
            "copy.docx"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["dynodoc", "approve"]).is_ok());
        assert!(Cli::try_parse_from(["dynodoc", "sync", "approve"]).is_ok());
        assert!(Cli::try_parse_from(["dynodoc", "privacy", "status"]).is_ok());
        assert!(Cli::try_parse_from(["dynodoc", "privacy", "local-only", "on"]).is_ok());
        assert!(Cli::try_parse_from(["dynodoc", "privacy", "hardware-key"]).is_ok());
        assert!(
            Cli::try_parse_from(["dynodoc", "ai-helper", "report.docx", "--allow-drafts"]).is_ok()
        );
        assert!(Cli::try_parse_from([
            "dynodoc",
            "verify",
            "reviews",
            "--project",
            project,
            "--candidate",
            &"a".repeat(64)
        ])
        .is_ok());
    }

    #[test]
    fn cli_subcommands_register_dynodoc_env_vars() {
        let cmd = Cli::command();

        let repo_arg = cmd.get_arguments().find(|a| a.get_id() == "repo").unwrap();
        assert_eq!(repo_arg.get_env(), Some(OsStr::new("DYNODOC_REPO")));
        let project_arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "project")
            .unwrap();
        assert_eq!(project_arg.get_env(), Some(OsStr::new("DYNODOC_PROJECT")));

        let sync_cmd = cmd.find_subcommand("sync").expect("sync subcommand");
        for (arg_id, expected_env) in [
            ("remote", "DYNODOC_REMOTE"),
            ("key", "DYNODOC_KEY"),
            ("journal", "DYNODOC_JOURNAL"),
            ("branch", "DYNODOC_BRANCH"),
        ] {
            let arg = sync_cmd
                .get_arguments()
                .find(|a| a.get_id() == arg_id)
                .unwrap_or_else(|| panic!("missing sync arg {arg_id}"));
            assert_eq!(arg.get_env(), Some(OsStr::new(expected_env)), "{arg_id}");
        }
        Cli::command().debug_assert();
    }
}
