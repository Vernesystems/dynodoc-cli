//! Dynodoc user-facing CLI and MCP server.
//!
//! - `repo` — durable local SQLite project history, branches, merges, archives, GC, horizons.
//! - `sync` — selected-history transfer with a Dynodoc server (`plan`, `push`, `fetch`, `pull`, `release`).
//! - `mcp` — MCP server over stdio for AI agents (`setup`, `doctor`).
//! - `device`, `e2ee`, `escrow`, `receipt`, `export-token` — key management, E2EE, receipts, export tokens.
//! - `verify`, `transparency` — offline archive, state-export, and transparency verification.

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use engine_shared::DocumentId;
use uuid::Uuid;

mod config;
mod device;
mod e2ee;
mod escrow;
mod export_token;
mod keyfile;
mod keystore;
mod mcp;
mod passphrase;
mod private_file;
mod receipt;
mod repository;
mod signing;
mod sync;
mod token;
mod transparency;

#[derive(Parser)]
#[command(
    name = "dynodoc",
    version,
    about = "Dynodoc document version control CLI",
    after_help = "\
Quickstart:
  dynodoc device keygen --out ~/.config/dynodoc/device.key
  dynodoc repo init
  dynodoc repo log
  dynodoc sync plan --remote https://api.dynodoc.example --key ~/.config/dynodoc/device.key
  dynodoc mcp setup"
)]
struct Cli {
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
    passphrase_file: Option<std::path::PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Selected-history transfer. Remote heads are pinned separately from local branches.
    Sync(sync::Options),
    /// Private export-carrier actions (mint, status, resolve, revoke).
    #[command(alias = "export-tokens", alias = "export")]
    ExportToken(export_token::Options),
    /// MCP server over standard input and output (Claude Code, Claude Desktop), plus setup/doctor.
    Mcp(mcp::Options),
    /// Enroll a local signing key in an authenticated Dynodoc account.
    Device {
        #[command(subcommand)]
        action: device::Action,
    },
    /// Encrypted projects (pre-release, not independently reviewed): keys, members, epochs,
    /// recovery, sealed files and agent delegation.
    E2ee(e2ee::Options),
    /// The offline escrow ceremony of encrypted projects: split an escrow key into custodian
    /// shares, or verify shares (pre-release, not independently reviewed).
    Escrow(escrow::Options),
    /// Signed ref receipts and a separate durable client trust journal (offline).
    Receipt {
        /// Client trust journal SQLite path (defaults to `<repo-dir>/receipts.sqlite` or `DYNODOC_JOURNAL`).
        #[arg(long, env = "DYNODOC_JOURNAL")]
        journal: Option<std::path::PathBuf>,
        /// Authority UUID anchoring the ref receipts.
        #[arg(long)]
        authority: Uuid,
        /// Project UUID (defaults to discovered project, config, or `DYNODOC_PROJECT`).
        #[arg(long, env = "DYNODOC_PROJECT")]
        project: Option<Uuid>,
        /// Branch name (defaults to config, `DYNODOC_BRANCH`, or "main").
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
        #[command(subcommand)]
        action: receipt::Action,
    },
    /// Durable local project history (auto-discovers `.dynodoc/repo.sqlite` or uses `DYNODOC_REPO`).
    Repo {
        /// Local SQLite repository path (defaults to discovering .dynodoc/repo.sqlite, config, or DYNODOC_REPO).
        #[arg(long, env = "DYNODOC_REPO")]
        repo: Option<std::path::PathBuf>,
        /// Project UUID (auto-detected from the repository or generated on `init`; or DYNODOC_PROJECT).
        #[arg(long, env = "DYNODOC_PROJECT")]
        project: Option<Uuid>,
        #[command(subcommand)]
        action: repository::Action,
    },
    /// Offline transparency bundle verification and checkpoint journal exchange.
    Transparency {
        #[command(subcommand)]
        action: transparency::Action,
    },
    /// Offline verification of exported archives, state envelopes, and transparency bundles.
    Verify {
        #[command(subcommand)]
        action: VerifyAction,
    },
}

#[derive(Subcommand)]
enum VerifyAction {
    /// Offline history archive verification (no repository required).
    Archive {
        /// History archive file (.dynoarc) to verify.
        file: std::path::PathBuf,
        /// Expected project id (UUID).
        #[arg(long, env = "DYNODOC_PROJECT")]
        project: Uuid,
        /// Expected head commit address.
        #[arg(long)]
        expect_head: String,
    },
    /// Offline normalized state export verification (no repository required).
    StateExport {
        /// Normalized state export JSON file (.json) to verify.
        file: std::path::PathBuf,
        /// Expected project id (UUID).
        #[arg(long, env = "DYNODOC_PROJECT")]
        project: Uuid,
        /// Expected commit address (lowercase hex SHA-256).
        #[arg(long)]
        expect_commit: String,
        /// Expected document file path in commit manifest.
        #[arg(long, visible_alias = "expect-path")]
        path: String,
        /// Companion .dynoattest provenance attestation file to verify (optional, defaults to `<file>.dynoattest`).
        #[arg(long)]
        attestation: Option<std::path::PathBuf>,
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
    /// Offline transparency bundle and anchor verification.
    Transparency {
        #[command(subcommand)]
        action: transparency::Action,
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
    match cli.command {
        Command::ExportToken(options) => export_token::run_with_options(options, json_output).await,
        Command::Sync(options) => sync::run_with_options(options, quiet_output, json_output).await,
        Command::Mcp(options) => mcp::run(options).await,
        Command::Device { action } => device::run(action),
        Command::E2ee(options) => e2ee::run(options).await,
        Command::Escrow(options) => escrow::run(options),
        Command::Receipt {
            journal,
            authority,
            project,
            branch,
            action,
        } => {
            let cwd = std::env::current_dir().context("reading current working directory")?;
            let cfg = config::Config::load_for(&cwd)?;
            let discovered_repo = cfg
                .repo
                .or_else(|| repository::discover_repo().ok().flatten());
            let resolved_journal = journal
                .or(cfg.journal)
                .or_else(|| discovered_repo.as_deref().map(config::default_journal_for))
                .unwrap_or_else(|| std::path::PathBuf::from(".dynodoc/receipts.sqlite"));
            let resolved_project = match project.or(cfg.project) {
                Some(p) => p,
                None => match discovered_repo.as_deref() {
                    Some(path) if path.is_file() => repository::inspect_project(path).await?,
                    _ => anyhow::bail!(
                        "--project (or DYNODOC_PROJECT / .dynodoc/repo.sqlite) is required for receipt commands"
                    ),
                },
            };
            let resolved_branch = branch.or(cfg.branch).unwrap_or_else(|| "main".to_string());
            receipt::run(
                resolved_journal,
                engine_core::repository::attestation::Scope {
                    authority,
                    project: resolved_project,
                    branch: resolved_branch,
                },
                action,
            )
            .await
        }
        Command::Repo {
            repo,
            project,
            action,
        } => repository::run_repo_with_options(repo, project, action, json_output).await,
        Command::Transparency { action } => transparency::run(action).await,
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
            VerifyAction::Transparency { action } => transparency::run(action).await,
        },
    }
}

/// Verify an offline history archive without any database or target repository.
async fn archive_verify(
    file: std::path::PathBuf,
    project: Uuid,
    expect_head: String,
) -> anyhow::Result<()> {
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

/// Verify an offline normalized state export file without any database or target repository.
#[allow(dead_code)]
pub async fn state_export_verify(
    file: std::path::PathBuf,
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

/// Verify an offline normalized state export file. An attestation is checked only when the
/// caller asks for it (an attestation path, trusted keys, epoch limits or `--signature-only`):
/// a companion file that merely exists changes nothing, so a stray sidecar can neither fail
/// nor appear to vouch for an ordinary verification. When asked, both checks share one read.
#[allow(clippy::too_many_arguments)]
pub async fn state_export_verify_full(
    file: std::path::PathBuf,
    project: Uuid,
    expect_commit: String,
    path: String,
    attestation: Option<std::path::PathBuf>,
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

/// Sign an exported state file and emit a companion .dynoattest provenance attestation.
#[cfg(test)]
#[allow(dead_code)]
async fn state_export_attest(
    file: std::path::PathBuf,
    project: Uuid,
    commit: String,
    epoch: u32,
    key_path: std::path::PathBuf,
    out: Option<std::path::PathBuf>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        file.is_file(),
        "state export file not found at {}",
        file.display()
    );
    let commit_addr = engine_core::shared_checkpoint::Address::try_from(commit)
        .context("invalid commit address")?;
    let key = signing::load(&key_path)?;
    let bytes = std::fs::read(&file)
        .with_context(|| format!("reading state file at {}", file.display()))?;
    let now_ms = chrono::Utc::now().timestamp_millis();
    let attestation = engine_core::repository::state_export::StateExportAttestation::generate(
        project,
        epoch,
        commit_addr.clone(),
        &bytes,
        &key,
        now_ms,
    )?;
    let out_path = out.unwrap_or_else(|| {
        engine_core::repository::state_export::companion_attestation_path(&file)
    });
    attestation.write_companion_file(&out_path)?;
    let output = serde_json::json!({
        "file": file.display().to_string(),
        "attestation_file": out_path.display().to_string(),
        "project": project,
        "commit": commit_addr.as_str(),
        "authority_epoch": epoch,
        "signer_key": attestation.signer_key,
        "state_digest": attestation.state_digest,
    });
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::ffi::OsStr;

    #[test]
    fn repo_subcommand_parses_with_and_without_flags() {
        let project = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let with_flags = Cli::try_parse_from([
            "dynodoc",
            "repo",
            "--repo",
            "local.sqlite",
            "--project",
            "11111111-1111-4111-8111-111111111111",
            "storage",
        ])
        .unwrap();
        match with_flags.command {
            Command::Repo {
                repo,
                project: parsed_project,
                action: repository::Action::Storage,
            } => {
                assert_eq!(repo, Some(std::path::PathBuf::from("local.sqlite")));
                assert_eq!(parsed_project, Some(project));
            }
            _ => panic!("expected Command::Repo with Storage action"),
        }

        let init_no_flags = Cli::try_parse_from(["dynodoc", "repo", "init"]).unwrap();
        assert!(matches!(
            init_no_flags.command,
            Command::Repo {
                repo: None,
                project: None,
                action: repository::Action::Init,
            }
        ));

        // Legacy `repository` top-level command was removed in the clean cutover.
        assert!(Cli::try_parse_from([
            "dynodoc",
            "repository",
            "local.sqlite",
            "11111111-1111-4111-8111-111111111111",
            "storage",
        ])
        .is_err());

        // `verify` groups offline archive, state-export, and transparency checks.
        assert!(Cli::try_parse_from([
            "dynodoc",
            "verify",
            "archive",
            "hist.dynoarc",
            "--project",
            "11111111-1111-4111-8111-111111111111",
            "--expect-head",
            &"a".repeat(64),
        ])
        .is_ok());
    }

    #[test]
    fn cli_subcommands_register_dynodoc_env_vars() {
        let cmd = Cli::command();

        let repo_cmd = cmd.find_subcommand("repo").expect("repo subcommand");
        let repo_arg = repo_cmd
            .get_arguments()
            .find(|a| a.get_id() == "repo")
            .unwrap();
        assert_eq!(repo_arg.get_env(), Some(OsStr::new("DYNODOC_REPO")));
        let project_arg = repo_cmd
            .get_arguments()
            .find(|a| a.get_id() == "project")
            .unwrap();
        assert_eq!(project_arg.get_env(), Some(OsStr::new("DYNODOC_PROJECT")));

        let verify_cmd = cmd.find_subcommand("verify").expect("verify subcommand");
        let archive_verify_cmd = verify_cmd
            .find_subcommand("archive")
            .expect("verify archive subcommand");
        let archive_proj = archive_verify_cmd
            .get_arguments()
            .find(|a| a.get_id() == "project")
            .unwrap();
        assert_eq!(archive_proj.get_env(), Some(OsStr::new("DYNODOC_PROJECT")));

        let sync_cmd = cmd.find_subcommand("sync").expect("sync subcommand");
        for (arg_id, expected_env) in [
            ("repo", "DYNODOC_REPO"),
            ("project", "DYNODOC_PROJECT"),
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
