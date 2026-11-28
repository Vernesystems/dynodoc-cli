//! Dynodoc user-facing CLI and MCP server.
//!
//! - `repo` / `repository` — durable local SQLite project history, branches, merges.
//! - `sync` — selected-history transfer with a Dynodoc server (`plan`, `push`, `fetch`, `pull`, `release`).
//! - `mcp` — read-only (by default) MCP server over stdio for AI agents.
//! - `device`, `e2ee`, `escrow`, `receipt`, `export-token` — key management, E2EE, receipts, export tokens.
//! - `transparency`, `archive-verify`, `state-export-verify`, `state-export-attest`, `historical-diff` — offline verification.

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use engine_shared::DocumentId;
use uuid::Uuid;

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
    about = "Dynodoc document version control CLI"
)]
struct Cli {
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
    /// Read-only MCP server for AI agents over standard input and output (Claude Code,
    /// Claude Desktop). Launched by the client, not run by hand.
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
        journal: std::path::PathBuf,
        authority: Uuid,
        project: Uuid,
        branch: String,
        #[command(subcommand)]
        action: receipt::Action,
    },
    /// Durable local project history (no network or installed-editor session required).
    Repository {
        path: std::path::PathBuf,
        project: Uuid,
        #[command(subcommand)]
        action: repository::Action,
    },
    /// Shorthand for `repository` using flags, `.dynodoc/repo.sqlite` discovery, or `DYNODOC_REPO` / `DYNODOC_PROJECT`.
    Repo {
        /// Local SQLite repository path (defaults to discovering .dynodoc/repo.sqlite, or DYNODOC_REPO).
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
    /// Offline history archive verification (no repository required).
    ///
    /// An independently obtained expected head anchors integrity. A self-signed
    /// archive alone does not establish account authority, timestamps, server
    /// freshness or native-format fidelity.
    ArchiveVerify {
        /// History archive file (.dynoarc) to verify.
        file: std::path::PathBuf,
        /// Expected project id (UUID).
        #[arg(long)]
        project: Uuid,
        /// Expected head commit address.
        #[arg(long)]
        expect_head: String,
    },
    /// Offline normalized state export verification (no repository required).
    ///
    /// An independently obtained expected commit address and path anchor integrity.
    /// A self-contained state export envelope alone does not establish account authority,
    /// timestamps, server freshness or native-format fidelity.
    StateExportVerify {
        /// Normalized state export JSON file (.json) to verify.
        file: std::path::PathBuf,
        /// Expected project id (UUID).
        #[arg(long)]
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
    /// Sign an exported state file and emit a companion `.dynoattest` provenance attestation.
    StateExportAttest {
        /// Normalized state export JSON file (.json) to attest.
        file: std::path::PathBuf,
        /// Project UUID.
        #[arg(long)]
        project: Uuid,
        /// Commit address containing this state.
        #[arg(long)]
        commit: String,
        /// Authority epoch for the signing key (>= 1).
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        /// Ed25519 PKCS#8 key file to sign with.
        #[arg(long)]
        key: std::path::PathBuf,
        /// Optional companion output path (defaults to `<file>.dynoattest`).
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Compare two historical file revisions across commits or offline archives without extracting files to disk.
    HistoricalDiff {
        /// Repository database path (optional if --archive is provided, or DYNODOC_REPO).
        #[arg(long, env = "DYNODOC_REPO")]
        repository: Option<std::path::PathBuf>,
        /// Project UUID (defaults to nil UUID if omitting repository, or DYNODOC_PROJECT).
        #[arg(
            long,
            env = "DYNODOC_PROJECT",
            default_value = "00000000-0000-0000-0000-000000000000"
        )]
        project: Uuid,
        /// First commit address.
        #[arg(long = "commit-a")]
        commit_a: String,
        /// Path in first commit.
        #[arg(long = "path-a")]
        path_a: Option<String>,
        /// Second commit address.
        #[arg(long = "commit-b")]
        commit_b: String,
        /// Path in second commit (defaults to path-a if omitted).
        #[arg(long = "path-b")]
        path_b: Option<String>,
        /// Common path in both commits (shorthand for same path comparison).
        #[arg(long)]
        path: Option<String>,
        /// Optional offline archive file (.dynoarc) to diff against.
        #[arg(long)]
        archive: Option<std::path::PathBuf>,
        /// Emit structural diff as JSON.
        #[arg(long)]
        json: bool,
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
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    private_file::allow_insecure(cli.allow_insecure_key_file);
    passphrase::set_file(cli.passphrase_file);
    match cli.command {
        Command::ExportToken(options) => export_token::run(options).await,
        Command::Sync(options) => sync::run(options).await,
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
            receipt::run(
                journal,
                engine_core::repository::attestation::Scope {
                    authority,
                    project,
                    branch,
                },
                action,
            )
            .await
        }
        Command::Repository {
            path,
            project,
            action,
        } => repository::run(path, project, action).await,
        Command::Repo {
            repo,
            project,
            action,
        } => repository::run_repo(repo, project, action).await,
        Command::Transparency { action } => transparency::run(action).await,
        Command::ArchiveVerify {
            file,
            project,
            expect_head,
        } => archive_verify(file, project, expect_head).await,
        Command::StateExportVerify {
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
        Command::StateExportAttest {
            file,
            project,
            commit,
            epoch,
            key,
            out,
        } => state_export_attest(file, project, commit, epoch, key, out).await,
        Command::HistoricalDiff {
            repository,
            project,
            commit_a,
            path_a,
            commit_b,
            path_b,
            path,
            archive,
            json,
        } => {
            let repo_path = repository.unwrap_or_else(|| std::path::PathBuf::from(":memory:"));
            repository::run(
                repo_path,
                project,
                repository::Action::HistoricalDiff {
                    commit_a,
                    path_a,
                    commit_b,
                    path_b,
                    path,
                    archive,
                    json,
                },
            )
            .await
        }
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
    fn repo_shorthand_and_positional_repository_parse_identically() {
        let project = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let shorthand = Cli::try_parse_from([
            "dynodoc",
            "repo",
            "--repo",
            "local.sqlite",
            "--project",
            "11111111-1111-4111-8111-111111111111",
            "storage",
        ])
        .unwrap();
        match shorthand.command {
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

        let positional = Cli::try_parse_from([
            "dynodoc",
            "repository",
            "local.sqlite",
            "11111111-1111-4111-8111-111111111111",
            "storage",
        ])
        .unwrap();
        match positional.command {
            Command::Repository {
                path,
                project: parsed_project,
                action: repository::Action::Storage,
            } => {
                assert_eq!(path, std::path::PathBuf::from("local.sqlite"));
                assert_eq!(parsed_project, project);
            }
            _ => panic!("expected Command::Repository with Storage action"),
        }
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

        let diff_cmd = cmd
            .find_subcommand("historical-diff")
            .expect("historical-diff subcommand");
        let diff_repo = diff_cmd
            .get_arguments()
            .find(|a| a.get_id() == "repository")
            .unwrap();
        assert_eq!(diff_repo.get_env(), Some(OsStr::new("DYNODOC_REPO")));
        let diff_proj = diff_cmd
            .get_arguments()
            .find(|a| a.get_id() == "project")
            .unwrap();
        assert_eq!(diff_proj.get_env(), Some(OsStr::new("DYNODOC_PROJECT")));

        let sync_cmd = cmd.find_subcommand("sync").expect("sync subcommand");
        for (arg_id, expected_env) in [
            ("remote", "DYNODOC_REMOTE"),
            ("device_key", "DYNODOC_KEY"),
            ("journal", "DYNODOC_JOURNAL"),
            ("branch", "DYNODOC_BRANCH"),
        ] {
            let arg = sync_cmd
                .get_arguments()
                .find(|a| a.get_id() == arg_id)
                .unwrap_or_else(|| panic!("missing sync arg {arg_id}"));
            assert_eq!(arg.get_env(), Some(OsStr::new(expected_env)), "{arg_id}");
        }
    }
}
