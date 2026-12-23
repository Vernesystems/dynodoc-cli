//! Explicit local repository commands. These never contact a remote server or
//! apply content to a native editor. Signing keys are supplied by the operator.
use anyhow::{ensure, Context};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Subcommand, ValueEnum};
use engine_core::{
    merge_policy::{self, MergePolicy, Registry},
    repository::{
        convergence::FileExplain,
        horizon::{
            self as horizon_record, archive as horizon_archive,
            plan::PlanOptions,
            policy::{LoadOptions, Policy, MAX_POLICY_BYTES},
            Envelope, HorizonRecord, Role, Scope as HorizonScope, Signature, MAX_ENVELOPE_BYTES,
        },
        local::{
            CompactOptions, GcApplyOptions, GcPlanOptions, LocalRepository, ObjectKey,
            ObjectPacket, StorageLimits, SCHEMA_VERSION,
        },
        log::{CommitLogEntry, FirstParentLogOptions, DEFAULT_LOG_PAGE_LIMIT},
        project_merge::SameFile,
        recovery, relocation, Commit, FileEntry, Head, SignedCommit,
    },
    shared_checkpoint::Address,
};
use engine_shared::DocumentId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, ValueEnum)]
pub enum RecoveryKind {
    CherryPick,
    Revert,
}

impl From<RecoveryKind> for recovery::Kind {
    fn from(value: RecoveryKind) -> Self {
        match value {
            RecoveryKind::CherryPick => Self::CherryPick,
            RecoveryKind::Revert => Self::Revert,
        }
    }
}

/// Opt-in same-file convergence for `merge`; omit the flag for explicit-only.
#[derive(Clone, Copy, ValueEnum)]
pub enum SameFileMerge {
    /// Merge a path edited on both sides at node/field level when that merge is
    /// clean in both orientations.
    Clean,
}

#[derive(Subcommand)]
pub enum ArchiveAction {
    /// Export selected dependency closure and object graph as a history archive.
    Export {
        /// Head commit address or branch name to export.
        head: String,
        /// Optional base commit address or branch name for incremental export.
        #[arg(long)]
        since: Option<String>,
        /// File path for the output archive (refuses overwrite).
        #[arg(long)]
        out: PathBuf,
    },
    /// Import a verified history archive without moving any branch.
    Import {
        /// Archive file to import.
        file: PathBuf,
        /// Expected head commit address.
        #[arg(long)]
        expect_head: String,
    },
    /// Read-only preflight analysis for commit recovery directly against an archive.
    RecoveryPreflight {
        /// Archive file to inspect.
        file: PathBuf,
        /// Recovery kind: cherry-pick or revert.
        #[arg(long, value_enum, default_value = "cherry-pick")]
        kind: RecoveryKind,
        /// Commit address to recover.
        #[arg(long)]
        source: String,
        /// Base commit address to recover onto (defaults to branch head).
        #[arg(long)]
        onto: Option<String>,
        /// Target branch to recover onto (defaults to "main").
        #[arg(long, default_value = "main")]
        branch: String,
        /// Parent commit address to treat as mainline for merge recovery.
        #[arg(long)]
        mainline: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum HorizonAction {
    /// Read-only horizon plan: what a history horizon under a retention policy would release.
    Plan {
        /// Retention policy JSON (`dynodoc.retention-policy.v1`).
        #[arg(long)]
        policy: PathBuf,
        /// Released and pinned commits to list as examples (0-1000).
        #[arg(long, default_value_t = 10)]
        list: usize,
        /// Instant, in milliseconds since the epoch, that `keep_within_days` counts back from.
        #[arg(long)]
        as_of_ms: Option<i64>,
        /// Also write the canonical plan JSON to this new file (never overwrites).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Write the horizon record for a reviewed `horizon plan` hash, for signers to sign offline.
    Draft {
        #[arg(long)]
        policy: PathBuf,
        /// The `plan_hash` of the plan you reviewed.
        #[arg(long)]
        plan_hash: String,
        /// Same meaning and default as for `horizon plan`; must equal the plan's.
        #[arg(long)]
        as_of_ms: Option<i64>,
        /// Declared creation time; defaults to now. Signed, never verified.
        #[arg(long)]
        created_at_ms: Option<u64>,
        /// New archive file (`dynodoc.history-archive` v1); never overwrites.
        #[arg(long)]
        archive: Option<PathBuf>,
        /// New file for the canonical record JSON; never overwrites.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a horizon record with a local Ed25519 key, offline. Does not open the repository.
    Sign {
        record: PathBuf,
        #[arg(long, env = "DYNODOC_KEY")]
        key: PathBuf,
        #[arg(long, value_enum, default_value_t = HorizonRole::Owner)]
        role: HorizonRole,
        /// New file for the signature JSON; never overwrites.
        #[arg(long)]
        out: PathBuf,
    },
    /// Apply a signed horizon: release the commits and objects the plan selects.
    Apply {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        plan_hash: String,
        /// The record from `horizon draft`.
        #[arg(long)]
        record: PathBuf,
        /// Signature files from `horizon sign` (repeatable).
        #[arg(long = "signature")]
        signatures: Vec<PathBuf>,
        /// Also sign now with this key (role from --role).
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = HorizonRole::Owner)]
        role: HorizonRole,
        #[arg(long)]
        as_of_ms: Option<i64>,
        /// The archive the record names.
        #[arg(long)]
        archive: Option<PathBuf>,
        /// Release in resumable batches of at most N deletions per transaction.
        #[arg(long)]
        batch: Option<u64>,
    },
    /// Every stored horizon with its record, signatures and policy.
    Show,
    /// Check every horizon invariant (H1 to H9) without changing anything.
    Verify,
    /// Restore what horizon --sequence released from its archive.
    Rehydrate {
        #[arg(long)]
        sequence: u64,
        #[arg(long)]
        archive: PathBuf,
    },
    /// Check an archive offline against its signed horizon envelope.
    VerifyArchive {
        #[arg(long)]
        archive: PathBuf,
        /// Canonical envelope JSON `{"horizon":..., "signatures":[...]}`.
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        required: Option<u32>,
        /// Local (owner and device keys) or shared (owner and authority keys).
        #[arg(long)]
        shared: bool,
    },
}

#[derive(Subcommand)]
pub enum GcAction {
    /// Read-only retention plan: what no branch head or recovery source reaches.
    Plan {
        /// Largest pinned reasons to include (1-100).
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Unreachable commits and staged objects to list as examples (0-1000).
        #[arg(long, default_value_t = 10)]
        list: usize,
    },
    /// Delete the staged objects of a reviewed `gc plan`; nothing else.
    Run {
        /// The `plan_hash` printed by `gc plan` for the state you reviewed.
        #[arg(long)]
        plan_hash: String,
        /// Return freed pages to the filesystem after the deletion commits.
        #[arg(long)]
        vacuum: bool,
    },
}

#[derive(Subcommand)]
pub enum PlumbingAction {
    /// Local private object inventory.
    Objects {
        #[arg(long, requires = "after_address")]
        after_document: Option<uuid::Uuid>,
        #[arg(long, requires = "after_document")]
        after_address: Option<String>,
        #[arg(long, default_value_t = 64)]
        limit: usize,
    },
    /// Export one verified object as a base64 transfer packet.
    ExportObject {
        document: uuid::Uuid,
        address: String,
    },
    /// Import a private staging upload JSON batch, without moving any branch.
    ImportObjects { input: PathBuf },
    /// Store a DocumentState JSON graph; returns its typed root without publishing.
    StoreState {
        document: uuid::Uuid,
        input: PathBuf,
    },
    /// Reconstruct an old or current state root as JSON.
    ReadState { document: uuid::Uuid, root: String },
}

#[derive(Subcommand)]
pub enum Action {
    /// Initialize or verify the local project database.
    Init,
    /// Inspect retained encoded bytes/object/commit/branch counts and limits.
    Storage,
    /// Compress existing object rows in place (local schema 3). Safe to repeat.
    Compact {
        /// Rows examined per transaction (1-1024).
        #[arg(long, default_value_t = 256)]
        batch: usize,
        /// Stop after about this many rows (use the printed `next` to resume).
        #[arg(long)]
        max_objects: Option<u64>,
        #[arg(long, requires = "after_address")]
        after_document: Option<uuid::Uuid>,
        #[arg(long, requires = "after_document")]
        after_address: Option<String>,
        /// Return freed pages to the filesystem afterwards.
        #[arg(long)]
        vacuum: bool,
    },
    /// History archive export, import, offline verify, and recovery preflight.
    #[command(subcommand)]
    Archive(ArchiveAction),
    /// Export a local historical file as a normalized-state JSON envelope.
    ExportFile {
        /// Commit address or branch name containing the file.
        #[arg(long)]
        commit: String,
        /// Path of the file within the commit.
        #[arg(long)]
        path: String,
        /// Output file path for the normalized state (refuses overwrite).
        #[arg(long)]
        out: PathBuf,
        /// Optional Ed25519 PKCS#8 key file to emit a companion .dynoattest provenance attestation.
        #[arg(long)]
        attest_key: Option<PathBuf>,
        /// Authority epoch for the attestation key (>= 1, defaults to 1).
        #[arg(long, default_value_t = 1)]
        attest_epoch: u32,
    },
    /// Generate a cryptographic provenance attestation companion (.dynoattest) for an exported state file.
    AttestState {
        /// Exported normalized state JSON file (.json) to attest.
        #[arg(long)]
        state: PathBuf,
        /// Commit address containing this state.
        #[arg(long)]
        commit: String,
        /// Authority epoch for the attestation key (>= 1).
        #[arg(long, default_value_t = 1)]
        epoch: u32,
        /// Ed25519 PKCS#8 key file to sign with (defaults to `DYNODOC_KEY`, config, or `~/.config/dynodoc/keys/device.key`).
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        /// Optional companion output path (defaults to `<state>.dynoattest`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Declared issuance time in ms (defaults to current UTC time).
        #[arg(long)]
        issued_at_ms: Option<i64>,
    },
    /// Compare two historical file revisions across commits or offline archives without extracting files to disk.
    HistoricalDiff {
        /// First commit address or branch name.
        #[arg(long = "commit-a")]
        commit_a: String,
        /// Path in first commit.
        #[arg(long = "path-a")]
        path_a: Option<String>,
        /// Second commit address or branch name.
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
        archive: Option<PathBuf>,
    },
    /// Retention horizons (plan, draft, sign, apply, show, verify, rehydrate, verify-archive).
    #[command(subcommand)]
    Horizon(HorizonAction),
    /// Garbage collection planning and execution for unreferenced staged objects.
    #[command(subcommand)]
    Gc(GcAction),
    /// Explicitly set persistent capacity; never deletes retained history.
    StorageLimits {
        #[arg(long)]
        bytes: i64,
        #[arg(long)]
        objects: i64,
        #[arg(long)]
        commits: i64,
        #[arg(long)]
        branches: i64,
    },
    /// Low-level object and state plumbing operations.
    #[command(subcommand)]
    Plumbing(PlumbingAction),
    /// Sign and store a Commit JSON manifest with an existing Ed25519 key.
    Commit {
        manifest: PathBuf,
        /// Ed25519 key file (defaults to `DYNODOC_KEY`, config, or `~/.config/dynodoc/keys/device.key`).
        #[arg(long = "key", env = "DYNODOC_KEY")]
        key_flag: Option<PathBuf>,
        /// Atomically advance `--branch` (default `main`) to the new commit when its parent matches.
        #[arg(long)]
        update_branch: bool,
        /// Branch to advance when `--update-branch` is passed (defaults to `DYNODOC_BRANCH` or `main`).
        #[arg(long, env = "DYNODOC_BRANCH")]
        branch: Option<String>,
    },
    /// Verify/import a signed commit after its parents and objects are available.
    ImportCommit { input: PathBuf },
    /// Print a verified signed commit for review or transfer.
    Show { commit: String },
    /// Retrieve a bounded page or full chain of first-parent commit history from the local repository.
    Log {
        /// Starting commit address or branch name (defaults to DYNODOC_BRANCH or "main").
        commit: Option<String>,
        /// Page limit (1..=50, default 20).
        #[arg(long)]
        limit: Option<usize>,
        /// Continuation cursor (the next first-parent commit address to continue from).
        #[arg(long)]
        cursor: Option<String>,
        /// Retrieve all remaining first-parent commits across pages under limits.
        #[arg(long)]
        all: bool,
    },
    /// List local branches and their head commit addresses.
    Branches,
    /// Read one project branch (defaults to DYNODOC_BRANCH or "main"). Missing branches print null.
    Head { branch: Option<String> },
    /// Publish a project commit using an exact expected address AND generation.
    SetHead {
        branch: String,
        commit: String,
        #[arg(long, requires = "expected_generation")]
        expected: Option<String>,
        #[arg(long, requires = "expected")]
        expected_generation: Option<i64>,
    },
    /// Return all best common ancestors of two commits.
    MergeBases { left: String, right: String },
    /// Compare three stored project commits without changing a branch or file.
    Compare {
        base: String,
        left: String,
        right: String,
        /// Explain how the merge policy decides each same-document conflicting path.
        #[arg(long)]
        explain: bool,
        /// A `dynodoc.merge-policy.v1` JSON file to explain with.
        #[arg(long, requires = "explain")]
        merge_policy: Option<PathBuf>,
        /// Also plan by document identity (`plan_v2`).
        #[arg(long)]
        project_constraints: bool,
        /// Write a starter conflict-resolution JSON template when conflicts exist.
        #[arg(long)]
        write_template: Option<PathBuf>,
    },
    /// Sign/store a two-parent merge of LEFT (first parent) and RIGHT.
    Merge {
        left: String,
        right: String,
        /// Merge clean same-file edits automatically (off when omitted).
        #[arg(long, value_enum)]
        same_file_merge: Option<SameFileMerge>,
        /// JSON object mapping each remaining conflict path to FileEntry or null.
        #[arg(long)]
        resolutions: Option<PathBuf>,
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
        project_merge: Option<SameFileMerge>,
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
    /// Move (or with --copy, copy) node subtrees from one document to another.
    Relocate {
        /// DOCUMENT_UUID:NODE[,NODE...]
        #[arg(long)]
        from: String,
        /// DOCUMENT_UUID:PARENT_NODE:POSITION
        #[arg(long)]
        to: String,
        #[arg(long)]
        copy: bool,
        #[arg(long)]
        onto: String,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(short = 'm', long)]
        message: String,
        /// Authored timestamp in UTC milliseconds (defaults to now).
        #[arg(long)]
        authored_at_ms: Option<i64>,
    },
    /// Split node subtrees of DOCUMENT into a new document at NEW_PATH (v4 commit).
    Split {
        #[arg(long)]
        document: String,
        /// NODE[,NODE...]: subtree roots that move to the new document.
        #[arg(long)]
        nodes: String,
        #[arg(long)]
        new_path: String,
        /// The new document's UUID (a random one when omitted).
        #[arg(long)]
        new_document: Option<String>,
        #[arg(long, default_value = "a0")]
        position: String,
        #[arg(long)]
        onto: String,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(short = 'm', long)]
        message: String,
        /// Authored timestamp in UTC milliseconds (defaults to now).
        #[arg(long)]
        authored_at_ms: Option<i64>,
    },
    /// Join document FROM into INTO under PARENT; FROM leaves the project (v4 commit).
    Join {
        #[arg(long)]
        from: String,
        /// DOCUMENT_UUID:PARENT_NODE, or DOCUMENT_UUID:PARENT_NODE:POSITION
        #[arg(long)]
        into: String,
        #[arg(long)]
        onto: String,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(short = 'm', long)]
        message: String,
        /// Authored timestamp in UTC milliseconds (defaults to now).
        #[arg(long)]
        authored_at_ms: Option<i64>,
    },
    /// The relocation history of NODE in DOCUMENT, following first parents from HEAD.
    Lineage {
        head: String,
        document: String,
        node: String,
    },
    /// Re-run the recorded strategy of a stored merge commit's same-file records.
    VerifyMerge {
        commit: String,
        #[arg(long)]
        explain: bool,
    },
    /// Preview a source commit's changes (or inverse) on an exact current commit.
    RecoveryPlan {
        source: String,
        onto: String,
        #[arg(long, value_enum)]
        kind: RecoveryKind,
        /// Required for a merge source; must name one of its parents.
        #[arg(long)]
        mainline: Option<String>,
    },
    /// Sign/store a reviewed recovery commit. Publish separately with set-head.
    Recover {
        source: String,
        onto: String,
        #[arg(long, value_enum)]
        kind: RecoveryKind,
        #[arg(long)]
        mainline: Option<String>,
        /// JSON object mapping EVERY conflict path to FileEntry or null (delete).
        #[arg(long)]
        resolutions: Option<PathBuf>,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(short = 'm', long)]
        message: String,
        /// Authored timestamp in UTC milliseconds (defaults to now).
        #[arg(long)]
        authored_at_ms: Option<i64>,
    },
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, limit: usize) -> anyhow::Result<T> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() <= limit,
        "input {} exceeds the local command's {limit}-byte limit",
        path.display()
    );
    serde_json::from_slice(&bytes).with_context(|| format!("parsing JSON in {}", path.display()))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferBatch {
    document: uuid::Uuid,
    objects: Vec<TransferObject>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TransferObject {
    address: Address,
    bytes: String,
}

/// The merge policy to explain with: the file given, or the built-in default.
pub(crate) fn load_policy(path: Option<&Path>) -> anyhow::Result<MergePolicy> {
    let Some(path) = path else {
        return Ok(merge_policy::default::policy().clone());
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| {
            f.take(merge_policy::policy::MAX_INPUT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .with_context(|| format!("reading merge policy {}", path.display()))?;
    MergePolicy::from_json(&bytes, &Registry::builtin())
        .with_context(|| format!("merge policy {}", path.display()))
}

/// The `explain` report: the policy and the account of each path.
fn explain_value(
    policy: &MergePolicy,
    files: Vec<FileExplain>,
) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "policy": {"id": policy.id, "hash": policy.hash_hex()},
        "files": serde_json::to_value(files)?,
    }))
}

#[cfg(test)]
async fn compare_value(
    repo: &LocalRepository,
    base: Address,
    left: Address,
    right: Address,
) -> anyhow::Result<serde_json::Value> {
    compare_explained(repo, base, left, right, None).await
}

/// Project comparison: unique-base check, path-level plan and, only when a
/// conflicting path keeps one document identity, the report-only same-file merge.
/// With a policy, the same paths are also explained under it.
async fn compare_explained(
    repo: &LocalRepository,
    base: Address,
    left: Address,
    right: Address,
    explain: Option<&MergePolicy>,
) -> anyhow::Result<serde_json::Value> {
    let base = repo.commit(&base).await?;
    let left = repo.commit(&left).await?;
    let right = repo.commit(&right).await?;
    let bases = repo.merge_bases(&left.verify()?, &right.verify()?).await?;
    anyhow::ensure!(bases.len() == 1 && bases[0] == base.verify()?,
        "comparison requires the unique best common ancestor; resolve disconnected or criss-cross history explicitly");
    let plan = engine_core::repository::compare::plan(&base.commit, &left.commit, &right.commit)?;
    let mut output = serde_json::to_value(&plan)?;
    if let Some(report) = repo.same_file_convergence(&plan).await? {
        output["same_file_convergence"] = serde_json::to_value(report)?;
    }
    if let Some(policy) = explain {
        let files = repo.explain_same_file(&plan, policy).await?;
        output["same_file_explain"] = explain_value(policy, files)?;
    }
    Ok(output)
}

struct MergeArgs {
    left: Address,
    right: Address,
    same_file: SameFile,
    resolutions: BTreeMap<String, Option<FileEntry>>,
    message: String,
    authored_at_ms: i64,
    explain: bool,
    write_template: Option<PathBuf>,
}

/// Prepare, sign and store one merge. Nothing is stored while a conflict is open.
async fn merge_value(
    repo: &LocalRepository,
    args: MergeArgs,
    key: &dyn engine_core::repository::Signer,
) -> anyhow::Result<serde_json::Value> {
    let merge = repo
        .prepare_merge(
            &args.left,
            &args.right,
            args.same_file,
            &args.resolutions,
            args.authored_at_ms,
            args.message,
        )
        .await?;
    let Some(commit) = merge.commit else {
        let mut wrote_note = String::new();
        if let Some(tpl) = args.write_template {
            let left_commit = repo.commit(&args.left).await?.commit;
            let template_map: BTreeMap<String, Option<FileEntry>> = merge
                .unresolved
                .iter()
                .map(|path| (path.clone(), left_commit.files.get(path).cloned()))
                .collect();
            let bytes = serde_json::to_vec_pretty(&template_map)?;
            write_new(&tpl, &bytes)?;
            wrote_note = format!("; wrote resolution template to {}", tpl.display());
        }
        let hint = if args.same_file == SameFile::Off {
            " (or use --same-file-merge clean for edits to one document that merge cleanly)"
        } else {
            ""
        };
        anyhow::bail!(
            "{} conflicting path(s) need an explicit resolution in --resolutions: {}{}{}",
            merge.unresolved.len(),
            merge.unresolved.join(", "),
            hint,
            wrote_note
        );
    };
    let explain = if args.explain {
        let policy = merge_policy::default::policy();
        Some(explain_value(
            policy,
            repo.explain_resolutions(&merge.applied, policy).await?,
        )?)
    } else {
        None
    };
    let signed = SignedCommit::sign(commit, key)?;
    let address = repo.import_commit(&signed).await?;
    let mut output = serde_json::json!({
        "commit": address,
        "version": signed.commit.version,
        "parents": signed.commit.parents,
        "base": merge.base,
        "same_file_resolutions": signed.commit.same_file_resolutions,
        "explicit_resolutions": merge.explicit,
    });
    if let Some(explain) = explain {
        output["explain"] = explain;
    }
    Ok(output)
}

fn document_id(text: &str) -> anyhow::Result<DocumentId> {
    Ok(DocumentId(
        uuid::Uuid::parse_str(text).context("a document is named by its UUID")?,
    ))
}

fn node_list(text: &str) -> anyhow::Result<Vec<engine_shared::NodeId>> {
    let nodes: Vec<_> = text
        .split(',')
        .filter(|n| !n.is_empty())
        .map(|n| engine_shared::NodeId(n.into()))
        .collect();
    anyhow::ensure!(!nodes.is_empty(), "name at least one node");
    Ok(nodes)
}

/// The single live root node of `document` in commit `onto`.
async fn root_of(
    repo: &LocalRepository,
    onto: &Address,
    document: DocumentId,
) -> anyhow::Result<engine_shared::NodeId> {
    let commit = repo.commit(onto).await?.commit;
    let entry = commit
        .files
        .values()
        .find(|f| f.document == document)
        .context("the document is not in ONTO")?;
    let state = repo.read_state(document, &entry.state).await?;
    let roots: Vec<_> = state
        .nodes
        .values()
        .filter(|n| !n.deleted && n.parent_id.is_none())
        .collect();
    match roots.as_slice() {
        [root] => Ok(root.id.clone()),
        _ => anyhow::bail!("the document must have exactly one root node"),
    }
}

/// Build, sign and store one relocation commit (v4, one parent).
async fn relocate_value(
    repo: &LocalRepository,
    onto: &Address,
    spec: relocation::Spec,
    new_path: Option<String>,
    (authored_at_ms, message): (i64, String),
    key: &dyn engine_core::repository::Signer,
) -> anyhow::Result<serde_json::Value> {
    let paths = new_path
        .map(|p| BTreeMap::from([(spec.to.document.0, p)]))
        .unwrap_or_default();
    let commit = repo
        .relocate(onto, &[spec], &paths, authored_at_ms, message)
        .await?;
    let signed = SignedCommit::sign(commit, key)?;
    let address = repo.import_commit(&signed).await?;
    Ok(serde_json::json!({
        "commit": address,
        "version": signed.commit.version,
        "parents": signed.commit.parents,
        "relocations": signed.commit.relocations,
    }))
}

/// Prepare, sign and store a v4 project merge; nothing is stored on a conflict.
#[allow(clippy::too_many_arguments)]
async fn project_merge_value(
    repo: &LocalRepository,
    (left, right): (Address, Address),
    policy: &MergePolicy,
    choices: &engine_core::repository::project::ResolutionFile,
    (authored_at_ms, message): (i64, String),
    key: &dyn engine_core::repository::Signer,
    write_template: Option<&Path>,
) -> anyhow::Result<serde_json::Value> {
    let merge = repo
        .prepare_project_merge(&left, &right, policy, choices, authored_at_ms, message)
        .await?;
    let Some(commit) = merge.commit else {
        let mut wrote_note = String::new();
        if let Some(tpl) = write_template {
            let template = serde_json::json!({
                "version": 2,
                "choices": merge.report.conflicts.iter().map(|c| serde_json::json!({
                    "conflict": c.id,
                    "take": "left"
                })).collect::<Vec<_>>()
            });
            write_new(tpl, &serde_json::to_vec_pretty(&template)?)?;
            wrote_note = format!("; wrote v2 resolution template to {}", tpl.display());
        }
        let list: Vec<String> = merge
            .report
            .conflicts
            .iter()
            .map(|c| format!("{} ({:?}: {})", c.id, c.auto, c.detail))
            .collect();
        anyhow::bail!(
            "{} project conflict(s) need a choice in --choices: {}{}",
            list.len(),
            list.join("; "),
            wrote_note
        );
    };
    let signed = SignedCommit::sign(commit, key)?;
    let address = repo.import_commit(&signed).await?;
    Ok(serde_json::json!({
        "commit": address,
        "version": signed.commit.version,
        "parents": signed.commit.parents,
        "base": merge.base,
        "project_resolutions": signed.commit.project_resolutions,
        "report": merge.report,
    }))
}

async fn advance_branch_head(
    repo: &LocalRepository,
    branch: &str,
    expected_parent: Option<&Address>,
    new_head: &Address,
) -> anyhow::Result<serde_json::Value> {
    let current = repo.head(branch).await?;
    let matches_parent = match (&current, expected_parent) {
        (None, None) => true,
        (Some(head), Some(expected)) => &head.commit == expected,
        (Some(head), None) => anyhow::bail!(
            "refusing --update-branch on {branch}: branch already points to {}, expected no parents",
            head.commit.as_str()
        ),
        (None, Some(expected)) => anyhow::bail!(
            "refusing --update-branch on {branch}: branch does not exist yet, expected parent {}",
            expected.as_str()
        ),
    };
    anyhow::ensure!(
        matches_parent,
        "refusing --update-branch on {branch}: branch head {} does not match expected parent {}",
        current
            .as_ref()
            .map(|h| h.commit.as_str())
            .unwrap_or("<none>"),
        expected_parent.map(|a| a.as_str()).unwrap_or("<none>"),
    );
    let updated = repo
        .compare_and_swap(branch, current.as_ref(), new_head)
        .await?;
    Ok(serde_json::to_value(updated)?)
}

/// A retention policy file, parsed and validated; every problem is listed in the error.
fn load_retention_policy(path: &Path) -> anyhow::Result<Policy> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .take(MAX_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Policy::load(&bytes, LoadOptions::default())
        .map_err(|errors| anyhow::anyhow!("invalid retention policy {}:\n{errors}", path.display()))
}

/// The text `horizon plan` prints on stdout; JSON output writes canonical JSON on stdout.
async fn horizon_plan(
    repo: &LocalRepository,
    policy: &Path,
    list: usize,
    as_of_ms: Option<i64>,
    out: Option<PathBuf>,
    json_output: bool,
) -> anyhow::Result<String> {
    let policy = load_retention_policy(policy)?;
    // A time rule needs an instant; the plan carries it, never an ambient clock.
    let as_of_ms = match (policy.window.keep_within_days, as_of_ms) {
        (Some(_), None) => Some(today_start_ms()?),
        (_, given) => given,
    };
    let plan = repo
        .horizon_plan(&policy, &PlanOptions { as_of_ms, list })
        .await?;
    let canonical = String::from_utf8(plan.canonical_bytes()?)?;
    if let Some(out) = out {
        use std::io::Write;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out)
            .with_context(|| format!("creating {}", out.display()))?
            .write_all(canonical.as_bytes())?;
    }
    Ok(if json_output {
        eprint!("{}", plan.summary());
        format!("{canonical}\n")
    } else {
        plan.summary()
    })
}

/// The current time in milliseconds since the epoch, rounded down to a UTC day.
fn today_start_ms() -> anyhow::Result<i64> {
    const DAY_MS: i64 = 86_400_000;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock before 1970")?;
    Ok(now.as_millis() as i64 / DAY_MS * DAY_MS)
}

/// Who a local horizon signature stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum HorizonRole {
    Owner,
    Device,
}

impl From<HorizonRole> for Role {
    fn from(role: HorizonRole) -> Self {
        match role {
            HorizonRole::Owner => Role::Owner,
            HorizonRole::Device => Role::Device,
        }
    }
}

fn read_capped(path: &Path, cap: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= cap, "{} is too large", path.display());
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn horizon_as_of(policy: &Policy, given: Option<i64>) -> anyhow::Result<Option<i64>> {
    Ok(match (policy.window.keep_within_days, given) {
        (Some(_), None) => Some(today_start_ms()?),
        (_, given) => given,
    })
}

const DEFAULT_REPO_REL_PATH: &str = ".dynodoc/repo.sqlite";

/// Walk up from the current working directory looking for `.dynodoc/repo.sqlite`.
pub(crate) fn discover_repo() -> anyhow::Result<Option<PathBuf>> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    for dir in cwd.ancestors() {
        let candidate = dir.join(DEFAULT_REPO_REL_PATH);
        if candidate.is_file() {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

pub(crate) async fn inspect_project(path: &Path) -> anyhow::Result<uuid::Uuid> {
    Ok(LocalRepository::inspect_project(path).await?)
}

fn resolve_branch_default(branch: Option<String>) -> String {
    branch
        .or_else(|| {
            std::env::var("DYNODOC_BRANCH")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| "main".to_string())
}

fn resolve_authored_at_ms(authored_at_ms: Option<i64>) -> i64 {
    authored_at_ms.unwrap_or_else(|| chrono::Utc::now().timestamp_millis())
}

/// The one version reachable from a local branch whose address starts with `prefix`, as printed by
/// `log` and `commit`. `None` when it is not a short address or nothing matches.
async fn commit_starting_with(
    repo: &LocalRepository,
    prefix: &str,
) -> anyhow::Result<Option<Address>> {
    let prefix = prefix.to_ascii_lowercase();
    if !(6..64).contains(&prefix.len()) || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let mut queue: Vec<Address> = repo
        .branches()
        .await?
        .into_iter()
        .map(|(_, head)| head.commit)
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut found: Option<Address> = None;
    while let Some(address) = queue.pop() {
        if !seen.insert(address.as_str().to_owned()) {
            continue;
        }
        if address.as_str().starts_with(&prefix) {
            anyhow::ensure!(
                found.is_none(),
                "more than one version starts with {prefix}; type a few more characters"
            );
            found = Some(address.clone());
        }
        // History can end early (retention, partial copies); search what is here.
        if let Ok(signed) = repo.commit(&address).await {
            queue.extend(signed.commit.parents);
        }
    }
    Ok(found)
}

/// Resolve either a 64-hex commit address, a short address or a local branch name to a commit address.
pub(crate) async fn resolve_commit_ref(
    repo: &LocalRepository,
    spec: &str,
) -> anyhow::Result<Address> {
    if let Ok(addr) = Address::try_from(spec.to_string()) {
        return Ok(addr);
    }
    let head = repo.head(spec).await;
    if !matches!(head, Ok(Some(_))) {
        if let Some(commit) = commit_starting_with(repo, spec).await? {
            return Ok(commit);
        }
    }
    match head {
        Ok(Some(head)) => Ok(head.commit),
        Ok(None) => anyhow::bail!("unknown branch or commit reference: {spec}"),
        Err(_) => anyhow::bail!("unknown branch or invalid commit address: {spec}"),
    }
}

fn allows_omitted_repo_file(action: &Action) -> bool {
    matches!(
        action,
        Action::Archive(ArchiveAction::RecoveryPreflight { onto: Some(_), .. })
            | Action::Horizon(HorizonAction::Sign { .. } | HorizonAction::VerifyArchive { .. })
            | Action::HistoricalDiff {
                archive: Some(_),
                ..
            }
    )
}

fn is_read_only_action(action: &Action) -> bool {
    matches!(
        action,
        Action::Storage
            | Action::Plumbing(
                PlumbingAction::Objects { .. }
                    | PlumbingAction::ExportObject { .. }
                    | PlumbingAction::ReadState { .. }
            )
            | Action::Show { .. }
            | Action::Log { .. }
            | Action::Head { .. }
            | Action::Branches
            | Action::MergeBases { .. }
            | Action::Compare { .. }
            | Action::Lineage { .. }
            | Action::VerifyMerge { .. }
            | Action::RecoveryPlan { .. }
            | Action::Gc(GcAction::Plan { .. })
            | Action::Horizon(
                HorizonAction::Plan { .. }
                    | HorizonAction::Draft { .. }
                    | HorizonAction::Show
                    | HorizonAction::Verify
            )
            | Action::Archive(ArchiveAction::Export { .. })
            | Action::ExportFile { .. }
            | Action::AttestState { .. }
    )
}

fn requires_existing_repo_file(action: &Action) -> bool {
    is_read_only_action(action)
        || matches!(
            action,
            Action::Gc(GcAction::Run { .. })
                | Action::Horizon(HorizonAction::Apply { .. } | HorizonAction::Rehydrate { .. })
                | Action::Compact { .. }
                | Action::StorageLimits { .. }
                | Action::Merge { .. }
                | Action::Relocate { .. }
                | Action::Split { .. }
                | Action::Join { .. }
                | Action::Recover { .. }
        )
}

/// Resolve a signing key from explicit flag/env, `.dynodoc/config.toml`, or `~/.config/dynodoc/keys/device.key`.
fn resolve_repo_key(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    cfg.resolve_key(explicit).ok_or_else(|| {
        anyhow::anyhow!(
            "signing key is required (pass --key, set DYNODOC_KEY, or run `dynodoc device keygen`)"
        )
    })
}

/// Summary of the current local repository, branch head, pinned remote, and device key.
pub async fn run_status(
    repo_opt: Option<PathBuf>,
    project_opt: Option<uuid::Uuid>,
    json_output: bool,
) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let branch = std::env::var("DYNODOC_BRANCH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(cfg.branch.clone())
        .unwrap_or_else(|| "main".to_owned());

    let discovered = match repo_opt.or(cfg.repo.clone()) {
        Some(path) => Some(path),
        None => discover_repo()?,
    };
    let mut project = project_opt.or(cfg.project);
    let mut head: Option<serde_json::Value> = None;
    let mut branch_count: usize = 0;
    let mut edited_files: Vec<String> = Vec::new();

    if let Some(ref path) = discovered {
        if path.is_file() {
            let pid = match project {
                Some(p) => p,
                None => inspect_project(path).await?,
            };
            project = Some(pid);
            let repo = LocalRepository::open(path, pid).await?;
            let branches = repo.branches().await?;
            branch_count = branches.len();
            if let Some(h) = repo.head(&branch).await? {
                head = Some(serde_json::to_value(h)?);
            }
            edited_files = crate::stage::edited_files(&repo, path, &branch).await?;
            repo.close().await;
        }
    }

    let staged_files: Vec<String> = discovered
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| crate::stage::load_stage(p).ok())
        .map(|s| s.entries.keys().cloned().collect())
        .unwrap_or_default();

    let key = cfg.resolve_key(None);
    if json_output {
        // Each configured key: the slot says its class (`key` is the person's own, `agent_key`
        // the AI agent's, as `dynodoc login [--agent]` enrolled them; `mcp doctor` asks the
        // server), how it is protected and its public key. Nothing is unlocked.
        let keys: Vec<serde_json::Value> = [
            ("key", "person", key.as_deref()),
            ("agent_key", "agent", cfg.agent_key.as_deref()),
        ]
        .into_iter()
        .filter_map(|(slot, class, path)| {
            let path = path?;
            let (protection, public_key) = crate::signing::describe(path);
            Some(serde_json::json!({
                "slot": slot,
                "class": class,
                "path": path,
                "protection": protection,
                "public_key": public_key,
            }))
        })
        .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "repo": discovered,
                "project": project,
                "branch": branch,
                "head": head,
                "branches": branch_count,
                "staged": staged_files,
                "edited": edited_files,
                "remote": cfg.remote,
                "key": key,
                "agent_key": cfg.agent_key,
                "keys": keys,
            }))?
        );
    } else {
        let ui = crate::ui::Ui::stdout();
        println!("{}", ui.brand_header("workspace status"));
        println!();
        let repo_display = discovered.as_deref().filter(|p| p.is_file()).map_or_else(
            || ui.yellow("(not initialized)"),
            |p| p.display().to_string(),
        );
        let branch_display = format!(
            "{}{}",
            ui.cyan(&branch),
            head.as_ref()
                .and_then(|h| h["commit"].as_str())
                .map_or_else(
                    || ui.dim(" (no commits)"),
                    |c| format!(" {}", ui.dim(&format!("@ {}", &c[..c.len().min(12)])))
                )
        );
        let remote_display = match cfg.remote.as_deref() {
            Some(r) => {
                let p = Path::new(r);
                if p.is_file() {
                    std::fs::read(p)
                        .ok()
                        .and_then(|b| serde_json::from_slice::<crate::sync::http::Remote>(&b).ok())
                        .map(|rem| rem.url)
                        .unwrap_or_else(|| r.to_owned())
                } else {
                    r.to_owned()
                }
            }
            None => ui.dim("(not connected)"),
        };
        let key_display = key.as_deref().map_or_else(
            || ui.dim("(none)"),
            |p| {
                let (prot, _) = crate::signing::describe(p);
                format!("{} {}", p.display(), ui.dim(&format!("({prot})")))
            },
        );

        let mut rows: Vec<(&str, String)> = vec![("repo", repo_display)];
        if let Some(pid) = project {
            rows.push(("project", pid.to_string()));
        }
        rows.push(("branch", branch_display));
        if branch_count > 0 {
            rows.push(("branches", branch_count.to_string()));
        }
        if !staged_files.is_empty() {
            rows.push((
                "staged",
                ui.green(&format!(
                    "{} ({})",
                    staged_files.len(),
                    staged_files.join(", ")
                )),
            ));
        }
        if !edited_files.is_empty() {
            rows.push((
                "edited",
                ui.yellow(&format!(
                    "{} ({})",
                    edited_files.len(),
                    edited_files.join(", ")
                )),
            ));
        }
        rows.push(("remote", remote_display));
        rows.push(("key", key_display));
        if let Some(ref ak) = cfg.agent_key {
            let (prot, _) = crate::signing::describe(ak);
            rows.push((
                "agent key",
                format!("{} {}", ak.display(), ui.dim(&format!("({prot})"))),
            ));
        }
        println!("{}", ui.kv_panel(Some("Workspace status"), &rows));

        if !discovered.as_deref().is_some_and(Path::is_file) {
            println!();
            println!("{}", ui.next_step("dynodoc init"));
        } else if let Some(file) = edited_files.first() {
            println!();
            println!(
                "{}",
                ui.next_step(&if file.contains(' ') {
                    format!("dynodoc add \"{file}\"")
                } else {
                    format!("dynodoc add {file}")
                })
            );
        } else if !staged_files.is_empty() {
            println!();
            println!(
                "{}",
                ui.next_step("dynodoc commit -m \"Describe your changes\"")
            );
        } else if cfg.remote.is_none() {
            println!();
            println!("{}", ui.next_step("dynodoc login"));
        }
    }
    Ok(())
}

/// Resolve repo path and project UUID for `dynodoc repo`, supporting config, `.dynodoc/repo.sqlite`
/// discovery, auto-reading `project` from `local_meta`, and auto-UUID generation on `init`.
///
/// `dynodoc repo` is what scripts call: its results stay JSON with or without `--json`.
pub async fn run_repo_with_options(
    repo: Option<PathBuf>,
    project: Option<uuid::Uuid>,
    action: Action,
    json_output: bool,
) -> anyhow::Result<()> {
    run_resolved(repo, project, action, json_output, false).await
}

/// The same actions as everyday commands (`dynodoc init`, `branch`, `show`, `merge`), which answer
/// in words unless `--json` is given.
pub async fn run_everyday(
    repo: Option<PathBuf>,
    project: Option<uuid::Uuid>,
    action: Action,
    json_output: bool,
) -> anyhow::Result<()> {
    run_resolved(repo, project, action, json_output, !json_output).await
}

async fn run_resolved(
    repo: Option<PathBuf>,
    project: Option<uuid::Uuid>,
    action: Action,
    json_output: bool,
    words: bool,
) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let repo = repo.or(cfg.repo);
    let project = project.or(cfg.project);

    if matches!(action, Action::Init) {
        let path = repo.unwrap_or_else(|| PathBuf::from(DEFAULT_REPO_REL_PATH));
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating repository directory {}", parent.display()))?;
        }
        let project = match project {
            Some(project) => project,
            None if path.is_file() => LocalRepository::inspect_project(&path).await?,
            None => uuid::Uuid::new_v4(),
        };
        return run_with_json(path, project, action, json_output, words).await;
    }

    let discovered = match repo {
        Some(path) => Some(path),
        None => discover_repo()?,
    };
    let path = match discovered {
        Some(path) => path,
        None if allows_omitted_repo_file(&action) => {
            let project = project.ok_or_else(|| {
                anyhow::anyhow!("--project (or DYNODOC_PROJECT) is required when no repository is present")
            })?;
            return run_with_json(PathBuf::from(":memory:"), project, action, json_output, words).await;
        }
        None => anyhow::bail!(
            "no repository found in current or parent directories (run 'dynodoc repo init' or pass --repo)"
        ),
    };
    let project = match project {
        Some(project) => project,
        None if path.is_file() => LocalRepository::inspect_project(&path).await?,
        None if requires_existing_repo_file(&action) => {
            anyhow::bail!("no repository database at {}", path.display());
        }
        None => anyhow::bail!(
            "--project (or DYNODOC_PROJECT) is required when creating a new repository at {}",
            path.display()
        ),
    };
    run_with_json(path, project, action, json_output, words).await
}

#[cfg(test)]
pub async fn run(path: PathBuf, project: uuid::Uuid, action: Action) -> anyhow::Result<()> {
    run_with_json(path, project, action, true, false).await
}

/// The document to compare when none was named: the only one that differs between two versions.
async fn only_changed_file(
    path: &Path,
    project: uuid::Uuid,
    a: &str,
    b: &str,
) -> anyhow::Result<String> {
    let repo = LocalRepository::open_read_only(path, project).await?;
    let mut files = Vec::new();
    for spec in [a, b] {
        let address = resolve_commit_ref(&repo, spec).await?;
        files.push(repo.commit(&address).await?.commit.files);
    }
    repo.close().await;
    let changed: Vec<String> = files[0]
        .iter()
        .filter(|(name, entry)| files[1].get(*name).is_some_and(|other| other != *entry))
        .map(|(name, _)| name.clone())
        .collect();
    match changed.as_slice() {
        [only] => Ok(only.clone()),
        [] => anyhow::bail!("no document has different content in these two versions"),
        many => anyhow::bail!(
            "several documents changed; add --path with one of: {}",
            many.join(", ")
        ),
    }
}

/// The everyday commands whose results are shown in words unless `--json` was asked for.
#[derive(Clone, Copy)]
enum Everyday {
    Init,
    Branches,
    Head,
    Show,
    Merge,
}

impl Everyday {
    fn of(action: &Action) -> Option<Self> {
        Some(match action {
            Action::Init => Self::Init,
            Action::Branches => Self::Branches,
            Action::Head { .. } => Self::Head,
            Action::Show { .. } => Self::Show,
            Action::Merge { explain: false, .. } => Self::Merge,
            _ => return None,
        })
    }

    fn text(self, output: &serde_json::Value, path: &Path, project: uuid::Uuid) -> String {
        let ui = crate::ui::Ui::stdout();
        let short = |v: &serde_json::Value| -> String {
            v.as_str().unwrap_or("").chars().take(12).collect()
        };
        let text = match self {
            Self::Init => format!(
                "{}\n{}\n  {}",
                ui.ok("This folder is ready for Dynodoc."),
                ui.kv_panel(
                    None,
                    &[
                        ("project", project.to_string()),
                        ("saved in", path.display().to_string()),
                    ]
                ),
                ui.next_step("dynodoc add <file>")
            ),
            Self::Branches => {
                let rows: Vec<Vec<String>> = output["branches"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|b| {
                        vec![
                            b["branch"].as_str().unwrap_or("").to_owned(),
                            short(&b["commit"]),
                        ]
                    })
                    .collect();
                if rows.is_empty() {
                    ui.info("Nothing saved yet. Add a file with `dynodoc add <file>`.")
                } else {
                    ui.table(&["Branch", "Latest version"], &rows)
                }
            }
            Self::Head if output.is_null() => ui.info("Nothing is saved on this branch yet."),
            Self::Head => ui.info(&format!("Latest version: {}", short(&output["commit"]))),
            Self::Show => {
                let commit = &output["commit"];
                let files: Vec<&str> = commit["files"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(name, _)| name.as_str())
                    .collect();
                let when = commit["authored_at_ms"]
                    .as_i64()
                    .and_then(chrono::DateTime::from_timestamp_millis)
                    .map(|t| {
                        t.with_timezone(&chrono::Local)
                            .format("%d %b %Y, %H:%M")
                            .to_string()
                    })
                    .unwrap_or_default();
                ui.kv_panel(
                    Some(commit["message"].as_str().unwrap_or("")),
                    &[
                        ("version", short(&output["address"])),
                        ("saved", when),
                        ("documents", files.join(", ")),
                    ],
                )
            }
            Self::Merge => {
                let mut text = ui.ok(&format!("Merged into version {}", short(&output["commit"])));
                if output["branch"].is_string() {
                    text.push_str(&format!("\n  {}", ui.next_step("dynodoc sync")));
                } else {
                    text.push_str(
                        "\n  No branch uses it yet. Add --update-branch to make it the latest version.",
                    );
                }
                text
            }
        };
        format!("{text}\n")
    }
}

async fn run_with_json(
    path: PathBuf,
    project: uuid::Uuid,
    action: Action,
    json_output: bool,
    words: bool,
) -> anyhow::Result<()> {
    let address = |s: String| Address::try_from(s);
    let mut text = None;
    let everyday = Everyday::of(&action).filter(|_| words);
    let shown_path = path.clone();
    let mut vacuum_failure = None;

    let (output, repo) = match action {
        Action::Horizon(HorizonAction::Sign {
            record,
            key,
            role,
            out,
        }) => {
            let record = HorizonRecord::from_bytes(&read_capped(
                &record,
                horizon_record::MAX_RECORD_BYTES,
            )?)?;
            ensure!(
                record.project == project,
                "the record belongs to another project"
            );
            let signature =
                horizon_record::sign(&record, role.into(), &crate::signing::load(&key)?)?;
            write_new(&out, &serde_json::to_vec(&signature)?)?;
            (
                serde_json::json!({"record":record.address()?,"sequence":record.sequence,"role":signature.role,"key":signature.key,"out":out.display().to_string()}),
                None,
            )
        }
        Action::Horizon(HorizonAction::VerifyArchive {
            archive,
            envelope,
            required,
            shared,
        }) => {
            let envelope = Envelope::from_bytes(&read_capped(&envelope, MAX_ENVELOPE_BYTES)?)?;
            ensure!(
                envelope.horizon.project == project,
                "the envelope belongs to another project"
            );
            let found = horizon_archive::verify(&archive, &envelope)?;
            if let Some(required) = required {
                let scope = if shared {
                    HorizonScope::Shared
                } else {
                    HorizonScope::Local
                };
                envelope.verify(scope, required)?;
            }
            (
                serde_json::json!({"record":envelope.horizon.address()?,"sequence":envelope.horizon.sequence,"archive":found,"signatures_checked":required.is_some()}),
                None,
            )
        }
        Action::Archive(ArchiveAction::Import { file, expect_head }) => {
            let expect_head_addr = address(expect_head)?;
            anyhow::ensure!(
                file.is_file(),
                "archive file not found at {}",
                file.display()
            );

            let file_handle = std::fs::File::open(&file)
                .with_context(|| format!("failed to open archive at {}", file.display()))?;

            let target_read_only = if path.exists() {
                Some(LocalRepository::open_read_only(&path, project).await?)
            } else {
                None
            };

            let staged = engine_core::repository::archive::validate_and_stage_archive_with_target(
                file_handle,
                engine_core::repository::archive::ArchiveLimits::default(),
                Some(&expect_head_addr),
                Some(DocumentId(project)),
                target_read_only.as_ref(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("archive validation failed: {e}"))?;

            drop(target_read_only);

            let repo = LocalRepository::open(&path, project).await?;

            let summary = engine_core::repository::archive::import_archive(&repo, &staged)
                .await
                .map_err(|e| anyhow::anyhow!("archive import failed: {e}"))?;

            let out = serde_json::json!({
                "file": file.display().to_string(),
                "head": summary.head,
                "objects_imported": summary.objects_imported,
                "commits_imported": summary.commits_imported,
                "total_objects": summary.total_objects,
                "total_commits": summary.total_commits,
            });
            (out, Some(repo))
        }
        Action::Archive(ArchiveAction::RecoveryPreflight {
            file,
            kind,
            source,
            onto,
            branch,
            mainline,
        }) => {
            let source_addr = address(source)?;
            let onto_addr = onto.map(address).transpose()?;
            let mainline_addr = mainline.map(address).transpose()?;

            anyhow::ensure!(
                file.is_file(),
                "archive file not found at {}",
                file.display()
            );

            let file_handle = std::fs::File::open(&file)
                .with_context(|| format!("failed to open archive at {}", file.display()))?;

            let limits = engine_core::repository::archive::ArchiveLimits::default();
            let recovery_kind: engine_core::repository::recovery::Kind = kind.into();

            let report = if path.exists() {
                let repo = LocalRepository::open_read_only(&path, project).await?;
                let report = repo
                    .plan_archive_recovery_preflight(
                        file_handle,
                        limits,
                        recovery_kind,
                        &source_addr,
                        onto_addr.as_ref(),
                        Some(&branch),
                        mainline_addr.as_ref(),
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!("archive recovery preflight failed: {e}"))?;
                repo.close().await;
                report
            } else {
                let onto_addr = onto_addr.ok_or_else(|| {
                    anyhow::anyhow!(
                        "target repository does not exist and no explicit --onto commit provided"
                    )
                })?;
                engine_core::repository::recovery::preflight_archive_recovery(
                    file_handle,
                    limits,
                    recovery_kind,
                    &source_addr,
                    &onto_addr,
                    mainline_addr.as_ref(),
                    |_| None,
                    |_| false,
                )
                .map_err(|e| anyhow::anyhow!("archive recovery preflight failed: {e}"))?
            };

            let out = serde_json::to_value(&report)?;
            (out, None)
        }
        Action::HistoricalDiff {
            commit_a,
            path_a,
            commit_b,
            path_b,
            path: common_path,
            archive,
        } => {
            let common_path = match common_path {
                None if path_a.is_none() && archive.is_none() && path.is_file() => {
                    Some(only_changed_file(&path, project, &commit_a, &commit_b).await?)
                }
                given => given,
            };
            let resolved_path_a = path_a
                .or_else(|| common_path.clone())
                .ok_or_else(|| anyhow::anyhow!("which document? Add --path <document name>"))?;
            let resolved_path_b = path_b
                .or_else(|| common_path.clone())
                .unwrap_or_else(|| resolved_path_a.clone());

            let (commit_a_addr, commit_b_addr, report) = if let Some(archive_path) = archive {
                let commit_a_addr = address(commit_a)?;
                let commit_b_addr = address(commit_b)?;
                anyhow::ensure!(
                    archive_path.is_file(),
                    "archive file not found at {}",
                    archive_path.display()
                );
                let file_handle = std::fs::File::open(&archive_path).with_context(|| {
                    format!("failed to open archive at {}", archive_path.display())
                })?;
                let mut archive_reader = engine_core::repository::archive::ArchiveReader::new(
                    file_handle,
                    engine_core::repository::archive::ArchiveLimits::default(),
                );
                let mut memory_store = engine_core::shared_checkpoint::MemoryStore::default();
                let mut commits_in_archive = std::collections::HashMap::new();

                while let Some(entry) = archive_reader
                    .next_entry()
                    .map_err(|e| anyhow::anyhow!("failed reading archive: {e}"))?
                {
                    match entry {
                        engine_core::repository::archive::ArchiveEntry::Object {
                            document,
                            address,
                            bytes,
                            ..
                        } => {
                            use engine_core::shared_checkpoint::ObjectStore;
                            memory_store.put(document, &address, &bytes).await?;
                        }
                        engine_core::repository::archive::ArchiveEntry::Commit {
                            address,
                            signed,
                            ..
                        } => {
                            let signed = engine_core::repository::recovery::verified(
                                signed, &address, project,
                            )?;
                            commits_in_archive.insert(address, signed);
                        }
                        _ => {}
                    }
                }

                let signed_a = commits_in_archive.get(&commit_a_addr).ok_or_else(|| {
                    anyhow::anyhow!("commit {} not found in archive", commit_a_addr.as_str())
                })?;
                let signed_b = commits_in_archive.get(&commit_b_addr).ok_or_else(|| {
                    anyhow::anyhow!("commit {} not found in archive", commit_b_addr.as_str())
                })?;

                let file_a = signed_a
                    .commit
                    .files
                    .get(&resolved_path_a)
                    .cloned()
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "path {:?} not found in commit {}",
                            resolved_path_a,
                            commit_a_addr.as_str()
                        )
                    })?;
                let file_b = signed_b
                    .commit
                    .files
                    .get(&resolved_path_b)
                    .cloned()
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "path {:?} not found in commit {}",
                            resolved_path_b,
                            commit_b_addr.as_str()
                        )
                    })?;

                let state_a = engine_core::shared_checkpoint::typed::read_state(
                    &mut memory_store,
                    file_a.document,
                    &file_a.state,
                    engine_core::shared_checkpoint::Limits::default(),
                    Default::default(),
                )
                .await
                .with_context(|| {
                    format!(
                        "failed to reconstruct state root {} for document {}",
                        file_a.state.as_str(),
                        file_a.document.0
                    )
                })?;

                let state_b = engine_core::shared_checkpoint::typed::read_state(
                    &mut memory_store,
                    file_b.document,
                    &file_b.state,
                    engine_core::shared_checkpoint::Limits::default(),
                    Default::default(),
                )
                .await
                .with_context(|| {
                    format!(
                        "failed to reconstruct state root {} for document {}",
                        file_b.state.as_str(),
                        file_b.document.0
                    )
                })?;

                let report = engine_core::repository::historical_diff::diff_states(
                    &commit_a_addr,
                    &resolved_path_a,
                    &file_a,
                    &state_a,
                    &commit_b_addr,
                    &resolved_path_b,
                    &file_b,
                    &state_b,
                )
                .map_err(|e| anyhow::anyhow!("historical diff failed: {e}"))?;
                (commit_a_addr, commit_b_addr, report)
            } else {
                anyhow::ensure!(
                    path.is_file(),
                    "no repository database at {}",
                    path.display()
                );
                let repo = LocalRepository::open_read_only(&path, project).await?;
                let commit_a_addr = resolve_commit_ref(&repo, &commit_a).await?;
                let commit_b_addr = resolve_commit_ref(&repo, &commit_b).await?;
                let report = repo
                    .historical_diff(
                        &commit_a_addr,
                        &resolved_path_a,
                        &commit_b_addr,
                        &resolved_path_b,
                    )
                    .await
                    .map_err(|e| anyhow::anyhow!("historical diff failed: {e}"))?;
                repo.close().await;
                (commit_a_addr, commit_b_addr, report)
            };

            let out = serde_json::to_value(&report)?;
            if !json_output {
                let ui = crate::ui::Ui::stdout();
                text = Some(if report.is_identical {
                    format!(
                        "{}\n",
                        ui.info(&format!(
                            "Files are identical: {} ({}) == {} ({})",
                            resolved_path_a,
                            commit_a_addr.as_str(),
                            resolved_path_b,
                            commit_b_addr.as_str()
                        ))
                    )
                } else {
                    ui.colorize_diff(&crate::content::readable_diff(&report.unified_diff))
                });
            }
            (out, None)
        }
        other_action => {
            if requires_existing_repo_file(&other_action) {
                anyhow::ensure!(
                    path.is_file(),
                    "no repository database at {}",
                    path.display()
                );
            }
            // Read-only commands must never create, upgrade or write the database.
            let repo = if is_read_only_action(&other_action) {
                LocalRepository::open_read_only(&path, project).await?
            } else {
                LocalRepository::open(&path, project).await?
            };
            let out = match other_action {
                Action::Archive(
                    ArchiveAction::Import { .. } | ArchiveAction::RecoveryPreflight { .. },
                )
                | Action::Horizon(
                    HorizonAction::Sign { .. } | HorizonAction::VerifyArchive { .. },
                )
                | Action::HistoricalDiff { .. } => unreachable!(),
                Action::Horizon(HorizonAction::Draft {
                    policy,
                    plan_hash,
                    as_of_ms,
                    created_at_ms,
                    archive,
                    out,
                }) => {
                    let policy = load_retention_policy(&policy)?;
                    let as_of_ms = horizon_as_of(&policy, as_of_ms)?;
                    let created_at_ms = match created_at_ms {
                        Some(ms) => ms,
                        None => std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)?
                            .as_millis() as u64,
                    };
                    let record = repo
                        .horizon_draft(
                            &policy,
                            &PlanOptions { as_of_ms, list: 0 },
                            &plan_hash,
                            created_at_ms,
                            archive.as_deref(),
                        )
                        .await?;
                    write_new(&out, &record.bytes()?)?;
                    serde_json::json!({"record":record.address()?,"sequence":record.sequence,"counts":record.counts,"archive":record.archive,"out":out.display().to_string(),"instruction":"Each signer runs `dynodoc repo horizon sign` on this file; then `horizon apply` with every signature."})
                }
                Action::Horizon(HorizonAction::Apply {
                    policy,
                    plan_hash,
                    record,
                    signatures,
                    key,
                    role,
                    as_of_ms,
                    archive,
                    batch,
                }) => {
                    let policy = load_retention_policy(&policy)?;
                    let as_of_ms = horizon_as_of(&policy, as_of_ms)?;
                    let record = HorizonRecord::from_bytes(&read_capped(
                        &record,
                        horizon_record::MAX_RECORD_BYTES,
                    )?)?;
                    let mut collected = Vec::new();
                    for file in &signatures {
                        let signature: Signature =
                            serde_json::from_slice(&read_capped(file, 4096)?)
                                .with_context(|| format!("reading signature {}", file.display()))?;
                        collected.push(signature);
                    }
                    if let Some(key) = key {
                        collected.push(horizon_record::sign(
                            &record,
                            role.into(),
                            &crate::signing::load(&key)?,
                        )?);
                    }
                    let envelope = Envelope::assemble(record, collected)?;
                    let options = PlanOptions { as_of_ms, list: 0 };
                    let report = match batch {
                        None => {
                            repo.horizon_apply(
                                &envelope,
                                &policy,
                                &options,
                                &plan_hash,
                                archive.as_deref(),
                            )
                            .await?
                        }
                        Some(batch) => {
                            repo.horizon_apply_batched(
                                &envelope,
                                &policy,
                                &options,
                                &plan_hash,
                                archive.as_deref(),
                                batch,
                            )
                            .await?
                        }
                    };
                    serde_json::to_value(report)?
                }
                Action::Horizon(HorizonAction::Show) => {
                    serde_json::to_value(repo.horizons().await?)?
                }
                Action::Horizon(HorizonAction::Verify) => {
                    serde_json::to_value(repo.horizon_verify().await?)?
                }
                Action::Horizon(HorizonAction::Rehydrate { sequence, archive }) => {
                    serde_json::to_value(repo.horizon_rehydrate(sequence, &archive).await?)?
                }
                Action::Init => {
                    serde_json::json!({"project":project,"local_schema":SCHEMA_VERSION})
                }
                Action::Storage => serde_json::to_value(repo.storage_usage().await?)?,
                Action::Compact {
                    batch,
                    max_objects,
                    after_document,
                    after_address,
                    vacuum,
                } => {
                    let after = match (after_document, after_address) {
                        (Some(document), Some(value)) => Some(ObjectKey {
                            document: DocumentId(document),
                            address: address(value)?,
                        }),
                        _ => None,
                    };
                    let report = repo
                        .compact(CompactOptions {
                            batch_objects: batch,
                            max_objects,
                            after,
                            vacuum,
                        })
                        .await?;
                    vacuum_failure = report
                        .vacuum
                        .as_ref()
                        .and_then(|v| v.error.clone())
                        .map(|e| format!("compaction committed but VACUUM failed: {e}"));
                    if json_output {
                        serde_json::to_value(&report)?
                    } else {
                        text = Some(report.summary());
                        serde_json::Value::Null
                    }
                }
                Action::Plumbing(PlumbingAction::Objects {
                    after_document,
                    after_address,
                    limit,
                }) => {
                    let after = match (after_document, after_address) {
                        (Some(document), Some(value)) => Some(ObjectKey {
                            document: DocumentId(document),
                            address: address(value)?,
                        }),
                        _ => None,
                    };
                    let keys = repo.inventory(after.as_ref(), limit).await?;
                    serde_json::json!({"objects":keys.iter().map(|k|serde_json::json!({"document":k.document,"address":k.address})).collect::<Vec<_>>()})
                }
                Action::Plumbing(PlumbingAction::ExportObject {
                    document,
                    address: value,
                }) => {
                    let packet = repo
                        .object(&ObjectKey {
                            document: DocumentId(document),
                            address: address(value)?,
                        })
                        .await?;
                    serde_json::json!({"address":packet.key.address,"bytes":STANDARD.encode(packet.bytes)})
                }
                Action::Archive(ArchiveAction::Export { head, since, out }) => {
                    let head_addr = resolve_commit_ref(&repo, &head).await?;
                    let since_addr = match since {
                        Some(s) => Some(resolve_commit_ref(&repo, &s).await?),
                        None => None,
                    };
                    anyhow::ensure!(
                        !out.exists(),
                        "output file {} already exists; refusing overwrite",
                        out.display()
                    );

                    let mut file = engine_core::repository::private_fs::create_private_file(&out)
                        .with_context(|| {
                        format!("creating output archive at {}", out.display())
                    })?;

                    let guard =
                        engine_core::repository::private_fs::AutoRemoveFile::new(out.clone());

                    let summary = engine_core::repository::archive::export_archive_incremental(
                        &repo,
                        &head_addr,
                        since_addr.as_ref(),
                        std::io::BufWriter::new(&mut file),
                        engine_core::repository::archive::ArchiveLimits::default(),
                    )
                    .await
                    .context("archive export failed")?;
                    // Report success only once the complete archive is on disk.
                    file.sync_all()
                        .with_context(|| format!("syncing output archive {}", out.display()))?;
                    drop(file);

                    guard.commit();

                    let mut res = serde_json::json!({
                        "out": out.display().to_string(),
                        "head": summary.head,
                        "objects": summary.objects,
                        "commits": summary.commits,
                        "bytes": summary.total_bytes,
                        "bytes_before_footer": summary.bytes_before_footer,
                        "sha256": summary.sha256,
                    });
                    if let Some(since) = &summary.since {
                        res["since"] = serde_json::json!(since);
                    }
                    res
                }
                Action::ExportFile {
                    commit,
                    path: file_path,
                    out,
                    attest_key,
                    attest_epoch,
                } => {
                    let commit_addr = resolve_commit_ref(&repo, &commit).await?;
                    anyhow::ensure!(
                        !out.exists(),
                        "output file {} already exists; refusing overwrite",
                        out.display()
                    );

                    let signed = repo.commit(&commit_addr).await.with_context(|| {
                        format!("commit {} not found in repository", commit_addr.as_str())
                    })?;

                    let verified_addr = signed.verify().with_context(|| {
                        format!(
                            "commit {} signature verification failed",
                            commit_addr.as_str()
                        )
                    })?;
                    anyhow::ensure!(
                        verified_addr == commit_addr,
                        "commit address mismatch: expected {}, verified {}",
                        commit_addr.as_str(),
                        verified_addr.as_str()
                    );

                    anyhow::ensure!(
                        signed.commit.project == project,
                        "commit project {} does not match repository project {project}",
                        signed.commit.project
                    );

                    let file_entry =
                        signed
                            .commit
                            .files
                            .get(&file_path)
                            .cloned()
                            .ok_or_else(|| {
                                anyhow::anyhow!(
                                    "path {file_path:?} not found in commit {}",
                                    commit_addr.as_str()
                                )
                            })?;

                    let state = repo
                        .read_state(file_entry.document, &file_entry.state)
                        .await
                        .with_context(|| {
                            format!(
                                "failed to reconstruct state root {} for document {}",
                                file_entry.state.as_str(),
                                file_entry.document.0
                            )
                        })?;

                    let envelope = engine_core::repository::state_export::StateExportEnvelope::new(
                        file_path.clone(),
                        signed,
                        state,
                    );

                    envelope.write_to_path(&out)?;

                    let mut res = serde_json::json!({
                        "out": out.display().to_string(),
                        "commit": commit_addr,
                        "path": file_path,
                        "document": file_entry.document.0,
                        "state_root": file_entry.state,
                        "format": engine_core::repository::state_export::STATE_EXPORT_FORMAT,
                        "version": engine_core::repository::state_export::STATE_EXPORT_VERSION,
                    });

                    if let Some(key_path) = attest_key {
                        let key = crate::signing::load(&key_path)?;
                        let bytes = std::fs::read(&out)?;
                        let now_ms = chrono::Utc::now().timestamp_millis();
                        let attestation = engine_core::repository::state_export::StateExportAttestation::generate(
                            project,
                            attest_epoch,
                            commit_addr.clone(),
                            &bytes,
                            &key,
                            now_ms,
                        )?;
                        let companion_path =
                            engine_core::repository::state_export::companion_attestation_path(&out);
                        attestation.write_companion_file(&companion_path)?;
                        res["attestation"] = serde_json::to_value(&attestation)?;
                        res["attestation_file"] =
                            serde_json::json!(companion_path.display().to_string());
                    }

                    res
                }
                Action::AttestState {
                    state,
                    commit,
                    epoch,
                    key,
                    out,
                    issued_at_ms,
                } => {
                    let commit_addr = address(commit)?;
                    let key_path = resolve_repo_key(key)?;
                    let key = crate::signing::load(&key_path)?;
                    let bytes = std::fs::read(&state)
                        .with_context(|| format!("reading state file at {}", state.display()))?;
                    let issued_at =
                        issued_at_ms.unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
                    let attestation =
                        engine_core::repository::state_export::StateExportAttestation::generate(
                            project,
                            epoch,
                            commit_addr.clone(),
                            &bytes,
                            &key,
                            issued_at,
                        )?;
                    let out_path = out.unwrap_or_else(|| {
                        engine_core::repository::state_export::companion_attestation_path(&state)
                    });
                    attestation.write_companion_file(&out_path)?;
                    serde_json::json!({
                        "state": state.display().to_string(),
                        "attestation": out_path.display().to_string(),
                        "project": project,
                        "commit": commit_addr.as_str(),
                        "authority_epoch": epoch,
                        "signer_key": attestation.signer_key,
                        "state_digest": attestation.state_digest,
                    })
                }
                Action::Plumbing(PlumbingAction::ImportObjects { input }) => {
                    let batch: TransferBatch = read_json(&input, 1_500_000)?;
                    anyhow::ensure!(batch.objects.len() <= 64, "import at most 64 objects");
                    let mut bytes = 0usize;
                    let packets = batch
                        .objects
                        .into_iter()
                        .map(|object| {
                            let decoded = STANDARD.decode(object.bytes)?;
                            bytes += decoded.len();
                            anyhow::ensure!(bytes <= 1024 * 1024, "import at most 1 MiB");
                            Ok(ObjectPacket {
                                key: ObjectKey {
                                    document: DocumentId(batch.document),
                                    address: object.address,
                                },
                                bytes: decoded,
                            })
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    serde_json::json!({"new_objects":repo.import_objects(&packets).await?,"published":false})
                }
                Action::Gc(GcAction::Plan { top, list }) => {
                    let plan = repo
                        .gc_plan(GcPlanOptions {
                            top_reasons: top,
                            list,
                        })
                        .await?;
                    if json_output {
                        serde_json::to_value(&plan)?
                    } else {
                        text = Some(plan.summary());
                        serde_json::Value::Null
                    }
                }
                Action::Horizon(HorizonAction::Plan {
                    policy,
                    list,
                    as_of_ms,
                    out,
                }) => {
                    text =
                        Some(horizon_plan(&repo, &policy, list, as_of_ms, out, json_output).await?);
                    serde_json::Value::Null
                }
                Action::Gc(GcAction::Run { plan_hash, vacuum }) => {
                    let report = repo.gc_apply(&plan_hash, GcApplyOptions { vacuum }).await?;
                    // A failed shrink does not hide the deletion: print it, then fail.
                    vacuum_failure = report
                        .vacuum
                        .as_ref()
                        .and_then(|v| v.error.clone())
                        .map(|e| format!("deletion committed but VACUUM failed: {e}"));
                    if json_output {
                        serde_json::to_value(&report)?
                    } else {
                        text = Some(report.summary());
                        serde_json::Value::Null
                    }
                }
                Action::StorageLimits {
                    bytes,
                    objects,
                    commits,
                    branches,
                } => serde_json::to_value(
                    repo.set_storage_limits(StorageLimits {
                        bytes,
                        objects,
                        commits,
                        branches,
                    })
                    .await?,
                )?,
                Action::Plumbing(PlumbingAction::StoreState { document, input }) => {
                    let state = read_json(&input, 16 * 1024 * 1024)?;
                    let (root, stats) = repo.write_state(DocumentId(document), &state).await?;
                    serde_json::json!({"state":root,"new_objects":stats.new_objects,"new_bytes":stats.new_bytes})
                }
                Action::Plumbing(PlumbingAction::ReadState { document, root }) => {
                    serde_json::to_value(
                        repo.read_state(DocumentId(document), &address(root)?)
                            .await?,
                    )?
                }
                Action::Commit {
                    manifest,
                    key_flag,
                    update_branch,
                    branch,
                } => {
                    let key_path = resolve_repo_key(key_flag)?;
                    let commit: Commit =
                        read_json(&manifest, engine_core::repository::MAX_COMMIT_BYTES)?;
                    let expected_parent = commit.parents.first().cloned();
                    anyhow::ensure!(
                        !update_branch || commit.parents.len() <= 1,
                        "--update-branch on commit expects at most one parent"
                    );
                    let key = crate::signing::load_signer(&key_path)?;
                    let signed = SignedCommit::sign(commit, &*key)?;
                    let commit_addr = repo.import_commit(&signed).await?;
                    let mut out = serde_json::json!({"commit": commit_addr});
                    if update_branch {
                        let branch_name = resolve_branch_default(branch);
                        let head = advance_branch_head(
                            &repo,
                            &branch_name,
                            expected_parent.as_ref(),
                            &commit_addr,
                        )
                        .await?;
                        out["branch"] = serde_json::json!(branch_name);
                        out["head"] = head;
                    }
                    out
                }
                Action::ImportCommit { input } => {
                    serde_json::json!({"commit":repo.import_commit(&read_json(&input, engine_core::repository::MAX_COMMIT_BYTES + 1024)?).await?})
                }
                Action::Show { commit } => {
                    let commit_addr = resolve_commit_ref(&repo, &commit).await?;
                    let mut shown = serde_json::to_value(repo.commit(&commit_addr).await?)?;
                    // The commit's own address (what `show` was given may be a branch or prefix).
                    if let Some(fields) = shown.as_object_mut() {
                        fields.insert("address".into(), serde_json::to_value(&commit_addr)?);
                    }
                    shown
                }
                Action::Log {
                    commit,
                    limit,
                    cursor,
                    all,
                } => {
                    let explicit_commit = commit.is_some();
                    let commit_spec = resolve_branch_default(commit);
                    match resolve_commit_ref(&repo, &commit_spec).await {
                        Ok(commit_addr) => {
                            let cursor_addr = match cursor {
                                Some(c) => Some(address(c)?),
                                None => None,
                            };
                            let result = local_log(
                                &repo,
                                project,
                                &commit_addr,
                                limit,
                                cursor_addr.as_ref(),
                                all,
                            )
                            .await?;
                            if json_output {
                                serde_json::to_value(&format_local_log_json(&result)?)?
                            } else {
                                text = Some(format_local_log_text(&result));
                                serde_json::Value::Null
                            }
                        }
                        Err(_) if !explicit_commit && repo.head(&commit_spec).await?.is_none() => {
                            if json_output {
                                serde_json::json!({
                                    "branch": commit_spec,
                                    "commits": []
                                })
                            } else {
                                text = Some(format!(
                                    "No commits yet on branch '{commit_spec}'. Stage files with `dynodoc add <file>` and commit with `dynodoc commit -m \"...\"`."
                                ));
                                serde_json::Value::Null
                            }
                        }
                        Err(err) => return Err(err),
                    }
                }
                Action::Branches => {
                    let branches: Vec<_> = repo
                        .branches()
                        .await?
                        .into_iter()
                        .map(|(name, head)| {
                            serde_json::json!({
                                "branch": name,
                                "commit": head.commit,
                                "generation": head.generation,
                            })
                        })
                        .collect();
                    serde_json::json!({"branches": branches})
                }
                Action::Head { branch } => {
                    let branch = resolve_branch_default(branch);
                    serde_json::to_value(repo.head(&branch).await?)?
                }
                Action::SetHead {
                    branch,
                    commit,
                    expected,
                    expected_generation,
                } => {
                    let expected = match (expected, expected_generation) {
                        (Some(commit), Some(generation)) => Some(Head {
                            commit: address(commit)?,
                            generation,
                        }),
                        (None, None) => None,
                        _ => anyhow::bail!(
                            "expected address and generation must be supplied together"
                        ),
                    };
                    let commit_addr = resolve_commit_ref(&repo, &commit).await?;
                    serde_json::to_value(
                        repo.compare_and_swap(&branch, expected.as_ref(), &commit_addr)
                            .await?,
                    )?
                }
                Action::MergeBases { left, right } => {
                    let left_addr = resolve_commit_ref(&repo, &left).await?;
                    let right_addr = resolve_commit_ref(&repo, &right).await?;
                    serde_json::to_value(repo.merge_bases(&left_addr, &right_addr).await?)?
                }
                Action::Compare {
                    base,
                    left,
                    right,
                    explain,
                    merge_policy,
                    project_constraints,
                    write_template,
                } => {
                    let policy = explain
                        .then(|| load_policy(merge_policy.as_deref()))
                        .transpose()?;
                    let (b, l, r) = (
                        resolve_commit_ref(&repo, &base).await?,
                        resolve_commit_ref(&repo, &left).await?,
                        resolve_commit_ref(&repo, &right).await?,
                    );
                    let mut output =
                        compare_explained(&repo, b.clone(), l.clone(), r.clone(), policy.as_ref())
                            .await?;
                    if project_constraints {
                        let plan = engine_core::repository::plan_v2::plan_v2(
                            &repo.commit(&b).await?.commit,
                            &repo.commit(&l).await?.commit,
                            &repo.commit(&r).await?.commit,
                        )?;
                        output["project_plan"] = serde_json::to_value(&plan)?;
                        if let Some(ref tpl) = write_template {
                            if !plan.conflicts.is_empty() {
                                let template = serde_json::json!({
                                    "version": 2,
                                    "choices": plan.conflicts.iter().map(|c| serde_json::json!({
                                        "conflict": c.id,
                                        "take": "left"
                                    })).collect::<Vec<_>>()
                                });
                                write_new(tpl, &serde_json::to_vec_pretty(&template)?)?;
                                output["template"] = serde_json::json!(tpl.display().to_string());
                            }
                        }
                    } else if let Some(ref tpl) = write_template {
                        if let Some(conflicts) = output.get("conflicts").and_then(|v| v.as_array())
                        {
                            if !conflicts.is_empty() {
                                let left_commit = repo.commit(&l).await?.commit;
                                let mut template_map = BTreeMap::new();
                                for c in conflicts {
                                    if let Some(p) = c.get("path").and_then(|v| v.as_str()) {
                                        template_map.insert(
                                            p.to_string(),
                                            left_commit.files.get(p).cloned(),
                                        );
                                    }
                                }
                                write_new(tpl, &serde_json::to_vec_pretty(&template_map)?)?;
                                output["template"] = serde_json::json!(tpl.display().to_string());
                            }
                        }
                    }
                    output
                }
                Action::Merge {
                    left,
                    right,
                    key,
                    message,
                    authored_at_ms,
                    project_merge: Some(SameFileMerge::Clean),
                    merge_policy,
                    choices,
                    update_branch,
                    branch,
                    write_template,
                    ..
                } => {
                    let authored_at_ms = resolve_authored_at_ms(authored_at_ms);
                    let policy = load_policy(merge_policy.as_deref())?;
                    let choices: engine_core::repository::project::ResolutionFile = match choices {
                        Some(path) => read_json(&path, engine_core::repository::MAX_COMMIT_BYTES)?,
                        None => Default::default(),
                    };
                    let left_addr = resolve_commit_ref(&repo, &left).await?;
                    let right_addr = resolve_commit_ref(&repo, &right).await?;
                    let key = crate::signing::load_signer(&resolve_repo_key(key)?)?;
                    let mut out = project_merge_value(
                        &repo,
                        (left_addr.clone(), right_addr),
                        &policy,
                        &choices,
                        (authored_at_ms, message),
                        &*key,
                        write_template.as_deref(),
                    )
                    .await?;
                    if update_branch {
                        let branch_name = resolve_branch_default(branch);
                        let new_addr: Address = serde_json::from_value(out["commit"].clone())?;
                        let head =
                            advance_branch_head(&repo, &branch_name, Some(&left_addr), &new_addr)
                                .await?;
                        out["branch"] = serde_json::json!(branch_name);
                        out["head"] = head;
                    }
                    out
                }
                Action::Merge {
                    left,
                    right,
                    same_file_merge,
                    resolutions,
                    key,
                    message,
                    authored_at_ms,
                    explain,
                    project_merge: None,
                    update_branch,
                    branch,
                    write_template,
                    ..
                } => {
                    let authored_at_ms = resolve_authored_at_ms(authored_at_ms);
                    let resolutions = match resolutions {
                        Some(path) => read_json(&path, engine_core::repository::MAX_COMMIT_BYTES)?,
                        None => BTreeMap::new(),
                    };
                    let left_addr = resolve_commit_ref(&repo, &left).await?;
                    let right_addr = resolve_commit_ref(&repo, &right).await?;
                    // Load the key before anything is stored.
                    let key = crate::signing::load_signer(&resolve_repo_key(key)?)?;
                    let args = MergeArgs {
                        left: left_addr.clone(),
                        right: right_addr,
                        same_file: match same_file_merge {
                            Some(SameFileMerge::Clean) => SameFile::Clean,
                            None => SameFile::Off,
                        },
                        resolutions,
                        message,
                        authored_at_ms,
                        explain,
                        write_template,
                    };
                    let mut out = merge_value(&repo, args, &*key).await?;
                    if update_branch {
                        let branch_name = resolve_branch_default(branch);
                        let new_addr: Address = serde_json::from_value(out["commit"].clone())?;
                        let head =
                            advance_branch_head(&repo, &branch_name, Some(&left_addr), &new_addr)
                                .await?;
                        out["branch"] = serde_json::json!(branch_name);
                        out["head"] = head;
                    }
                    out
                }
                Action::Relocate {
                    from,
                    to,
                    copy,
                    onto,
                    key,
                    message,
                    authored_at_ms,
                } => {
                    let authored_at_ms = resolve_authored_at_ms(authored_at_ms);
                    let (document, nodes) = from
                        .split_once(':')
                        .context("--from is DOCUMENT_UUID:NODE[,NODE...]")?;
                    let mut to_parts = to.splitn(3, ':');
                    let (Some(dest), Some(parent), Some(position)) =
                        (to_parts.next(), to_parts.next(), to_parts.next())
                    else {
                        anyhow::bail!("--to is DOCUMENT_UUID:PARENT_NODE:POSITION");
                    };
                    let spec = relocation::Spec {
                        kind: if copy {
                            relocation::Kind::Copy
                        } else {
                            relocation::Kind::Move
                        },
                        from: relocation::Source {
                            document: document_id(document)?,
                            roots: node_list(nodes)?,
                        },
                        to: relocation::Destination {
                            document: document_id(dest)?,
                            parent: engine_shared::NodeId(parent.into()),
                            position: position.into(),
                        },
                    };
                    let onto_addr = resolve_commit_ref(&repo, &onto).await?;
                    let key = crate::signing::load_signer(&resolve_repo_key(key)?)?;
                    relocate_value(
                        &repo,
                        &onto_addr,
                        spec,
                        None,
                        (authored_at_ms, message),
                        &*key,
                    )
                    .await?
                }
                Action::Split {
                    document,
                    nodes,
                    new_path,
                    new_document,
                    position,
                    onto,
                    key,
                    message,
                    authored_at_ms,
                } => {
                    anyhow::ensure!(
                        engine_core::repository::valid_path(&new_path),
                        "--new-path is not a valid project path"
                    );
                    let authored_at_ms = resolve_authored_at_ms(authored_at_ms);
                    let onto = resolve_commit_ref(&repo, &onto).await?;
                    let source = document_id(&document)?;
                    let root = root_of(&repo, &onto, source).await?;
                    let new_document = match new_document {
                        Some(id) => document_id(&id)?,
                        None => DocumentId(uuid::Uuid::new_v4()),
                    };
                    let spec = relocation::Spec {
                        kind: relocation::Kind::Split,
                        from: relocation::Source {
                            document: source,
                            roots: node_list(&nodes)?,
                        },
                        to: relocation::Destination {
                            document: new_document,
                            parent: root,
                            position,
                        },
                    };
                    let key = crate::signing::load_signer(&resolve_repo_key(key)?)?;
                    relocate_value(
                        &repo,
                        &onto,
                        spec,
                        Some(new_path),
                        (authored_at_ms, message),
                        &*key,
                    )
                    .await?
                }
                Action::Join {
                    from,
                    into,
                    onto,
                    key,
                    message,
                    authored_at_ms,
                } => {
                    let authored_at_ms = resolve_authored_at_ms(authored_at_ms);
                    let onto = resolve_commit_ref(&repo, &onto).await?;
                    let source = document_id(&from)?;
                    let mut parts = into.splitn(3, ':');
                    let (Some(dest), Some(parent)) = (parts.next(), parts.next()) else {
                        anyhow::bail!("--into is DOCUMENT_UUID:PARENT_NODE[:POSITION]");
                    };
                    let position = parts.next().unwrap_or("a0").to_string();
                    let root = root_of(&repo, &onto, source).await?;
                    let commit = repo.commit(&onto).await?.commit;
                    let entry = commit
                        .files
                        .values()
                        .find(|f| f.document == source)
                        .context("--from is not a document of ONTO")?;
                    let state = repo.read_state(source, &entry.state).await?;
                    let mut children: Vec<_> = state
                        .nodes
                        .values()
                        .filter(|n| !n.deleted && n.parent_id.as_ref() == Some(&root))
                        .map(|n| (n.pos.clone(), n.id.clone()))
                        .collect();
                    children.sort();
                    anyhow::ensure!(!children.is_empty(), "the document to join has no content");
                    let spec = relocation::Spec {
                        kind: relocation::Kind::Join,
                        from: relocation::Source {
                            document: source,
                            roots: children.into_iter().map(|(_, id)| id).collect(),
                        },
                        to: relocation::Destination {
                            document: document_id(dest)?,
                            parent: engine_shared::NodeId(parent.into()),
                            position,
                        },
                    };
                    let key = crate::signing::load_signer(&resolve_repo_key(key)?)?;
                    relocate_value(&repo, &onto, spec, None, (authored_at_ms, message), &*key)
                        .await?
                }
                Action::Lineage {
                    head,
                    document,
                    node,
                } => {
                    let head_addr = resolve_commit_ref(&repo, &head).await?;
                    serde_json::json!({
                        "steps": repo
                            .lineage(
                                &head_addr,
                                document_id(&document)?,
                                &engine_shared::NodeId(node),
                            )
                            .await?
                    })
                }
                Action::VerifyMerge { commit, explain } => {
                    let commit = resolve_commit_ref(&repo, &commit).await?;
                    let verified = repo.verify_same_file_resolutions(&commit).await?;
                    let project_verified = repo.verify_project_resolutions(&commit).await?;
                    let mut output = serde_json::json!({"commit":commit,"verified_same_file_resolutions":verified,"verified_project_resolutions":project_verified});
                    if explain {
                        let policy = merge_policy::default::policy();
                        let records = repo.commit(&commit).await?.commit.same_file_resolutions;
                        output["explain"] = explain_value(
                            policy,
                            repo.explain_resolutions(&records, policy).await?,
                        )?;
                    }
                    output
                }
                Action::RecoveryPlan {
                    source,
                    onto,
                    kind,
                    mainline,
                } => {
                    let mainline = match mainline {
                        Some(m) => Some(resolve_commit_ref(&repo, &m).await?),
                        None => None,
                    };
                    let source_addr = resolve_commit_ref(&repo, &source).await?;
                    let onto_addr = resolve_commit_ref(&repo, &onto).await?;
                    serde_json::to_value(
                        repo.plan_recovery(
                            kind.into(),
                            &source_addr,
                            &onto_addr,
                            mainline.as_ref(),
                        )
                        .await?,
                    )?
                }
                Action::Recover {
                    source,
                    onto,
                    kind,
                    mainline,
                    resolutions,
                    key,
                    message,
                    authored_at_ms,
                } => {
                    let authored_at_ms = resolve_authored_at_ms(authored_at_ms);
                    let mainline = match mainline {
                        Some(m) => Some(resolve_commit_ref(&repo, &m).await?),
                        None => None,
                    };
                    let source_addr = resolve_commit_ref(&repo, &source).await?;
                    let onto_addr = resolve_commit_ref(&repo, &onto).await?;
                    let plan = repo
                        .plan_recovery(kind.into(), &source_addr, &onto_addr, mainline.as_ref())
                        .await?;
                    let resolutions = match resolutions {
                        Some(path) => read_json(&path, engine_core::repository::MAX_COMMIT_BYTES)?,
                        None => BTreeMap::new(),
                    };
                    let commit = plan.resolve(&resolutions, authored_at_ms, message)?;
                    let signed = SignedCommit::sign(
                        commit,
                        &*crate::signing::load_signer(&resolve_repo_key(key)?)?,
                    )?;
                    serde_json::json!({"commit":repo.import_commit(&signed).await?,"recovery":signed.commit.recovery,"parents":signed.commit.parents})
                }
            };
            (out, Some(repo))
        }
    };
    if let Some(r) = repo {
        r.close().await;
    }
    let text = text.or_else(|| everyday.map(|e| e.text(&output, &shown_path, project)));
    match text {
        Some(text) => print!("{text}"),
        None => println!(
            "{}",
            serde_json::to_string_pretty(&output).context("encoding local repository result")?
        ),
    }
    match vacuum_failure {
        Some(message) => anyhow::bail!(message),
        None => Ok(()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalLogResult {
    pub project: uuid::Uuid,
    pub head: Address,
    pub entries: Vec<CommitLogEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub more: bool,
}

pub async fn local_log(
    repo: &LocalRepository,
    project: uuid::Uuid,
    commit_addr: &Address,
    limit: Option<usize>,
    cursor: Option<&Address>,
    all: bool,
) -> anyhow::Result<LocalLogResult> {
    if let Some(l) = limit {
        ensure!(l > 0 && l <= 50, "limit must be between 1 and 50");
    }
    let effective_limit = limit.unwrap_or(DEFAULT_LOG_PAGE_LIMIT);

    if let Some(cursor_addr) = cursor {
        ensure!(
            cursor_addr != commit_addr,
            "cursor loop detected: continuation cursor cannot equal head"
        );
        // Validate that cursor_addr is reached from commit_addr along first parents
        let mut curr = commit_addr.clone();
        let mut found = false;
        let mut steps = 0usize;
        while steps < 65536 {
            let commit = repo.commit(&curr).await?;
            ensure!(commit.commit.project == project, "commit project mismatch");
            if let Some(first_parent) = commit.commit.parents.first() {
                if first_parent == cursor_addr {
                    found = true;
                    break;
                }
                curr = first_parent.clone();
                steps += 1;
            } else {
                break;
            }
        }
        ensure!(
            found,
            "continuation cursor is not on the first-parent chain of the specified commit"
        );
    }

    let start_addr = cursor.unwrap_or(commit_addr);

    if !all {
        let page = repo
            .first_parent_log(
                start_addr,
                FirstParentLogOptions {
                    limit: Some(effective_limit),
                },
            )
            .await?;
        return Ok(LocalLogResult {
            project,
            head: commit_addr.clone(),
            entries: page.entries,
            next_cursor: page.next_address.map(|a| a.as_str().to_string()),
            more: page.more,
        });
    }

    let mut current_addr = start_addr.clone();
    let mut all_entries = Vec::new();
    let mut seen_addresses = BTreeSet::new();
    let mut pages = 0usize;

    loop {
        let page = repo
            .first_parent_log(
                &current_addr,
                FirstParentLogOptions {
                    limit: Some(effective_limit),
                },
            )
            .await?;

        for entry in page.entries {
            ensure!(
                seen_addresses.insert(entry.address.clone()),
                "duplicate commit address encountered: {}",
                entry.address.as_str()
            );
            all_entries.push(entry);
        }
        pages += 1;

        match page.next_address {
            Some(next) => {
                ensure!(page.more, "more=false but next_address is present");
                ensure!(
                    pages < 10_000,
                    "exceeded maximum pagination limit (10000 pages)"
                );
                current_addr = next;
            }
            None => {
                ensure!(!page.more, "more=true but no next_address present");
                break;
            }
        }
    }

    Ok(LocalLogResult {
        project,
        head: commit_addr.clone(),
        entries: all_entries,
        next_cursor: None,
        more: false,
    })
}

pub fn format_local_log_text(result: &LocalLogResult) -> String {
    let ui = crate::ui::Ui::stdout();
    let mut out = String::new();
    out.push_str(&format!(
        "{}\n\n",
        ui.heading(&format!(
            "First-parent history for project {} at commit {}:",
            result.project,
            result.head.as_str()
        ))
    ));

    if result.entries.is_empty() {
        out.push_str(&format!("{}\n", ui.info("No commits found.")));
    } else {
        for (i, entry) in result.entries.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&format!(
                "{}\n",
                ui.yellow(&format!("commit {}", entry.address.as_str()))
            ));
            if entry.parents.len() > 1 {
                let parents_str = entry
                    .parents
                    .iter()
                    .map(|p| p.as_str())
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push_str(&format!("{}\n", ui.dim(&format!("Merge: {parents_str}"))));
            } else if let Some(parent) = entry.parents.first() {
                out.push_str(&format!(
                    "{}\n",
                    ui.dim(&format!("Parent: {}", parent.as_str()))
                ));
            }
            out.push_str(&format!(
                "{}\n",
                ui.dim(&format!("Author: {}", entry.author_key))
            ));
            let formatted_date = chrono::DateTime::from_timestamp_millis(entry.authored_at_ms)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| entry.authored_at_ms.to_string());
            out.push_str(&format!(
                "{}\n",
                ui.dim(&format!("Date:   {formatted_date}"))
            ));
            out.push('\n');
            match &entry.message {
                engine_core::repository::log::BoundedMessage::Value(msg) => {
                    for line in msg.lines() {
                        out.push_str(&format!("    {line}\n"));
                    }
                    if msg.is_empty() {
                        out.push('\n');
                    }
                }
                engine_core::repository::log::BoundedMessage::Omitted(omitted) => {
                    out.push_str(&format!(
                        "    {}\n",
                        ui.dim(&format!(
                            "[omitted: {} bytes, sha256: {}]",
                            omitted.bytes, omitted.sha256
                        ))
                    ));
                }
            }
        }
    }

    if result.more {
        if let Some(ref cursor) = result.next_cursor {
            out.push_str(&format!(
                "\n{}\n",
                ui.hint(&format!("More commits available. Next cursor: {cursor}"))
            ));
        }
    }

    out.push_str(&format!(
        "\n{}\n",
        ui.hint("Note: First-parent history is not an exhaustive DAG traversal or independent proof of completeness.")
    ));
    out
}

pub fn format_local_log_json(result: &LocalLogResult) -> anyhow::Result<Value> {
    let mut value = serde_json::to_value(result)?;
    if let Value::Object(ref mut map) = value {
        map.insert("first_parent_history".into(), Value::Bool(true));
        map.insert(
            "disclaimer".into(),
            Value::String(
                "First-parent history is not an exhaustive DAG traversal or independent proof of completeness.".into(),
            ),
        );
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, VerifyAction};
    use clap::{Command, FromArgMatches, Parser};
    use engine_core::{
        materializer::{DocumentState, MaterializedNode},
        repository::FileEntry,
    };
    use engine_shared::NodeId;
    use ring::signature::Ed25519KeyPair;

    fn paragraphs(edits: &[(usize, &str)]) -> DocumentState {
        let mut state = DocumentState::default();
        for i in 0..4 {
            let id = NodeId(format!("{i:026}"));
            let label = edits
                .iter()
                .find(|(index, _)| *index == i)
                .map_or(format!("paragraph {i}"), |(_, text)| (*text).to_string());
            state.nodes.insert(
                id.clone(),
                MaterializedNode {
                    id,
                    parent_id: None,
                    node_type: "paragraph".into(),
                    pos: format!("p{i:06}"),
                    var_name: None,
                    deleted: false,
                    current_fields: serde_json::json!({"label": label}),
                },
            );
        }
        state
    }

    struct Fixture {
        path: PathBuf,
        project: uuid::Uuid,
        repo: LocalRepository,
    }

    async fn remove_test_database(path: &std::path::Path) -> std::io::Result<()> {
        // SQLite shutdown is awaited first. Windows scanners can briefly retain
        // a handle afterwards; retry only sharing/locking violations, boundedly.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut delay = std::time::Duration::from_millis(25);
        loop {
            match std::fs::remove_file(path) {
                Ok(()) => return Ok(()),
                Err(error)
                    if cfg!(windows)
                        && matches!(error.raw_os_error(), Some(32 | 33))
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(
                        delay.min(deadline.saturating_duration_since(tokio::time::Instant::now())),
                    )
                    .await;
                    delay = (delay * 2).min(std::time::Duration::from_millis(250));
                }
                Err(error) => return Err(error),
            }
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn database_cleanup_waits_for_a_windows_sharing_handle() {
        use std::os::windows::fs::OpenOptionsExt;
        let fixture = Fixture::new().await;
        let path = fixture.path.clone();
        fixture.repo.close().await;
        let handle = std::fs::OpenOptions::new()
            .read(true)
            // Permit readers/writers, but deliberately deny file deletion.
            .share_mode(3)
            .open(&path)
            .unwrap();
        assert_eq!(
            std::fs::remove_file(&path).unwrap_err().raw_os_error(),
            Some(32)
        );
        let release = std::thread::spawn(move || {
            // Hold it longer than the old 20 * 25 ms cleanup window.
            std::thread::sleep(std::time::Duration::from_millis(750));
            drop(handle);
        });
        let result = remove_test_database(&path).await;
        release.join().unwrap();
        result.expect("cleanup after sharing handle is released");
        assert!(!path.exists());
    }

    impl Fixture {
        async fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "dynodoc-cli-repository-test-{}.sqlite",
                uuid::Uuid::new_v4()
            ));
            let project = uuid::Uuid::new_v4();
            let repo = LocalRepository::open(&path, project).await.unwrap();
            Self {
                path,
                project,
                repo,
            }
        }
        async fn with_project(project: uuid::Uuid) -> Self {
            let path = std::env::temp_dir().join(format!(
                "dynodoc-cli-repository-test-{}.sqlite",
                uuid::Uuid::new_v4()
            ));
            let repo = LocalRepository::open(&path, project).await.unwrap();
            Self {
                path,
                project,
                repo,
            }
        }
        async fn file(&self, document: DocumentId, edits: &[(usize, &str)]) -> FileEntry {
            let (state, _) = self
                .repo
                .write_state(document, &paragraphs(edits))
                .await
                .unwrap();
            FileEntry { document, state }
        }
        async fn commit(
            &self,
            parents: &[&Address],
            files: Vec<(&str, FileEntry)>,
            message: &str,
        ) -> Address {
            let commit = Commit {
                sealed: None,
                zk_delta: None,
                version: 1,
                project: self.project,
                parents: parents.iter().map(|a| (*a).clone()).collect(),
                files: files
                    .into_iter()
                    .map(|(path, file)| (path.to_string(), file))
                    .collect(),
                author_key: String::new(),
                authored_at_ms: 1_700_000_000_000,
                message: message.into(),
                recovery: None,
                project_resolutions: Vec::new(),
                relocations: Vec::new(),
                merge_policy: None,
                same_file_resolutions: Vec::new(),
            };
            let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
            self.repo
                .import_commit(&SignedCommit::sign(commit, &key).unwrap())
                .await
                .unwrap()
        }
        async fn finish(self) {
            self.repo.close().await;
            remove_test_database(&self.path)
                .await
                .expect("test database cleanup");
        }
    }

    #[tokio::test]
    async fn compare_output_is_unchanged_without_same_document_conflicts() {
        let f = Fixture::new().await;
        let (report, budget) = (
            DocumentId(uuid::Uuid::new_v4()),
            DocumentId(uuid::Uuid::new_v4()),
        );
        let base = f
            .commit(
                &[],
                vec![
                    ("Report.docx", f.file(report, &[]).await),
                    ("Budget.xlsx", f.file(budget, &[]).await),
                ],
                "base",
            )
            .await;
        let left = f
            .commit(
                &[&base],
                vec![
                    ("Report.docx", f.file(report, &[(0, "left")]).await),
                    ("Budget.xlsx", f.file(budget, &[]).await),
                ],
                "left",
            )
            .await;
        let right = f
            .commit(
                &[&base],
                vec![
                    ("Report.docx", f.file(report, &[]).await),
                    ("Budget.xlsx", f.file(budget, &[(1, "right")]).await),
                ],
                "right",
            )
            .await;
        let output = compare_value(&f.repo, base.clone(), left.clone(), right.clone())
            .await
            .unwrap();
        let plan = engine_core::repository::compare::plan(
            &f.repo.commit(&base).await.unwrap().commit,
            &f.repo.commit(&left).await.unwrap().commit,
            &f.repo.commit(&right).await.unwrap().commit,
        )
        .unwrap();
        // Exactly the pre-existing planner output: same bytes, no extra key.
        let expected = serde_json::to_value(&plan).unwrap();
        assert_eq!(
            serde_json::to_string_pretty(&output).unwrap(),
            serde_json::to_string_pretty(&expected).unwrap()
        );
        assert!(output.get("same_file_convergence").is_none());
        assert_eq!(output["conflicts"].as_array().unwrap().len(), 0);
        f.finish().await;
    }

    #[tokio::test]
    async fn compare_adds_a_same_file_report_without_changing_the_conflict_list() {
        let f = Fixture::new().await;
        let report = DocumentId(uuid::Uuid::new_v4());
        let base = f
            .commit(
                &[],
                vec![("Report.docx", f.file(report, &[]).await)],
                "base",
            )
            .await;
        let left = f
            .commit(
                &[&base],
                vec![("Report.docx", f.file(report, &[(0, "left")]).await)],
                "left",
            )
            .await;
        let right = f
            .commit(
                &[&base],
                vec![("Report.docx", f.file(report, &[(3, "right")]).await)],
                "right",
            )
            .await;
        let forward = compare_value(&f.repo, base.clone(), left.clone(), right.clone())
            .await
            .unwrap();
        let reverse = compare_value(&f.repo, base.clone(), right.clone(), left.clone())
            .await
            .unwrap();
        assert_eq!(forward["conflicts"].as_array().unwrap().len(), 1);
        assert!(forward["files"].as_object().unwrap().is_empty());
        let file = &forward["same_file_convergence"]["files"][0];
        assert_eq!(file["path"], "Report.docx");
        assert_eq!(file["clean"], true);
        assert!(file["merged_state"].is_string());
        assert_eq!(
            file["merged_state"],
            reverse["same_file_convergence"]["files"][0]["merged_state"]
        );
        assert_eq!(forward["same_file_convergence"]["not_examined"], 0);
        f.finish().await;
    }

    #[tokio::test]
    async fn compare_still_requires_a_unique_best_common_ancestor() {
        let f = Fixture::new().await;
        let a = f.commit(&[], vec![], "a").await;
        let b = f.commit(&[&a], vec![], "b").await;
        let c = f.commit(&[&a], vec![], "c").await;
        let d = f.commit(&[&b, &c], vec![], "d").await;
        let e = f.commit(&[&c, &b], vec![], "e").await;
        // Criss-cross: two best bases.
        let error = compare_value(&f.repo, b.clone(), d.clone(), e.clone())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("unique best common ancestor"));
        // Disconnected histories have none.
        let unrelated = f.commit(&[], vec![], "unrelated").await;
        assert!(compare_value(&f.repo, a.clone(), b.clone(), unrelated)
            .await
            .is_err());
        // A unique base still compares.
        assert!(compare_value(&f.repo, a, b, c).await.is_ok());
        f.finish().await;
    }

    #[tokio::test]
    async fn gc_plan_is_read_only_and_never_creates_a_database() {
        let f = Fixture::new().await;
        let document = DocumentId(uuid::Uuid::new_v4());
        f.file(document, &[]).await;
        let (path, project) = (f.path.clone(), f.project);
        for json_out in [true, false] {
            run_with_json(
                path.clone(),
                project,
                Action::Gc(GcAction::Plan { top: 3, list: 2 }),
                json_out,
                false,
            )
            .await
            .unwrap();
        }
        let missing = path.with_extension("missing");
        let result = run(
            missing.clone(),
            project,
            Action::Gc(GcAction::Plan { top: 10, list: 10 }),
        )
        .await;
        assert!(result.is_err());
        assert!(!missing.exists());
        f.finish().await;
    }

    #[tokio::test]
    async fn gc_collects_only_the_reviewed_plan_and_refuses_a_stale_one() {
        let f = Fixture::new().await;
        let (kept, staged) = (
            DocumentId(uuid::Uuid::new_v4()),
            DocumentId(uuid::Uuid::new_v4()),
        );
        let file = f.file(kept, &[]).await;
        let head = f.commit(&[], vec![("Report.docx", file)], "base").await;
        f.repo.compare_and_swap("main", None, &head).await.unwrap();
        f.file(staged, &[(0, "never committed")]).await;
        let (path, project) = (f.path.clone(), f.project);
        let plan = f
            .repo
            .gc_plan(GcPlanOptions {
                top_reasons: 1,
                list: 0,
            })
            .await
            .unwrap();
        assert!(plan.unreachable.counts.objects > 0);
        let run_gc = |hash: String, vacuum: bool| {
            run(
                path.clone(),
                project,
                Action::Gc(GcAction::Run {
                    plan_hash: hash,
                    vacuum,
                }),
            )
        };
        // A hash that is not the current plan changes nothing.
        assert!(run_gc("0".repeat(64), false).await.is_err());
        // A missing database is an error and is never created by `gc`.
        let missing = path.with_extension("absent");
        assert!(run(
            missing.clone(),
            project,
            Action::Gc(GcAction::Run {
                plan_hash: plan.plan_hash.clone(),
                vacuum: false
            }),
        )
        .await
        .is_err());
        assert!(!missing.exists());
        let before = f.repo.storage_usage().await.unwrap();
        assert_eq!(before.objects_used as u64, plan.retained.objects);
        run_gc(plan.plan_hash.clone(), true).await.unwrap();
        let after = f.repo.storage_usage().await.unwrap();
        assert_eq!(
            after.objects_used as u64,
            plan.retained.objects - plan.unreachable.counts.objects
        );
        // Replaying the same reviewed hash is a no-op, in either format.
        run_gc(plan.plan_hash.clone(), false).await.unwrap();
        assert_eq!(f.repo.storage_usage().await.unwrap(), after);
        // The kept state and the branch are intact.
        let kept_file = &f.repo.commit(&head).await.unwrap().commit.files["Report.docx"];
        assert_eq!(
            f.repo
                .read_state(kept_file.document, &kept_file.state)
                .await
                .unwrap(),
            paragraphs(&[])
        );
        f.finish().await;
    }

    #[test]
    fn gc_arguments_require_a_plan_hash_and_parse_options() {
        let command = Action::augment_subcommands(Command::new("repository").no_binary_name(true));
        let parse = |args: &[&str]| {
            let matches = command.clone().try_get_matches_from(args).unwrap();
            Action::from_arg_matches(&matches).unwrap()
        };
        assert!(command.clone().try_get_matches_from(["gc", "run"]).is_err());
        let hash = "ab".repeat(32);
        match parse(&["gc", "run", "--plan-hash", &hash]) {
            Action::Gc(GcAction::Run { plan_hash, vacuum }) => {
                assert_eq!(plan_hash, hash);
                assert!(!vacuum);
            }
            _ => panic!("expected gc"),
        }
        assert!(matches!(
            parse(&["gc", "run", "--plan-hash", &hash, "--vacuum"]),
            Action::Gc(GcAction::Run { vacuum: true, .. })
        ));
    }

    async fn object_total(repo: &LocalRepository) -> usize {
        repo.storage_usage().await.unwrap().objects_used as usize
    }

    fn merge_args(
        left: &Address,
        right: &Address,
        same_file: SameFile,
        resolutions: BTreeMap<String, Option<FileEntry>>,
    ) -> MergeArgs {
        MergeArgs {
            left: left.clone(),
            right: right.clone(),
            same_file,
            resolutions,
            message: "merge".into(),
            authored_at_ms: 1_700_000_000_500,
            explain: false,
            write_template: None,
        }
    }

    #[tokio::test]
    async fn a_project_merge_follows_a_rename_with_the_other_side_s_edit_and_verifies() {
        let f = Fixture::new().await;
        let report = DocumentId(uuid::Uuid::new_v4());
        let base = f
            .commit(
                &[],
                vec![("Report.docx", f.file(report, &[]).await)],
                "base",
            )
            .await;
        let left = f
            .commit(
                &[&base],
                vec![("Archive/Report.docx", f.file(report, &[]).await)],
                "rename",
            )
            .await;
        let edited = f.file(report, &[(2, "edited")]).await;
        let right = f
            .commit(&[&base], vec![("Report.docx", edited.clone())], "edit")
            .await;
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let policy = merge_policy::default::policy();
        let output = project_merge_value(
            &f.repo,
            (left.clone(), right.clone()),
            policy,
            &Default::default(),
            (1_700_000_000_900, "merge".into()),
            &key,
            None,
        )
        .await
        .unwrap();
        assert_eq!(output["version"], 4);
        assert_eq!(
            output["project_resolutions"][0]["strategy"],
            "dynodoc.project.rename-follow.v1"
        );
        let commit = Address::try_from(output["commit"].as_str().unwrap().to_string()).unwrap();
        let stored = f.repo.commit(&commit).await.unwrap().commit;
        assert_eq!(stored.files["Archive/Report.docx"], edited);
        assert_eq!(stored.merge_policy.unwrap().hash, policy.hash_hex());
        assert_eq!(f.repo.verify_project_resolutions(&commit).await.unwrap(), 1);
        // The same-file merge of the old planner cannot do this.
        assert!(merge_value(
            &f.repo,
            merge_args(&left, &right, SameFile::Clean, BTreeMap::new()),
            &key,
        )
        .await
        .is_err());
        f.finish().await;
    }

    #[tokio::test]
    async fn merge_needs_the_flag_for_same_file_edits_and_records_the_resolution() {
        let f = Fixture::new().await;
        let report = DocumentId(uuid::Uuid::new_v4());
        let base = f
            .commit(
                &[],
                vec![("Report.docx", f.file(report, &[]).await)],
                "base",
            )
            .await;
        let left = f
            .commit(
                &[&base],
                vec![("Report.docx", f.file(report, &[(0, "left")]).await)],
                "left",
            )
            .await;
        let right = f
            .commit(
                &[&base],
                vec![("Report.docx", f.file(report, &[(3, "right")]).await)],
                "right",
            )
            .await;
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        // Without the flag the path is a conflict: an error and no new content.
        let stored = object_total(&f.repo).await;
        let error = merge_value(
            &f.repo,
            merge_args(&left, &right, SameFile::Off, BTreeMap::new()),
            &key,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("Report.docx"));
        assert!(error.to_string().contains("--same-file-merge clean"));
        assert_eq!(object_total(&f.repo).await, stored);
        // With the flag: stored, signed as v3, recorded and independently verifiable.
        let output = merge_value(
            &f.repo,
            merge_args(&left, &right, SameFile::Clean, BTreeMap::new()),
            &key,
        )
        .await
        .unwrap();
        assert_eq!(output["version"], 3);
        assert_eq!(output["base"], serde_json::to_value(&base).unwrap());
        assert_eq!(output["parents"], serde_json::json!([left, right]));
        assert_eq!(output["explicit_resolutions"], serde_json::json!([]));
        let record = &output["same_file_resolutions"][0];
        assert_eq!(record["path"], "Report.docx");
        assert_eq!(record["strategy"], "dynodoc.same-file.node-field.v1");
        let commit: Address = serde_json::from_value(output["commit"].clone()).unwrap();
        let stored = f.repo.commit(&commit).await.unwrap();
        assert_eq!(stored.verify().unwrap(), commit);
        assert_eq!(
            stored.commit.files["Report.docx"].state,
            serde_json::from_value::<Address>(record["merged"].clone()).unwrap()
        );
        assert_eq!(
            f.repo.verify_same_file_resolutions(&commit).await.unwrap(),
            1
        );
        // The swapped merge produces the same merged state.
        let swapped = merge_value(
            &f.repo,
            merge_args(&right, &left, SameFile::Clean, BTreeMap::new()),
            &key,
        )
        .await
        .unwrap();
        assert_eq!(
            swapped["same_file_resolutions"][0]["merged"],
            record["merged"]
        );
        assert_ne!(swapped["commit"], output["commit"]);
        f.finish().await;
    }

    #[tokio::test]
    async fn merge_keeps_overlapping_edits_explicit_and_uses_given_resolutions() {
        let f = Fixture::new().await;
        let report = DocumentId(uuid::Uuid::new_v4());
        let base = f
            .commit(
                &[],
                vec![("Report.docx", f.file(report, &[]).await)],
                "base",
            )
            .await;
        let left_file = f.file(report, &[(1, "left wording")]).await;
        let left = f
            .commit(&[&base], vec![("Report.docx", left_file.clone())], "left")
            .await;
        let right = f
            .commit(
                &[&base],
                vec![("Report.docx", f.file(report, &[(1, "right wording")]).await)],
                "right",
            )
            .await;
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        for same_file in [SameFile::Off, SameFile::Clean] {
            assert!(merge_value(
                &f.repo,
                merge_args(&left, &right, same_file, BTreeMap::new()),
                &key
            )
            .await
            .is_err());
        }
        let output = merge_value(
            &f.repo,
            merge_args(
                &left,
                &right,
                SameFile::Clean,
                BTreeMap::from([("Report.docx".to_string(), Some(left_file.clone()))]),
            ),
            &key,
        )
        .await
        .unwrap();
        assert_eq!(output["version"], 1);
        assert_eq!(output["same_file_resolutions"], serde_json::json!([]));
        assert_eq!(
            output["explicit_resolutions"],
            serde_json::json!(["Report.docx"])
        );
        let commit: Address = serde_json::from_value(output["commit"].clone()).unwrap();
        assert_eq!(
            f.repo.commit(&commit).await.unwrap().commit.files["Report.docx"],
            left_file
        );
        f.finish().await;
    }

    #[tokio::test]
    async fn compare_explain_says_how_each_same_file_conflict_is_decided() {
        let f = Fixture::new().await;
        let report = DocumentId(uuid::Uuid::new_v4());
        let base = f
            .commit(
                &[],
                vec![("Report.docx", f.file(report, &[]).await)],
                "base",
            )
            .await;
        let left = f
            .commit(
                &[&base],
                vec![(
                    "Report.docx",
                    f.file(report, &[(0, "left"), (1, "same")]).await,
                )],
                "left",
            )
            .await;
        let right = f
            .commit(
                &[&base],
                vec![(
                    "Report.docx",
                    f.file(report, &[(0, "right"), (2, "other")]).await,
                )],
                "right",
            )
            .await;
        let plain = compare_value(&f.repo, base.clone(), left.clone(), right.clone())
            .await
            .unwrap();
        let policy = merge_policy::default::policy();
        let explained = compare_explained(
            &f.repo,
            base.clone(),
            left.clone(),
            right.clone(),
            Some(policy),
        )
        .await
        .unwrap();
        // Additive: every key of the plain report is unchanged.
        for (key, value) in plain.as_object().unwrap() {
            assert_eq!(&explained[key], value, "{key}");
        }
        let report = &explained["same_file_explain"];
        assert_eq!(report["policy"]["id"], "dynodoc.default.v1");
        assert_eq!(report["policy"]["hash"], policy.hash_hex());
        let file = &report["files"][0];
        assert_eq!(file["path"], "Report.docx");
        // Same verdict as the report that was already there.
        let known = &explained["same_file_convergence"]["files"][0];
        assert_eq!(file["clean"], known["clean"]);
        assert_eq!(file["clean"], false);
        assert_eq!(file["conflicts"], 1);
        let evidence = &file["convergence"]["evidence"];
        let decisions = evidence["decisions"].as_array().unwrap();
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0]["field"], "label");
        assert_eq!(decisions[0]["reason"], "both-changed");
        assert_eq!(decisions[0]["strategy"], "dynodoc.default.whole-value.v1");
        let text = file["text"].as_str().unwrap();
        assert!(text.contains(".label: conflict (both-changed)"), "{text}");
        assert!(text.contains("    left  \"left\""), "{text}");
        assert!(text.contains("    right \"right\""), "{text}");
        // Swapping the inputs swaps the labels, not the decisions.
        let swapped = compare_explained(&f.repo, base, right, left, Some(policy))
            .await
            .unwrap();
        let other = &swapped["same_file_explain"]["files"][0];
        assert_eq!(
            other["convergence"]["evidence"]["decisions"][0]["conflict_key"],
            decisions[0]["conflict_key"]
        );
        assert!(other["text"]
            .as_str()
            .unwrap()
            .contains("    left  \"right\""));
        f.finish().await;
    }

    #[tokio::test]
    async fn merge_explain_accounts_for_the_paths_it_merged() {
        let f = Fixture::new().await;
        let report = DocumentId(uuid::Uuid::new_v4());
        let base = f
            .commit(
                &[],
                vec![("Report.docx", f.file(report, &[]).await)],
                "base",
            )
            .await;
        let left = f
            .commit(
                &[&base],
                vec![("Report.docx", f.file(report, &[(0, "left")]).await)],
                "left",
            )
            .await;
        let right = f
            .commit(
                &[&base],
                vec![("Report.docx", f.file(report, &[(3, "right")]).await)],
                "right",
            )
            .await;
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut args = merge_args(&left, &right, SameFile::Clean, BTreeMap::new());
        args.explain = true;
        let output = merge_value(&f.repo, args, &key).await.unwrap();
        let file = &output["explain"]["files"][0];
        assert_eq!(output["explain"]["policy"]["id"], "dynodoc.default.v1");
        assert_eq!(file["path"], "Report.docx");
        assert_eq!(file["clean"], true);
        assert_eq!(
            file["merged_state"],
            output["same_file_resolutions"][0]["merged"]
        );
        assert_eq!(
            file["convergence"]["evidence"]["decisions"],
            serde_json::json!([])
        );
        assert!(
            file["convergence"]["evidence"]["shortcuts"]["draft_only"]
                .as_u64()
                .unwrap()
                + file["convergence"]["evidence"]["shortcuts"]["unchanged_or_team_only"]
                    .as_u64()
                    .unwrap()
                > 0
        );
        // Without the flag the output has no such key.
        let plain = merge_value(
            &f.repo,
            merge_args(&left, &right, SameFile::Clean, BTreeMap::new()),
            &key,
        )
        .await
        .unwrap();
        assert!(plain.get("explain").is_none());
        // A stored merge can be explained afterwards from its records.
        let commit: Address = serde_json::from_value(output["commit"].clone()).unwrap();
        let records = f
            .repo
            .commit(&commit)
            .await
            .unwrap()
            .commit
            .same_file_resolutions;
        let again = f
            .repo
            .explain_resolutions(&records, merge_policy::default::policy())
            .await
            .unwrap();
        assert_eq!(serde_json::to_value(&again[0]).unwrap(), *file);
        f.finish().await;
    }

    #[test]
    fn a_merge_policy_file_is_loaded_strictly_and_named_in_errors() {
        let dir = std::env::temp_dir();
        let write = |name: &str, text: &str| {
            let path = dir.join(format!("{name}-{}.json", uuid::Uuid::new_v4()));
            std::fs::write(&path, text).unwrap();
            path
        };
        assert_eq!(
            load_policy(None).unwrap().hash_hex(),
            merge_policy::default::policy().hash_hex()
        );
        let good = write(
            "policy-good",
            r#"{"version":1,"id":"mine","rules":[{"id":"all","match":{},"strategy":"dynodoc.default.whole-value.v1","gate":"manual"}]}"#,
        );
        let policy = load_policy(Some(&good)).unwrap();
        assert_eq!(policy.id, "mine");
        let bad = write(
            "policy-bad",
            r#"{"version":1,"id":"mine","rules":[{"id":"all","match":{},"strategy":"nope.v1","gate":"manual"}]}"#,
        );
        let error = format!("{:#}", load_policy(Some(&bad)).unwrap_err());
        assert!(error.contains("policy-bad"), "{error}");
        assert!(error.contains("rules[0].strategy"), "{error}");
        let missing = format!(
            "{:#}",
            load_policy(Some(&dir.join("no-such-policy.json"))).unwrap_err()
        );
        assert!(missing.contains("no-such-policy.json"), "{missing}");
        for path in [good, bad] {
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn merge_arguments_parse_and_the_flag_is_optional() {
        let command = Action::augment_subcommands(Command::new("repository").no_binary_name(true));
        let parse = |args: &[&str]| {
            let matches = command.clone().try_get_matches_from(args).unwrap();
            Action::from_arg_matches(&matches).unwrap()
        };
        let base = [
            "merge",
            "L",
            "R",
            "--key",
            "k.der",
            "--message",
            "m",
            "--authored-at-ms",
            "1",
        ];
        assert!(matches!(
            parse(&base),
            Action::Merge {
                same_file_merge: None,
                resolutions: None,
                ..
            }
        ));
        let mut with_flag = base.to_vec();
        with_flag.extend(["--same-file-merge", "clean", "--resolutions", "r.json"]);
        assert!(matches!(
            parse(&with_flag),
            Action::Merge {
                same_file_merge: Some(SameFileMerge::Clean),
                resolutions: Some(_),
                ..
            }
        ));
        let mut bad = base.to_vec();
        bad.extend(["--same-file-merge", "always"]);
        assert!(command.clone().try_get_matches_from(bad).is_err());
        assert!(command
            .clone()
            .try_get_matches_from(["merge", "L", "R"])
            .is_err());
        assert!(matches!(
            parse(&["verify-merge", "abc"]),
            Action::VerifyMerge { explain: false, .. }
        ));
        assert!(matches!(
            parse(&["verify-merge", "abc", "--explain"]),
            Action::VerifyMerge { explain: true, .. }
        ));
        assert!(matches!(
            parse(&["compare", "B", "L", "R"]),
            Action::Compare {
                explain: false,
                merge_policy: None,
                ..
            }
        ));
        assert!(matches!(
            parse(&[
                "compare",
                "B",
                "L",
                "R",
                "--explain",
                "--merge-policy",
                "p.json"
            ]),
            Action::Compare {
                explain: true,
                merge_policy: Some(_),
                ..
            }
        ));
        // A policy without --explain would be silently unused.
        assert!(command
            .clone()
            .try_get_matches_from(["compare", "B", "L", "R", "--merge-policy", "p.json"])
            .is_err());
        let mut explained = base.to_vec();
        explained.push("--explain");
        assert!(matches!(
            parse(&explained),
            Action::Merge { explain: true, .. }
        ));
        // The same-file merge takes no policy: a v3 commit records only the
        // default strategy. A project merge records its policy in a v4 commit.
        let mut with_policy = base.to_vec();
        with_policy.extend(["--merge-policy", "p.json"]);
        assert!(command
            .clone()
            .try_get_matches_from(with_policy.clone())
            .is_err());
        with_policy.extend(["--project-merge", "clean", "--choices", "c.json"]);
        assert!(matches!(
            parse(&with_policy),
            Action::Merge {
                project_merge: Some(SameFileMerge::Clean),
                merge_policy: Some(_),
                choices: Some(_),
                ..
            }
        ));
        // A project merge takes choices, never the v1 path map or the v3 flag.
        let mut mixed = base.to_vec();
        mixed.extend(["--project-merge", "clean", "--same-file-merge", "clean"]);
        assert!(command.clone().try_get_matches_from(mixed).is_err());
        assert!(matches!(
            parse(&[
                "relocate",
                "--from",
                "d:n",
                "--to",
                "e:p:a0",
                "--copy",
                "--onto",
                "c",
                "--key",
                "k",
                "--message",
                "m",
                "--authored-at-ms",
                "1"
            ]),
            Action::Relocate { copy: true, .. }
        ));
        assert!(matches!(
            parse(&["compare", "B", "L", "R", "--project-constraints"]),
            Action::Compare {
                project_constraints: true,
                ..
            }
        ));
    }

    #[test]
    fn horizon_plan_arguments_require_a_policy_and_parse_options() {
        let command = Action::augment_subcommands(Command::new("repository").no_binary_name(true));
        let parse = |args: &[&str]| {
            let matches = command.clone().try_get_matches_from(args).unwrap();
            Action::from_arg_matches(&matches).unwrap()
        };
        assert!(command
            .clone()
            .try_get_matches_from(["horizon", "plan"])
            .is_err());
        assert!(matches!(
            parse(&["horizon", "plan", "--policy", "p.json"]),
            Action::Horizon(HorizonAction::Plan {
                list: 10,
                as_of_ms: None,
                out: None,
                ..
            })
        ));
        assert!(matches!(
            parse(&[
                "horizon",
                "plan",
                "--policy",
                "p.json",
                "--list",
                "0",
                "--as-of-ms",
                "5",
                "--out",
                "plan.json"
            ]),
            Action::Horizon(HorizonAction::Plan {
                list: 0,
                as_of_ms: Some(5),
                out: Some(_),
                ..
            })
        ));
        assert!(command
            .clone()
            .try_get_matches_from(["horizon", "plan", "--policy", "p", "--format", "xml"])
            .is_err());
    }

    #[tokio::test]
    async fn horizon_verbs_draft_sign_apply_verify_and_refuse_a_second_key_role() {
        let f = Fixture::new().await;
        let document = DocumentId(uuid::Uuid::new_v4());
        let mut head = f
            .commit(&[], vec![("a", f.file(document, &[]).await)], "c0")
            .await;
        for i in 1..5 {
            let file = f.file(document, &[(0, &format!("edit {i}"))]).await;
            head = f
                .commit(&[&head], vec![("a", file)], &format!("c{i}"))
                .await;
        }
        f.repo.compare_and_swap("main", None, &head).await.unwrap();
        let (path, project) = (f.path.clone(), f.project);
        let dir =
            std::env::temp_dir().join(format!("dynodoc-horizon-verbs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.json");
        std::fs::write(
            &policy,
            r#"{"version":1,"id":"cli","tier":"history","window":{"keep_last_commits":2},"protect":{"branch_heads":true},"signatures":{"required":2},"archive":{"required":true,"destination":"file:///a/{project}/{sequence}.dynarc"}}"#,
        )
        .unwrap();
        let key = |name: &str| {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let file = dir.join(name);
            crate::private_file::write_private_test(&file, pkcs8.as_ref()).unwrap();
            file
        };
        let (owner, device) = (key("owner.der"), key("device.der"));
        let plan = f
            .repo
            .horizon_plan(
                &Policy::load(&std::fs::read(&policy).unwrap(), LoadOptions::default()).unwrap(),
                &PlanOptions {
                    as_of_ms: None,
                    list: 0,
                },
            )
            .await
            .unwrap();
        let (record, archive) = (dir.join("record.json"), dir.join("1.dynarc"));
        run(
            path.clone(),
            project,
            Action::Horizon(HorizonAction::Draft {
                policy: policy.clone(),
                plan_hash: plan.plan_hash.clone(),
                as_of_ms: None,
                created_at_ms: Some(1_791_000_000_000),
                archive: Some(archive.clone()),
                out: record.clone(),
            }),
        )
        .await
        .unwrap();
        let signature = dir.join("owner.sig");
        run(
            path.clone(),
            project,
            Action::Horizon(HorizonAction::Sign {
                record: record.clone(),
                key: owner.clone(),
                role: HorizonRole::Owner,
                out: signature.clone(),
            }),
        )
        .await
        .unwrap();
        let apply = |key: PathBuf, signatures: Vec<PathBuf>| {
            Action::Horizon(HorizonAction::Apply {
                policy: policy.clone(),
                plan_hash: plan.plan_hash.clone(),
                record: record.clone(),
                signatures,
                key: Some(key),
                role: HorizonRole::Device,
                as_of_ms: None,
                archive: Some(archive.clone()),
                batch: None,
            })
        };
        // The same key twice is one signer: below the two the policy requires.
        assert!(run(
            path.clone(),
            project,
            apply(owner.clone(), vec![signature.clone()])
        )
        .await
        .is_err());
        assert!(f.repo.commit(&plan.sets.released[0]).await.is_ok());
        run(
            path.clone(),
            project,
            apply(device.clone(), vec![signature.clone()]),
        )
        .await
        .unwrap();
        assert!(matches!(
            f.repo.commit(&plan.sets.released[0]).await,
            Err(engine_core::repository::Error::HistoryPruned { .. })
        ));
        run(
            path.clone(),
            project,
            Action::Horizon(HorizonAction::Verify),
        )
        .await
        .unwrap();
        run(path.clone(), project, Action::Horizon(HorizonAction::Show))
            .await
            .unwrap();
        let shown = f.repo.horizons().await.unwrap();
        let envelope = dir.join("envelope.json");
        std::fs::write(
            &envelope,
            Envelope::assemble(shown[0].record.clone(), shown[0].signatures.clone())
                .unwrap()
                .bytes()
                .unwrap(),
        )
        .unwrap();
        run(
            path.clone(),
            project,
            Action::Horizon(HorizonAction::VerifyArchive {
                archive: archive.clone(),
                envelope,
                required: Some(2),
                shared: false,
            }),
        )
        .await
        .unwrap();
        run(
            path.clone(),
            project,
            Action::Horizon(HorizonAction::Rehydrate {
                sequence: 1,
                archive,
            }),
        )
        .await
        .unwrap();
        assert!(f.repo.commit(&plan.sets.released[0]).await.is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
        f.finish().await;
    }

    #[tokio::test]
    async fn horizon_plan_is_read_only_lists_every_policy_problem_and_never_overwrites() {
        let f = Fixture::new().await;
        let document = DocumentId(uuid::Uuid::new_v4());
        let first = f.file(document, &[]).await;
        let mut head = f.commit(&[], vec![("a", first)], "c0").await;
        for i in 1..5 {
            let file = f.file(document, &[(0, &format!("edit {i}"))]).await;
            head = f
                .commit(&[&head], vec![("a", file)], &format!("c{i}"))
                .await;
        }
        f.repo.compare_and_swap("main", None, &head).await.unwrap();
        let (path, project) = (f.path.clone(), f.project);
        let dir =
            std::env::temp_dir().join(format!("dynodoc-horizon-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let policy = dir.join("policy.json");
        std::fs::write(
            &policy,
            r#"{"version":1,"id":"cli","tier":"history","window":{"keep_last_commits":2},"protect":{"branch_heads":true}}"#,
        )
        .unwrap();
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let snapshot = || {
            (
                std::fs::read(&path).unwrap(),
                std::fs::read(&wal).unwrap_or_default(),
            )
        };
        let before = snapshot();
        let plan_args = |out: Option<PathBuf>| {
            Action::Horizon(HorizonAction::Plan {
                policy: policy.clone(),
                list: 2,
                as_of_ms: None,
                out,
            })
        };
        run(path.clone(), project, plan_args(None)).await.unwrap();
        let out = dir.join("plan.json");
        run(path.clone(), project, plan_args(Some(out.clone())))
            .await
            .unwrap();
        assert!(snapshot() == before, "planning wrote to the database");
        // The file is the library's canonical plan for the same inputs.
        let expected = f
            .repo
            .horizon_plan(
                &Policy::load(&std::fs::read(&policy).unwrap(), LoadOptions::default()).unwrap(),
                &PlanOptions {
                    as_of_ms: None,
                    list: 2,
                },
            )
            .await
            .unwrap();
        let written = std::fs::read(&out).unwrap();
        assert_eq!(written, expected.canonical_bytes().unwrap());
        let value: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(value["commits"]["released"], 3);
        assert_eq!(value["read_only"], true);
        // A second run to the same file refuses and leaves it untouched.
        assert!(run(path.clone(), project, plan_args(Some(out.clone())))
            .await
            .is_err());
        assert_eq!(std::fs::read(&out).unwrap(), written);
        // An invalid policy lists every problem; a missing one is an error too.
        std::fs::write(
            &policy,
            r#"{"version":1,"id":"cli","tier":"history","window":{},"protect":{"branch_heads":false},"x":1}"#,
        )
        .unwrap();
        let error = run(path.clone(), project, plan_args(None))
            .await
            .unwrap_err()
            .to_string();
        for code in [
            "policy.window_empty",
            "policy.heads_unprotected",
            "policy.unknown_field",
        ] {
            assert!(error.contains(code), "{error}");
        }
        std::fs::remove_file(&policy).unwrap();
        assert!(run(path.clone(), project, plan_args(None)).await.is_err());
        // A missing database is an error and is never created.
        let missing = path.with_extension("absent");
        assert!(run(missing.clone(), project, plan_args(None))
            .await
            .is_err());
        assert!(!missing.exists());
        // A time rule takes the instant from the flag, not from a clock.
        std::fs::write(
            &policy,
            r#"{"version":1,"id":"days","tier":"content","window":{"keep_within_days":1}}"#,
        )
        .unwrap();
        let timed_out = dir.join("timed.json");
        run(
            path.clone(),
            project,
            Action::Horizon(HorizonAction::Plan {
                policy: policy.clone(),
                list: 0,
                as_of_ms: Some(1_700_000_000_000),
                out: Some(timed_out.clone()),
            }),
        )
        .await
        .unwrap();
        let timed: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&timed_out).unwrap()).unwrap();
        assert_eq!(timed["as_of_ms"], 1_700_000_000_000i64);
        std::fs::remove_dir_all(&dir).unwrap();
        f.finish().await;
    }

    #[test]
    fn gc_plan_arguments_parse_with_documented_defaults() {
        let command = Action::augment_subcommands(Command::new("repository").no_binary_name(true));
        let parse = |args: &[&str]| {
            let matches = command.clone().try_get_matches_from(args).unwrap();
            Action::from_arg_matches(&matches).unwrap()
        };
        assert!(matches!(
            parse(&["gc", "plan"]),
            Action::Gc(GcAction::Plan { top: 10, list: 10 })
        ));
        assert!(matches!(
            parse(&["gc", "plan", "--top", "3", "--list", "0"]),
            Action::Gc(GcAction::Plan { top: 3, list: 0 })
        ));
        assert!(command
            .clone()
            .try_get_matches_from(["gc", "plan", "--format", "xml"])
            .is_err());
    }

    #[tokio::test]
    async fn archive_export_selected_closure_excludes_unrelated_private_branch() {
        use engine_core::repository::archive::{
            verify_archive_stream, ArchiveEntry, ArchiveLimits, ArchiveReader,
        };

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f.file(doc1, &[(0, "File 1 v1")]).await;
        let c1 = f.commit(&[], vec![("doc1.docx", f1_v1)], "Genesis").await;

        let f1_v2 = f.file(doc1, &[(0, "File 1 v2")]).await;
        let c2 = f
            .commit(&[&c1], vec![("doc1.docx", f1_v2)], "Mainline edit")
            .await;

        // Unrelated private branch
        let doc2 = DocumentId(uuid::Uuid::new_v4());
        let f2 = f.file(doc2, &[(0, "Private file")]).await;
        let _c3 = f
            .commit(&[&c1], vec![("private.docx", f2.clone())], "Private branch")
            .await;

        let archive_path =
            std::env::temp_dir().join(format!("test-archive-{}.dynoarc", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        assert!(archive_path.is_file());

        // Verify stream with verify_archive_stream
        let file = std::fs::File::open(&archive_path).unwrap();
        let summary = verify_archive_stream(
            file,
            ArchiveLimits::default(),
            Some(&c2),
            Some(DocumentId(f.project)),
        )
        .unwrap();
        assert_eq!(summary.head, c2);
        assert_eq!(summary.commits, 2); // c1 and c2 only, NOT c3

        // Inspect frame by frame
        let file = std::fs::File::open(&archive_path).unwrap();
        let mut reader = ArchiveReader::new(file, ArchiveLimits::default());
        let mut seen_commits = Vec::new();
        let mut seen_documents = std::collections::HashSet::new();

        while let Some(entry) = reader.next_entry().unwrap() {
            match entry {
                ArchiveEntry::Object { document, .. } => {
                    seen_documents.insert(document);
                }
                ArchiveEntry::Commit { address, .. } => {
                    seen_commits.push(address);
                }
                _ => {}
            }
        }

        assert_eq!(seen_commits, vec![c1, c2]);
        assert!(seen_documents.contains(&doc1));
        assert!(
            !seen_documents.contains(&doc2),
            "unrelated private document must NOT be in archive"
        );

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_export_refuses_overwrite() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Text")]).await;
        let c1 = f.commit(&[], vec![("doc.docx", f1)], "Genesis").await;

        let archive_path =
            std::env::temp_dir().join(format!("test-overwrite-{}.dynoarc", uuid::Uuid::new_v4()));
        std::fs::write(&archive_path, b"existing content").unwrap();

        let err = run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap_err();

        assert!(err
            .to_string()
            .contains("already exists; refusing overwrite"));
        assert_eq!(std::fs::read(&archive_path).unwrap(), b"existing content");

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_export_tampered_storage_fails_closed_and_removes_incomplete_output() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Text")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        // Tamper object in database (drop immutable trigger first to simulate disk corruption)
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f.path.display()))
            .await
            .unwrap();
        sqlx::query("drop trigger if exists objects_no_update")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("update objects set bytes = x'deadbeef' where document = ? and address = ?")
            .bind(doc1.0.to_string())
            .bind(f1.state.as_str())
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let archive_path =
            std::env::temp_dir().join(format!("test-tamper-{}.dynoarc", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&archive_path);

        let err = run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("archive export failed"));
        assert!(
            !archive_path.exists(),
            "incomplete archive output must be removed on failure"
        );

        f.finish().await;
    }

    #[tokio::test]
    async fn archive_export_merge_and_recovery_history() {
        use engine_core::repository::archive::{verify_archive_stream, ArchiveLimits};

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        // Base commit c1
        let f1 = f.file(doc1, &[(0, "Base")]).await;
        let c1 = f.commit(&[], vec![("doc1.docx", f1)], "Base").await;

        // Left branch c2
        let f2 = f.file(doc1, &[(0, "Left branch")]).await;
        let c2 = f
            .commit(&[&c1], vec![("doc1.docx", f2)], "Left branch")
            .await;

        // Right branch c3
        let f3 = f.file(doc1, &[(0, "Right branch")]).await;
        let c3 = f
            .commit(&[&c1], vec![("doc1.docx", f3.clone())], "Right branch")
            .await;

        // Merge commit c4
        let c4 = f
            .commit(&[&c2, &c3], vec![("doc1.docx", f3)], "Merge left and right")
            .await;

        let archive_path =
            std::env::temp_dir().join(format!("test-merge-{}.dynoarc", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c4.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        assert!(archive_path.is_file());

        let file = std::fs::File::open(&archive_path).unwrap();
        let summary = verify_archive_stream(
            file,
            ArchiveLimits::default(),
            Some(&c4),
            Some(DocumentId(f.project)),
        )
        .unwrap();
        assert_eq!(summary.head, c4);
        assert_eq!(summary.commits, 4); // c1, c2, c3, c4

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_import_success_leaves_refs_and_pins_unchanged() {
        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f1.file(doc1, &[(0, "Genesis content")]).await;
        let c1 = f1
            .commit(&[], vec![("doc.docx", f1_v1.clone())], "Genesis")
            .await;

        let f1_v2 = f1.file(doc1, &[(0, "Updated content")]).await;
        let c2 = f1
            .commit(&[&c1], vec![("doc.docx", f1_v2.clone())], "Edit")
            .await;

        let archive_path = std::env::temp_dir().join(format!(
            "test-import-success-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        // Target repository with same project
        let f2 = Fixture::with_project(f1.project).await;
        assert_eq!(f2.repo.head("main").await.unwrap(), None);

        run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: c2.as_str().to_string(),
            }),
        )
        .await
        .unwrap();

        // Verify commits are in f2
        let read_c1 = f2.repo.commit(&c1).await.unwrap();
        assert_eq!(read_c1.commit.message, "Genesis");
        let read_c2 = f2.repo.commit(&c2).await.unwrap();
        assert_eq!(read_c2.commit.message, "Edit");

        // Verify files' content is readable in f2
        let state1 = f2.repo.read_state(doc1, &f1_v1.state).await.unwrap();
        assert_eq!(state1, paragraphs(&[(0, "Genesis content")]));
        let state2 = f2.repo.read_state(doc1, &f1_v2.state).await.unwrap();
        assert_eq!(state2, paragraphs(&[(0, "Updated content")]));

        // Verify refs and pins were NOT moved or created
        assert_eq!(f2.repo.head("main").await.unwrap(), None);

        let _ = std::fs::remove_file(&archive_path);
        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_import_truncated_footer_leaves_target_untouched() {
        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f1.file(doc1, &[(0, "Some content")]).await;
        let c1 = f1.commit(&[], vec![("doc.docx", f1_v1)], "Genesis").await;

        let archive_path = std::env::temp_dir().join(format!(
            "test-import-trunc-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        // Truncate archive (remove last 30 bytes to chop footer)
        let bytes = std::fs::read(&archive_path).unwrap();
        assert!(bytes.len() > 30);
        let truncated = &bytes[..bytes.len() - 30];
        std::fs::write(&archive_path, truncated).unwrap();

        let f2 = Fixture::with_project(f1.project).await;
        let err = run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: c1.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("archive validation failed"));
        // Target repository has 0 objects and 0 commits
        assert!(f2.repo.inventory(None, 10).await.unwrap().is_empty());
        assert!(f2.repo.commit(&c1).await.is_err());

        let _ = std::fs::remove_file(&archive_path);
        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_import_capacity_exhaustion_mid_copy_and_retry() {
        use engine_core::repository::local::StorageLimits;

        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f1.file(doc1, &[(0, "Content 1")]).await;
        let c1 = f1.commit(&[], vec![("doc.docx", f1_v1)], "Genesis").await;

        let f1_v2 = f1.file(doc1, &[(0, "Content 2")]).await;
        let c2 = f1.commit(&[&c1], vec![("doc.docx", f1_v2)], "Edit").await;

        let archive_path =
            std::env::temp_dir().join(format!("test-import-cap-{}.dynoarc", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        let f2 = Fixture::with_project(f1.project).await;
        // Limit f2 to 1 object so import cannot complete all objects
        f2.repo
            .set_storage_limits(StorageLimits {
                objects: 1,
                bytes: 10_000_000,
                commits: 100,
                branches: 10,
            })
            .await
            .unwrap();

        let err = run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: c2.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();

        let err_msg = err.to_string();
        assert!(err_msg.contains("archive import failed"));
        assert!(
            err_msg.contains("target copy failed after importing")
                || err_msg.contains("capacity exceeded")
        );

        // Refs and pins unchanged
        assert_eq!(f2.repo.head("main").await.unwrap(), None);

        // Raise storage limits and retry with the exact same archive
        f2.repo
            .set_storage_limits(StorageLimits {
                objects: 100,
                bytes: 10_000_000,
                commits: 100,
                branches: 10,
            })
            .await
            .unwrap();

        run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: c2.as_str().to_string(),
            }),
        )
        .await
        .unwrap();

        assert!(f2.repo.commit(&c2).await.is_ok());

        let _ = std::fs::remove_file(&archive_path);
        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_import_existing_object_corruption_fails() {
        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f1.file(doc1, &[(0, "Genesis content")]).await;
        let c1 = f1
            .commit(&[], vec![("doc.docx", f1_v1.clone())], "Genesis")
            .await;

        let archive_path = std::env::temp_dir().join(format!(
            "test-import-corrupt-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        let f2 = Fixture::with_project(f1.project).await;
        // Pre-insert the object into f2, but with corrupted bytes in sqlite
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f2.path.display()))
            .await
            .unwrap();
        sqlx::query(
            "insert into objects(document, address, bytes, codec, size) values(?, ?, x'deadbeef', 0, 4)",
        )
        .bind(doc1.0.to_string())
        .bind(f1_v1.state.as_str())
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let err = run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: c1.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("archive import failed"));

        let _ = std::fs::remove_file(&archive_path);
        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_import_rejects_head_or_project_mismatch() {
        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f1.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f1
            .commit(&[], vec![("doc.docx", f1_v1.clone())], "Genesis")
            .await;

        let f1_v2 = f1.file(doc1, &[(0, "Edit")]).await;
        let c2 = f1.commit(&[&c1], vec![("doc.docx", f1_v2)], "Edit").await;

        let archive_path = std::env::temp_dir().join(format!(
            "test-import-mismatch-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        let f2 = Fixture::with_project(f1.project).await;
        // Head mismatch
        let err = run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: c1.as_str().to_string(), // wrong head
            }),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("archive validation failed"));
        assert!(err.to_string().contains("head mismatch"));

        // Project mismatch (f3 has different project)
        let f3 = Fixture::new().await;
        let err2 = run(
            f3.path.clone(),
            f3.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: c2.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();
        assert!(err2.to_string().contains("archive validation failed"));
        assert!(err2.to_string().contains("project mismatch"));

        let _ = std::fs::remove_file(&archive_path);
        f1.finish().await;
        f2.finish().await;
        f3.finish().await;
    }

    #[tokio::test]
    async fn archive_import_rejects_extra_unrelated_payloads() {
        use engine_core::repository::archive::ArchiveWriter;

        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f1.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f1
            .commit(&[], vec![("doc.docx", f1_v1.clone())], "Genesis")
            .await;

        let doc_extra = DocumentId(uuid::Uuid::new_v4());
        let f_extra = f1.file(doc_extra, &[(0, "Unrelated object")]).await;

        let archive_path = std::env::temp_dir().join(format!(
            "test-extra-payload-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut writer = ArchiveWriter::new(file).unwrap();
        writer
            .write_header(1, DocumentId(f1.project), c1.clone())
            .unwrap();

        // Write all objects for doc1 (Genesis)
        let keys = f1.repo.inventory(None, 100).await.unwrap();
        for key in &keys {
            if key.document == doc1 {
                let p = f1.repo.object(key).await.unwrap();
                writer
                    .write_object(doc1, key.address.clone(), &p.bytes)
                    .unwrap();
            }
        }

        // Write Extra unrelated object
        let p_extra = f1
            .repo
            .object(&ObjectKey {
                document: doc_extra,
                address: f_extra.state.clone(),
            })
            .await
            .unwrap();
        writer
            .write_object(doc_extra, f_extra.state.clone(), &p_extra.bytes)
            .unwrap();

        // Write commit c1
        let signed_c1 = f1.repo.commit(&c1).await.unwrap();
        writer.write_commit(&signed_c1).unwrap();
        writer.finish().unwrap();

        let f2 = Fixture::with_project(f1.project).await;
        let err = run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: c1.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("archive validation failed"));
        assert!(err
            .to_string()
            .contains("extra objects outside the selected object closure"));
        assert!(f2.repo.inventory(None, 10).await.unwrap().is_empty());

        let _ = std::fs::remove_file(&archive_path);
        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_verify_valid_multi_parent_and_recovery_archive() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        // Base commit c1
        let f1 = f.file(doc1, &[(0, "Base")]).await;
        let c1 = f.commit(&[], vec![("doc1.docx", f1)], "Base").await;

        // Left branch c2
        let f2 = f.file(doc1, &[(0, "Left branch")]).await;
        let c2 = f
            .commit(&[&c1], vec![("doc1.docx", f2)], "Left branch")
            .await;

        // Right branch c3
        let f3 = f.file(doc1, &[(0, "Right branch")]).await;
        let c3 = f
            .commit(&[&c1], vec![("doc1.docx", f3.clone())], "Right branch")
            .await;

        // Merge commit c4
        let c4 = f
            .commit(&[&c2, &c3], vec![("doc1.docx", f3)], "Merge left and right")
            .await;

        let archive_path = std::env::temp_dir().join(format!(
            "test-verify-merge-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c4.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        // Verify via top-level archive_verify without repository
        super::super::archive_verify(archive_path.clone(), f.project, c4.as_str().to_string())
            .await
            .unwrap();

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_verify_substituted_heads_and_scope_swaps_fail() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        let archive_path = std::env::temp_dir().join(format!(
            "test-verify-subst-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        // Substituted head
        let fake_head = Address::try_from(
            "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        )
        .unwrap();
        let err = super::super::archive_verify(
            archive_path.clone(),
            f.project,
            fake_head.as_str().to_string(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("archive verification failed"));
        assert!(err.to_string().contains("head mismatch"));

        // Scope swap (wrong project UUID)
        let other_project = uuid::Uuid::new_v4();
        let err_proj = super::super::archive_verify(
            archive_path.clone(),
            other_project,
            c1.as_str().to_string(),
        )
        .await
        .unwrap_err();
        assert!(err_proj.to_string().contains("archive verification failed"));
        assert!(err_proj.to_string().contains("project mismatch"));

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_verify_altered_envelopes_and_missing_objects_fail() {
        use engine_core::repository::archive::ArchiveWriter;

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        // 1. Missing objects in archive
        let archive_missing = std::env::temp_dir().join(format!(
            "test-verify-missing-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let file = std::fs::File::create(&archive_missing).unwrap();
        let mut writer = ArchiveWriter::new(file).unwrap();
        writer
            .write_header(1, DocumentId(f.project), c1.clone())
            .unwrap();
        // Do NOT write the object frame for f1!
        let signed_c1 = f.repo.commit(&c1).await.unwrap();
        writer.write_commit(&signed_c1).unwrap();
        writer.finish().unwrap();

        let err = super::super::archive_verify(
            archive_missing.clone(),
            f.project,
            c1.as_str().to_string(),
        )
        .await
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("object referenced in file graph is missing from archive"));
        let _ = std::fs::remove_file(&archive_missing);

        // 2. Altered envelope: export valid archive then alter envelope bytes
        let archive_altered = std::env::temp_dir().join(format!(
            "test-verify-altered-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_altered.clone(),
            }),
        )
        .await
        .unwrap();

        let mut bytes = std::fs::read(&archive_altered).unwrap();
        // Locate "envelope":" and alter a base64 character in the middle
        let pos = bytes
            .windows(12)
            .position(|w| w == b"\"envelope\":\"")
            .unwrap();
        bytes[pos + 15] ^= 0x01;
        std::fs::write(&archive_altered, bytes).unwrap();

        let err2 = super::super::archive_verify(
            archive_altered.clone(),
            f.project,
            c1.as_str().to_string(),
        )
        .await
        .unwrap_err();
        assert!(err2.to_string().contains("archive verification failed"));

        let _ = std::fs::remove_file(&archive_altered);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_verify_repeated_frames_appended_data_and_truncation_fail() {
        use engine_core::repository::archive::ArchiveWriter;

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        // 1. Repeated frame (duplicate object)
        let archive_dup =
            std::env::temp_dir().join(format!("test-verify-dup-{}.dynoarc", uuid::Uuid::new_v4()));
        let file = std::fs::File::create(&archive_dup).unwrap();
        let mut writer = ArchiveWriter::new(file).unwrap();
        writer
            .write_header(1, DocumentId(f.project), c1.clone())
            .unwrap();
        let keys = f.repo.inventory(None, 100).await.unwrap();
        for key in &keys {
            let p = f.repo.object(key).await.unwrap();
            writer
                .write_object(key.document, key.address.clone(), &p.bytes)
                .unwrap();
        }
        // Write a duplicate object frame
        let first_key = &keys[0];
        let p_dup = f.repo.object(first_key).await.unwrap();
        assert!(writer
            .write_object(first_key.document, first_key.address.clone(), &p_dup.bytes)
            .is_err());
        let _ = std::fs::remove_file(&archive_dup);

        // 2. Appended data after footer
        let archive_appended = std::env::temp_dir().join(format!(
            "test-verify-appended-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_appended.clone(),
            }),
        )
        .await
        .unwrap();

        let mut bytes = std::fs::read(&archive_appended).unwrap();
        bytes.extend_from_slice(b"trailing extra garbage bytes");
        std::fs::write(&archive_appended, bytes).unwrap();

        let err = super::super::archive_verify(
            archive_appended.clone(),
            f.project,
            c1.as_str().to_string(),
        )
        .await
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("unexpected trailing data after footer"));
        let _ = std::fs::remove_file(&archive_appended);

        // 3. Truncation
        let archive_trunc = std::env::temp_dir().join(format!(
            "test-verify-trunc-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_trunc.clone(),
            }),
        )
        .await
        .unwrap();

        let bytes = std::fs::read(&archive_trunc).unwrap();
        std::fs::write(&archive_trunc, &bytes[..bytes.len() - 25]).unwrap();

        let err2 =
            super::super::archive_verify(archive_trunc.clone(), f.project, c1.as_str().to_string())
                .await
                .unwrap_err();
        assert!(err2.to_string().contains("archive verification failed"));
        let _ = std::fs::remove_file(&archive_trunc);

        f.finish().await;
    }

    #[tokio::test]
    async fn export_file_retained_old_commit_after_later_edits_and_deletion() {
        use engine_core::repository::state_export::StateExportEnvelope;

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        // c1: Report.docx v1
        let f1 = f.file(doc1, &[(0, "Report v1")]).await;
        let c1 = f.commit(&[], vec![("Report.docx", f1)], "Genesis").await;

        // c2: Report.docx v2
        let f2 = f.file(doc1, &[(0, "Report v2")]).await;
        let c2 = f
            .commit(&[&c1], vec![("Report.docx", f2)], "Edit report")
            .await;

        // c3: Delete Report.docx and add Report-Renamed.docx
        let f3 = f.file(doc1, &[(0, "Report Renamed")]).await;
        let c3 = f
            .commit(&[&c2], vec![("Report-Renamed.docx", f3)], "Rename report")
            .await;

        let export_out =
            std::env::temp_dir().join(format!("test-export-v1-{}.json", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&export_out);

        // Export Report.docx from retained old commit c1
        run(
            f.path.clone(),
            f.project,
            Action::ExportFile {
                commit: c1.as_str().to_string(),
                path: "Report.docx".to_string(),
                out: export_out.clone(),
                attest_key: None,
                attest_epoch: 1,
            },
        )
        .await
        .unwrap();

        assert!(export_out.is_file());

        // Verify exported envelope JSON
        let envelope_bytes = std::fs::read(&export_out).unwrap();
        let envelope: StateExportEnvelope = serde_json::from_slice(&envelope_bytes).unwrap();
        assert_eq!(envelope.format, "dynodoc.state-export");
        assert_eq!(envelope.version, 1);
        assert_eq!(envelope.path, "Report.docx");
        assert_eq!(envelope.commit.verify().unwrap(), c1);
        assert_eq!(envelope.state, paragraphs(&[(0, "Report v1")]));

        // Attempting to export Report.docx at c3 must fail (file was deleted)
        let export_fail_deleted = std::env::temp_dir().join(format!(
            "test-export-fail-del-{}.json",
            uuid::Uuid::new_v4()
        ));
        let err_del = run(
            f.path.clone(),
            f.project,
            Action::ExportFile {
                commit: c3.as_str().to_string(),
                path: "Report.docx".to_string(),
                out: export_fail_deleted.clone(),
                attest_key: None,
                attest_epoch: 1,
            },
        )
        .await
        .unwrap_err();
        assert!(err_del.to_string().contains("not found in commit"));
        assert!(!export_fail_deleted.exists());

        // Attempting to export Report-Renamed.docx at c1 must fail (never guess a rename)
        let export_fail_rename = std::env::temp_dir().join(format!(
            "test-export-fail-ren-{}.json",
            uuid::Uuid::new_v4()
        ));
        let err_ren = run(
            f.path.clone(),
            f.project,
            Action::ExportFile {
                commit: c1.as_str().to_string(),
                path: "Report-Renamed.docx".to_string(),
                out: export_fail_rename.clone(),
                attest_key: None,
                attest_epoch: 1,
            },
        )
        .await
        .unwrap_err();
        assert!(err_ren.to_string().contains("not found in commit"));
        assert!(!export_fail_rename.exists());

        // Repository refs/pins remain untouched
        assert_eq!(f.repo.head("main").await.unwrap(), None);

        let _ = std::fs::remove_file(&export_out);
        f.finish().await;
    }

    #[tokio::test]
    async fn export_file_refuses_overwrite_and_sets_private_permissions() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Content")]).await;
        let c1 = f.commit(&[], vec![("doc.docx", f1)], "Genesis").await;

        let export_out =
            std::env::temp_dir().join(format!("test-export-perm-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&export_out, b"pre-existing content").unwrap();

        // Refuses overwrite
        let err = run(
            f.path.clone(),
            f.project,
            Action::ExportFile {
                commit: c1.as_str().to_string(),
                path: "doc.docx".to_string(),
                out: export_out.clone(),
                attest_key: None,
                attest_epoch: 1,
            },
        )
        .await
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("already exists; refusing overwrite"));
        assert_eq!(std::fs::read(&export_out).unwrap(), b"pre-existing content");

        let _ = std::fs::remove_file(&export_out);

        // Successful export sets 0600 permissions on Unix
        run(
            f.path.clone(),
            f.project,
            Action::ExportFile {
                commit: c1.as_str().to_string(),
                path: "doc.docx".to_string(),
                out: export_out.clone(),
                attest_key: None,
                attest_epoch: 1,
            },
        )
        .await
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&export_out).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let _ = std::fs::remove_file(&export_out);
        f.finish().await;
    }

    #[tokio::test]
    async fn export_file_corrupt_object_cleans_up_incomplete_output() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Content")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        // Tamper object in SQLite
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f.path.display()))
            .await
            .unwrap();
        sqlx::query("drop trigger if exists objects_no_update")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("update objects set bytes = x'deadbeef' where document = ? and address = ?")
            .bind(doc1.0.to_string())
            .bind(f1.state.as_str())
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let export_out =
            std::env::temp_dir().join(format!("test-export-corrupt-{}.json", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&export_out);

        let err = run(
            f.path.clone(),
            f.project,
            Action::ExportFile {
                commit: c1.as_str().to_string(),
                path: "doc.docx".to_string(),
                out: export_out.clone(),
                attest_key: None,
                attest_epoch: 1,
            },
        )
        .await
        .unwrap_err();

        assert!(
            err.to_string().contains("failed to reconstruct")
                || err.to_string().contains("HashMismatch")
        );
        assert!(
            !export_out.exists(),
            "incomplete export file must be removed on failure"
        );

        f.finish().await;
    }

    #[tokio::test]
    async fn state_export_verify_cli_workflow() {
        use crate::{Cli, Command};
        use clap::Parser;

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Report initial content")]).await;
        let c1 = f
            .commit(&[], vec![("Report.docx", f1)], "Genesis commit")
            .await;

        let export_out =
            std::env::temp_dir().join(format!("test-verify-cli-{}.json", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&export_out);

        // Export Report.docx from c1
        run(
            f.path.clone(),
            f.project,
            Action::ExportFile {
                commit: c1.as_str().to_string(),
                path: "Report.docx".to_string(),
                out: export_out.clone(),
                attest_key: None,
                attest_epoch: 1,
            },
        )
        .await
        .unwrap();

        // 1. Verify clap parsing and dispatch
        let parsed = Cli::try_parse_from([
            "dynodoc",
            "verify",
            "state-export",
            export_out.to_str().unwrap(),
            "--project",
            &f.project.to_string(),
            "--expect-commit",
            c1.as_str(),
            "--path",
            "Report.docx",
        ])
        .expect("clap parsing state-export-verify");

        match parsed.command {
            Some(Command::Verify {
                action:
                    VerifyAction::StateExport {
                        file,
                        project,
                        expect_commit,
                        path,
                        ..
                    },
            }) => {
                assert_eq!(file, export_out);
                assert_eq!(project, f.project);
                assert_eq!(expect_commit, c1.as_str());
                assert_eq!(path, "Report.docx");
            }
            _ => panic!("expected Command::StateExportVerify"),
        }

        // 1b. Verify clap parsing with --expect-path alias
        let parsed_alias = Cli::try_parse_from([
            "dynodoc",
            "verify",
            "state-export",
            export_out.to_str().unwrap(),
            "--project",
            &f.project.to_string(),
            "--expect-commit",
            c1.as_str(),
            "--expect-path",
            "Report.docx",
        ])
        .expect("clap parsing state-export-verify with alias");
        assert!(matches!(
            parsed_alias.command,
            Some(Command::Verify {
                action: VerifyAction::StateExport { .. }
            })
        ));

        // 1c. Missing required flags fails clap parsing
        assert!(Cli::try_parse_from([
            "dynodoc",
            "verify",
            "state-export",
            export_out.to_str().unwrap(),
            "--expect-commit",
            c1.as_str(),
            "--path",
            "Report.docx",
        ])
        .is_err());

        assert!(Cli::try_parse_from([
            "dynodoc",
            "verify",
            "state-export",
            export_out.to_str().unwrap(),
            "--project",
            &f.project.to_string(),
            "--path",
            "Report.docx",
        ])
        .is_err());

        assert!(Cli::try_parse_from([
            "dynodoc",
            "verify",
            "state-export",
            export_out.to_str().unwrap(),
            "--project",
            &f.project.to_string(),
            "--expect-commit",
            c1.as_str(),
        ])
        .is_err());

        // 2. Successful verification via CLI entrypoint
        super::super::state_export_verify(
            export_out.clone(),
            f.project,
            c1.as_str().to_string(),
            "Report.docx".to_string(),
        )
        .await
        .expect("state_export_verify should succeed");

        // 3. Wrong project expectation fails
        let wrong_proj = uuid::Uuid::new_v4();
        let err_proj = super::super::state_export_verify(
            export_out.clone(),
            wrong_proj,
            c1.as_str().to_string(),
            "Report.docx".to_string(),
        )
        .await
        .unwrap_err();
        assert!(err_proj
            .to_string()
            .contains("does not match expected project"));

        // 4. Wrong commit expectation fails
        let wrong_commit = "00".repeat(32);
        let err_commit = super::super::state_export_verify(
            export_out.clone(),
            f.project,
            wrong_commit,
            "Report.docx".to_string(),
        )
        .await
        .unwrap_err();
        assert!(err_commit
            .to_string()
            .contains("does not match expected commit"));

        // 5. Wrong path expectation fails
        let err_path = super::super::state_export_verify(
            export_out.clone(),
            f.project,
            c1.as_str().to_string(),
            "Other.docx".to_string(),
        )
        .await
        .unwrap_err();
        assert!(err_path
            .to_string()
            .contains("does not match expected path"));

        // 6. Corrupted input file fails
        let corrupt_path =
            std::env::temp_dir().join(format!("test-verify-corrupt-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&corrupt_path, b"not valid json").unwrap();
        let err_corrupt = super::super::state_export_verify(
            corrupt_path.clone(),
            f.project,
            c1.as_str().to_string(),
            "Report.docx".to_string(),
        )
        .await
        .unwrap_err();
        assert!(err_corrupt.to_string().contains("verification failed"));
        let _ = std::fs::remove_file(&corrupt_path);

        // 7. Missing input file fails
        let missing_path =
            std::env::temp_dir().join(format!("nonexistent-{}.json", uuid::Uuid::new_v4()));
        let err_missing = super::super::state_export_verify(
            missing_path.clone(),
            f.project,
            c1.as_str().to_string(),
            "Report.docx".to_string(),
        )
        .await
        .unwrap_err();
        assert!(err_missing
            .to_string()
            .contains("state export file not found"));

        // 8. Confirm no new files or repository alterations were made
        assert_eq!(f.repo.head("main").await.unwrap(), None);

        let _ = std::fs::remove_file(&export_out);
        f.finish().await;
    }

    #[tokio::test]
    async fn export_file_project_mismatch_fails() {
        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f1.file(doc1, &[(0, "Content")]).await;
        let c1 = f1.commit(&[], vec![("doc.docx", f1_v1)], "Genesis").await;

        let export_out = std::env::temp_dir().join(format!(
            "test-export-mismatch-{}.json",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&export_out);

        let f2 = Fixture::new().await; // different project UUID
        let err = run(
            f1.path.clone(),
            f2.project, // pass wrong project to run()
            Action::ExportFile {
                commit: c1.as_str().to_string(),
                path: "doc.docx".to_string(),
                out: export_out.clone(),
                attest_key: None,
                attest_epoch: 1,
            },
        )
        .await
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("does not match repository project")
                || err.to_string().contains("local schema/project")
        );
        assert!(!export_out.exists());

        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_export_deep_history_iterative_topological_sort() {
        use engine_core::repository::archive::{
            verify_archive_stream, ArchiveEntry, ArchiveLimits, ArchiveReader,
        };

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        // Build a 25-deep commit chain
        let f1_v0 = f.file(doc1, &[(0, "Initial content")]).await;
        let mut prev = f.commit(&[], vec![("doc.docx", f1_v0)], "Commit 0").await;
        let mut all_commits = vec![prev.clone()];

        for i in 1..25 {
            let fi = f.file(doc1, &[(0, &format!("Content version {i}"))]).await;
            let c = f
                .commit(&[&prev], vec![("doc.docx", fi)], &format!("Commit {i}"))
                .await;
            all_commits.push(c.clone());
            prev = c;
        }

        let head = prev;
        let archive_path = std::env::temp_dir().join(format!(
            "test-archive-deep-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: head.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        assert!(archive_path.is_file());

        // Stream verification
        let file = std::fs::File::open(&archive_path).unwrap();
        let summary = verify_archive_stream(
            file,
            ArchiveLimits::default(),
            Some(&head),
            Some(DocumentId(f.project)),
        )
        .unwrap();
        assert_eq!(summary.head, head);
        assert_eq!(summary.commits, 25);

        // Frame order inspection: commits must appear in dependency-first order
        let file2 = std::fs::File::open(&archive_path).unwrap();
        let mut reader = ArchiveReader::new(file2, ArchiveLimits::default());
        let mut seen_commits = Vec::new();
        while let Some(entry) = reader.next_entry().unwrap() {
            if let ArchiveEntry::Commit { address, .. } = entry {
                seen_commits.push(address);
            }
        }
        assert_eq!(seen_commits, all_commits);

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_export_shared_subgraphs_deduplicate_by_document_and_address() {
        use engine_core::repository::archive::{ArchiveEntry, ArchiveLimits, ArchiveReader};

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let doc2 = DocumentId(uuid::Uuid::new_v4());

        let f1 = f.file(doc1, &[(0, "Shared Doc1 content")]).await;
        let c1 = f
            .commit(&[], vec![("doc1.docx", f1.clone())], "Genesis")
            .await;

        let f2 = f.file(doc2, &[(0, "Doc2 content")]).await;
        let c2 = f
            .commit(
                &[&c1],
                vec![("doc1.docx", f1.clone()), ("doc2.docx", f2.clone())],
                "Add doc2 while doc1 unchanged",
            )
            .await;

        let c3 = f
            .commit(
                &[&c1, &c2],
                vec![("doc1.docx", f1.clone()), ("doc2.docx", f2.clone())],
                "Merge branch",
            )
            .await;

        let archive_path = std::env::temp_dir().join(format!(
            "test-archive-shared-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_path);

        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c3.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        let file = std::fs::File::open(&archive_path).unwrap();
        let mut reader = ArchiveReader::new(file, ArchiveLimits::default());
        let mut object_keys = Vec::new();
        while let Some(entry) = reader.next_entry().unwrap() {
            if let ArchiveEntry::Object {
                document, address, ..
            } = entry
            {
                object_keys.push((document, address));
            }
        }

        // Each distinct (document, address) must appear exactly once
        let mut set = std::collections::HashSet::new();
        for key in &object_keys {
            assert!(
                set.insert(key.clone()),
                "duplicate object in export: {:?}",
                key
            );
        }

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_export_corrupt_or_missing_rows_removes_incomplete_output() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "File 1")]).await;
        let c1 = f
            .commit(&[], vec![("doc1.docx", f1.clone())], "Genesis")
            .await;
        let f2 = f.file(doc1, &[(0, "File 2")]).await;
        let c2 = f
            .commit(&[&c1], vec![("doc1.docx", f2.clone())], "Child")
            .await;

        // 1. Missing dependency commit
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", f.path.display()))
            .await
            .unwrap();
        sqlx::query("drop trigger if exists commits_no_delete")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("delete from commits where address = ?")
            .bind(c1.as_str())
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;

        let archive_fail_commit = std::env::temp_dir().join(format!(
            "test-archive-fail-c-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_fail_commit);

        let err1 = run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_fail_commit.clone(),
            }),
        )
        .await
        .unwrap_err();

        assert!(
            err1.to_string().contains("dependency closure missing")
                || err1.to_string().contains("archive export failed")
        );
        assert!(
            !archive_fail_commit.exists(),
            "incomplete archive must be removed"
        );

        // 2. Corrupt object
        let f_b = Fixture::new().await;
        let doc_b = DocumentId(uuid::Uuid::new_v4());
        let fb1 = f_b.file(doc_b, &[(0, "Object content")]).await;
        let cb1 = f_b
            .commit(&[], vec![("doc.docx", fb1.clone())], "Genesis")
            .await;

        let pool_b = sqlx::SqlitePool::connect(&format!("sqlite://{}", f_b.path.display()))
            .await
            .unwrap();
        sqlx::query("drop trigger if exists objects_no_update")
            .execute(&pool_b)
            .await
            .unwrap();
        sqlx::query("update objects set bytes = x'cafebabe' where document = ? and address = ?")
            .bind(doc_b.0.to_string())
            .bind(fb1.state.as_str())
            .execute(&pool_b)
            .await
            .unwrap();
        pool_b.close().await;

        let archive_fail_obj = std::env::temp_dir().join(format!(
            "test-archive-fail-o-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_fail_obj);

        let err2 = run(
            f_b.path.clone(),
            f_b.project,
            Action::Archive(ArchiveAction::Export {
                head: cb1.as_str().to_string(),
                since: None,
                out: archive_fail_obj.clone(),
            }),
        )
        .await
        .unwrap_err();

        assert!(
            err2.to_string().contains("hash mismatch")
                || err2.to_string().contains("archive export failed")
        );
        assert!(
            !archive_fail_obj.exists(),
            "incomplete archive must be removed"
        );

        f.finish().await;
        f_b.finish().await;
    }

    #[tokio::test]
    async fn archive_export_large_synthetic_payload_set_streamed() {
        use engine_core::repository::archive::{verify_archive_stream, ArchiveLimits};

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        // Create multiple large paragraphs (synthetic payloads)
        let large_text = "Dynodoc streaming archive export test string. ".repeat(500); // ~23 KB per entry
        let f1 = f
            .file(
                doc1,
                &[
                    (0, &large_text),
                    (1, &large_text),
                    (2, &large_text),
                    (3, &large_text),
                ],
            )
            .await;
        let c1 = f
            .commit(&[], vec![("large.docx", f1)], "Commit with large payload")
            .await;

        let archive_out = std::env::temp_dir().join(format!(
            "test-archive-large-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&archive_out);

        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: archive_out.clone(),
            }),
        )
        .await
        .unwrap();

        assert!(archive_out.is_file());
        let meta = std::fs::metadata(&archive_out).unwrap();
        assert!(meta.len() > 30_000, "archive should be sizable");

        // Verify the entire streamed archive
        let file = std::fs::File::open(&archive_out).unwrap();
        let summary = verify_archive_stream(
            file,
            ArchiveLimits::default(),
            Some(&c1),
            Some(DocumentId(f.project)),
        )
        .unwrap();
        assert_eq!(summary.head, c1);
        assert_eq!(summary.commits, 1);
        assert!(summary.objects >= 1);

        let _ = std::fs::remove_file(&archive_out);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_export_incremental_size_reduction_and_omitted_objects() {
        use engine_core::repository::archive::{
            verify_archive_stream, ArchiveEntry, ArchiveLimits, ArchiveReader,
        };

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let doc2 = DocumentId(uuid::Uuid::new_v4());

        // c1: Genesis with doc1 and doc2 (sizable payloads)
        let large_doc2 = "Large doc2 content for archive base. ".repeat(200);
        let f1_v1 = f.file(doc1, &[(0, "Doc 1 Genesis content")]).await;
        let f2_v1 = f.file(doc2, &[(0, &large_doc2)]).await;
        let c1 = f
            .commit(
                &[],
                vec![("doc1.docx", f1_v1.clone()), ("doc2.docx", f2_v1.clone())],
                "Genesis c1",
            )
            .await;

        // c2: Edit doc1, keep doc2 untouched
        let f1_v2 = f.file(doc1, &[(0, "Doc 1 Second version")]).await;
        let c2 = f
            .commit(
                &[&c1],
                vec![("doc1.docx", f1_v2.clone()), ("doc2.docx", f2_v1.clone())],
                "Edit doc1 c2",
            )
            .await;

        // c3: Edit doc1 again, keep doc2 untouched
        let f1_v3 = f.file(doc1, &[(0, "Doc 1 Third version")]).await;
        let c3 = f
            .commit(
                &[&c2],
                vec![("doc1.docx", f1_v3.clone()), ("doc2.docx", f2_v1.clone())],
                "Edit doc1 c3",
            )
            .await;

        // 1. Full export of c3
        let full_out = std::env::temp_dir().join(format!(
            "test-archive-full-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&full_out);
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c3.as_str().to_string(),
                since: None,
                out: full_out.clone(),
            }),
        )
        .await
        .unwrap();

        let full_summary = verify_archive_stream(
            std::fs::File::open(&full_out).unwrap(),
            ArchiveLimits::default(),
            Some(&c3),
            Some(DocumentId(f.project)),
        )
        .unwrap();
        assert_eq!(full_summary.commits, 3);
        assert_eq!(full_summary.since, None);

        // 2. Incremental export of c3 since c1
        let incr_out = std::env::temp_dir().join(format!(
            "test-archive-incr-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&incr_out);
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c3.as_str().to_string(),
                since: Some(c1.as_str().to_string()),
                out: incr_out.clone(),
            }),
        )
        .await
        .unwrap();

        let incr_summary = verify_archive_stream(
            std::fs::File::open(&incr_out).unwrap(),
            ArchiveLimits::default(),
            Some(&c3),
            Some(DocumentId(f.project)),
        )
        .unwrap();
        assert_eq!(incr_summary.commits, 2); // c2 and c3 only
        assert_eq!(incr_summary.since, Some(c1.clone()));
        // Review patch: the CLI's offline verifier fails closed on a delta, so it is never
        // reported as a verified complete history (audit F-05).
        let err =
            super::super::archive_verify(incr_out.clone(), f.project, c3.as_str().to_string())
                .await
                .unwrap_err();
        assert!(
            err.to_string()
                .contains("incremental archive requires target repository"),
            "{err}"
        );

        // Assert size reduction
        let full_len = std::fs::metadata(&full_out).unwrap().len();
        let incr_len = std::fs::metadata(&incr_out).unwrap().len();
        assert!(
            incr_len < full_len,
            "incremental export ({incr_len} bytes) should be smaller than full export ({full_len} bytes)"
        );

        // Verify stream of incremental archive
        let file = std::fs::File::open(&incr_out).unwrap();
        let summary = verify_archive_stream(
            file,
            ArchiveLimits::default(),
            Some(&c3),
            Some(DocumentId(f.project)),
        )
        .unwrap();
        assert_eq!(summary.head, c3);
        assert_eq!(summary.since, Some(c1.clone()));
        assert_eq!(summary.commits, 2);

        // Inspect frame-by-frame: doc2 objects must NOT appear in incremental archive
        let file2 = std::fs::File::open(&incr_out).unwrap();
        let mut reader = ArchiveReader::new(file2, ArchiveLimits::default());
        let mut seen_commits = Vec::new();
        let mut seen_docs = std::collections::HashSet::new();

        while let Some(entry) = reader.next_entry().unwrap() {
            match entry {
                ArchiveEntry::Header { since, .. } => {
                    assert_eq!(since, Some(c1.clone()));
                }
                ArchiveEntry::Object { document, .. } => {
                    seen_docs.insert(document);
                }
                ArchiveEntry::Commit { address, .. } => {
                    seen_commits.push(address);
                }
                ArchiveEntry::Footer(s) => {
                    assert_eq!(s.since, Some(c1.clone()));
                }
            }
        }

        assert_eq!(seen_commits, vec![c2, c3]);
        assert!(
            !seen_docs.contains(&doc2),
            "doc2 objects are completely in base closure and must NOT be emitted"
        );

        let _ = std::fs::remove_file(&full_out);
        let _ = std::fs::remove_file(&incr_out);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_export_incremental_empty_delta() {
        use engine_core::repository::archive::{verify_archive_stream, ArchiveLimits};

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        let empty_out = std::env::temp_dir().join(format!(
            "test-archive-empty-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&empty_out);

        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: Some(c1.as_str().to_string()),
                out: empty_out.clone(),
            }),
        )
        .await
        .unwrap();

        // Verify stream
        let file = std::fs::File::open(&empty_out).unwrap();
        let summary = verify_archive_stream(
            file,
            ArchiveLimits::default(),
            Some(&c1),
            Some(DocumentId(f.project)),
        )
        .unwrap();
        assert_eq!(summary.commits, 0);
        assert_eq!(summary.objects, 0);
        assert_eq!(summary.head, c1);
        assert_eq!(summary.since, Some(c1));

        let _ = std::fs::remove_file(&empty_out);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_export_incremental_disjoint_and_missing_since_fail_closed() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        // Forking branches: c1 -> c2_a (branch A) and c1 -> c2_b (branch B)
        let f1 = f.file(doc1, &[(0, "Base")]).await;
        let c1 = f.commit(&[], vec![("doc.docx", f1)], "Genesis").await;

        let f2_a = f.file(doc1, &[(0, "Branch A")]).await;
        let c2_a = f.commit(&[&c1], vec![("doc.docx", f2_a)], "Branch A").await;

        let f2_b = f.file(doc1, &[(0, "Branch B")]).await;
        let c2_b = f.commit(&[&c1], vec![("doc.docx", f2_b)], "Branch B").await;

        // 1. Disjoint ancestry: c2_b is NOT a descendant of c2_a
        let disjoint_out = std::env::temp_dir().join(format!(
            "test-archive-disjoint-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&disjoint_out);

        let err1 = run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c2_b.as_str().to_string(),
                since: Some(c2_a.as_str().to_string()),
                out: disjoint_out.clone(),
            }),
        )
        .await
        .unwrap_err();

        let err1_msg = format!("{err1:#}");
        assert!(
            err1_msg.contains("head is not a descendant of since"),
            "unexpected error message: {err1_msg}"
        );
        assert!(
            !disjoint_out.exists(),
            "incomplete output file must be removed on failure"
        );

        // 2. Missing since commit
        let missing_out = std::env::temp_dir().join(format!(
            "test-archive-missing-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&missing_out);

        let fake_since = "9999999999999999999999999999999999999999999999999999999999999999";
        let err2 = run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: Some(fake_since.to_string()),
                out: missing_out.clone(),
            }),
        )
        .await
        .unwrap_err();

        let err2_msg = format!("{err2:#}");
        assert!(
            err2_msg.contains("since commit missing"),
            "unexpected error message: {err2_msg}"
        );
        assert!(
            !missing_out.exists(),
            "incomplete output file must be removed on failure"
        );

        f.finish().await;
    }

    #[tokio::test]
    async fn archive_import_incremental_missing_base_refusal_and_target_untouched() {
        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        let f1_v1 = f1.file(doc1, &[(0, "Genesis content")]).await;
        let c1 = f1
            .commit(&[], vec![("doc.docx", f1_v1)], "Genesis commit")
            .await;

        let f1_v2 = f1.file(doc1, &[(0, "Second revision content")]).await;
        let c2 = f1
            .commit(&[&c1], vec![("doc.docx", f1_v2)], "Delta commit")
            .await;

        let inc_archive = std::env::temp_dir().join(format!(
            "test-inc-missing-base-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&inc_archive);

        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: Some(c1.as_str().to_string()),
                out: inc_archive.clone(),
            }),
        )
        .await
        .unwrap();

        // 1. Target repository lacks c1 base commit (empty repo)
        let f2 = Fixture::with_project(f1.project).await;
        let inv_before = f2.repo.inventory(None, 10).await.unwrap();

        let err1 = run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: inc_archive.clone(),
                expect_head: c2.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();

        let err1_msg = format!("{err1:#}");
        assert!(
            err1_msg.contains("missing base commit"),
            "expected missing base refusal, got: {err1_msg}"
        );
        assert!(
            err1_msg.contains(c1.as_str()),
            "expected missing base commit address in error, got: {err1_msg}"
        );

        let inv_after = f2.repo.inventory(None, 10).await.unwrap();
        assert_eq!(
            inv_before, inv_after,
            "target repository must remain completely untouched on missing base refusal"
        );
        assert!(matches!(
            f2.repo.commit(&c2).await.unwrap_err(),
            engine_core::repository::Error::Missing(_)
        ));

        // 2. Absent destination path: must refuse and NOT create target database
        let absent_path =
            std::env::temp_dir().join(format!("dynodoc-absent-inc-{}.db", uuid::Uuid::new_v4()));
        assert!(!absent_path.exists());

        let err2 = run(
            absent_path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Import {
                file: inc_archive.clone(),
                expect_head: c2.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();

        let err2_msg = format!("{err2:#}");
        assert!(
            err2_msg.contains("missing base commit")
                || err2_msg.contains("requires target repository"),
            "expected missing base refusal on absent target, got: {err2_msg}"
        );
        assert!(
            !absent_path.exists(),
            "absent destination database must NOT be created on failure"
        );

        let _ = std::fs::remove_file(&inc_archive);
        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_import_incremental_bounds_the_base_and_refuses_a_tampered_base_commit() {
        use engine_core::repository::archive::{
            validate_and_stage_archive_with_target, ArchiveError, ArchiveLimits,
        };
        use sqlx::{sqlite::SqliteConnectOptions, ConnectOptions};

        let f1 = Fixture::new().await;
        let (doc1, doc2) = (
            DocumentId(uuid::Uuid::new_v4()),
            DocumentId(uuid::Uuid::new_v4()),
        );
        let v1 = f1.file(doc1, &[(0, "Genesis doc1")]).await;
        let w1 = f1.file(doc2, &[(0, "Genesis doc2")]).await;
        let c1 = f1
            .commit(
                &[],
                vec![("doc1.docx", v1), ("doc2.docx", w1.clone())],
                "Genesis",
            )
            .await;
        let v2 = f1.file(doc1, &[(0, "Updated doc1")]).await;
        let c2 = f1
            .commit(&[&c1], vec![("doc1.docx", v2), ("doc2.docx", w1)], "Update")
            .await;
        let id = uuid::Uuid::new_v4();
        let base = std::env::temp_dir().join(format!("test-bound-base-{id}.dynoarc"));
        let delta = std::env::temp_dir().join(format!("test-bound-delta-{id}.dynoarc"));
        for (head, since, out) in [
            (&c1, None, &base),
            (&c2, Some(c1.as_str().to_string()), &delta),
        ] {
            run(
                f1.path.clone(),
                f1.project,
                Action::Archive(ArchiveAction::Export {
                    head: head.as_str().to_string(),
                    since,
                    out: out.clone(),
                }),
            )
            .await
            .unwrap();
        }
        let f2 = Fixture::with_project(f1.project).await;
        run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: base.clone(),
                expect_head: c1.as_str().to_string(),
            }),
        )
        .await
        .unwrap();

        // The base objects a delta needs count against the archive limits: unchanged doc2
        // comes from the target, so a limit equal to the archive's own objects trips.
        let stage = |limits| {
            validate_and_stage_archive_with_target(
                std::fs::File::open(&delta).unwrap(),
                limits,
                Some(&c2),
                Some(DocumentId(f2.project)),
                Some(&f2.repo),
            )
        };
        let staged = stage(ArchiveLimits::default()).await.unwrap();
        let tight = ArchiveLimits {
            max_objects: staged.objects.len(),
            ..ArchiveLimits::default()
        };
        drop(staged);
        let err = stage(tight).await.unwrap_err();
        assert!(matches!(err, ArchiveError::Limit(_)), "{err:?}");

        // A base commit whose stored height does not follow from its parents is not
        // trusted: the import is refused and the target is left as it was.
        let mut raw = SqliteConnectOptions::new()
            .filename(&f2.path)
            .connect()
            .await
            .unwrap();
        // As someone outside the repository's own immutability guard would.
        sqlx::query("drop trigger commits_no_update")
            .execute(&mut raw)
            .await
            .unwrap();
        sqlx::query("update commits set height=height+7 where address=?")
            .bind(c1.as_str())
            .execute(&mut raw)
            .await
            .unwrap();
        drop(raw);
        let before = f2.repo.inventory(None, 10).await.unwrap();
        let err = run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: delta.clone(),
                expect_head: c2.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("does not follow from its parents"),
            "{message}"
        );
        assert_eq!(f2.repo.inventory(None, 10).await.unwrap(), before);
        assert!(f2.repo.commit(&c2).await.is_err());

        let _ = std::fs::remove_file(&base);
        let _ = std::fs::remove_file(&delta);
        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_import_incremental_matching_base_success_and_redundant_zero_copy() {
        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let doc2 = DocumentId(uuid::Uuid::new_v4());
        let doc3 = DocumentId(uuid::Uuid::new_v4());

        // c1: doc1 and doc2
        let f1_v1 = f1.file(doc1, &[(0, "Genesis doc1")]).await;
        let f2_v1 = f1.file(doc2, &[(0, "Genesis doc2")]).await;
        let c1 = f1
            .commit(
                &[],
                vec![("doc1.docx", f1_v1.clone()), ("doc2.docx", f2_v1.clone())],
                "Genesis commit",
            )
            .await;

        // c2: doc1 modified, doc2 unchanged
        let f1_v2 = f1.file(doc1, &[(0, "Updated doc1")]).await;
        let c2 = f1
            .commit(
                &[&c1],
                vec![("doc1.docx", f1_v2.clone()), ("doc2.docx", f2_v1.clone())],
                "Update doc1",
            )
            .await;

        // c3: doc3 added, doc1 and doc2 unchanged
        let f3_v1 = f1.file(doc3, &[(0, "Added doc3")]).await;
        let c3 = f1
            .commit(
                &[&c2],
                vec![
                    ("doc1.docx", f1_v2.clone()),
                    ("doc2.docx", f2_v1.clone()),
                    ("doc3.docx", f3_v1.clone()),
                ],
                "Add doc3",
            )
            .await;

        let base_archive =
            std::env::temp_dir().join(format!("test-inc-base-{}.dynoarc", uuid::Uuid::new_v4()));
        let inc_archive =
            std::env::temp_dir().join(format!("test-inc-delta-{}.dynoarc", uuid::Uuid::new_v4()));
        let _ = std::fs::remove_file(&base_archive);
        let _ = std::fs::remove_file(&inc_archive);

        // Export full base archive at c1
        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: None,
                out: base_archive.clone(),
            }),
        )
        .await
        .unwrap();

        // Export incremental archive: c1 -> c3
        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c3.as_str().to_string(),
                since: Some(c1.as_str().to_string()),
                out: inc_archive.clone(),
            }),
        )
        .await
        .unwrap();

        // Target repository f2: import base archive first
        let f2 = Fixture::with_project(f1.project).await;

        run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: base_archive.clone(),
                expect_head: c1.as_str().to_string(),
            }),
        )
        .await
        .unwrap();

        // Set a head ref on f2 pointing to c1 to verify ref invariance later
        f2.repo.compare_and_swap("main", None, &c1).await.unwrap();
        assert_eq!(
            f2.repo.head("main").await.unwrap().map(|h| h.commit),
            Some(c1.clone())
        );

        // Now import incremental archive into f2
        run(
            f2.path.clone(),
            f2.project,
            Action::Archive(ArchiveAction::Import {
                file: inc_archive.clone(),
                expect_head: c3.as_str().to_string(),
            }),
        )
        .await
        .unwrap();

        // 1. Verify all commits are present in f2
        let read_c1 = f2.repo.commit(&c1).await.unwrap();
        assert_eq!(read_c1.commit.message, "Genesis commit");
        let read_c2 = f2.repo.commit(&c2).await.unwrap();
        assert_eq!(read_c2.commit.message, "Update doc1");
        let read_c3 = f2.repo.commit(&c3).await.unwrap();
        assert_eq!(read_c3.commit.message, "Add doc3");

        // 2. Verify all file states reconstructed correctly
        let state_doc1_v1 = f2.repo.read_state(doc1, &f1_v1.state).await.unwrap();
        assert_eq!(state_doc1_v1, paragraphs(&[(0, "Genesis doc1")]));
        let state_doc1_v2 = f2.repo.read_state(doc1, &f1_v2.state).await.unwrap();
        assert_eq!(state_doc1_v2, paragraphs(&[(0, "Updated doc1")]));

        // doc2 was only committed at c1 and unchanged through c3:
        let state_doc2 = f2.repo.read_state(doc2, &f2_v1.state).await.unwrap();
        assert_eq!(state_doc2, paragraphs(&[(0, "Genesis doc2")]));

        let state_doc3 = f2.repo.read_state(doc3, &f3_v1.state).await.unwrap();
        assert_eq!(state_doc3, paragraphs(&[(0, "Added doc3")]));

        // 3. Target ref invariance: main branch still points to c1!
        assert_eq!(
            f2.repo.head("main").await.unwrap().map(|h| h.commit),
            Some(c1.clone()),
            "archive import must NEVER move branch heads or pins"
        );

        // 4. Redundant import: second import must succeed with zero-copy!
        let staged_again =
            engine_core::repository::archive::validate_and_stage_archive_with_target(
                std::fs::File::open(&inc_archive).unwrap(),
                engine_core::repository::archive::ArchiveLimits::default(),
                Some(&c3),
                Some(DocumentId(f2.project)),
                Some(&f2.repo),
            )
            .await
            .unwrap();

        let redundant_summary =
            engine_core::repository::archive::import_archive(&f2.repo, &staged_again)
                .await
                .unwrap();

        assert_eq!(
            redundant_summary.objects_imported, 0,
            "redundant import must copy 0 objects (zero-copy)"
        );
        assert_eq!(
            redundant_summary.commits_imported, 0,
            "redundant import must copy 0 commits (zero-copy)"
        );
        assert_eq!(redundant_summary.total_commits, 2);
        assert!(redundant_summary.total_objects > 0);

        let _ = std::fs::remove_file(&base_archive);
        let _ = std::fs::remove_file(&inc_archive);
        f1.finish().await;
        f2.finish().await;
    }

    #[tokio::test]
    async fn archive_import_incremental_empty_delta_success() {
        let f1 = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1_v1 = f1.file(doc1, &[(0, "Content")]).await;
        let c1 = f1.commit(&[], vec![("doc.docx", f1_v1)], "Genesis").await;

        let empty_archive = std::env::temp_dir().join(format!(
            "test-inc-empty-delta-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_file(&empty_archive);

        // Export empty delta: since == head == c1
        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Export {
                head: c1.as_str().to_string(),
                since: Some(c1.as_str().to_string()),
                out: empty_archive.clone(),
            }),
        )
        .await
        .unwrap();

        // Import empty delta into f1 (which has c1)
        run(
            f1.path.clone(),
            f1.project,
            Action::Archive(ArchiveAction::Import {
                file: empty_archive.clone(),
                expect_head: c1.as_str().to_string(),
            }),
        )
        .await
        .unwrap();

        let _ = std::fs::remove_file(&empty_archive);
        f1.finish().await;
    }

    #[tokio::test]
    async fn archive_preflight_rejects_invalid_typed_root_and_leaves_target_untouched() {
        use engine_core::repository::archive::ArchiveWriter;

        let project_id = uuid::Uuid::new_v4();
        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        // Create a real file to obtain a valid typed child node (which is a valid stored object
        // that passes validate_stored and references, but is NOT an Object::State root).
        let f_init = Fixture::with_project(project_id).await;
        let f1 = f_init.file(doc1, &[(0, "Hello world")]).await;
        let p_root = f_init
            .repo
            .object(&ObjectKey {
                document: doc1,
                address: f1.state.clone(),
            })
            .await
            .unwrap();
        let children =
            engine_core::shared_checkpoint::references(&f1.state, &p_root.bytes).unwrap();
        let child_addr = children[0].clone();
        let p_child = f_init
            .repo
            .object(&ObjectKey {
                document: doc1,
                address: child_addr.clone(),
            })
            .await
            .unwrap();
        f_init.finish().await;

        // Sign a commit referencing this child node (not a State root) as the file's state
        let mut files = BTreeMap::new();
        files.insert(
            "doc.docx".to_string(),
            engine_core::repository::FileEntry {
                document: doc1,
                state: child_addr.clone(),
            },
        );
        let commit = engine_core::repository::Commit {
            sealed: None,
            zk_delta: None,
            version: 1,
            project: project_id,
            parents: vec![],
            authored_at_ms: 1700000000000,
            author_key: String::new(),
            files,
            project_resolutions: Vec::new(),
            relocations: Vec::new(),
            merge_policy: None,
            same_file_resolutions: Vec::new(),
            recovery: None,
            message: "Commit with non-state typed root".into(),
        };
        let signed = SignedCommit::sign(commit, &key).unwrap();
        let head = signed.verify().unwrap();

        // Write a complete DYNOARC archive with valid footer
        let archive_path = std::env::temp_dir().join(format!(
            "test-preflight-invalid-typed-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut writer = ArchiveWriter::new(file).unwrap();
        writer
            .write_header(1, DocumentId(project_id), head.clone())
            .unwrap();
        writer
            .write_object(doc1, child_addr.clone(), &p_child.bytes)
            .unwrap();
        writer.write_commit(&signed).unwrap();
        writer.finish().unwrap();

        // 1. Standalone archive-verify MUST reject during semantic preflight
        let err_verify = super::super::archive_verify(
            archive_path.clone(),
            project_id,
            head.as_str().to_string(),
        )
        .await
        .unwrap_err();
        assert!(
            err_verify.to_string().contains("semantic preflight")
                || err_verify
                    .to_string()
                    .contains("archive verification failed")
        );

        // 2. Archive-import into an absent destination MUST fail AND leave absent target absent
        let absent_target =
            std::env::temp_dir().join(format!("test-absent-target-{}.db", uuid::Uuid::new_v4()));
        assert!(!absent_target.exists());

        let err_import = run(
            absent_target.clone(),
            project_id,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: head.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();
        assert!(err_import.to_string().contains("archive validation failed"));
        assert!(
            !absent_target.exists(),
            "absent target must remain absent after preflight rejection"
        );

        // 3. Archive-import into an existing destination MUST leave existing target unchanged
        let f_existing = Fixture::with_project(project_id).await;
        let existing_inv_before = f_existing.repo.inventory(None, 10).await.unwrap();

        let err_import2 = run(
            f_existing.path.clone(),
            f_existing.project,
            Action::Archive(ArchiveAction::Import {
                file: archive_path.clone(),
                expect_head: head.as_str().to_string(),
            }),
        )
        .await
        .unwrap_err();
        assert!(err_import2
            .to_string()
            .contains("archive validation failed"));

        let existing_inv_after = f_existing.repo.inventory(None, 10).await.unwrap();
        assert_eq!(
            existing_inv_before, existing_inv_after,
            "existing target repository must remain completely unchanged"
        );

        let _ = std::fs::remove_file(&archive_path);
        f_existing.finish().await;
    }

    #[tokio::test]
    async fn archive_preflight_rejects_false_recovery_evidence() {
        use engine_core::repository::archive::ArchiveWriter;

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Base")]).await;
        let c1 = f.commit(&[], vec![("doc.docx", f1.clone())], "Base").await;

        let f2 = f.file(doc1, &[(0, "Modified")]).await;
        let c2 = f
            .commit(&[&c1], vec![("doc.docx", f2.clone())], "Modified")
            .await;

        let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();

        // Sign a commit claiming to revert c2, but providing false/falsified file content
        let f_fake = f.file(doc1, &[(0, "False content")]).await;
        let commit = engine_core::repository::Commit {
            sealed: None,
            zk_delta: None,
            version: 2,
            project: f.project,
            parents: vec![c2.clone()],
            authored_at_ms: 1700000000000,
            author_key: String::new(),
            files: {
                let mut map = BTreeMap::new();
                map.insert("doc.docx".to_string(), f_fake.clone());
                map
            },
            project_resolutions: Vec::new(),
            relocations: Vec::new(),
            merge_policy: None,
            same_file_resolutions: Vec::new(),
            recovery: Some(engine_core::repository::recovery::Source {
                kind: engine_core::repository::recovery::Kind::Revert,
                commit: c2.clone(),
                mainline: None,
            }),
            message: "Commit with false recovery".into(),
        };
        let signed = SignedCommit::sign(commit, &key).unwrap();
        let head = signed.verify().unwrap();

        let archive_path = std::env::temp_dir().join(format!(
            "test-preflight-false-recovery-{}.dynoarc",
            uuid::Uuid::new_v4()
        ));
        let file = std::fs::File::create(&archive_path).unwrap();
        let mut writer = ArchiveWriter::new(file).unwrap();
        writer
            .write_header(1, DocumentId(f.project), head.clone())
            .unwrap();

        // Write objects for f1, f2, and f_fake
        let p1 = f
            .repo
            .object(&ObjectKey {
                document: doc1,
                address: f1.state.clone(),
            })
            .await
            .unwrap();
        writer
            .write_object(doc1, f1.state.clone(), &p1.bytes)
            .unwrap();

        let p2 = f
            .repo
            .object(&ObjectKey {
                document: doc1,
                address: f2.state.clone(),
            })
            .await
            .unwrap();
        writer
            .write_object(doc1, f2.state.clone(), &p2.bytes)
            .unwrap();

        let p_fake = f
            .repo
            .object(&ObjectKey {
                document: doc1,
                address: f_fake.state.clone(),
            })
            .await
            .unwrap();
        writer
            .write_object(doc1, f_fake.state.clone(), &p_fake.bytes)
            .unwrap();

        let signed_c1 = f.repo.commit(&c1).await.unwrap();
        writer.write_commit(&signed_c1).unwrap();
        let signed_c2 = f.repo.commit(&c2).await.unwrap();
        writer.write_commit(&signed_c2).unwrap();
        writer.write_commit(&signed).unwrap();
        writer.finish().unwrap();

        let err = super::super::archive_verify(
            archive_path.clone(),
            f.project,
            head.as_str().to_string(),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("semantic preflight")
                || err.to_string().contains("archive verification failed")
        );

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[test]
    fn log_arguments_parse_and_validate() {
        let command = Action::augment_subcommands(Command::new("repository").no_binary_name(true));
        let parse = |args: &[&str]| {
            let matches = command.clone().try_get_matches_from(args).unwrap();
            Action::from_arg_matches(&matches).unwrap()
        };
        assert!(matches!(
            parse(&["log"]),
            Action::Log {
                commit: None,
                limit: None,
                cursor: None,
                all: false
            }
        ));
        assert!(matches!(
            parse(&["log", "abc"]),
            Action::Log {
                commit: Some(commit),
                limit: None,
                cursor: None,
                all: false
            } if commit == "abc"
        ));
        assert!(matches!(
            parse(&["log", "abc", "--limit", "25", "--cursor", "def", "--all"]),
            Action::Log {
                commit: Some(commit),
                limit: Some(25),
                cursor: Some(cur),
                all: true
            } if commit == "abc" && cur == "def"
        ));
        let full_cli = Cli::try_parse_from([
            "dynodoc", "repo", "log", "abc", "--limit", "25", "--cursor", "def", "--all", "--json",
        ])
        .unwrap();
        assert!(full_cli.json);
    }

    #[tokio::test]
    async fn local_history_log_read_only_filesystem() {
        let f = Fixture::new().await;
        let doc = DocumentId(uuid::Uuid::new_v4());
        let f0 = f.file(doc, &[]).await;
        let c0 = f.commit(&[], vec![("a", f0)], "genesis").await;
        let f1 = f.file(doc, &[(0, "edit")]).await;
        let c1 = f.commit(&[&c0], vec![("a", f1)], "second").await;
        f.repo.close().await;

        let path = f.path.clone();
        let project = f.project;

        // Set file permissions to read-only (0o444)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        }

        // Run log on read-only database
        run(
            path.clone(),
            project,
            Action::Log {
                commit: Some(c1.as_str().to_string()),
                limit: None,
                cursor: None,
                all: false,
            },
        )
        .await
        .unwrap();

        // Restore write permissions before cleanup
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }

        remove_test_database(&path).await.unwrap();
    }

    #[tokio::test]
    async fn local_history_log_missing_database() {
        let missing =
            std::env::temp_dir().join(format!("dynodoc-missing-{}.sqlite", uuid::Uuid::new_v4()));
        let project = uuid::Uuid::new_v4();
        let err = run(
            missing.clone(),
            project,
            Action::Log {
                commit: Some("1".repeat(64)),
                limit: None,
                cursor: None,
                all: false,
            },
        )
        .await;
        assert!(err.is_err());
        assert!(!missing.exists(), "missing database must never be created");
    }

    #[tokio::test]
    async fn local_history_log_schemas_1_2_3_fixtures() {
        let f = Fixture::new().await;
        let doc = DocumentId(uuid::Uuid::new_v4());
        let f0 = f.file(doc, &[]).await;
        let c0 = f.commit(&[], vec![("a", f0)], "c0").await;
        let path = f.path.clone();
        let project = f.project;
        f.repo.close().await;

        for schema_ver in [1i64, 2i64, 3i64] {
            // Update version in local_meta
            {
                let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
                    .await
                    .unwrap();
                sqlx::query("update local_meta set version=?")
                    .bind(schema_ver)
                    .execute(&pool)
                    .await
                    .unwrap();
                pool.close().await;
            }

            // Run Action::Log
            run(
                path.clone(),
                project,
                Action::Log {
                    commit: Some(c0.as_str().to_string()),
                    limit: None,
                    cursor: None,
                    all: false,
                },
            )
            .await
            .unwrap();

            // Verify version is unchanged (never auto-upgraded by read_only)
            {
                let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
                    .await
                    .unwrap();
                let ver: i64 = sqlx::query_scalar("select version from local_meta")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                assert_eq!(ver, schema_ver, "schema version must not be upgraded");
                pool.close().await;
            }
        }

        // Schema 6 (unsupported; 5 is the local-base ZK schema) must fail rather than proceed
        {
            let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
                .await
                .unwrap();
            sqlx::query("update local_meta set version=6")
                .execute(&pool)
                .await
                .unwrap();
            pool.close().await;
        }

        let err = run(
            path.clone(),
            project,
            Action::Log {
                commit: Some(c0.as_str().to_string()),
                limit: None,
                cursor: None,
                all: false,
            },
        )
        .await;
        assert!(err.is_err(), "unsupported schema version must fail");

        remove_test_database(&path).await.unwrap();
    }

    #[tokio::test]
    async fn local_history_log_merge_recovery_and_cursor_validation() {
        let f = Fixture::new().await;
        let doc = DocumentId(uuid::Uuid::new_v4());
        let f0 = f.file(doc, &[]).await;
        let c0 = f.commit(&[], vec![("a", f0)], "c0 genesis").await;

        let f1a = f.file(doc, &[(0, "branch a")]).await;
        let c1a = f.commit(&[&c0], vec![("a", f1a)], "c1a mainline").await;

        let f1b = f.file(doc, &[(1, "branch b")]).await;
        let c1b = f.commit(&[&c0], vec![("a", f1b)], "c1b side branch").await;

        let f2 = f.file(doc, &[(0, "branch a"), (1, "branch b")]).await;
        let c2 = f
            .commit(&[&c1a, &c1b], vec![("a", f2.clone())], "c2 merge")
            .await;

        // Commit 3: recovery commit onto c2
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let plan = f
            .repo
            .plan_recovery(
                engine_core::repository::recovery::Kind::Revert,
                &c1b,
                &c2,
                None,
            )
            .await
            .unwrap();
        let resolutions: BTreeMap<String, Option<FileEntry>> = plan
            .changes
            .conflicts
            .iter()
            .map(|c| (c.path.clone(), Some(f2.clone())))
            .collect();
        let c3_commit = plan
            .resolve(&resolutions, 1_700_000_003_000, "c3 recovery".to_string())
            .unwrap();
        let c3 = f
            .repo
            .import_commit(&SignedCommit::sign(c3_commit, &key).unwrap())
            .await
            .unwrap();

        // 1. Full chain traversal follows first-parent spine: c3 -> c2 -> c1a -> c0
        let full = local_log(&f.repo, f.project, &c3, None, None, true)
            .await
            .unwrap();
        assert_eq!(full.head, c3);
        assert_eq!(full.entries.len(), 4);
        assert_eq!(full.entries[0].address, c3);
        assert_eq!(full.entries[1].address, c2);
        assert_eq!(full.entries[2].address, c1a);
        assert_eq!(full.entries[3].address, c0);
        // c1b is never visited on first-parent traversal
        assert!(!full.entries.iter().any(|e| e.address == c1b));

        // Format checks: c2 has 2 parents -> Merge: c1a c1b
        let text = format_local_log_text(&full);
        assert!(text.contains(&format!("Merge: {} {}", c1a.as_str(), c1b.as_str())));
        assert!(text.contains("Note: First-parent history is not an exhaustive DAG traversal or independent proof of completeness."));

        let json_val = format_local_log_json(&full).unwrap();
        assert_eq!(json_val["first_parent_history"], true);
        assert_eq!(json_val["entries"].as_array().unwrap().len(), 4);

        // 2. Single bounded page
        let page1 = local_log(&f.repo, f.project, &c3, Some(2), None, false)
            .await
            .unwrap();
        assert_eq!(page1.entries.len(), 2);
        assert_eq!(page1.entries[0].address, c3);
        assert_eq!(page1.entries[1].address, c2);
        assert!(page1.more);
        assert_eq!(page1.next_cursor.as_deref(), Some(c1a.as_str()));

        // 3. Continuation from valid cursor c1a
        let cont = local_log(&f.repo, f.project, &c3, Some(2), Some(&c1a), false)
            .await
            .unwrap();
        assert_eq!(cont.head, c3); // Head is the original commit requested
        assert_eq!(cont.entries.len(), 2);
        assert_eq!(cont.entries[0].address, c1a);
        assert_eq!(cont.entries[1].address, c0);
        assert!(!cont.more);
        assert_eq!(cont.next_cursor, None);

        // 4. Bad cursors:
        // a) Cursor equals head (loop)
        let err_loop = local_log(&f.repo, f.project, &c3, None, Some(&c3), false)
            .await
            .unwrap_err();
        assert!(err_loop.to_string().contains("cursor loop detected"));

        // b) Cursor on secondary branch c1b (not on first-parent chain)
        let err_side = local_log(&f.repo, f.project, &c3, None, Some(&c1b), false)
            .await
            .unwrap_err();
        assert!(err_side
            .to_string()
            .contains("continuation cursor is not on the first-parent chain"));

        // c) Nonexistent cursor
        let non_existent = Address::try_from("f".repeat(64)).unwrap();
        let err_none = local_log(&f.repo, f.project, &c3, None, Some(&non_existent), false)
            .await
            .unwrap_err();
        assert!(err_none
            .to_string()
            .contains("continuation cursor is not on the first-parent chain"));

        // 5. Database immutability: record snapshot, run action, verify unchanged
        let (path, project) = (f.path.clone(), f.project);
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let snapshot = || {
            (
                std::fs::read(&path).unwrap(),
                std::fs::read(&wal).unwrap_or_default(),
            )
        };
        let before = snapshot();
        run(
            path.clone(),
            project,
            Action::Log {
                commit: Some(c3.as_str().to_string()),
                limit: Some(2),
                cursor: None,
                all: false,
            },
        )
        .await
        .unwrap();
        assert!(
            snapshot() == before,
            "log action must not mutate the database or WAL"
        );

        f.finish().await;
    }

    #[tokio::test]
    async fn archive_recovery_preflight_clean_cherry_pick() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        let doc2 = DocumentId(uuid::Uuid::new_v4());
        let f2 = f.file(doc2, &[(0, "Feature")]).await;
        let c2 = f
            .commit(
                &[&c1],
                vec![("doc.docx", f1), ("feature.docx", f2)],
                "Feature",
            )
            .await;

        f.repo.compare_and_swap("main", None, &c1).await.unwrap();

        let archive_path = f.path.with_extension("archive-preflight-clean.dynoarc");
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        // 1. Direct plan check
        let file = std::fs::File::open(&archive_path).unwrap();
        let report = f
            .repo
            .plan_archive_recovery_preflight(
                file,
                engine_core::repository::archive::ArchiveLimits::default(),
                engine_core::repository::recovery::Kind::CherryPick,
                &c2,
                None,
                Some("main"),
                None,
            )
            .await
            .unwrap();
        assert!(report.feasible);
        assert!(report.conflicts.is_empty());
        assert_eq!(report.modified_paths.len(), 1);
        assert_eq!(report.modified_paths[0].path, "feature.docx");

        // 2. Action CLI execution
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::RecoveryPreflight {
                file: archive_path.clone(),
                kind: RecoveryKind::CherryPick,
                source: c2.as_str().to_string(),
                onto: None,
                branch: "main".to_string(),
                mainline: None,
            }),
        )
        .await
        .unwrap();

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_recovery_preflight_conflicting_change_detection() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        let f2 = f.file(doc1, &[(0, "Genesis"), (1, "Branch A")]).await;
        let c2 = f.commit(&[&c1], vec![("doc.docx", f2)], "Branch A").await;

        let f3 = f.file(doc1, &[(0, "Genesis"), (1, "Branch B")]).await;
        let c3 = f.commit(&[&c1], vec![("doc.docx", f3)], "Branch B").await;

        f.repo.compare_and_swap("main", None, &c3).await.unwrap();

        let archive_path = f.path.with_extension("archive-preflight-conflict.dynoarc");
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        // 1. Direct plan check
        let file = std::fs::File::open(&archive_path).unwrap();
        let report = f
            .repo
            .plan_archive_recovery_preflight(
                file,
                engine_core::repository::archive::ArchiveLimits::default(),
                engine_core::repository::recovery::Kind::CherryPick,
                &c2,
                None,
                Some("main"),
                None,
            )
            .await
            .unwrap();
        assert!(!report.feasible);
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].path, "doc.docx");
        assert_eq!(
            report.conflicts[0].classification,
            engine_core::repository::recovery::ConflictClass::ContentConflict
        );

        // 2. Action CLI execution
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::RecoveryPreflight {
                file: archive_path.clone(),
                kind: RecoveryKind::CherryPick,
                source: c2.as_str().to_string(),
                onto: None,
                branch: "main".to_string(),
                mainline: None,
            }),
        )
        .await
        .unwrap();

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_recovery_preflight_absent_parent_refusal() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;
        f.repo.compare_and_swap("main", None, &c1).await.unwrap();

        // Create an external parent and child in memory without adding to f.repo
        let absent_parent = Address::try_from("11".repeat(32)).unwrap();
        let key = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap();
        let key_pair = ring::signature::Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let commit = Commit {
            version: 1,
            project: f.project,
            parents: vec![absent_parent.clone()],
            files: BTreeMap::new(),
            author_key: String::new(),
            authored_at_ms: 1_700_000_000_000,
            message: "Orphan recovery commit".into(),
            recovery: None,
            same_file_resolutions: Vec::new(),
            project_resolutions: Vec::new(),
            relocations: Vec::new(),
            merge_policy: None,
            sealed: None,
            zk_delta: None,
        };
        let signed = SignedCommit::sign(commit, &key_pair).unwrap();
        let source_addr = signed.commit.address().unwrap();

        let archive_path = f.path.with_extension("archive-preflight-absent.dynoarc");
        let mut file = std::fs::File::create(&archive_path).unwrap();
        let mut writer = engine_core::repository::archive::ArchiveWriter::new(&mut file).unwrap();
        writer
            .write_header_with_since(
                1,
                DocumentId(f.project),
                source_addr.clone(),
                Some(absent_parent.clone()),
            )
            .unwrap();
        writer.write_commit(&signed).unwrap();
        writer.finish().unwrap();

        let err = run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::RecoveryPreflight {
                file: archive_path.clone(),
                kind: RecoveryKind::CherryPick,
                source: source_addr.as_str().to_string(),
                onto: None,
                branch: "main".to_string(),
                mainline: None,
            }),
        )
        .await
        .unwrap_err();

        assert!(
            err.to_string().contains("absent")
                || err.to_string().contains("not found")
                || err.to_string().contains("failed")
                || err.to_string().contains(absent_parent.as_str()),
            "unexpected error message: {err}"
        );

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn archive_recovery_preflight_revert_and_database_immutability() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        let doc2 = DocumentId(uuid::Uuid::new_v4());
        let f2 = f.file(doc2, &[(0, "Feature")]).await;
        let c2 = f
            .commit(
                &[&c1],
                vec![("doc.docx", f1), ("feature.docx", f2)],
                "Feature",
            )
            .await;

        f.repo.compare_and_swap("main", None, &c2).await.unwrap();

        let archive_path = f.path.with_extension("archive-preflight-revert.dynoarc");
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        // Database immutability: record snapshot, run action, verify unchanged
        let (path, project) = (f.path.clone(), f.project);
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let snapshot = || {
            (
                std::fs::read(&path).unwrap(),
                std::fs::read(&wal).unwrap_or_default(),
            )
        };
        let before = snapshot();

        run(
            path.clone(),
            project,
            Action::Archive(ArchiveAction::RecoveryPreflight {
                file: archive_path.clone(),
                kind: RecoveryKind::Revert,
                source: c2.as_str().to_string(),
                onto: None,
                branch: "main".to_string(),
                mainline: None,
            }),
        )
        .await
        .unwrap();

        assert_eq!(
            snapshot(),
            before,
            "archive-recovery-preflight must not mutate the database or WAL"
        );

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn historical_diff_identical_commit_noop() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        let report = f
            .repo
            .historical_diff(&c1, "doc.docx", &c1, "doc.docx")
            .await
            .unwrap();

        assert!(report.is_identical);
        assert!(report.unified_diff.is_empty());
        assert!(report.node_changes.is_empty());

        // Test CLI execution
        run(
            f.path.clone(),
            f.project,
            Action::HistoricalDiff {
                commit_a: c1.as_str().to_string(),
                path_a: None,
                commit_b: c1.as_str().to_string(),
                path_b: None,
                path: Some("doc.docx".to_string()),
                archive: None,
            },
        )
        .await
        .unwrap();

        f.finish().await;
    }

    #[tokio::test]
    async fn historical_diff_text_modification() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Original Content")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        let f2 = f.file(doc1, &[(0, "Modified Content")]).await;
        let c2 = f
            .commit(&[&c1], vec![("doc.docx", f2.clone())], "Edit")
            .await;

        let report = f
            .repo
            .historical_diff(&c1, "doc.docx", &c2, "doc.docx")
            .await
            .unwrap();

        assert!(!report.is_identical);
        assert_eq!(report.node_changes.len(), 1);
        assert_eq!(
            report.node_changes[0].kind,
            engine_core::repository::historical_diff::NodeChangeKind::Modified
        );
        assert!(report.unified_diff.contains(
            "-00000000000000000000000000: paragraph pos=p000000: {\"label\":\"Original Content\"}"
        ));
        assert!(report.unified_diff.contains(
            "+00000000000000000000000000: paragraph pos=p000000: {\"label\":\"Modified Content\"}"
        ));

        // CLI execution with text output
        run(
            f.path.clone(),
            f.project,
            Action::HistoricalDiff {
                commit_a: c1.as_str().to_string(),
                path_a: Some("doc.docx".to_string()),
                commit_b: c2.as_str().to_string(),
                path_b: Some("doc.docx".to_string()),
                path: None,
                archive: None,
            },
        )
        .await
        .unwrap();

        f.finish().await;
    }

    #[tokio::test]
    async fn historical_diff_node_insertion_and_deletion() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());

        // State A: 2 paragraphs
        let mut state_a = DocumentState::default();
        state_a.nodes.insert(
            NodeId("001".into()),
            MaterializedNode {
                id: NodeId("001".into()),
                parent_id: None,
                node_type: "paragraph".into(),
                pos: "p01".into(),
                var_name: None,
                deleted: false,
                current_fields: serde_json::json!({"label": "Keep"}),
            },
        );
        state_a.nodes.insert(
            NodeId("002".into()),
            MaterializedNode {
                id: NodeId("002".into()),
                parent_id: None,
                node_type: "paragraph".into(),
                pos: "p02".into(),
                var_name: None,
                deleted: false,
                current_fields: serde_json::json!({"label": "Delete Me"}),
            },
        );
        let (root_a, _) = f.repo.write_state(doc1, &state_a).await.unwrap();
        let fa = FileEntry {
            document: doc1,
            state: root_a,
        };
        let c1 = f.commit(&[], vec![("doc.docx", fa)], "State A").await;

        // State B: node 002 deleted, node 003 inserted
        let mut state_b = DocumentState::default();
        state_b.nodes.insert(
            NodeId("001".into()),
            MaterializedNode {
                id: NodeId("001".into()),
                parent_id: None,
                node_type: "paragraph".into(),
                pos: "p01".into(),
                var_name: None,
                deleted: false,
                current_fields: serde_json::json!({"label": "Keep"}),
            },
        );
        state_b.nodes.insert(
            NodeId("003".into()),
            MaterializedNode {
                id: NodeId("003".into()),
                parent_id: None,
                node_type: "paragraph".into(),
                pos: "p03".into(),
                var_name: None,
                deleted: false,
                current_fields: serde_json::json!({"label": "Added Paragraph"}),
            },
        );
        let (root_b, _) = f.repo.write_state(doc1, &state_b).await.unwrap();
        let fb = FileEntry {
            document: doc1,
            state: root_b,
        };
        let c2 = f.commit(&[&c1], vec![("doc.docx", fb)], "State B").await;

        let report = f
            .repo
            .historical_diff(&c1, "doc.docx", &c2, "doc.docx")
            .await
            .unwrap();

        assert!(!report.is_identical);
        let deleted = report
            .node_changes
            .iter()
            .find(|c| c.kind == engine_core::repository::historical_diff::NodeChangeKind::Deleted)
            .unwrap();
        assert_eq!(deleted.node_id, "002");
        let added = report
            .node_changes
            .iter()
            .find(|c| c.kind == engine_core::repository::historical_diff::NodeChangeKind::Added)
            .unwrap();
        assert_eq!(added.node_id, "003");
        assert!(report.unified_diff.contains("-002: paragraph pos=p02:"));
        assert!(report.unified_diff.contains("+003: paragraph pos=p03:"));

        f.finish().await;
    }

    #[tokio::test]
    async fn historical_diff_missing_path_error() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Genesis")]).await;
        let c1 = f.commit(&[], vec![("doc.docx", f1)], "Genesis").await;

        let err = run(
            f.path.clone(),
            f.project,
            Action::HistoricalDiff {
                commit_a: c1.as_str().to_string(),
                path_a: Some("absent.docx".to_string()),
                commit_b: c1.as_str().to_string(),
                path_b: Some("doc.docx".to_string()),
                path: None,
                archive: None,
            },
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("not found in commit"));

        f.finish().await;
    }

    #[tokio::test]
    async fn historical_diff_across_archive_and_database_immutability() {
        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Original")]).await;
        let c1 = f
            .commit(&[], vec![("doc.docx", f1.clone())], "Genesis")
            .await;

        let f2 = f.file(doc1, &[(0, "Altered")]).await;
        let c2 = f
            .commit(&[&c1], vec![("doc.docx", f2.clone())], "Altered")
            .await;

        let archive_path = f.path.with_extension("archive-diff.dynoarc");
        run(
            f.path.clone(),
            f.project,
            Action::Archive(ArchiveAction::Export {
                head: c2.as_str().to_string(),
                since: None,
                out: archive_path.clone(),
            }),
        )
        .await
        .unwrap();

        // 1. Direct archive diff (without touching local repository database)
        let missing_db = f.path.with_extension("absent-db");
        run(
            missing_db.clone(),
            f.project,
            Action::HistoricalDiff {
                commit_a: c1.as_str().to_string(),
                path_a: None,
                commit_b: c2.as_str().to_string(),
                path_b: None,
                path: Some("doc.docx".to_string()),
                archive: Some(archive_path.clone()),
            },
        )
        .await
        .unwrap();
        assert!(!missing_db.exists(), "missing database must not be created");

        // 2. Database immutability check
        let (path, project) = (f.path.clone(), f.project);
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let snapshot = || {
            (
                std::fs::read(&path).unwrap(),
                std::fs::read(&wal).unwrap_or_default(),
            )
        };
        let before = snapshot();

        run(
            path.clone(),
            project,
            Action::HistoricalDiff {
                commit_a: c1.as_str().to_string(),
                path_a: None,
                commit_b: c2.as_str().to_string(),
                path_b: None,
                path: Some("doc.docx".to_string()),
                archive: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(
            snapshot(),
            before,
            "historical-diff must not mutate the database or WAL"
        );

        let _ = std::fs::remove_file(&archive_path);
        f.finish().await;
    }

    #[tokio::test]
    async fn state_export_provenance_attestation_cli_workflow() {
        use crate::{Cli, Command};
        use clap::Parser;
        use ring::signature::KeyPair;

        let f = Fixture::new().await;
        let doc1 = DocumentId(uuid::Uuid::new_v4());
        let f1 = f.file(doc1, &[(0, "Attested state content")]).await;
        let c1 = f
            .commit(&[], vec![("Certified.docx", f1)], "Genesis commit")
            .await;

        // Generate test signing key
        let key_path =
            std::env::temp_dir().join(format!("test_signer-{}.key", uuid::Uuid::new_v4()));
        let pkcs8 =
            ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                .unwrap();
        std::fs::write(&key_path, pkcs8.as_ref()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let key = crate::signing::load(&key_path).unwrap();
        let signer_pubkey = hex::encode(key.public_key().as_ref());

        let export_out =
            std::env::temp_dir().join(format!("test-attest-state-{}.json", uuid::Uuid::new_v4()));
        let companion_attest =
            engine_core::repository::state_export::companion_attestation_path(&export_out);
        let _ = std::fs::remove_file(&export_out);
        let _ = std::fs::remove_file(&companion_attest);

        // 1. Export with --attest-key and --attest-epoch: emits both .json and companion .dynoattest
        run(
            f.path.clone(),
            f.project,
            Action::ExportFile {
                commit: c1.as_str().to_string(),
                path: "Certified.docx".to_string(),
                out: export_out.clone(),
                attest_key: Some(key_path.clone()),
                attest_epoch: 2,
            },
        )
        .await
        .unwrap();

        assert!(export_out.is_file(), "state export file must exist");
        assert!(
            companion_attest.is_file(),
            "companion attestation file must exist"
        );

        // 2. Verify companion attestation contents
        let attest_obj =
            engine_core::repository::state_export::StateExportAttestation::read_companion_file(
                &companion_attest,
            )
            .unwrap();
        assert_eq!(attest_obj.project, f.project);
        assert_eq!(attest_obj.authority_epoch, 2);
        assert_eq!(attest_obj.commit, c1);
        assert_eq!(attest_obj.signer_key, signer_pubkey);

        // 3. Standalone attestation_verify succeeds
        super::super::attestation_verify(
            export_out.clone(),
            None,
            f.project,
            Some(c1.as_str().to_string()),
            vec![signer_pubkey.clone()],
            Some(1),
            Some(5),
            false,
        )
        .await
        .unwrap();

        // 4. Standalone top-level state_export_verify_full CLI function
        super::super::state_export_verify_full(
            export_out.clone(),
            f.project,
            c1.as_str().to_string(),
            "Certified.docx".to_string(),
            None,
            vec![signer_pubkey.clone()],
            Some(2),
            Some(3),
            false,
        )
        .await
        .unwrap();

        // 5. Tampered state file rejection
        let tampered_out = std::env::temp_dir().join(format!(
            "test-attest-tampered-{}.json",
            uuid::Uuid::new_v4()
        ));
        let mut raw_bytes = std::fs::read(&export_out).unwrap();
        raw_bytes.push(b' '); // append trailing byte
        std::fs::write(&tampered_out, raw_bytes).unwrap();

        let err_tamper = super::super::attestation_verify(
            tampered_out.clone(),
            Some(companion_attest.clone()),
            f.project,
            Some(c1.as_str().to_string()),
            vec![signer_pubkey.clone()],
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err_tamper.to_string().contains("digest mismatch")
                || err_tamper.to_string().contains("failed")
        );

        // 6. Untrusted signer key rejection
        let err_untrusted = super::super::attestation_verify(
            export_out.clone(),
            None,
            f.project,
            Some(c1.as_str().to_string()),
            vec!["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string()],
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(err_untrusted
            .to_string()
            .contains("not in the trusted keys"));

        // 7. Epoch policy violation rejection
        let err_epoch = super::super::attestation_verify(
            export_out.clone(),
            None,
            f.project,
            Some(c1.as_str().to_string()),
            vec![signer_pubkey.clone()],
            Some(3),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(err_epoch.to_string().contains("is expired"));

        // 7b. No trust anchor is refused; the weaker check has to be asked for.
        let no_anchor = super::super::attestation_verify(
            export_out.clone(),
            None,
            f.project,
            Some(c1.as_str().to_string()),
            vec![],
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            no_anchor.to_string().contains("no trust anchor"),
            "{no_anchor}"
        );
        super::super::attestation_verify(
            export_out.clone(),
            None,
            f.project,
            Some(c1.as_str().to_string()),
            vec![],
            None,
            None,
            true,
        )
        .await
        .unwrap();
        let contradictory = super::super::attestation_verify(
            export_out.clone(),
            None,
            f.project,
            Some(c1.as_str().to_string()),
            vec![signer_pubkey.clone()],
            None,
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(
            contradictory.to_string().contains("inconsistent"),
            "{contradictory}"
        );
        let asked_without_anchor = super::super::state_export_verify_full(
            export_out.clone(),
            f.project,
            c1.as_str().to_string(),
            "Certified.docx".to_string(),
            Some(companion_attest.clone()),
            vec![],
            None,
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(
            asked_without_anchor.to_string().contains("no trust anchor"),
            "{asked_without_anchor}"
        );

        // 7c. A companion file that merely exists, even a corrupt one, does not change
        // ordinary verification: nothing was asked of the attestation.
        let stray_out =
            std::env::temp_dir().join(format!("test-stray-{}.json", uuid::Uuid::new_v4()));
        std::fs::copy(&export_out, &stray_out).unwrap();
        let stray_sidecar =
            engine_core::repository::state_export::companion_attestation_path(&stray_out);
        std::fs::write(&stray_sidecar, b"not an attestation").unwrap();
        super::super::state_export_verify_full(
            stray_out.clone(),
            f.project,
            c1.as_str().to_string(),
            "Certified.docx".to_string(),
            None,
            vec![],
            None,
            None,
            false,
        )
        .await
        .unwrap();
        let _ = std::fs::remove_file(&stray_out);
        let _ = std::fs::remove_file(&stray_sidecar);

        // 8. Standalone Action::AttestState on an un-attested export file
        let separate_out =
            std::env::temp_dir().join(format!("test-separate-{}.json", uuid::Uuid::new_v4()));
        let separate_attest =
            std::env::temp_dir().join(format!("test-separate-{}.dynoattest", uuid::Uuid::new_v4()));
        std::fs::copy(&export_out, &separate_out).unwrap();

        run(
            f.path.clone(),
            f.project,
            Action::AttestState {
                state: separate_out.clone(),
                commit: c1.as_str().to_string(),
                epoch: 3,
                key: Some(key_path.clone()),
                out: Some(separate_attest.clone()),
                issued_at_ms: Some(1700000000000),
            },
        )
        .await
        .unwrap();

        let read_sep =
            engine_core::repository::state_export::StateExportAttestation::read_companion_file(
                &separate_attest,
            )
            .unwrap();
        assert_eq!(read_sep.authority_epoch, 3);
        assert_eq!(read_sep.issued_at_ms, 1700000000000);

        // 9. Clap parsing verification for attest-state and verify state-export
        let parsed_attest = Cli::try_parse_from([
            "dynodoc",
            "repo",
            "--project",
            &f.project.to_string(),
            "attest-state",
            "--state",
            separate_out.to_str().unwrap(),
            "--commit",
            c1.as_str(),
            "--epoch",
            "3",
            "--key",
            key_path.to_str().unwrap(),
        ])
        .expect("clap parsing repo attest-state");
        assert!(matches!(
            parsed_attest.command,
            Some(Command::Repo {
                action: Action::AttestState { .. },
                ..
            })
        ));

        let parsed_verify = Cli::try_parse_from([
            "dynodoc",
            "verify",
            "state-export",
            export_out.to_str().unwrap(),
            "--project",
            &f.project.to_string(),
            "--expect-commit",
            c1.as_str(),
            "--path",
            "Certified.docx",
            "--trusted-key",
            &signer_pubkey,
            "--min-epoch",
            "1",
        ])
        .expect("clap parsing state-export-verify with attestation options");
        assert!(matches!(
            parsed_verify.command,
            Some(Command::Verify {
                action: VerifyAction::StateExport { .. }
            })
        ));

        // 10. Clean up
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_file(&export_out);
        let _ = std::fs::remove_file(&companion_attest);
        let _ = std::fs::remove_file(&tampered_out);
        let _ = std::fs::remove_file(&separate_out);
        let _ = std::fs::remove_file(&separate_attest);
        f.finish().await;
    }
}
