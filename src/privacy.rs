//! Plain-English local-originals-only sync, peer private copy sharing, verified human
//! approvals, team key management (TreeKEM), hardware security key ergonomics, and local AI
//! helper commands.
//!
//! Every user-facing prompt, label, and confirmation speaks clear everyday English; raw
//! cryptographic identifiers are shown only when explicitly requested via `--details` or
//! `--json`.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, ensure, Context as _};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use clap::Subcommand;
use engine_core::{
    e2ee::{
        commit::{self, ZkDelta, ZkFileEntry},
        delta::{self, DocumentDelta},
        grant::DeviceKey,
        keys::{self, Key},
        mls::{
            KeyPackage, KeyPackageBundle, MlsCommit, MlsGroup, MlsGroupSnapshot, MlsWelcome,
            Proposal,
        },
        relay,
        review::{ReviewEnvelope, SignedReview, REVIEW_VERSION},
        seal::{self, Context as SealContext, Kind as SealKind, SealOptions},
    },
    materializer::DocumentState,
    repository::{
        local::{LocalBasePin, LocalRepository, ObjectKey},
        Commit, FileEntry, SignedCommit, Signer,
    },
    shared_checkpoint::{typed, Address, Limits, MemoryStore},
};
use engine_shared::DocumentId;
use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::ui::Ui;

// ---- Shared Local Privacy Key & Delta Helpers -----------------------------------------------

/// Stored privately in `.dynodoc/privacy-key.json` (mode 0600 / Windows owner-only ACL) so
/// normal `dynodoc link / add / commit / push / pull` can derive `K_doc`, `K_meta`, `K_cid`,
/// and `K_ledger_block` seamlessly offline and online without ever asking the user for hex keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LocalPrivacyKeyFile {
    pub version: u8,
    pub project: Uuid,
    pub epoch: u32,
    pub membership_head: String,
    pub root_hex: String,
    #[serde(default)]
    pub group_key_mode: String,
}

pub(crate) fn privacy_key_path_for(repo_path: &Path) -> PathBuf {
    repo_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("privacy-key.json")
}

/// Load (or initialize on first local use) the project's local epoch root key.
pub(crate) fn load_or_init_privacy_key(
    repo_path: &Path,
    project: Uuid,
) -> anyhow::Result<(Key, u32, String)> {
    let path = privacy_key_path_for(repo_path);
    if path.is_file() {
        let bytes = crate::signing::read_key_file(&path)
            .with_context(|| format!("reading local project privacy key {}", path.display()))?;
        let parsed: LocalPrivacyKeyFile = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing {}", path.display()))?;
        ensure!(
            parsed.project == project,
            "local privacy key belongs to another project"
        );
        let raw = hex::decode(&parsed.root_hex).context("invalid stored privacy key")?;
        let key = Key::from_slice(&raw).map_err(|e| anyhow!("{e}"))?;
        return Ok((key, parsed.epoch.max(1), parsed.membership_head));
    }
    let root = Key::random().map_err(|e| anyhow!("{e}"))?;
    let head =
        hex::encode(ring::digest::digest(&ring::digest::SHA256, project.as_bytes()).as_ref());
    save_privacy_key(repo_path, project, 1, &head, &root, "hpke_v1")?;
    Ok((root, 1, head))
}

pub(crate) fn save_privacy_key(
    repo_path: &Path,
    project: Uuid,
    epoch: u32,
    membership_head: &str,
    root: &Key,
    group_key_mode: &str,
) -> anyhow::Result<()> {
    let path = privacy_key_path_for(repo_path);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let payload = LocalPrivacyKeyFile {
        version: 1,
        project,
        epoch: epoch.max(1),
        membership_head: membership_head.to_owned(),
        root_hex: hex::encode(root.as_bytes()),
        group_key_mode: group_key_mode.to_owned(),
    };
    let bytes = serde_json::to_vec_pretty(&payload)?;
    if path.exists() {
        let rep = crate::private_file::Replacement::prepare(&path)?;
        rep.commit(&bytes)?;
    } else {
        crate::private_file::write_new(&path, &bytes)?;
    }
    Ok(())
}

/// Write `state` into `repo` AND return `(root_addr, all_object_addresses)` so every
/// plaintext `DYNOTYP` object of a local original file can be marked `local_only` immediately.
pub(crate) async fn write_local_only_state(
    repo: &LocalRepository,
    document: DocumentId,
    state: &DocumentState,
) -> anyhow::Result<(Address, Vec<Address>)> {
    let mut mem = MemoryStore::default();
    let (mem_root, _) = typed::write_state(
        &mut mem,
        document,
        state,
        Limits {
            max_objects: 65_536,
            max_bytes: 64 * 1024 * 1024,
        },
        Default::default(),
    )
    .await?;
    let all_addrs: Vec<Address> = mem.objects().map(|(a, _)| a.clone()).collect();
    let (repo_root, _) = repo.write_state(document, state).await?;
    ensure!(
        repo_root == mem_root,
        "local state address mismatch while pinning original file"
    );
    Ok((repo_root, all_addrs))
}

/// Derive `K_ledger_block` for one `(project, document)` from the project's epoch root.
pub(crate) fn ledger_key_for(root: &Key, project: Uuid, document: Uuid) -> anyhow::Result<Key> {
    let doc_key = keys::doc_key(root, project, document).map_err(|e| anyhow!("{e}"))?;
    keys::ledger_block_key(&doc_key).map_err(|e| anyhow!("{e}"))
}

/// Build and store a signed Commit v5 (`ZkDelta`) for local-originals-only staged files,
/// sealing each file's semantic ULID delta as compressed/bucket-padded `DYNOSEAL` `Kind::Delta`
/// while keeping every base/local `DYNOTYP` object strictly local-only.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_and_store_zk_delta_commit(
    repo: &LocalRepository,
    repo_path: &Path,
    project: Uuid,
    parents: Vec<Address>,
    staged: &BTreeMap<String, crate::stage::StagedFile>,
    message: &str,
    allow_compression: bool,
    signer: &dyn Signer,
) -> anyhow::Result<Address> {
    let (root_key, epoch, membership_head) = load_or_init_privacy_key(repo_path, project)?;
    let key_id = keys::key_id(epoch, &root_key);
    let meta_key = keys::meta_key(&root_key).map_err(|e| anyhow!("{e}"))?;
    let cid_key = keys::cid_key(&root_key).map_err(|e| anyhow!("{e}"))?;
    let seal_opts = if allow_compression {
        SealOptions::compressed()
    } else {
        SealOptions::uncompressed()
    };

    let mut commit_files = BTreeMap::new();
    let mut zk_files = BTreeMap::new();
    let mut path_map = serde_json::Map::new();
    let mut updated_pins: Vec<(DocumentId, String, String, Address, Vec<Address>)> = Vec::new();
    let now = chrono::Utc::now().timestamp_millis();

    for (rel_path, entry) in staged {
        let doc = entry.document;
        let doc_uuid = doc.0;
        let doc_key = keys::doc_key(&root_key, project, doc_uuid).map_err(|e| anyhow!("{e}"))?;
        let ledger_key = keys::ledger_block_key(&doc_key).map_err(|e| anyhow!("{e}"))?;
        let edited_state = repo.read_state(doc, &entry.state).await?;

        let (base_state, pin_path) = match repo.get_local_base(doc).await? {
            Some(pin) => {
                let state = match pin.base_object {
                    Some(ref base_addr) => repo.read_state(doc, base_addr).await?,
                    None => DocumentState::default(),
                };
                (state, pin.local_path)
            }
            None => (DocumentState::default(), rel_path.clone()),
        };

        let doc_delta = delta::diff(ledger_key.as_bytes(), &base_state, &edited_state)
            .map_err(|e| anyhow!("{e}"))?;
        let (delta_addr, delta_bytes) = delta::seal_delta(
            &doc_key, key_id, &cid_key, project, doc_uuid, epoch, 1, &doc_delta, seal_opts,
        )
        .map_err(|e| anyhow!("{e}"))?;

        repo.store_sealed_object(doc, &delta_addr, &delta_bytes)
            .await?;

        let doc_key_str = doc_uuid.to_string();
        commit_files.insert(
            doc_key_str.clone(),
            FileEntry {
                document: doc,
                state: delta_addr.clone(),
            },
        );
        zk_files.insert(
            doc_key_str.clone(),
            ZkFileEntry {
                document: doc,
                base_manifest_root: doc_delta.base_manifest_root.clone(),
                post_manifest_root: doc_delta.post_manifest_root.clone(),
                delta_object: delta_addr,
            },
        );
        path_map.insert(doc_key_str, json!(rel_path));

        // Collect all plaintext objects of the new state so they remain strictly local-only.
        let (new_local_addr, new_local_addrs) =
            write_local_only_state(repo, doc, &edited_state).await?;
        updated_pins.push((
            doc,
            pin_path,
            doc_delta.post_manifest_root,
            new_local_addr,
            new_local_addrs,
        ));
    }

    let msg_bytes = seal::seal_with_options(
        &meta_key,
        key_id,
        &cid_key,
        &SealContext {
            project,
            document: None,
            node: commit::MESSAGE_NODE,
            kind: SealKind::Meta,
            epoch,
            revision: 0,
        },
        &[],
        &json!(message),
        seal_opts,
    )
    .map_err(|e| anyhow!("{e}"))?;
    let paths_bytes = seal::seal_with_options(
        &meta_key,
        key_id,
        &cid_key,
        &SealContext {
            project,
            document: None,
            node: commit::PATHS_NODE,
            kind: SealKind::Meta,
            epoch,
            revision: 0,
        },
        &[],
        &Value::Object(path_map),
        seal_opts,
    )
    .map_err(|e| anyhow!("{e}"))?;

    let commit = Commit {
        version: 5,
        project,
        parents,
        files: commit_files,
        author_key: String::new(),
        authored_at_ms: now,
        message: String::new(),
        recovery: None,
        same_file_resolutions: Vec::new(),
        project_resolutions: Vec::new(),
        relocations: Vec::new(),
        merge_policy: None,
        sealed: None,
        zk_delta: Some(Box::new(ZkDelta {
            epoch,
            membership_head,
            message: commit::encode(&msg_bytes),
            paths: commit::encode(&paths_bytes),
            files: zk_files,
        })),
    };
    let signed = SignedCommit::sign(commit, signer)?;
    let commit_addr = repo.store_zk_delta_commit(&signed).await?;

    for (doc, pin_path, post_root, local_addr, local_addrs) in updated_pins {
        repo.pin_local_base(
            doc,
            &pin_path,
            &post_root,
            Some(&local_addr),
            &local_addrs,
            now,
        )
        .await?;
    }
    Ok(commit_addr)
}

/// Decrypt a `CommitV5` delta object from `repo` and apply it onto a teammate's local base state.
#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn apply_zk_delta_commit_to_base(
    repo: &LocalRepository,
    root_key: &Key,
    commit_addr: &Address,
    document: DocumentId,
    local_base: &DocumentState,
) -> anyhow::Result<(DocumentState, DocumentDelta)> {
    let signed = repo.commit(commit_addr).await?;
    signed.verify()?;
    let zk =
        signed.commit.zk_delta.as_ref().ok_or_else(|| {
            anyhow!("this version is not a protected local-originals-only update")
        })?;
    let doc_key_str = document.0.to_string();
    let entry = zk
        .files
        .get(&doc_key_str)
        .ok_or_else(|| anyhow!("this update does not include that file"))?;
    let pkt = repo
        .object(&ObjectKey {
            document,
            address: entry.delta_object.clone(),
        })
        .await?;
    let doc_key =
        keys::doc_key(root_key, signed.commit.project, document.0).map_err(|e| anyhow!("{e}"))?;
    let cid_key = keys::cid_key(root_key).map_err(|e| anyhow!("{e}"))?;
    let ledger_key = keys::ledger_block_key(&doc_key).map_err(|e| anyhow!("{e}"))?;
    let key_id = keys::key_id(zk.epoch, root_key);
    let doc_delta = delta::open_delta(
        &doc_key,
        key_id,
        &cid_key,
        signed.commit.project,
        document.0,
        zk.epoch,
        1,
        &pkt.bytes,
    )
    .map_err(|e| anyhow!("could not open encrypted changes: {e}"))?;
    ensure!(
        doc_delta.base_manifest_root == entry.base_manifest_root
            && doc_delta.post_manifest_root == entry.post_manifest_root,
        "encrypted changes do not match the signed update"
    );
    let next = delta::apply(ledger_key.as_bytes(), local_base, &doc_delta).map_err(|_| {
        anyhow!(
            "This copy doesn't match the team's starting file yet. Ask a teammate for a private copy."
        )
    })?;
    Ok((next, doc_delta))
}

// ---- `dynodoc link <file>` (alias `bind`) ---------------------------------------------------

/// Link a local original file quietly (for TUI and tests), returning the pin and status message.
pub(crate) async fn link_file_quiet(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    file: PathBuf,
    document_opt: Option<Uuid>,
    expect_root_opt: Option<String>,
) -> anyhow::Result<(LocalBasePin, String)> {
    let (repo_path, project, cwd) =
        crate::stage::resolve_existing_repo(repo_opt, project_opt).await?;
    let (state, _kind, _blocks, _size) = crate::stage::read_file_to_state(&file).await?;
    let abs_path = if file.is_absolute() {
        file.clone()
    } else {
        cwd.join(&file)
    };
    let abs_str = abs_path.to_string_lossy().into_owned();

    let repo = LocalRepository::open(&repo_path, project).await?;
    let existing_pins = repo.list_local_bases().await?;
    let doc_uuid = match document_opt {
        Some(id) => id,
        None => existing_pins
            .iter()
            .find(|p| {
                Path::new(&p.local_path) == abs_path || p.local_path == file.to_string_lossy()
            })
            .map(|p| p.document.0)
            .unwrap_or_else(Uuid::new_v4),
    };
    let doc = DocumentId(doc_uuid);
    let (root_key, _epoch, _head) = load_or_init_privacy_key(&repo_path, project)?;
    let ledger_key = ledger_key_for(&root_key, project, doc_uuid)?;
    let computed_root = hex::encode(
        delta::manifest_root(ledger_key.as_bytes(), &state).map_err(|e| anyhow!("{e}"))?,
    );

    // Determine expected starting fingerprint: explicit flag, or latest local v5 commit for doc.
    let expected_root = match expect_root_opt {
        Some(r) => Some(r),
        None => {
            let cfg = crate::config::Config::load_for(&cwd)?;
            let branch = cfg.branch.unwrap_or_else(|| "main".to_owned());
            if let Some(head) = repo.head(&branch).await? {
                if let Ok(signed) = repo.commit(&head.commit).await {
                    signed
                        .commit
                        .zk_delta
                        .as_ref()
                        .and_then(|zk| zk.files.get(&doc_uuid.to_string()))
                        .map(|f| f.base_manifest_root.clone())
                } else {
                    None
                }
            } else {
                None
            }
        }
    };

    if let Some(ref expected) = expected_root {
        if expected != &computed_root {
            repo.close().await;
            bail!(
                "This copy doesn't match the team's starting file yet. Ask a teammate for a private copy.\n  Tip: run `dynodoc share-copy get --document {doc_uuid}` to receive a private copy."
            );
        }
    }

    let (base_obj, base_addrs) = write_local_only_state(&repo, doc, &state).await?;
    let now = chrono::Utc::now().timestamp_millis();
    let pin = repo
        .pin_local_base(
            doc,
            &abs_str,
            &computed_root,
            Some(&base_obj),
            &base_addrs,
            now,
        )
        .await?;
    repo.close().await;
    Ok((pin, "Original matched — ready to sync".to_owned()))
}

pub async fn run_link(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    file: PathBuf,
    document_opt: Option<Uuid>,
    expect_root_opt: Option<String>,
    details: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let (pin, msg) = link_file_quiet(
        repo_opt,
        project_opt,
        file.clone(),
        document_opt,
        expect_root_opt,
    )
    .await?;
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "matched": true,
                "message": msg,
                "document": pin.document.0,
                "local_path": pin.local_path,
                "local_only": pin.local_only,
                "base_manifest_root": pin.base_manifest_root,
            }))?
        );
    } else {
        let ui = Ui::stdout();
        println!("{}", ui.ok(&msg));
        println!(
            "  {}",
            ui.dim(&format!("Kept on this computer only: {}", file.display()))
        );
        if details {
            println!(
                "  {}",
                ui.dim(&format!(
                    "File ID: {} · Starting proof: {}",
                    pin.document.0, pin.base_manifest_root
                ))
            );
        }
        println!(
            "  {}",
            ui.next_step("dynodoc add <file> && dynodoc commit -m \"Update\" && dynodoc sync")
        );
    }
    Ok(())
}

// ---- `dynodoc share-copy send|get` (alias `relay`) ------------------------------------------

#[derive(Subcommand)]
pub enum ShareCopyAction {
    /// Send a private copy to a teammate (disappears automatically after one download or 1 hour).
    Send {
        /// Local original file to share privately.
        file: PathBuf,
        /// File ID in the project.
        #[arg(long)]
        document: Uuid,
        /// Specific teammate request ID from the relay (auto-selects the waiting request if omitted).
        #[arg(long)]
        request: Option<Uuid>,
        /// Offline mode: encrypt directly for a teammate's one-time share key into a local package file.
        #[arg(long, requires = "out")]
        to_key: Option<String>,
        /// Output path for offline private copy package (when using `--to-key`).
        #[arg(long, requires = "to_key")]
        out: Option<PathBuf>,
        /// Server URL or remote.json path.
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        /// Private file holding an access token for the relay route.
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Receive a private copy from a teammate (disappears automatically after one download or 1 hour).
    Get {
        /// File ID in the project.
        #[arg(long)]
        document: Uuid,
        /// Where to save the received local copy.
        #[arg(long)]
        out: PathBuf,
        /// Expected file fingerprint (optional for offline packages).
        #[arg(long)]
        hash: Option<String>,
        /// Kind of item (`block` or `media`, default `block`).
        #[arg(long, default_value = "block")]
        kind: String,
        /// Offline mode: open a private copy package received out-of-band.
        #[arg(long)]
        package: Option<PathBuf>,
        /// Private one-time key file matching `--package`.
        #[arg(long, requires = "package")]
        receive_key: Option<PathBuf>,
        /// Server URL or remote.json path.
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        /// Private file holding an access token for the relay route.
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
}

#[derive(Serialize, Deserialize)]
struct OfflineSharePackage {
    version: u8,
    document: Uuid,
    kind: String,
    subject_hex: String,
    encoding: String,
    sealed_b64: String,
}

/// Seal a local file for one-time HPKE peer delivery (`x25519-aes256gcm-v1`).
pub(crate) fn seal_private_copy_bytes(
    recipient_pub: &[u8; 32],
    document: Uuid,
    kind: &str,
    payload: &[u8],
) -> anyhow::Result<([u8; 32], Vec<u8>)> {
    let digest = ring::digest::digest(&ring::digest::SHA256, payload);
    let mut subject = [0u8; 32];
    subject.copy_from_slice(digest.as_ref());
    let sealed = relay::seal_answer(recipient_pub, document, kind, &subject, payload)
        .map_err(|e| anyhow!("{e}"))?;
    Ok((subject, sealed))
}

/// Open and verify a one-time HPKE private copy (`x25519-aes256gcm-v1`).
pub(crate) fn open_private_copy_bytes(
    requester: &DeviceKey,
    document: Uuid,
    kind: &str,
    subject: &[u8; 32],
    sealed: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let plain = relay::open_answer(requester, document, kind, subject, sealed).map_err(|_| {
        anyhow!("Could not open this private copy — it may be expired or meant for another device.")
    })?;
    let actual = ring::digest::digest(&ring::digest::SHA256, &plain);
    ensure!(
        actual.as_ref() == subject,
        "Private copy integrity check failed — nothing was saved."
    );
    Ok(plain.to_vec())
}

pub async fn run_share_copy(action: ShareCopyAction, json_output: bool) -> anyhow::Result<()> {
    let ui = Ui::stdout();
    match action {
        ShareCopyAction::Send {
            file,
            document,
            request,
            to_key,
            out,
            remote,
            token_file,
            allow_loopback_http,
        } => {
            let payload =
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?;
            if let (Some(recipient_b64), Some(out_path)) = (to_key, out) {
                let pk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(recipient_b64.trim())
                    .or_else(|_| hex::decode(recipient_b64.trim()))
                    .context("invalid teammate share key")?;
                let pk: [u8; 32] = pk_bytes
                    .try_into()
                    .map_err(|_| anyhow!("teammate share key must be 32 bytes"))?;
                let (subject, sealed) = seal_private_copy_bytes(&pk, document, "block", &payload)?;
                let pkg = OfflineSharePackage {
                    version: 1,
                    document,
                    kind: "block".into(),
                    subject_hex: hex::encode(subject),
                    encoding: relay::ENCODING.into(),
                    sealed_b64: STANDARD.encode(&sealed),
                };
                crate::private_file::write_new(&out_path, &serde_json::to_vec_pretty(&pkg)?)?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "sent": true,
                            "mode": "offline_package",
                            "out": out_path,
                            "bytes": sealed.len(),
                        }))?
                    );
                } else {
                    println!(
                        "{}",
                        ui.ok(&format!(
                            "Private copy saved to {} for your teammate.",
                            out_path.display()
                        ))
                    );
                    println!("  {}", ui.dim("Only your teammate's device can open it."));
                }
                return Ok(());
            }

            let cwd = std::env::current_dir()?;
            let cfg = crate::config::Config::load_for(&cwd)?;
            let remote_raw = remote.as_deref().or(cfg.remote.as_deref()).ok_or_else(|| {
                anyhow!("connect a server first (`dynodoc login <URL>`) or pass --remote")
            })?;
            let base = crate::config::resolve_remote_url(remote_raw, allow_loopback_http)?;
            let token_path = token_file.ok_or_else(|| {
                anyhow!("pass --token-file FILE (or use `--to-key <KEY> --out <FILE>` for offline sharing)")
            })?;
            let token = String::from_utf8(crate::signing::read_key_file(&token_path)?)?
                .trim()
                .to_owned();
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(60))
                .build()?;

            let wanted: Value = http
                .get(base.join(&format!("connector/documents/{document}/relay/wanted"))?)
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let items = wanted["requests"]
                .as_array()
                .or_else(|| wanted["items"].as_array())
                .ok_or_else(|| anyhow!("No teammate is currently waiting for a private copy."))?;
            let chosen = match request {
                Some(rid) => items
                    .iter()
                    .find(|x| x["id"].as_str() == Some(&rid.to_string()))
                    .ok_or_else(|| {
                        anyhow!("That teammate request was not found or already expired.")
                    })?,
                None => items.first().ok_or_else(|| {
                    anyhow!("No teammate is currently waiting for a private copy.")
                })?,
            };
            let req_id = chosen["id"]
                .as_str()
                .ok_or_else(|| anyhow!("malformed relay request"))?;
            let kind = chosen["kind"].as_str().unwrap_or("block");
            let subject_hex = chosen["hash"]
                .as_str()
                .ok_or_else(|| anyhow!("malformed relay request hash"))?;
            let recipient_key = chosen["recipient_key"]
                .as_str()
                .ok_or_else(|| anyhow!("teammate request is missing a one-time encryption key"))?;
            let subject_bytes = hex::decode(subject_hex).context("invalid request hash")?;
            let subject: [u8; 32] = subject_bytes
                .try_into()
                .map_err(|_| anyhow!("invalid request hash length"))?;
            let pk_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(recipient_key)
                .context("invalid teammate one-time key")?;
            let pk: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| anyhow!("invalid teammate key length"))?;

            let sealed = relay::seal_answer(&pk, document, kind, &subject, &payload)
                .map_err(|e| anyhow!("{e}"))?;
            let resp: Value = http
                .post(base.join(&format!("connector/documents/{document}/relay/{req_id}"))?)
                .bearer_auth(&token)
                .json(&json!({
                    "encoding": relay::ENCODING,
                    "data": STANDARD.encode(&sealed),
                }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!("{}", ui.ok("Private copy sent to teammate."));
                println!(
                    "  {}",
                    ui.dim("Disappears automatically after one download or 1 hour.")
                );
            }
            Ok(())
        }
        ShareCopyAction::Get {
            document,
            out,
            hash,
            kind,
            package,
            receive_key,
            remote,
            token_file,
            allow_loopback_http,
        } => {
            if let (Some(pkg_path), Some(rk_path)) = (package, receive_key) {
                let pkg: OfflineSharePackage = serde_json::from_slice(&std::fs::read(&pkg_path)?)?;
                ensure!(pkg.document == document, "package belongs to another file");
                let secret_hex = String::from_utf8(crate::signing::read_key_file(&rk_path)?)?;
                let secret = hex::decode(secret_hex.trim()).context("invalid receive key")?;
                let key =
                    DeviceKey::from_secret(&Key::from_slice(&secret).map_err(|e| anyhow!("{e}"))?)
                        .map_err(|e| anyhow!("{e}"))?;
                let subject: [u8; 32] = hex::decode(&pkg.subject_hex)?
                    .try_into()
                    .map_err(|_| anyhow!("invalid package hash"))?;
                let sealed = STANDARD.decode(&pkg.sealed_b64)?;
                let plain = open_private_copy_bytes(&key, document, &pkg.kind, &subject, &sealed)?;
                crate::private_file::write_new(&out, &plain)?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "received": true,
                            "out": out,
                            "bytes": plain.len(),
                        }))?
                    );
                } else {
                    println!(
                        "{}",
                        ui.ok(&format!(
                            "Private copy saved to {} and verified.",
                            out.display()
                        ))
                    );
                }
                return Ok(());
            }

            let cwd = std::env::current_dir()?;
            let cfg = crate::config::Config::load_for(&cwd)?;
            let remote_raw = remote.as_deref().or(cfg.remote.as_deref()).ok_or_else(|| {
                anyhow!("connect a server first (`dynodoc login <URL>`) or pass --remote")
            })?;
            let base = crate::config::resolve_remote_url(remote_raw, allow_loopback_http)?;
            let token_path = token_file.ok_or_else(|| {
                anyhow!("pass --token-file FILE (or `--package <FILE> --receive-key <FILE>` for offline sharing)")
            })?;
            let token = String::from_utf8(crate::signing::read_key_file(&token_path)?)?
                .trim()
                .to_owned();
            let hash_hex = hash.ok_or_else(|| {
                anyhow!("pass --hash <FINGERPRINT> for the missing starting file")
            })?;
            let subject: [u8; 32] = hex::decode(&hash_hex)?
                .try_into()
                .map_err(|_| anyhow!("invalid hash length"))?;

            let ephemeral = DeviceKey::generate().map_err(|e| anyhow!("{e}"))?;
            let ephemeral_pub = hex::decode(ephemeral.public_hex())?;
            let recipient_b64 =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ephemeral_pub);
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(60))
                .build()?;

            let ask: Value = http
                .post(base.join(&format!("connector/documents/{document}/relay"))?)
                .bearer_auth(&token)
                .json(&json!({
                    "kind": kind,
                    "hash": hash_hex,
                    "recipient_key": recipient_b64,
                }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let req_id = ask["id"]
                .as_str()
                .ok_or_else(|| anyhow!("relay did not return a request id"))?;

            let taken: Value = http
                .get(base.join(&format!("connector/documents/{document}/relay/{req_id}"))?)
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if taken["waiting"].as_bool() == Some(true) {
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "waiting": true,
                            "request_id": req_id,
                            "message": "Waiting for a teammate to send a private copy. Disappears automatically after one download or 1 hour.",
                        }))?
                    );
                } else {
                    println!(
                        "{}",
                        ui.info("Waiting for a teammate to send a private copy.")
                    );
                    println!(
                        "  {}",
                        ui.dim(&format!(
                            "Ask your teammate to run: dynodoc share-copy send <file> --document {document} --request {req_id}"
                        ))
                    );
                    println!(
                        "  {}",
                        ui.dim("Disappears automatically after one download or 1 hour.")
                    );
                }
                return Ok(());
            }

            let sealed_b64 = taken["data"]
                .as_str()
                .ok_or_else(|| anyhow!("missing encrypted payload from relay"))?;
            let sealed = STANDARD.decode(sealed_b64)?;
            let plain = open_private_copy_bytes(&ephemeral, document, &kind, &subject, &sealed)?;
            crate::private_file::write_new(&out, &plain)?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "received": true,
                        "out": out,
                        "bytes": plain.len(),
                        "deleted_online": true,
                    }))?
                );
            } else {
                println!(
                    "{}",
                    ui.ok(&format!(
                        "Private copy downloaded to {} and verified.",
                        out.display()
                    ))
                );
                println!(
                    "  {}",
                    ui.dim("The temporary online copy has been permanently deleted.")
                );
            }
            Ok(())
        }
    }
}

// ---- Signed Human Approvals (`dynodoc approve` + `dynodoc verify reviews`) ------------------

/// Sign a [`ReviewEnvelope`] using any [`Signer`] (enrolled key file OR PKCS#11 hardware token).
pub(crate) fn sign_review_with_signer(
    mut review: ReviewEnvelope,
    signer: &dyn Signer,
) -> anyhow::Result<SignedReview> {
    review.reviewer_key = hex::encode(signer.public_key_bytes());
    let msg = review
        .signing_message()
        .map_err(|e| anyhow!("invalid approval details: {e}"))?;
    let sig_bytes = signer
        .sign_message(&msg)
        .map_err(|e| anyhow!("could not sign approval: {e}"))?;
    let signed = SignedReview {
        review,
        signature: hex::encode(sig_bytes),
    };
    signed
        .verify()
        .map_err(|e| anyhow!("approval signature self-check failed: {e}"))?;
    Ok(signed)
}

/// Verify a list of review records returned by `GET /projects/{id}/history/reviews` (or JSON file).
/// Returns the verified [`SignedReview`] count; fails closed if ANY signed review is invalid.
pub(crate) fn verify_review_items(
    project: Uuid,
    candidate: &Address,
    items: &[Value],
    trusted_keys: &[String],
) -> anyhow::Result<Vec<(SignedReview, Option<String>)>> {
    let mut verified = Vec::new();
    for item in items {
        let rk = item.get("reviewer_key").and_then(Value::as_str);
        let sig = item.get("signature").and_then(Value::as_str);
        match (rk, sig) {
            (Some(reviewer_key), Some(signature)) => {
                if !trusted_keys.is_empty() && !trusted_keys.iter().any(|k| k == reviewer_key) {
                    bail!("approval signer key is not in the trusted reviewer list");
                }
                let branch = item
                    .get("branch")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("review item missing branch"))?
                    .to_owned();
                let expected_generation =
                    item.get("expected_generation")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| anyhow!("review item missing expected_generation"))?;
                let expected_commit = item
                    .get("expected_commit")
                    .and_then(Value::as_str)
                    .map(|s| Address::try_from(s.to_owned()))
                    .transpose()?;
                let decision = item
                    .get("decision")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("review item missing decision"))?
                    .to_owned();
                let resolution_set = item
                    .get("resolution_set")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let signed = SignedReview {
                    review: ReviewEnvelope {
                        version: REVIEW_VERSION,
                        project,
                        branch,
                        candidate: candidate.clone(),
                        expected_generation,
                        expected_commit,
                        decision,
                        resolution_set,
                        reviewer_key: reviewer_key.to_owned(),
                    },
                    signature: signature.to_owned(),
                };
                signed.verify().map_err(|_| {
                    anyhow!("approval signature could not be verified — possible server tampering")
                })?;
                let reviewer_label = item
                    .get("reviewer_name")
                    .and_then(Value::as_str)
                    .or_else(|| item.get("reviewer").and_then(Value::as_str))
                    .map(str::to_owned);
                verified.push((signed, reviewer_label));
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!("malformed approval record: missing signature or reviewer key");
            }
            (None, None) => {}
        }
    }
    Ok(verified)
}

#[allow(clippy::too_many_arguments)]
pub async fn run_approve(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    candidate_opt: Option<String>,
    branch_opt: Option<String>,
    request_changes: bool,
    note_opt: Option<String>,
    resolution_set_opt: Option<String>,
    key_opt: Option<PathBuf>,
    remote_opt: Option<PathBuf>,
    allow_loopback_http: bool,
    details: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let cwd = std::env::current_dir()?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let branch = branch_opt
        .or(cfg.branch.clone())
        .unwrap_or_else(|| "main".to_owned());
    let key_path = cfg.resolve_key(key_opt).ok_or_else(|| {
        anyhow!("no device or hardware key configured — run `dynodoc login` or pass --key")
    })?;
    let signer = crate::signing::load_signer(&key_path)?;

    let discovered_repo = repo_opt
        .or(cfg.repo.clone())
        .or_else(|| crate::repository::discover_repo().ok().flatten());
    let project = match project_opt.or(cfg.project) {
        Some(p) => p,
        None => match discovered_repo.as_deref() {
            Some(path) if path.is_file() => crate::repository::inspect_project(path).await?,
            _ => bail!("run inside a Dynodoc folder or pass --project <UUID>"),
        },
    };

    let candidate_addr = match candidate_opt {
        Some(ref c) => {
            if let Ok(addr) = Address::try_from(c.clone()) {
                addr
            } else if let Some(ref rp) = discovered_repo {
                let repo = LocalRepository::open_read_only(rp, project).await?;
                let addr = crate::repository::resolve_commit_ref(&repo, c).await?;
                repo.close().await;
                addr
            } else {
                bail!("could not find version `{c}`");
            }
        }
        None => {
            let rp = discovered_repo.as_deref().ok_or_else(|| {
                anyhow!("pass the version to approve or run inside a Dynodoc folder")
            })?;
            let repo = LocalRepository::open_read_only(rp, project).await?;
            let head = repo
                .head(&branch)
                .await?
                .ok_or_else(|| anyhow!("no saved versions on branch `{branch}` yet"))?;
            repo.close().await;
            head.commit
        }
    };

    let decision = if request_changes {
        "request_changes"
    } else {
        "approve"
    };

    // Optional private encrypted review note (`Kind::Comment`).
    let sealed_note = if let Some(ref note_text) = note_opt.filter(|s| !s.trim().is_empty()) {
        if let Some(ref rp) = discovered_repo {
            let (root_key, epoch, _) = load_or_init_privacy_key(rp, project)?;
            let meta_key = keys::meta_key(&root_key).map_err(|e| anyhow!("{e}"))?;
            let cid_key = keys::cid_key(&root_key).map_err(|e| anyhow!("{e}"))?;
            let allow_comp = cfg.allow_compression.unwrap_or(true);
            let opts = if allow_comp {
                SealOptions::compressed()
            } else {
                SealOptions::uncompressed()
            };
            let bytes = seal::seal_with_options(
                &meta_key,
                keys::key_id(epoch, &root_key),
                &cid_key,
                &SealContext {
                    project,
                    document: None,
                    node: candidate_addr.as_str(),
                    kind: SealKind::Comment,
                    epoch,
                    revision: 0,
                },
                &[],
                &json!({ "text": note_text.trim() }),
                opts,
            )
            .map_err(|e| anyhow!("{e}"))?;
            Some(STANDARD.encode(bytes))
        } else {
            None
        }
    } else {
        None
    };

    // Determine expected remote head if a remote is configured, and post directly with
    // strictly `history:read` + `history:review` scopes (never `history:write`).
    let remote_path = remote_opt.or_else(|| cfg.remote.clone().map(PathBuf::from));
    let mut posted = false;
    let mut expected_head: Option<engine_core::repository::Head> = None;

    if let Some(ref rpath) = remote_path {
        if rpath.is_file() {
            let remote_bytes = std::fs::read(rpath)?;
            let remote: crate::sync::http::Remote = serde_json::from_slice(&remote_bytes)?;
            let shared = crate::signing::SharedSigner::load(&key_path)?;
            let client = crate::sync::http::Client::with_credential(
                remote.clone(),
                project,
                crate::sync::http::Credential::Device {
                    key: shared,
                    scopes: vec!["history:read".into(), "history:review".into()],
                },
                None,
                allow_loopback_http,
            )?;
            client.authority().await?;
            let scope = engine_core::repository::attestation::Scope {
                authority: remote.authority,
                project,
                branch: branch.clone(),
            };
            expected_head = client.head(&scope).await?.map(|r| r.receipt.head);

            let envelope = ReviewEnvelope {
                version: REVIEW_VERSION,
                project,
                branch: branch.clone(),
                candidate: candidate_addr.clone(),
                expected_generation: expected_head.as_ref().map_or(0, |h| h.generation),
                expected_commit: expected_head.as_ref().map(|h| h.commit.clone()),
                decision: decision.to_owned(),
                resolution_set: resolution_set_opt.clone(),
                reviewer_key: String::new(),
            };
            let signed = sign_review_with_signer(envelope, &*signer)?;

            let mut body = json!({
                "target": {
                    "branch": branch,
                    "candidate": candidate_addr,
                    "expected": expected_head,
                },
                "decision": decision,
                "reviewer_key": signed.review.reviewer_key,
                "signature": signed.signature,
            });
            if let Some(ref rs) = resolution_set_opt {
                body["resolution_set"] = json!(rs);
            }
            if let Some(ref sn) = sealed_note {
                body["sealed_note"] = json!(sn);
            }
            client.post("history/reviews", body).await?;
            posted = true;
            return print_approval_result(&signed, posted, details, json_output);
        }
    }

    // Offline approval envelope (ready for offline verification or later submission).
    let envelope = ReviewEnvelope {
        version: REVIEW_VERSION,
        project,
        branch,
        candidate: candidate_addr,
        expected_generation: expected_head.as_ref().map_or(0, |h| h.generation),
        expected_commit: expected_head.as_ref().map(|h| h.commit.clone()),
        decision: decision.to_owned(),
        resolution_set: resolution_set_opt,
        reviewer_key: String::new(),
    };
    let signed = sign_review_with_signer(envelope, &*signer)?;
    print_approval_result(&signed, posted, details, json_output)
}

fn print_approval_result(
    signed: &SignedReview,
    posted: bool,
    details: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let label = if signed.review.decision == "approve" {
        "Verified approval"
    } else {
        "Verified change request"
    };
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": label,
                "submitted": posted,
                "signed_review": signed,
            }))?
        );
    } else {
        let ui = Ui::stdout();
        let suffix = if posted {
            "recorded on server"
        } else {
            "signed locally (no remote configured)"
        };
        println!("{}", ui.ok(&format!("{label} {suffix}.")));
        if details {
            println!(
                "  {}",
                ui.dim(&format!(
                    "Version: {} · Reviewer key: {} · Signature: {}…",
                    signed.review.candidate.as_str(),
                    &signed.review.reviewer_key[..16],
                    &signed.signature[..16]
                ))
            );
        }
    }
    Ok(())
}

/// Sign and (when connected) submit an approval quietly for the interactive TUI.
pub(crate) async fn approve_commit_quiet(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    candidate: String,
    allow_loopback_http: bool,
) -> anyhow::Result<String> {
    let cwd = std::env::current_dir()?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let key_path = cfg
        .resolve_key(None)
        .ok_or_else(|| anyhow!("no signing key configured — sign in (`l`) first"))?;
    let signer = crate::signing::load_signer(&key_path)?;
    let repo_path = repo_opt
        .or(cfg.repo.clone())
        .or_else(|| crate::repository::discover_repo().ok().flatten())
        .ok_or_else(|| anyhow!("no local repository found"))?;
    let project = match project_opt.or(cfg.project) {
        Some(p) => p,
        None => crate::repository::inspect_project(&repo_path).await?,
    };
    let branch = cfg.branch.unwrap_or_else(|| "main".to_owned());
    let candidate_addr = Address::try_from(candidate)?;

    if let Some(ref rpath) = cfg.remote.clone().map(PathBuf::from) {
        if rpath.is_file() {
            let remote: crate::sync::http::Remote = serde_json::from_slice(&std::fs::read(rpath)?)?;
            let shared = crate::signing::SharedSigner::load(&key_path)?;
            let client = crate::sync::http::Client::with_credential(
                remote.clone(),
                project,
                crate::sync::http::Credential::Device {
                    key: shared,
                    scopes: vec!["history:read".into(), "history:review".into()],
                },
                None,
                allow_loopback_http,
            )?;
            client.authority().await?;
            let scope = engine_core::repository::attestation::Scope {
                authority: remote.authority,
                project,
                branch: branch.clone(),
            };
            let expected = client.head(&scope).await?.map(|r| r.receipt.head);
            let env = ReviewEnvelope {
                version: REVIEW_VERSION,
                project,
                branch: branch.clone(),
                candidate: candidate_addr.clone(),
                expected_generation: expected.as_ref().map_or(0, |h| h.generation),
                expected_commit: expected.as_ref().map(|h| h.commit.clone()),
                decision: "approve".into(),
                resolution_set: None,
                reviewer_key: String::new(),
            };
            let signed = sign_review_with_signer(env, &*signer)?;
            client
                .post(
                    "history/reviews",
                    json!({
                        "target": {
                            "branch": branch,
                            "candidate": candidate_addr,
                            "expected": expected,
                        },
                        "decision": "approve",
                        "reviewer_key": signed.review.reviewer_key,
                        "signature": signed.signature,
                    }),
                )
                .await?;
            return Ok("Verified approval recorded.".to_owned());
        }
    }

    let env = ReviewEnvelope {
        version: REVIEW_VERSION,
        project,
        branch,
        candidate: candidate_addr,
        expected_generation: 0,
        expected_commit: None,
        decision: "approve".into(),
        resolution_set: None,
        reviewer_key: String::new(),
    };
    let _ = sign_review_with_signer(env, &*signer)?;
    Ok("Verified approval signed locally.".to_owned())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_verify_reviews(
    file: Option<PathBuf>,
    project: Uuid,
    candidate: String,
    trusted_keys: Vec<String>,
    remote_opt: Option<PathBuf>,
    key_opt: Option<PathBuf>,
    allow_loopback_http: bool,
    details: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let candidate_addr = Address::try_from(candidate)?;
    let items: Vec<Value> = if let Some(path) = file {
        let raw: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        if let Some(arr) = raw.get("items").and_then(Value::as_array) {
            arr.clone()
        } else if let Some(arr) = raw.as_array() {
            arr.clone()
        } else if raw.get("signed_review").is_some() {
            let sr = &raw["signed_review"];
            vec![json!({
                "branch": sr["review"]["branch"],
                "expected_generation": sr["review"]["expected_generation"],
                "expected_commit": sr["review"]["expected_commit"],
                "decision": sr["review"]["decision"],
                "resolution_set": sr["review"]["resolution_set"],
                "reviewer_key": sr["review"]["reviewer_key"],
                "signature": sr["signature"],
            })]
        } else if raw.get("review").is_some() && raw.get("signature").is_some() {
            vec![json!({
                "branch": raw["review"]["branch"],
                "expected_generation": raw["review"]["expected_generation"],
                "expected_commit": raw["review"]["expected_commit"],
                "decision": raw["review"]["decision"],
                "resolution_set": raw["review"]["resolution_set"],
                "reviewer_key": raw["review"]["reviewer_key"],
                "signature": raw["signature"],
            })]
        } else {
            vec![raw]
        }
    } else {
        let cwd = std::env::current_dir()?;
        let cfg = crate::config::Config::load_for(&cwd)?;
        let rpath = remote_opt
            .or_else(|| cfg.remote.clone().map(PathBuf::from))
            .ok_or_else(|| anyhow!("pass --file <REVIEWS.json> or configure a remote server"))?;
        let remote: crate::sync::http::Remote = serde_json::from_slice(&std::fs::read(&rpath)?)?;
        let key_path = cfg
            .resolve_key(key_opt)
            .ok_or_else(|| anyhow!("no device key configured"))?;
        let shared = crate::signing::SharedSigner::load(&key_path)?;
        let client = crate::sync::http::Client::with_credential(
            remote,
            project,
            crate::sync::http::Credential::Device {
                key: shared,
                scopes: vec!["history:read".into()],
            },
            None,
            allow_loopback_http,
        )?;
        client.authority().await?;
        let page: Value = client
            .get(
                "history/reviews",
                &[
                    ("candidate", candidate_addr.as_str().to_owned()),
                    ("limit", "256".into()),
                ],
                512 * 1024,
            )
            .await?;
        page["items"].as_array().cloned().unwrap_or_default()
    };

    let verified = verify_review_items(project, &candidate_addr, &items, &trusted_keys)?;
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "verified": true,
                "count": verified.len(),
                "approvals": verified.iter().map(|(sr, who)| json!({
                    "reviewer": who,
                    "decision": sr.review.decision,
                    "reviewer_key": sr.review.reviewer_key,
                    "branch": sr.review.branch,
                })).collect::<Vec<_>>(),
            }))?
        );
    } else {
        let ui = Ui::stdout();
        if verified.is_empty() {
            println!(
                "{}",
                ui.info("No signed approvals recorded for this version yet.")
            );
        } else {
            for (sr, who) in &verified {
                let name = who.as_deref().unwrap_or(&sr.review.reviewer_key[..12]);
                let verb = if sr.review.decision == "approve" {
                    "Verified approval"
                } else {
                    "Verified change request"
                };
                println!("{}", ui.ok(&format!("{verb} by {name}")));
                if details {
                    println!(
                        "  {}",
                        ui.dim(&format!(
                            "Key: {} · Signature: {}…",
                            sr.review.reviewer_key,
                            &sr.signature[..16]
                        ))
                    );
                }
            }
        }
    }
    Ok(())
}

// ---- `dynodoc privacy` (Local-Only Policy, TreeKEM Team Keys, Hardware Key Ergonomics) ------

#[derive(Subcommand)]
pub enum PrivacyAction {
    /// Show current privacy protection, linked local originals, and hardware key status.
    Status,
    /// Turn "Keep original files on this computer only" on or off.
    LocalOnly {
        /// `on` or `off`.
        state: String,
        /// Advanced security: turn off compression before encrypting changes.
        #[arg(long)]
        no_compress: bool,
        /// Server URL or remote.json path (optional; updates server policy when provided).
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        /// Private file holding an account bearer token (when updating server policy).
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Manage large-team private access (seamless automatic key updates & member removal).
    Team {
        #[command(subcommand)]
        action: TeamPrivacyAction,
    },
    /// Check hardware security key (YubiKey / smart card / HSM) readiness.
    HardwareKey {
        /// Optional `pkcs11:token=<label>;object=<label>` URI (defaults to configured key).
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum TeamPrivacyAction {
    /// Publish this device's private invitation key so teammates can add you anytime.
    PublishKey {
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Start scalable team protection for this project.
    Init {
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Add a teammate to this private project (fetches their waiting invitation key automatically).
    Add {
        /// Teammate account UUID.
        identity: Uuid,
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Remove a member by slot index and rotate team access so they cannot read new changes.
    Remove {
        /// Member slot index to remove.
        slot: usize,
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Refresh team access keys for all active members.
    Rotate {
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Pull pending team access invitations and updates onto this device.
    SyncKeys {
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<String>,
        #[arg(long)]
        token_file: PathBuf,
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        #[arg(long)]
        allow_loopback_http: bool,
    },
}

#[derive(Serialize, Deserialize)]
struct StoredKeyPackage {
    package: KeyPackage,
    init_secret_hex: String,
    leaf_secret_hex: String,
}

fn mls_dir_for(repo_path: &Path) -> PathBuf {
    repo_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("team-privacy")
}

fn save_stored_mls_group(repo_path: &Path, group: &MlsGroup) -> anyhow::Result<()> {
    use zeroize::Zeroize;
    let mls_dir = mls_dir_for(repo_path);
    std::fs::create_dir_all(&mls_dir)?;
    let state_path = mls_dir.join("state.json");
    let snap = group.export_snapshot().map_err(|e| anyhow!("{e}"))?;
    let mut bytes = serde_json::to_vec_pretty(&snap)?;
    let write_res = if state_path.exists() {
        crate::private_file::Replacement::prepare(&state_path)?.commit(&bytes)
    } else {
        crate::private_file::write_new(&state_path, &bytes)
    };
    bytes.zeroize();
    write_res
}

fn load_stored_mls_group(
    repo_path: &Path,
    project: Uuid,
    commits: &[MlsCommit],
) -> anyhow::Result<MlsGroup> {
    use zeroize::Zeroize;
    let state_path = mls_dir_for(repo_path).join("state.json");
    let mut raw = crate::signing::read_key_file(&state_path).with_context(|| {
        "This device hasn't joined team private access yet — run `dynodoc privacy team init` or `dynodoc privacy team sync-keys` first."
    })?;
    let parsed: Result<MlsGroupSnapshot, _> = serde_json::from_slice(&raw);
    raw.zeroize();
    let snap = parsed.with_context(|| {
        "Stored team access state could not be read — rejoin via `dynodoc privacy team sync-keys`."
    })?;
    ensure!(
        snap.project == project,
        "stored team key belongs to another project"
    );
    let mut group = MlsGroup::from_snapshot(&snap)
        .map_err(|e| anyhow!("could not open saved team access state: {e}"))?;
    let mut advanced = false;
    for c in commits {
        if c.epoch > group.epoch {
            group
                .apply_commit(c)
                .map_err(|e| anyhow!("could not apply team access update {}: {e}", c.epoch))?;
            advanced = true;
        }
    }
    if advanced {
        save_stored_mls_group(repo_path, &group)?;
    }
    Ok(group)
}

async fn fetch_membership_head(
    http: &reqwest::Client,
    base: &reqwest::Url,
    token: &str,
    project: Uuid,
) -> anyhow::Result<String> {
    let status: Value = http
        .get(base.join(&format!("projects/{project}/e2ee"))?)
        .bearer_auth(token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    status["log_head"]["hash"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            anyhow!(
                "Project encryption log has not been initialized yet — turn on private project access first."
            )
        })
}

async fn fetch_mls_commits(
    http: &reqwest::Client,
    base: &reqwest::Url,
    token: &str,
    project: Uuid,
    after_epoch: u64,
) -> anyhow::Result<Vec<MlsCommit>> {
    let mut out = Vec::new();
    let mut cursor = after_epoch;
    loop {
        let resp: Value = http
            .get(base.join(&format!(
                "projects/{project}/e2ee/mls/commits?after_epoch={cursor}&limit=64"
            ))?)
            .bearer_auth(token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let items = resp["items"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            break;
        }
        for item in &items {
            let c: MlsCommit = serde_json::from_value(item["commit"].clone())?;
            cursor = c.epoch;
            out.push(c);
        }
        if resp["more"].as_bool() != Some(true) {
            break;
        }
    }
    Ok(out)
}

pub async fn run_privacy(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    action: PrivacyAction,
    json_output: bool,
) -> anyhow::Result<()> {
    let ui = Ui::stdout();
    let cwd = std::env::current_dir()?;
    let cfg = crate::config::Config::load_for(&cwd)?;

    match action {
        PrivacyAction::Status => {
            let repo_path = repo_opt
                .or(cfg.repo.clone())
                .or_else(|| crate::repository::discover_repo().ok().flatten());
            let local_only = cfg.local_originals_only.unwrap_or(false);
            let allow_comp = cfg.allow_compression.unwrap_or(true);
            let key_path = cfg.resolve_key(None);
            let hw_key = key_path
                .as_deref()
                .and_then(|p| p.to_str())
                .is_some_and(|s| s.starts_with("pkcs11:"));
            let pins = if let Some(ref rp) = repo_path {
                if rp.is_file() {
                    let project = match project_opt.or(cfg.project) {
                        Some(p) => p,
                        None => crate::repository::inspect_project(rp).await?,
                    };
                    let repo = LocalRepository::open_read_only(rp, project).await?;
                    let list = repo.list_local_bases().await?;
                    repo.close().await;
                    list
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "local_originals_only": local_only,
                        "allow_compression": allow_comp,
                        "linked_local_files": pins.len(),
                        "hardware_security_key": hw_key,
                    }))?
                );
            } else {
                let mode_text = if local_only {
                    "Protected · Keep original files on this computer only"
                } else {
                    "Standard sync"
                };
                println!("{}", ui.ok(mode_text));
                if local_only {
                    println!(
                        "  {}",
                        ui.dim("Only encrypted changes sync online. Nobody — not even the server — can read your files without your original copy.")
                    );
                }
                println!(
                    "  Linked original files: {} · Hardware security key: {}",
                    pins.len(),
                    if hw_key {
                        "configured"
                    } else {
                        "not configured (using device key)"
                    }
                );
                if !allow_comp {
                    println!(
                        "  {}",
                        ui.dim("Advanced security: pre-encryption compression is turned off.")
                    );
                }
            }
            Ok(())
        }
        PrivacyAction::LocalOnly {
            state,
            no_compress,
            remote,
            token_file,
            allow_loopback_http,
        } => {
            let enable = match state.trim().to_ascii_lowercase().as_str() {
                "on" | "true" | "enable" | "yes" => true,
                "off" | "false" | "disable" | "no" => false,
                _ => bail!("choose `on` or `off`"),
            };
            let allow_compression = !no_compress;
            crate::config::set_key_for(
                &cwd,
                false,
                "local_originals_only",
                if enable { "true" } else { "false" },
            )?;
            crate::config::set_key_for(
                &cwd,
                false,
                "allow_compression",
                if allow_compression { "true" } else { "false" },
            )?;

            let mut server_updated = false;
            if let Some(ref token_path) = token_file {
                let remote_raw = remote
                    .as_deref()
                    .or(cfg.remote.as_deref())
                    .ok_or_else(|| anyhow!("pass --remote when updating the server policy"))?;
                let base = crate::config::resolve_remote_url(remote_raw, allow_loopback_http)?;
                let repo_path = repo_opt
                    .or(cfg.repo.clone())
                    .or_else(|| crate::repository::discover_repo().ok().flatten());
                let project = match project_opt.or(cfg.project) {
                    Some(p) => p,
                    None => match repo_path.as_deref() {
                        Some(p) if p.is_file() => crate::repository::inspect_project(p).await?,
                        _ => bail!("pass --project <UUID> to update the server policy"),
                    },
                };
                let token = String::from_utf8(crate::signing::read_key_file(token_path)?)?
                    .trim()
                    .to_owned();
                let http = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(std::time::Duration::from_secs(30))
                    .build()?;
                http.post(base.join(&format!("projects/{project}/e2ee/policy"))?)
                    .bearer_auth(&token)
                    .json(&json!({
                        "retention_mode": if enable { "zk_delta_only" } else { "standard" },
                        "allow_compression": allow_compression,
                    }))
                    .send()
                    .await?
                    .error_for_status()?;
                server_updated = true;
            }

            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "local_originals_only": enable,
                        "allow_compression": allow_compression,
                        "server_updated": server_updated,
                    }))?
                );
            } else if enable {
                println!("{}", ui.ok("Keep original files on this computer only: ON"));
                println!(
                    "  {}",
                    ui.dim("Only encrypted changes sync online. Nobody — not even the server — can read your files without your original copy.")
                );
                println!("  {}", ui.next_step("dynodoc link <file>"));
            } else {
                println!(
                    "{}",
                    ui.ok("Keep original files on this computer only: OFF")
                );
            }
            Ok(())
        }
        PrivacyAction::HardwareKey { key } => {
            let resolved = key.or_else(|| {
                cfg.resolve_key(None)
                    .and_then(|p| p.to_str().map(str::to_owned))
            });
            let Some(uri_full) = resolved.filter(|s| s.starts_with("pkcs11:")) else {
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "configured": false,
                            "message": "No hardware security key configured.",
                        }))?
                    );
                } else {
                    println!("{}", ui.info("No hardware security key configured yet."));
                    println!(
                        "  {}",
                        ui.dim("To use a YubiKey or smart card: set DYNODOC_PKCS11_MODULE and run `dynodoc config set key \"pkcs11:token=<NAME>;object=<LABEL>\"`.")
                    );
                }
                return Ok(());
            };
            let uri = uri_full.trim_start_matches("pkcs11:");
            let locator = crate::token::parse(uri)?;
            let module_set = std::env::var_os(crate::token::MODULE_ENV)
                .filter(|v| !v.is_empty())
                .is_some();
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "configured": true,
                        "token": locator.token,
                        "key_label": locator.object,
                        "driver_ready": module_set,
                    }))?
                );
            } else {
                println!(
                    "{}",
                    ui.ok(&format!(
                        "Hardware security key configured: token `{}` (key `{}`)",
                        locator.token, locator.object
                    ))
                );
                if !module_set {
                    println!(
                        "  {}",
                        ui.warn(&format!(
                            "Set {} to your security key driver so Dynodoc can sign approvals with it.",
                            crate::token::MODULE_ENV
                        ))
                    );
                }
            }
            Ok(())
        }
        PrivacyAction::Team { action } => {
            run_privacy_team(repo_opt, project_opt, action, json_output).await
        }
    }
}

async fn run_privacy_team(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    action: TeamPrivacyAction,
    json_output: bool,
) -> anyhow::Result<()> {
    let ui = Ui::stdout();
    let (repo_path, project, cwd) =
        crate::stage::resolve_existing_repo(repo_opt, project_opt).await?;
    let cfg = crate::config::Config::load_for(&cwd)?;

    let (remote_opt, token_path, key_opt, allow_loopback) = match &action {
        TeamPrivacyAction::PublishKey {
            remote,
            token_file,
            key,
            allow_loopback_http,
        }
        | TeamPrivacyAction::Init {
            remote,
            token_file,
            key,
            allow_loopback_http,
        }
        | TeamPrivacyAction::Add {
            remote,
            token_file,
            key,
            allow_loopback_http,
            ..
        }
        | TeamPrivacyAction::Remove {
            remote,
            token_file,
            key,
            allow_loopback_http,
            ..
        }
        | TeamPrivacyAction::Rotate {
            remote,
            token_file,
            key,
            allow_loopback_http,
        }
        | TeamPrivacyAction::SyncKeys {
            remote,
            token_file,
            key,
            allow_loopback_http,
        } => (
            remote.clone(),
            token_file.clone(),
            key.clone(),
            *allow_loopback_http,
        ),
    };

    let remote_raw = remote_opt
        .as_deref()
        .or(cfg.remote.as_deref())
        .ok_or_else(|| {
            anyhow!("connect a server first (`dynodoc login <URL>`) or pass --remote")
        })?;
    let base = crate::config::resolve_remote_url(remote_raw, allow_loopback)?;
    let token = String::from_utf8(crate::signing::read_key_file(&token_path)?)?
        .trim()
        .to_owned();
    let key_path = cfg.resolve_key(key_opt).ok_or_else(|| {
        anyhow!("no device signing key configured — run `dynodoc login` or pass --key")
    })?;
    let dkeys =
        crate::signing::load_device_keys(&key_path, &crate::passphrase::Sources::current())?;
    let sign = Ed25519KeyPair::from_seed_unchecked(dkeys.seed.as_bytes())
        .map_err(|_| anyhow!("invalid signing key"))?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(60))
        .build()?;
    let me: Value = http
        .get(base.join("auth/me")?)
        .bearer_auth(&token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let my_identity: Uuid = me["identity_id"]
        .as_str()
        .ok_or_else(|| anyhow!("could not read your account"))?
        .parse()?;
    let mls_dir = mls_dir_for(&repo_path);
    std::fs::create_dir_all(&mls_dir)?;

    match action {
        TeamPrivacyAction::PublishKey { .. } => {
            let now = chrono::Utc::now().timestamp_millis();
            let bundle = KeyPackageBundle::generate(project, my_identity, &sign, now)
                .map_err(|e| anyhow!("{e}"))?;
            let stored = StoredKeyPackage {
                package: bundle.package.clone(),
                init_secret_hex: hex::encode(
                    bundle
                        .init_private
                        .secret()
                        .map_err(|e| anyhow!("{e}"))?
                        .as_bytes(),
                ),
                leaf_secret_hex: hex::encode(
                    bundle
                        .leaf_private
                        .secret()
                        .map_err(|e| anyhow!("{e}"))?
                        .as_bytes(),
                ),
            };
            let pkg_file = mls_dir.join(format!("kp-{}.json", bundle.package.init_key));
            crate::private_file::write_new(&pkg_file, &serde_json::to_vec_pretty(&stored)?)?;
            let resp: Value = http
                .post(base.join(&format!("projects/{project}/e2ee/mls/key-packages"))?)
                .bearer_auth(&token)
                .json(&json!({ "key_package": bundle.package }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "{}",
                    ui.ok("Your device is ready to be added to private team access.")
                );
            }
            Ok(())
        }
        TeamPrivacyAction::Init { .. } => {
            let now = chrono::Utc::now().timestamp_millis();
            // Enable `mls_v1` in project policy before appending epoch 1.
            http.post(base.join(&format!("projects/{project}/e2ee/policy"))?)
                .bearer_auth(&token)
                .json(&json!({ "group_key_mode": "mls_v1" }))
                .send()
                .await?
                .error_for_status()?;
            let group_id = Uuid::new_v4();
            let mut group = MlsGroup::create(project, group_id, my_identity, &sign)
                .map_err(|e| anyhow!("{e}"))?;
            let (commit, welcomes) = group
                .commit(vec![], &sign, now)
                .map_err(|e| anyhow!("{e}"))?;
            let resp: Value = http
                .post(base.join(&format!("projects/{project}/e2ee/mls/commits"))?)
                .bearer_auth(&token)
                .json(&json!({ "commit": commit, "welcomes": welcomes }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            save_stored_mls_group(&repo_path, &group)?;
            let head = fetch_membership_head(&http, &base, &token, project).await?;
            save_privacy_key(
                &repo_path,
                project,
                group.epoch as u32,
                &head,
                &group.epoch_root(),
                "mls_v1",
            )?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!("{}", ui.ok("Private team access is ready."));
            }
            Ok(())
        }
        TeamPrivacyAction::Add { identity, .. } => {
            let commits = fetch_mls_commits(&http, &base, &token, project, 0).await?;
            let mut group = load_stored_mls_group(&repo_path, project, &commits)?;
            let pkgs: Value = http
                .get(base.join(&format!(
                    "projects/{project}/e2ee/mls/key-packages?identity_id={identity}&limit=1"
                ))?)
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let kp_val = pkgs["items"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|x| x.get("key_package"))
                .ok_or_else(|| {
                    anyhow!("This teammate hasn't prepared their device yet. Ask them to run `dynodoc privacy team publish-key`.")
                })?;
            let kp: KeyPackage = serde_json::from_value(kp_val.clone())?;
            let now = chrono::Utc::now().timestamp_millis();
            let (commit, welcomes) = group
                .commit(vec![Proposal::Add { key_package: kp }], &sign, now)
                .map_err(|e| anyhow!("{e}"))?;
            let resp: Value = http
                .post(base.join(&format!("projects/{project}/e2ee/mls/commits"))?)
                .bearer_auth(&token)
                .json(&json!({ "commit": commit, "welcomes": welcomes }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            save_stored_mls_group(&repo_path, &group)?;
            let head = fetch_membership_head(&http, &base, &token, project).await?;
            save_privacy_key(
                &repo_path,
                project,
                group.epoch as u32,
                &head,
                &group.epoch_root(),
                "mls_v1",
            )?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!("{}", ui.ok("Team access updated — 1 teammate added."));
            }
            Ok(())
        }
        TeamPrivacyAction::Remove { slot, .. } => {
            let commits = fetch_mls_commits(&http, &base, &token, project, 0).await?;
            let mut group = load_stored_mls_group(&repo_path, project, &commits)?;
            let now = chrono::Utc::now().timestamp_millis();
            let (commit, welcomes) = group
                .commit(vec![Proposal::Remove { leaf_index: slot }], &sign, now)
                .map_err(|e| anyhow!("{e}"))?;
            let resp: Value = http
                .post(base.join(&format!("projects/{project}/e2ee/mls/commits"))?)
                .bearer_auth(&token)
                .json(&json!({ "commit": commit, "welcomes": welcomes }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            save_stored_mls_group(&repo_path, &group)?;
            let head = fetch_membership_head(&http, &base, &token, project).await?;
            save_privacy_key(
                &repo_path,
                project,
                group.epoch as u32,
                &head,
                &group.epoch_root(),
                "mls_v1",
            )?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "{}",
                    ui.ok(
                        "Team access rotated — the removed member can no longer read new changes."
                    )
                );
            }
            Ok(())
        }
        TeamPrivacyAction::Rotate { .. } => {
            let commits = fetch_mls_commits(&http, &base, &token, project, 0).await?;
            let mut group = load_stored_mls_group(&repo_path, project, &commits)?;
            let now = chrono::Utc::now().timestamp_millis();
            let (commit, welcomes) = group
                .commit(vec![], &sign, now)
                .map_err(|e| anyhow!("{e}"))?;
            let resp: Value = http
                .post(base.join(&format!("projects/{project}/e2ee/mls/commits"))?)
                .bearer_auth(&token)
                .json(&json!({ "commit": commit, "welcomes": welcomes }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            save_stored_mls_group(&repo_path, &group)?;
            let head = fetch_membership_head(&http, &base, &token, project).await?;
            save_privacy_key(
                &repo_path,
                project,
                group.epoch as u32,
                &head,
                &group.epoch_root(),
                "mls_v1",
            )?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "{}",
                    ui.ok("Private team access keys refreshed for all active members.")
                );
            }
            Ok(())
        }
        TeamPrivacyAction::SyncKeys { .. } => {
            let commits = fetch_mls_commits(&http, &base, &token, project, 0).await?;
            let group = match load_stored_mls_group(&repo_path, project, &commits) {
                Ok(g) => g,
                Err(_) => {
                    // Check pending welcomes addressed to one of our published KeyPackages.
                    let wresp: Value = http
                        .get(base.join(&format!("projects/{project}/e2ee/mls/welcomes"))?)
                        .bearer_auth(&token)
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    let items = wresp["items"].as_array().cloned().unwrap_or_default();
                    let mut joined: Option<MlsGroup> = None;
                    for item in items {
                        let w: MlsWelcome = serde_json::from_value(item["welcome"].clone())?;
                        let kp_file = mls_dir.join(format!("kp-{}.json", w.recipient_key));
                        if !kp_file.is_file() {
                            continue;
                        }
                        let stored: StoredKeyPackage =
                            serde_json::from_slice(&crate::signing::read_key_file(&kp_file)?)?;
                        let bundle = KeyPackageBundle {
                            package: stored.package.clone(),
                            init_private: DeviceKey::from_secret(
                                &Key::from_slice(&hex::decode(&stored.init_secret_hex)?)
                                    .map_err(|e| anyhow!("{e}"))?,
                            )
                            .map_err(|e| anyhow!("{e}"))?,
                            leaf_private: DeviceKey::from_secret(
                                &Key::from_slice(&hex::decode(&stored.leaf_secret_hex)?)
                                    .map_err(|e| anyhow!("{e}"))?,
                            )
                            .map_err(|e| anyhow!("{e}"))?,
                        };
                        let mut g = MlsGroup::from_welcome(&w, &bundle, &w.sender_key)
                            .map_err(|e| anyhow!("{e}"))?;
                        // Destroy one-time `init_private` immediately after `from_welcome` for
                        // forward secrecy!
                        let _ = std::fs::remove_file(&kp_file);
                        for c in &commits {
                            if c.epoch > g.epoch {
                                g.apply_commit(c).map_err(|e| anyhow!("{e}"))?;
                            }
                        }
                        save_stored_mls_group(&repo_path, &g)?;
                        joined = Some(g);
                        break;
                    }
                    joined.ok_or_else(|| {
                        anyhow!("No team invitation found for this device yet. Run `dynodoc privacy team publish-key` and ask a teammate to add you.")
                    })?
                }
            };
            let head = fetch_membership_head(&http, &base, &token, project).await?;
            save_privacy_key(
                &repo_path,
                project,
                group.epoch as u32,
                &head,
                &group.epoch_root(),
                "mls_v1",
            )?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "synced": true,
                        "epoch": group.epoch,
                        "active_members": group.active_members(),
                    }))?
                );
            } else {
                println!(
                    "{}",
                    ui.ok(&format!(
                        "Team access keys are up to date ({} active members).",
                        group.active_members()
                    ))
                );
            }
            Ok(())
        }
    }
}

// ---- `dynodoc ai-helper` (effortless top-level alias for local AI helper) -------------------

#[allow(clippy::too_many_arguments)]
pub async fn run_ai_helper(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    file: Option<PathBuf>,
    commit: Option<String>,
    document: Option<Uuid>,
    name: Option<String>,
    allow_drafts: bool,
    draft_dir: Option<PathBuf>,
    remote: Option<String>,
    token_file: Option<PathBuf>,
    key: Option<PathBuf>,
    allow_loopback_http: bool,
) -> anyhow::Result<()> {
    let cwd = std::env::current_dir()?;
    // Mode 1: Direct local workspace file (zero remote setup required!).
    if let Some(local_file) = file {
        let (state, _kind, _blocks, _size) = crate::stage::read_file_to_state(&local_file).await?;
        let display_name = name.unwrap_or_else(|| {
            local_file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "local file".into())
        });
        let doc_id = document.unwrap_or_else(Uuid::new_v4);
        let project = project_opt.unwrap_or_else(Uuid::new_v4);
        let resolved_draft_dir = allow_drafts
            .then(|| draft_dir.unwrap_or_else(|| cwd.join(".dynodoc").join("ai-drafts")));
        let backend = crate::e2ee::local_mcp::SealedBackend {
            document: doc_id,
            name: display_name,
            state,
            allow_drafts,
            draft_dir: resolved_draft_dir,
        };
        if allow_drafts {
            let confirmer = std::sync::Arc::new(crate::mcp::confirm::Confirmer {
                project,
                file: crate::mcp::confirm::default_file(),
            });
            engine_mcp::Server::with_human_confirmation(
                backend,
                engine_mcp::Profile::full(),
                confirmer,
            )
            .serve_stdio()
            .await
            .context("standard input/output failed")?;
        } else {
            engine_mcp::Server::new(backend, engine_mcp::Profile::read_only())
                .serve_stdio()
                .await
                .context("standard input/output failed")?;
        }
        return Ok(());
    }

    // Mode 2: Delegated remote private file (identical to `dynodoc e2ee mcp`).
    let project = match project_opt {
        Some(p) => p,
        None => {
            let (_, p, _) = crate::stage::resolve_existing_repo(repo_opt, None).await?;
            p
        }
    };
    let commit = commit.ok_or_else(|| {
        anyhow!("pass a local file (`dynodoc ai-helper report.docx`) or `--commit <ADDR> --document <UUID>`")
    })?;
    let document = document.ok_or_else(|| {
        anyhow!("pass `--document <UUID>` alongside `--commit` (or pass a local file directly)")
    })?;
    let opts = crate::e2ee::Options::for_mcp(
        remote,
        token_file,
        key,
        allow_loopback_http,
        project,
        commit,
        document,
        name.unwrap_or_else(|| "private file".into()),
        allow_drafts,
        draft_dir,
    );
    crate::e2ee::run(opts).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stage::StagedFile;
    use axum::{
        extract::{Path as AxumPath, State},
        http::StatusCode,
        routing::{get, post},
        Json, Router,
    };
    use engine_core::repository::attestation::{Receipt, Scope, SignedReceipt};
    use ring::rand::SystemRandom;
    use std::sync::{Arc, Mutex};

    /// Full integration test proving:
    /// 1. Pinning a local original base file marks every base `DYNOTYP` object `local_only = 1`
    ///    so `repo.inventory()` excludes all base bytes.
    /// 2. Editing and committing creates a Commit v5 (`ZkDelta`) with a compressed, bucketed
    ///    `DYNOSEAL` `Kind::Delta` blob containing ZERO base plaintext words.
    /// 3. Pushing via `sync::transfer::upload` uploads ONLY the encrypted delta blob (0 base
    ///    bytes sent to the server!) and NEVER leaks plaintext words.
    /// 4. Teammate pulling via `sync::transfer::fetch` downloads the delta blob and applies it
    ///    onto their own local starting copy, arriving at the exact edited state — while a wrong
    ///    local starting copy is rejected with the plain-English message.
    #[tokio::test]
    async fn zk_delta_local_base_push_and_pull_never_uploads_base_bytes() {
        let dir = std::env::temp_dir().join(format!("dynodoc-zk-e2e-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let project = Uuid::new_v4();

        // Alice's repo + local original file containing sensitive base content.
        let alice_repo_path = dir.join("alice").join(".dynodoc").join("repo.sqlite");
        std::fs::create_dir_all(alice_repo_path.parent().unwrap()).unwrap();
        let alice_repo = LocalRepository::open(&alice_repo_path, project)
            .await
            .unwrap();
        alice_repo.close().await;

        let original_text = format!(
            "# Master Term Sheet\n\nUNUPLOADED-ORIGINAL-BASE-SECRET {}\n\nClause Two unchanged.\n",
            "Confidential background covenant. ".repeat(60)
        );
        let alice_file = dir.join("alice").join("term-sheet.md");
        std::fs::write(&alice_file, &original_text).unwrap();

        // 1. Alice links her local original file (local_only = 1).
        let (pin, msg) = link_file_quiet(
            Some(alice_repo_path.clone()),
            Some(project),
            alice_file.clone(),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(msg, "Original matched — ready to sync");
        assert!(pin.local_only);
        let doc = pin.document;

        let alice_repo = LocalRepository::open(&alice_repo_path, project)
            .await
            .unwrap();
        assert!(
            alice_repo.inventory(None, 256).await.unwrap().is_empty(),
            "linked local base must NOT appear in remote transfer inventory"
        );

        // 2. Alice edits one paragraph locally (preserving the same ULIDs via base state + edit).
        let base_state = alice_repo
            .read_state(doc, pin.base_object.as_ref().unwrap())
            .await
            .unwrap();
        let mut edited_state = base_state.clone();
        let target_id = edited_state
            .nodes
            .values()
            .find(|n| {
                n.current_fields
                    .get("label")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.contains("Clause Two"))
            })
            .unwrap()
            .id
            .clone();
        edited_state
            .nodes
            .get_mut(&target_id)
            .unwrap()
            .current_fields = json!({
            "label": "Clause Two revised: $95M cap.",
            "content": {"type":"paragraph","content":[{"type":"text","text":"Clause Two revised: $95M cap."}]}
        });

        let (edited_local_addr, edited_local_addrs) =
            write_local_only_state(&alice_repo, doc, &edited_state)
                .await
                .unwrap();
        // Keep the edited plaintext state local-only too!
        let base_root_before = pin.base_manifest_root.clone();
        let base_obj_before = pin.base_object.clone().unwrap();
        let mut all_local_addrs = edited_local_addrs;
        all_local_addrs.push(base_obj_before.clone());
        // Keep base pin pointing to original `base_obj_before` until commit builds the delta.
        alice_repo
            .pin_local_base(
                doc,
                &pin.local_path,
                &base_root_before,
                Some(&base_obj_before),
                &all_local_addrs,
                chrono::Utc::now().timestamp_millis(),
            )
            .await
            .unwrap();

        let alice_signer = Ed25519KeyPair::from_seed_unchecked(&[0x41; 32]).unwrap();
        let staged = BTreeMap::from([(
            "term-sheet.md".to_owned(),
            StagedFile {
                document: doc,
                state: edited_local_addr,
                kind: "document".into(),
                blocks: 3,
                size_bytes: 120,
            },
        )]);

        let commit_addr = build_and_store_zk_delta_commit(
            &alice_repo,
            &alice_repo_path,
            project,
            vec![],
            &staged,
            "Revise clause two cap",
            true,
            &alice_signer,
        )
        .await
        .unwrap();
        let signed_v5 = alice_repo.commit(&commit_addr).await.unwrap();
        assert_eq!(signed_v5.commit.version, 5);
        assert!(signed_v5.commit.zk_delta.is_some());
        assert!(signed_v5.commit.message.is_empty());

        // Remote inventory MUST contain ONLY the 1 DYNOSEAL Kind::Delta object, 0 base objects!
        let inv = alice_repo.inventory(None, 256).await.unwrap();
        assert_eq!(inv.len(), 1);
        let delta_addr = &signed_v5.commit.files[&doc.0.to_string()].state;
        assert_eq!(inv[0].address, *delta_addr);

        // 3. Spin up an in-process mock relay server recording EVERY uploaded byte!
        #[derive(Default)]
        struct ServerState {
            uploaded_objects: BTreeMap<String, Vec<u8>>,
            commits: BTreeMap<String, SignedCommit>,
        }
        let srv_state = Arc::new(Mutex::new(ServerState::default()));
        let auth_key = Ed25519KeyPair::from_seed_unchecked(&[0x99; 32]).unwrap();
        let authority = Uuid::new_v4();
        let auth_pub = {
            use ring::signature::KeyPair;
            hex::encode(auth_key.public_key().as_ref())
        };

        let st_missing = srv_state.clone();
        let st_upload = srv_state.clone();
        let st_stage_commit = srv_state.clone();
        let st_pub_commit = srv_state.clone();
        let st_get_commit = srv_state.clone();
        let st_get_obj = srv_state.clone();
        let auth_pub_srv = auth_pub.clone();
        let app = Router::new()
            .route(
                "/projects/{id}/authority/epochs",
                get(move || {
                    let pk = auth_pub_srv.clone();
                    async move {
                        Json(json!({
                            "authority": authority,
                            "public_key": pk,
                            "epoch": 1,
                            "revocation": null,
                            "genesis": {"epoch": 1, "public_key": pk, "statement": null, "revocation": null},
                            "rotations": [],
                            "next_epoch": null,
                        }))
                    }
                }),
            )
            .route(
                "/projects/{id}/staging/objects/missing",
                post(move |State(st): State<Arc<Mutex<ServerState>>>, Json(body): Json<Value>| async move {
                    let guard = st.lock().unwrap();
                    let missing: Vec<String> = body["addresses"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .filter(|a| !guard.uploaded_objects.contains_key(a))
                        .collect();
                    Json(json!({"missing": missing}))
                }),
            )
            .with_state(st_missing)
            .route(
                "/projects/{id}/staging/objects",
                post(move |State(st): State<Arc<Mutex<ServerState>>>, Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    for obj in body["objects"].as_array().unwrap() {
                        let addr = obj["address"].as_str().unwrap().to_owned();
                        let bytes = STANDARD.decode(obj["bytes"].as_str().unwrap()).unwrap();
                        guard.uploaded_objects.insert(addr, bytes);
                    }
                    Json(json!({"stored": true}))
                }),
            )
            .with_state(st_upload)
            .route(
                "/projects/{id}/staging/commits",
                post(move |State(st): State<Arc<Mutex<ServerState>>>, Json(c): Json<SignedCommit>| async move {
                    let addr = c.verify().unwrap();
                    st.lock().unwrap().commits.insert(addr.as_str().to_owned(), c);
                    Json(json!({"stored": true}))
                }),
            )
            .with_state(st_stage_commit)
            .route(
                "/projects/{id}/history/commits",
                post(move |State(_st): State<Arc<Mutex<ServerState>>>, Json(_): Json<Value>| async move {
                    Json(json!({"published": true}))
                }),
            )
            .with_state(st_pub_commit)
            .route(
                "/projects/{id}/history/commits/{addr}",
                get(
                    move |State(st): State<Arc<Mutex<ServerState>>>,
                          AxumPath((_id, addr)): AxumPath<(Uuid, String)>| async move {
                        match st.lock().unwrap().commits.get(&addr).cloned() {
                            Some(c) => (StatusCode::OK, Json(json!(c))),
                            None => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))),
                        }
                    },
                ),
            )
            .with_state(st_get_commit)
            .route(
                "/projects/{id}/history/commits/{commit}/{doc_id}/{addr}",
                get(move || async move { StatusCode::NOT_FOUND }),
            )
            .route(
                "/projects/{id}/history/commits/{commit}/objects/{doc_id}/{addr}",
                get(
                    move |State(st): State<Arc<Mutex<ServerState>>>,
                          AxumPath((_id, _c, _d, addr)): AxumPath<(Uuid, String, Uuid, String)>| async move {
                        match st.lock().unwrap().uploaded_objects.get(&addr).cloned() {
                            Some(bytes) => (
                                StatusCode::OK,
                                Json(json!({"address": addr, "bytes": STANDARD.encode(bytes)})),
                            ),
                            None => (StatusCode::NOT_FOUND, Json(json!({"error": "missing"}))),
                        }
                    },
                ),
            )
            .with_state(st_get_obj);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let remote = crate::sync::http::Remote {
            version: 1,
            url,
            authority,
            public_key: auth_pub,
        };
        let client =
            crate::sync::http::Client::new(remote.clone(), project, "test-bearer-token", true)
                .unwrap();

        // Alice uploads her Commit v5 via real `sync::transfer::upload`!
        crate::sync::upload_for_test(&alice_repo, &client, &signed_v5)
            .await
            .unwrap();
        client
            .post("staging/commits", json!(signed_v5))
            .await
            .unwrap();

        // Inspect EVERY byte on the server: MUST be ONLY 1 encrypted DYNOSEAL blob, 0 base words!
        {
            let guard = srv_state.lock().unwrap();
            assert_eq!(
                guard.uploaded_objects.len(),
                1,
                "server must receive ONLY the 1 encrypted delta object, zero base objects"
            );
            let wire_bytes = guard.uploaded_objects.values().next().unwrap();
            assert!(wire_bytes.starts_with(seal::MAGIC));
            let wire_text = String::from_utf8_lossy(wire_bytes);
            assert!(!wire_text.contains("UNUPLOADED-ORIGINAL-BASE-SECRET"));
            assert!(!wire_text.contains("$95M"));
        }

        // 4. Bob pulls onto a completely separate machine holding his own copy of `base_state`.
        let bob_repo_path = dir.join("bob").join(".dynodoc").join("repo.sqlite");
        std::fs::create_dir_all(bob_repo_path.parent().unwrap()).unwrap();
        let bob_repo = LocalRepository::open(&bob_repo_path, project)
            .await
            .unwrap();
        let fetched = crate::sync::fetch_for_test(&bob_repo, &client, &commit_addr)
            .await
            .unwrap();
        assert_eq!(fetched, 1);

        let (root_key, _, _) = load_or_init_privacy_key(&alice_repo_path, project).unwrap();
        let (reconstructed, applied_delta) =
            apply_zk_delta_commit_to_base(&bob_repo, &root_key, &commit_addr, doc, &base_state)
                .await
                .unwrap();
        assert_eq!(applied_delta.ops.len(), 1);
        assert_eq!(reconstructed, edited_state);

        // Wrong local starting file fails closed with plain-English message!
        let mut wrong_base = base_state.clone();
        wrong_base.nodes.get_mut(&target_id).unwrap().current_fields =
            json!({"label": "Different starting file"});
        let err =
            apply_zk_delta_commit_to_base(&bob_repo, &root_key, &commit_addr, doc, &wrong_base)
                .await
                .unwrap_err();
        assert!(
            err.to_string()
                .contains("This copy doesn't match the team's starting file yet"),
            "unexpected error: {err}"
        );

        // Also test SignedReview signing + verification + tamper rejection!
        let bob_signer = Ed25519KeyPair::from_seed_unchecked(&[0x42; 32]).unwrap();
        let review_env = ReviewEnvelope {
            version: REVIEW_VERSION,
            project,
            branch: "main".into(),
            candidate: commit_addr.clone(),
            expected_generation: 0,
            expected_commit: None,
            decision: "approve".into(),
            resolution_set: None,
            reviewer_key: String::new(),
        };
        let signed_review = sign_review_with_signer(review_env, &bob_signer).unwrap();
        let items = vec![json!({
            "branch": signed_review.review.branch,
            "expected_generation": signed_review.review.expected_generation,
            "expected_commit": signed_review.review.expected_commit,
            "decision": signed_review.review.decision,
            "resolution_set": signed_review.review.resolution_set,
            "reviewer_key": signed_review.review.reviewer_key,
            "signature": signed_review.signature,
            "reviewer_name": "Bob",
        })];
        let verified = verify_review_items(project, &commit_addr, &items, &[]).unwrap();
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].1.as_deref(), Some("Bob"));

        // Tampered approval signature from a compromised server MUST fail closed!
        let mut forged = items.clone();
        forged[0]["signature"] = json!("00".repeat(64));
        assert!(verify_review_items(project, &commit_addr, &forged, &[]).is_err());

        // Also verify receipt + HPKE share-copy roundtrip cleanly.
        let bob_eph = DeviceKey::generate().unwrap();
        let bob_pub: [u8; 32] = hex::decode(bob_eph.public_hex())
            .unwrap()
            .try_into()
            .unwrap();
        let (subj, sealed_copy) =
            seal_private_copy_bytes(&bob_pub, doc.0, "block", original_text.as_bytes()).unwrap();
        assert!(!String::from_utf8_lossy(&sealed_copy).contains("UNUPLOADED-ORIGINAL-BASE-SECRET"));
        let opened_copy =
            open_private_copy_bytes(&bob_eph, doc.0, "block", &subj, &sealed_copy).unwrap();
        assert_eq!(opened_copy, original_text.as_bytes());
        // Unused receipt import sanity check.
        let receipt = SignedReceipt::sign(
            Receipt {
                version: 1,
                scope: Scope {
                    authority,
                    project,
                    branch: "main".into(),
                },
                head: engine_core::repository::Head {
                    commit: commit_addr,
                    generation: 1,
                },
                previous: None,
                issued_at_ms: 1,
                issuer_key: String::new(),
            },
            &auth_key,
        )
        .unwrap();
        receipt.verify().unwrap();

        srv.abort();
        bob_repo.close().await;
        alice_repo.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_language_parity_vectors_match_dynodoc_sdk() {
        // Exact deterministic inputs matching `dynodoc-sdk/src/zk-delta.test.ts`!
        let signer = Ed25519KeyPair::from_seed_unchecked(&[0x31; 32]).unwrap();
        let env = ReviewEnvelope {
            version: REVIEW_VERSION,
            project: Uuid::from_u128(101),
            branch: "main".into(),
            candidate: Address::try_from("aa".repeat(32)).unwrap(),
            expected_generation: 3,
            expected_commit: Some(Address::try_from("bb".repeat(32)).unwrap()),
            decision: "approve".into(),
            resolution_set: Some("cc".repeat(32)),
            reviewer_key: String::new(),
        };
        let signed = sign_review_with_signer(env, &signer).unwrap();
        signed.verify().unwrap();
        let msg = signed.review.signing_message().unwrap();
        assert!(msg.starts_with(b"dynodoc.history-review\0v1\0"));
        assert_eq!(
            signed.review.reviewer_key,
            "48075a597e721a156e2e0799de5cc0c5324dc6e7eaf1cdd46250868ec53215dd"
        );
        assert_eq!(
            signed.signature,
            "32509a13848748e8281d5ee4fbb15a71dc44759666509be989138156694b0ef76bae49a72111c77fd210619489df76441cfa83643800d2e139de200b92b7780c"
        );

        // Verify `seal_with_options_and_salt` with `FLAG_DEFLATE | FLAG_ZSTD_DELTA` using a fresh runtime salt.
        let project = Uuid::from_u128(1);
        let document = Uuid::from_u128(2);
        let root = Key::from_bytes([0x42; 32]);
        let doc = keys::doc_key(&root, project, document).unwrap();
        let cid = keys::cid_key(&root).unwrap();
        let key_id = keys::key_id(1, &root);
        let ctx = SealContext {
            project,
            document: Some(document),
            node: "delta",
            kind: SealKind::Delta,
            epoch: 1,
            revision: 1,
        };
        let payload = json!({"ops":[],"version":1});
        let salt: [u8; 32] = ring::rand::generate(&SystemRandom::new()).unwrap().expose();
        let sealed = seal::seal_with_options_and_salt(
            &doc,
            key_id,
            &cid,
            &ctx,
            &[],
            &payload,
            SealOptions::compressed(),
            salt,
        )
        .unwrap();
        let (hdr, _) = seal::Header::parse(&sealed).unwrap();
        assert!(hdr.is_deflated());
        assert!(hdr.is_delta_encoded());
        let addr = seal::address(&sealed).unwrap();
        assert_eq!(seal::validate(&addr, &sealed).unwrap(), hdr);
        assert_eq!(
            seal::open(&doc, key_id, &cid, &ctx, &sealed).unwrap(),
            payload
        );

        let mut st = DocumentState::default();
        st.nodes.insert(
            engine_shared::NodeId("01J00000000000000000000001".into()),
            engine_core::materializer::MaterializedNode {
                id: engine_shared::NodeId("01J00000000000000000000001".into()),
                parent_id: None,
                node_type: "paragraph".into(),
                pos: "a0".into(),
                current_fields: json!({"label": "Hello Parity"}),
                var_name: None,
                deleted: false,
            },
        );
        let lkey = [0x33u8; 32];
        let mroot = delta::manifest_root(&lkey, &st).unwrap();
        assert_eq!(
            hex::encode(mroot),
            "7079f881c20bff66c7ab44214a08ead1c8f4b07dc64279b69122d8eaca1c2829"
        );
        // Generate an unrelated PKCS#8 check using SystemRandom just to ensure no unused warning.
        let _ = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    }

    #[test]
    fn stored_mls_group_persists_current_state_across_commits_without_self_lockout() {
        let dir = tempfile_dir("mls-state-persist");
        let repo_path = dir.join("repo.dynodoc");
        let project = Uuid::from_u128(0x8800);
        let group_id = Uuid::from_u128(0x8801);
        let alice_id = Uuid::from_u128(0x8810);
        let bob_id = Uuid::from_u128(0x8811);
        let alice_sign = Ed25519KeyPair::from_seed_unchecked(&[0x41; 32]).unwrap();
        let bob_sign = Ed25519KeyPair::from_seed_unchecked(&[0x42; 32]).unwrap();

        // Alice creates group, commits epoch 1, and persists state.
        let mut alice = MlsGroup::create(project, group_id, alice_id, &alice_sign).unwrap();
        let (c1, _) = alice.commit(vec![], &alice_sign, 1000).unwrap();
        save_stored_mls_group(&repo_path, &alice).unwrap();

        // Reload Alice from disk and add Bob at epoch 2.
        let mut alice_reloaded =
            load_stored_mls_group(&repo_path, project, std::slice::from_ref(&c1)).unwrap();
        let bob_bundle = KeyPackageBundle::generate(project, bob_id, &bob_sign, 1001).unwrap();
        let (c2, w2) = alice_reloaded
            .commit(
                vec![Proposal::Add {
                    key_package: bob_bundle.package.clone(),
                }],
                &alice_sign,
                1002,
            )
            .unwrap();
        save_stored_mls_group(&repo_path, &alice_reloaded).unwrap();

        // Bob joins from Welcome, commits epoch 3, and Alice reloads + applies epoch 3 seamlessly!
        let mut bob = MlsGroup::from_welcome(&w2[0], &bob_bundle, &c2.signer_key).unwrap();
        let (c3, _) = bob.commit(vec![], &bob_sign, 1003).unwrap();
        let mut alice_after_bob =
            load_stored_mls_group(&repo_path, project, &[c1, c2, c3.clone()]).unwrap();
        assert_eq!(alice_after_bob.epoch, 3);
        assert_eq!(
            alice_after_bob.epoch_root().as_bytes(),
            bob.epoch_root().as_bytes()
        );

        // Alice can commit epoch 4 again without self-lockout, and state.json never stores init_secret_hex.
        let (c4, _) = alice_after_bob.commit(vec![], &alice_sign, 1004).unwrap();
        bob.apply_commit(&c4).unwrap();
        assert_eq!(
            alice_after_bob.epoch_root().as_bytes(),
            bob.epoch_root().as_bytes()
        );
        let state_raw =
            std::fs::read_to_string(mls_dir_for(&repo_path).join("state.json")).unwrap();
        assert!(!state_raw.contains("init_secret_hex"));
        assert!(!state_raw.contains("welcome"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tempfile_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("dynodoc-cli-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}
