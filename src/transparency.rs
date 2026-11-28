//! `dynodoc transparency ...` (design section 4.8, decision 032): offline client and
//! auditor commands against a trust policy and local receipt journal.
//! Server log-worker and anchor-export operator commands live in `engine-admin`.

use anyhow::{anyhow, ensure, Context};
use clap::Subcommand;
use engine_core::{
    repository::receipt_journal::ReceiptJournal,
    transparency::{anchor, assess, InclusionBundle, Level, NoProofs, Note, Policy},
};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum Action {
    /// Offline auditor check: the head proof folds to the anchor root, the inclusion
    /// bundle carries exactly that event-heads leaf, and the bundle's checkpoint
    /// verifies under the policy. Compare `chain_hash` with `engine-admin verify`.
    VerifyAnchor {
        proof: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        policy: PathBuf,
    },
    /// Offline: the assurance level of an inclusion bundle under a policy and the
    /// journal's checkpoints; records the checkpoint when it reaches L2.
    VerifyBundle {
        bundle: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, env = "DYNODOC_JOURNAL")]
        journal: PathBuf,
        /// Exit non-zero below this level.
        #[arg(long, value_enum)]
        require: Option<crate::sync::RequiredLevel>,
    },
    /// Write the newest checkpoint the journal holds for --origin (air-gapped exchange).
    ExportCheckpoint {
        #[arg(long, env = "DYNODOC_JOURNAL")]
        journal: PathBuf,
        #[arg(long)]
        origin: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Import a cosigned checkpoint from a file: recorded only when it verifies under
    /// the policy with a fresh quorum and agrees with every size already recorded.
    ImportCheckpoint {
        file: PathBuf,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, env = "DYNODOC_JOURNAL")]
        journal: PathBuf,
    },
}

fn read(path: &Path, cap: usize) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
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

fn policy(path: &Path) -> anyhow::Result<Policy> {
    Policy::from_json(&read(path, 64 * 1024)?).map_err(|e| anyhow!("trust policy: {e}"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub async fn run(action: Action) -> anyhow::Result<()> {
    match action {
        Action::VerifyAnchor {
            proof,
            bundle,
            policy: path,
        } => {
            let value: serde_json::Value = serde_json::from_slice(&read(&proof, 1024 * 1024)?)?;
            let head: anchor::HeadProof = serde_json::from_value(value["proof"].clone())?;
            let root: [u8; 32] = hex::decode(value["root"].as_str().unwrap_or_default())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| {
                    anyhow!("anchor proof JSON missing or malformed 64-hex 'root' field")
                })?;
            let interval = value["interval"].as_u64().ok_or_else(|| {
                anyhow!("anchor proof JSON missing unsigned integer 'interval' field")
            })?;
            anchor::verify(&head, &root).map_err(|e| anyhow!("head proof: {e}"))?;
            let bundle = InclusionBundle::from_json(&read(&bundle, 256 * 1024)?)?;
            let expected = engine_core::transparency::Leaf::EventHeads {
                root,
                count: head.count,
                interval,
            };
            let policy = policy(&path)?;
            let known = engine_core::transparency::KnownCheckpoints::new(policy.origin());
            let assessment = assess(&policy, &bundle, Some(&expected), &known, &NoProofs, now());
            if let Some(rejection) = assessment.rejection {
                anyhow::bail!("bundle refused: {rejection}");
            }
            println!(
                "{}",
                json!({"verified": true, "level": assessment.level.to_string(), "seq": head.head.seq, "chain_hash": hex::encode(head.head.chain_hash)})
            );
            Ok(())
        }
        Action::VerifyBundle {
            bundle,
            policy: path,
            journal,
            require,
        } => {
            let policy = policy(&path)?;
            let bytes = read(&bundle, 256 * 1024)?;
            let bundle = InclusionBundle::from_json(&bytes)?;
            let journal = ReceiptJournal::open(&journal).await?;
            let known = journal.known_checkpoints(&policy).await?;
            let assessment = assess(&policy, &bundle, None, &known, &NoProofs, now());
            if let (None, Some(checkpoint)) =
                (&assessment.rejection, assessment.trusted_checkpoint())
            {
                journal
                    .record_checkpoint(checkpoint, &Note::parse(bundle.checkpoint.as_bytes())?)
                    .await?;
            }
            journal.close().await;
            println!(
                "{}",
                json!({
                    "level": assessment.level.to_string(),
                    "rejection": assessment.rejection.as_ref().map(ToString::to_string),
                    "limits": assessment.limits.iter().map(|l| format!("{l:?}")).collect::<Vec<_>>(),
                })
            );
            if let Some(rejection) = assessment.rejection {
                anyhow::bail!("bundle refused: {rejection}");
            }
            if let Some(required) = require {
                ensure!(
                    assessment.level >= Level::from(required),
                    "below the required level"
                );
            }
            Ok(())
        }
        Action::ExportCheckpoint {
            journal,
            origin,
            out,
        } => {
            let journal = ReceiptJournal::open(&journal).await?;
            let note = journal.latest_checkpoint(&origin).await?;
            journal.close().await;
            let note =
                note.ok_or_else(|| anyhow!("the journal holds no checkpoint of that log"))?;
            write_new(&out, note.encode().as_bytes())?;
            Ok(())
        }
        Action::ImportCheckpoint {
            file,
            policy: path,
            journal,
        } => {
            let policy = policy(&path)?;
            let note = Note::parse(&read(&file, 64 * 1024)?)?;
            let verified = policy.verify_checkpoint(&note)?;
            ensure!(
                policy.meets_quorum(&verified, now()),
                "the checkpoint lacks a fresh witness quorum under this policy"
            );
            let journal = ReceiptJournal::open(&journal).await?;
            let result = journal.record_checkpoint(&verified, &note).await;
            journal.close().await;
            result?;
            println!("{}", json!({"imported_size": verified.checkpoint().size}));
            Ok(())
        }
    }
}
