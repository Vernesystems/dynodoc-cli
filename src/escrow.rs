//! Offline escrow ceremony helpers for `dynodoc e2ee escrow` (create & verify).
use anyhow::{ensure, Context as _};
use engine_core::e2ee::{escrow, keys::Key, recovery};
use std::path::{Path, PathBuf};

/// Read share files (private files, one share each).
pub fn read_shares(paths: &[PathBuf]) -> anyhow::Result<Vec<escrow::Share>> {
    paths
        .iter()
        .map(|p| {
            let text = zeroize::Zeroizing::new(
                String::from_utf8(crate::signing::read_key_file(p)?)
                    .context("a share file is not text")?,
            );
            Ok(escrow::Share::decode(text.trim())?)
        })
        .collect()
}

pub fn create(threshold: u8, shares: u8, out_dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir(out_dir)
        .with_context(|| format!("{} must be a new directory", out_dir.display()))?;
    let secret = Key::random()?;
    let recipient = recovery::escrow_recipient(&secret)?.public_hex();
    let split = escrow::split(&secret, threshold, shares)?;
    drop(secret);
    for share in &split {
        let path = out_dir.join(format!("escrow-share-{:02}.txt", share.index()));
        let mut text = share.encode();
        text.push('\n');
        crate::private_file::write_new(&path, text.as_bytes())?;
    }
    println!(
        "Escrow key created and split into {shares} shares; any {threshold} recover it.\n\
         Escrow recipient (register it with `dynodoc e2ee escrow set --recipient-key`): {recipient}\n\
         Give each custodian one file from {} on a hardware token or sealed paper, then delete the directory.",
        out_dir.display()
    );
    Ok(())
}

pub fn verify(shares: &[PathBuf]) -> anyhow::Result<()> {
    let shares = read_shares(shares)?;
    let key = escrow::combine(&shares)?;
    let recipient = recovery::escrow_recipient(&key)?.public_hex();
    ensure!(recipient == shares[0].recipient, "reconstruction mismatch");
    println!(
        "These {} shares reconstruct escrow recipient {recipient}.",
        shares.len()
    );
    Ok(())
}
