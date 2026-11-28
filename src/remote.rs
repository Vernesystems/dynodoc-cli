//! Manage pinned remote servers (`dynodoc remote add|show|remove`).

use anyhow::{anyhow, Context as _};
use clap::Subcommand;
use serde_json::json;
use std::path::PathBuf;
use uuid::Uuid;

use crate::config::Config;
use crate::sync::http::Remote;

#[derive(Subcommand)]
pub enum RemoteAction {
    /// Pin a remote server (`remote.json`) and optionally link a project UUID in `.dynodoc/config.toml`.
    Add {
        /// Server base URL (HTTPS, or loopback HTTP with `--allow-loopback-http`).
        url: String,
        /// Optional project UUID to link in `.dynodoc/config.toml`.
        #[arg(long)]
        project: Option<Uuid>,
        /// Authority UUID (required for offline/scripted pinning without `dynodoc login`).
        #[arg(long)]
        authority: Option<Uuid>,
        /// Authority Ed25519 public key (64 hex chars).
        #[arg(long)]
        public_key: Option<String>,
        /// Where to write `remote.json` (defaults to `.dynodoc/remote.json`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Save to global config (`~/.config/dynodoc/config.toml`) instead of `.dynodoc/config.toml`.
        #[arg(long)]
        global: bool,
        /// Synthetic local tests only.
        #[arg(long)]
        allow_loopback_http: bool,
    },
    /// Show the currently configured remote server and project link.
    Show,
    /// Remove the remote link from `.dynodoc/config.toml` (or `--global`).
    Remove {
        #[arg(long)]
        global: bool,
    },
}

pub fn run(action: RemoteAction, json_output: bool) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    match action {
        RemoteAction::Add {
            url,
            project,
            authority,
            public_key,
            out,
            global,
            allow_loopback_http,
        } => {
            let base =
                engine_mcp::parse_base(&url, allow_loopback_http).map_err(|e| anyhow!("{e}"))?;
            let (Some(authority), Some(public_key)) = (authority, public_key) else {
                anyhow::bail!(
                    "pass --authority <UUID> and --public-key <HEX> to pin offline, or run `dynodoc login {url}` to connect interactively"
                );
            };
            engine_core::repository::device::validate_public_key(&public_key).map_err(|_| {
                anyhow!("--public-key must be a 64-character lowercase hex Ed25519 key")
            })?;

            let remote = Remote {
                version: 1,
                url: base.as_str().to_owned(),
                authority,
                public_key,
            };
            let out_path = match out {
                Some(p) => p,
                None if global => crate::config::default_remote_path()?,
                None => cwd.join(".dynodoc").join("remote.json"),
            };
            if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&out_path, serde_json::to_vec_pretty(&remote)?)
                .with_context(|| format!("writing {}", out_path.display()))?;

            crate::config::set_key_for(&cwd, global, "remote", &out_path.to_string_lossy())?;
            if let Some(pid) = project {
                crate::config::set_key_for(&cwd, global, "project", &pid.to_string())?;
            }

            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "remote_file": out_path,
                        "url": remote.url,
                        "authority": remote.authority,
                        "project": project,
                    }))?
                );
            } else {
                println!("Pinned remote {} -> {}", remote.url, out_path.display());
                if let Some(pid) = project {
                    println!("Linked project {pid} in config.");
                }
            }
        }
        RemoteAction::Show => {
            let cfg = Config::load_for(&cwd)?;
            let Some(remote_raw) = cfg.remote.as_deref() else {
                if json_output {
                    println!("null");
                } else {
                    println!("No remote configured. Run `dynodoc login <URL>` to connect.");
                }
                return Ok(());
            };
            let p = std::path::Path::new(remote_raw);
            if p.is_file() {
                let remote: Remote = serde_json::from_slice(&std::fs::read(p)?)?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "remote_file": p,
                            "url": remote.url,
                            "authority": remote.authority,
                            "public_key": remote.public_key,
                            "project": cfg.project,
                        }))?
                    );
                } else {
                    println!("url:       {}", remote.url);
                    println!("authority: {}", remote.authority);
                    println!(
                        "key:       {}...",
                        &remote.public_key[..remote.public_key.len().min(16)]
                    );
                    println!("file:      {}", p.display());
                    if let Some(pid) = cfg.project {
                        println!("project:   {pid}");
                    }
                }
            } else if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "url": remote_raw,
                        "project": cfg.project,
                    }))?
                );
            } else {
                println!("url:       {remote_raw}");
                if let Some(pid) = cfg.project {
                    println!("project:   {pid}");
                }
            }
        }
        RemoteAction::Remove { global } => {
            let path = crate::config::unset_key_for(&cwd, global, "remote")?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "removed_from": path }))?
                );
            } else {
                println!("Removed remote setting from {}", path.display());
            }
        }
    }
    Ok(())
}
