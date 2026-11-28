//! 1-click browser-assisted CLI login (`dynodoc login`).
//!
//! Creates or loads an encrypted device key, starts an RFC 8628-style login request on the
//! Dynodoc server, opens the verification page in the browser, polls with Ed25519
//! proof-of-possession, and saves `remote.json` + `~/.config/dynodoc/config.toml`.

use anyhow::{anyhow, ensure, Context as _};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::config::Config;
use crate::keystore::Provider;
use crate::passphrase::Sources;
use crate::sync::http::Remote;

const DOMAIN: &[u8] = b"dynodoc.cli-login\0v1\0";

#[derive(Args)]
pub struct Options {
    /// Dynodoc server URL (e.g. `<https://app.dynodoc.online>`). Defaults to configured remote.
    pub url: Option<String>,
    /// Store the device key's wrapping secret in the OS keystore instead of a passphrase.
    #[arg(long)]
    pub keystore: bool,
    /// Path for the device key (defaults to `~/.config/dynodoc/keys/device.key`).
    #[arg(long, env = "DYNODOC_KEY")]
    pub key: Option<PathBuf>,
    /// Label shown in Profile -> Signing keys (defaults to hostname).
    #[arg(long)]
    pub label: Option<String>,
    /// Print the verification URL instead of opening the browser automatically.
    #[arg(long)]
    pub no_browser: bool,
    /// Synthetic local tests only. HTTPS is required for non-loopback addresses.
    #[arg(long)]
    pub allow_loopback_http: bool,
}

#[derive(Deserialize)]
struct StartResponse {
    device_code: String,
    user_code: String,
    verification_path: String,
    expires_in: u64,
    interval: u64,
    challenge: String,
    authority: Uuid,
    authority_public_key: Option<String>,
}

#[derive(Deserialize)]
struct PollResponse {
    status: String,
    key_id: Option<Uuid>,
    identity_id: Option<Uuid>,
    email: Option<String>,
    project_access: Option<String>,
}

#[derive(Serialize)]
struct StartRequest<'a> {
    public_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
}

#[derive(Serialize)]
struct PollRequest<'a> {
    device_code: &'a str,
    signature: &'a str,
}

pub fn canonical_message(challenge: &str, public_key: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN.len() + challenge.len() + 1 + public_key.len());
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(challenge.as_bytes());
    msg.push(0);
    msg.extend_from_slice(public_key.as_bytes());
    msg
}

pub async fn run(options: Options, json_output: bool) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = Config::load_for(&cwd)?;

    let raw_url = match options.url {
        Some(u) => u,
        None => match cfg.remote.as_deref() {
            Some(r) => {
                let p = std::path::Path::new(r);
                if p.is_file() {
                    let bytes = std::fs::read(p)?;
                    let remote: Remote = serde_json::from_slice(&bytes)?;
                    remote.url
                } else {
                    r.to_owned()
                }
            }
            None => {
                anyhow::bail!("server URL is required: `dynodoc login https://app.dynodoc.online`")
            }
        },
    };
    let base = engine_mcp::parse_base(&raw_url, options.allow_loopback_http)
        .map_err(|e| anyhow!("{e}"))?;

    let key_path = match cfg.resolve_key(options.key) {
        Some(p) => p,
        None => crate::config::default_device_key_path()?,
    };
    if !key_path.exists() {
        if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating key directory {}", parent.display()))?;
        }
        let provider = if options.keystore {
            Some(Provider::native()?)
        } else {
            None
        };
        if !json_output {
            eprintln!(
                "Creating new encrypted device key at {}...",
                key_path.display()
            );
        }
        crate::device::keygen_file(&key_path, true, provider, &Sources::current())?;
    }

    let signer = crate::signing::load_signer(&key_path)?;
    let public_key_hex = hex::encode(signer.public_key_bytes());
    let default_label = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|h| format!("dynodoc-cli ({})", h.trim()));
    let label = options.label.or(default_label);

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;

    let start_url = base.join("auth/cli-login/start")?;
    let start_res = http
        .post(start_url)
        .json(&StartRequest {
            public_key: &public_key_hex,
            label: label.as_deref(),
        })
        .send()
        .await
        .context("connecting to Dynodoc server")?;

    if !start_res.status().is_success() {
        let status = start_res.status();
        let text = start_res.text().await.unwrap_or_default();
        anyhow::bail!("login start failed ({status}): {text}");
    }
    let started: StartResponse = start_res
        .json()
        .await
        .context("reading login start response")?;

    let verify_url = base
        .join(started.verification_path.trim_start_matches('/'))?
        .to_string();

    if !json_output {
        eprintln!("\n! One-time pairing code: {}", started.user_code);
        if let Some(auth_pk) = &started.authority_public_key {
            let short_fp = &auth_pk[..auth_pk.len().min(16)];
            eprintln!(
                "  Server authority: {} (key {}...)",
                started.authority, short_fp
            );
        }
        eprintln!("  Open in your browser: {verify_url}\n");
    }

    let is_ssh =
        std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some();
    if !options.no_browser && !is_ssh {
        let _ = open_browser(&verify_url);
    }

    let msg = canonical_message(&started.challenge, &public_key_hex);
    let sig_hex = hex::encode(signer.sign_message(&msg)?);

    let deadline = Instant::now() + Duration::from_secs(started.expires_in.max(10));
    let interval = Duration::from_secs(started.interval.clamp(1, 15));
    let poll_url = base.join("auth/cli-login/poll")?;

    let approved = loop {
        ensure!(
            Instant::now() < deadline,
            "CLI login timed out; run `dynodoc login` again"
        );
        tokio::time::sleep(interval).await;

        let res = http
            .post(poll_url.clone())
            .json(&PollRequest {
                device_code: &started.device_code,
                signature: &sig_hex,
            })
            .send()
            .await
            .context("polling login status")?;

        if res.status() == reqwest::StatusCode::FORBIDDEN {
            anyhow::bail!("CLI login was denied in the browser");
        }
        if res.status() == reqwest::StatusCode::UNAUTHORIZED {
            anyhow::bail!("CLI login expired or was invalidated; run `dynodoc login` again");
        }
        if !res.status().is_success() {
            let status = res.status();
            let text = res.text().await.unwrap_or_default();
            anyhow::bail!("login poll failed ({status}): {text}");
        }
        let body: PollResponse = res.json().await.context("reading login poll response")?;
        if body.status == "approved" {
            break body;
        }
    };

    let remote_value = if let Some(auth_pk) = started.authority_public_key {
        let remote = Remote {
            version: 1,
            url: base.as_str().to_owned(),
            authority: started.authority,
            public_key: auth_pk,
        };
        let remote_path = crate::config::default_remote_path()?;
        if let Some(parent) = remote_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let json_bytes = serde_json::to_vec_pretty(&remote)?;
        std::fs::write(&remote_path, json_bytes)
            .with_context(|| format!("writing {}", remote_path.display()))?;
        remote_path.to_string_lossy().into_owned()
    } else {
        base.as_str().to_owned()
    };

    crate::config::set_key_for(&cwd, true, "remote", &remote_value)?;
    crate::config::set_key_for(&cwd, true, "key", &key_path.to_string_lossy())?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "approved",
                "email": approved.email,
                "identity_id": approved.identity_id,
                "key_id": approved.key_id,
                "project_access": approved.project_access,
                "key_path": key_path,
                "remote": remote_value,
            }))?
        );
    } else {
        println!(
            "Signed in as {} (key {}, access: {}).",
            approved.email.as_deref().unwrap_or("account"),
            approved
                .key_id
                .map_or_else(|| "enrolled".into(), |u| u.to_string()),
            approved.project_access.as_deref().unwrap_or("granted")
        );
    }

    Ok(())
}

fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(["/c", "start", "", url])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::post, Json, Router};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[tokio::test]
    async fn login_completes_with_proof_of_possession_and_pins_remote() {
        let dir = std::env::temp_dir().join(format!("dynodoc-login-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let xdg = dir.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();

        let key_path = dir.join("device.key");
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        crate::private_file::write_new(&key_path, pkcs8.as_ref()).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let expected_pk = hex::encode(kp.public_key().as_ref());

        let authority = Uuid::new_v4();
        let authority_pk = "b".repeat(64);
        let challenge = "c".repeat(64);
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_srv = polls.clone();
        let challenge_srv = challenge.clone();
        let authority_pk_srv = authority_pk.clone();

        let app = Router::new()
            .route(
                "/auth/cli-login/start",
                post(move |Json(body): Json<serde_json::Value>| {
                    let expected_pk = expected_pk.clone();
                    let challenge = challenge_srv.clone();
                    let authority_pk = authority_pk_srv.clone();
                    async move {
                        assert_eq!(body["public_key"].as_str(), Some(expected_pk.as_str()));
                        Json(json!({
                            "device_code": "d".repeat(64),
                            "user_code": "ABCD-EFGH",
                            "verification_path": "/cli-login?code=ABCD-EFGH",
                            "expires_in": 300,
                            "interval": 1,
                            "challenge": challenge,
                            "authority": authority,
                            "authority_public_key": authority_pk,
                        }))
                    }
                }),
            )
            .route(
                "/auth/cli-login/poll",
                post(move |Json(body): Json<serde_json::Value>| {
                    let n = polls_srv.fetch_add(1, Ordering::Relaxed);
                    async move {
                        assert_eq!(body["device_code"].as_str(), Some("d".repeat(64).as_str()));
                        assert_eq!(body["signature"].as_str().map(str::len), Some(128));
                        if n == 0 {
                            Json(json!({ "status": "pending" }))
                        } else {
                            Json(json!({
                                "status": "approved",
                                "key_id": Uuid::new_v4(),
                                "identity_id": Uuid::new_v4(),
                                "email": "alice@example.com",
                                "project_access": "all",
                            }))
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", &xdg);
        let res = run(
            Options {
                url: Some(url),
                keystore: false,
                key: Some(key_path),
                label: Some("test-cli".into()),
                no_browser: true,
                allow_loopback_http: true,
            },
            true,
        )
        .await;
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        srv.abort();
        res.unwrap();

        let remote_file = xdg.join("dynodoc").join("remote.json");
        assert!(remote_file.is_file());
        let remote: Remote = serde_json::from_slice(&std::fs::read(&remote_file).unwrap()).unwrap();
        assert_eq!(remote.authority, authority);
        assert_eq!(remote.public_key, authority_pk);
        assert!(xdg.join("dynodoc").join("config.toml").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
