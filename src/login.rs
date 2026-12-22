//! 1-click browser-assisted CLI login (`dynodoc login`).
//!
//! Creates or loads an encrypted device key, starts an RFC 8628-style login request on the
//! Dynodoc server, opens the verification page in the browser, polls with Ed25519
//! proof-of-possession, and saves `remote.json` + `~/.config/dynodoc/config.toml`.
//!
//! The URL is the address people open in the browser. A Dynodoc web server serves the engine API
//! for device-key clients at `/api/device/`; `login` finds it there (one `GET capabilities`) and
//! pins that API base, so `push`, `pull` and `mcp` use it too. Any other URL (an engine API served
//! directly, as in development, or a path already given) is used as it is.
//!
//! `--agent` enrols a key for an AI agent instead (decisions 026 and 029): it can only ever hold
//! the content scopes, reads nothing until its person grants it a project in the browser, and is
//! saved as `agent_key`, which `dynodoc mcp` prefers. A person's key never reads through MCP.

use anyhow::{anyhow, ensure, Context as _};
use clap::Args;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::config::Config;
use crate::keystore::Provider;
use crate::passphrase::Sources;
use crate::sync::http::Remote;
use crate::ui::Ui;

const DOMAIN: &[u8] = b"dynodoc.cli-login\0v1\0";
/// Where a Dynodoc web server relays the engine API for device-key clients.
const DEVICE_API: &str = "api/device/";
/// Default cloud server URL used when no URL, saved remote, or `DYNODOC_URL` is configured.
pub const DEFAULT_SERVER_URL: &str = "https://app.dynodoc.online";

#[derive(Args)]
pub struct Options {
    /// Dynodoc server URL (defaults to saved remote, `DYNODOC_URL`, or `https://app.dynodoc.online`).
    pub url: Option<String>,
    /// Enrol a key for an AI agent (MCP) instead of your own. It can only read and propose, and
    /// reads nothing until you grant it a project in the browser. Default key
    /// `~/.config/dynodoc/keys/agent.key`, saved as `agent_key` for `dynodoc mcp`.
    #[arg(long)]
    pub agent: bool,
    /// Store the device key's wrapping secret in the OS keystore (now the default when available).
    #[arg(long, conflicts_with = "passphrase")]
    pub keystore: bool,
    /// Protect the new device key with a passphrase instead of the OS keystore.
    #[arg(long, conflicts_with = "keystore")]
    pub passphrase: bool,
    /// Path for the device key (defaults to `~/.config/dynodoc/keys/device.key`, or `agent.key` with `--agent`).
    #[arg(long, env = "DYNODOC_KEY")]
    pub key: Option<PathBuf>,
    /// Label shown in Profile -> Signing keys (defaults to hostname).
    #[arg(long)]
    pub label: Option<String>,
    /// Print the verification URL instead of opening the browser automatically.
    #[arg(long = "no-open", visible_alias = "no-browser")]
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
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    reused: bool,
}

#[derive(Serialize)]
struct StartRequest<'a> {
    public_key: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    class: Option<&'a str>,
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

/// The key fingerprint the browser's approval page shows (engine `cli_login::key_fingerprint`):
/// the first 8 bytes of SHA-256 over the lowercase hex public key, in four groups of four.
pub fn key_fingerprint(public_key_hex: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, public_key_hex.as_bytes());
    let h = hex::encode(&digest.as_ref()[..8]);
    format!("{}-{}-{}-{}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

/// The API base for the URL a person typed. A bare origin is a Dynodoc web server when it answers
/// `api/device/capabilities` with JSON; otherwise (and for any URL with a path) the URL is the base.
async fn api_base(http: &reqwest::Client, raw: &str, loopback: bool) -> anyhow::Result<Url> {
    let mut raw = raw.trim().to_owned();
    if !raw.ends_with('/') && !raw.contains(['?', '#']) {
        raw.push('/');
    }
    let base = engine_mcp::parse_base(&raw, loopback).map_err(|e| anyhow!("{e}"))?;
    if base.path() != "/" {
        return Ok(base);
    }
    let relay = base.join(DEVICE_API)?;
    let answered = http
        .get(relay.join("capabilities")?)
        .send()
        .await
        .is_ok_and(|r| {
            r.status().is_success()
                && r.headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.starts_with("application/json"))
        });
    Ok(if answered { relay } else { base })
}

/// What a refusal of the sign-in means for this key, and what to do about it.
fn refused(status: StatusCode, body: &str, key_path: &Path, agent: bool) -> anyhow::Error {
    let reason = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v["error"]
                .as_str()
                .or(v["message"].as_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| body.chars().take(200).collect());
    if status == StatusCode::CONFLICT {
        let again = if agent {
            "dynodoc login --agent"
        } else {
            "dynodoc login"
        };
        return anyhow!(
            "{reason}\nThe key at {} cannot be signed in with. Move that file aside (or pass \
             `--key <new path>`) and run `{again}` again to create a fresh key.",
            key_path.display()
        );
    }
    if matches!(status.as_u16(), 403..=405) {
        return anyhow!(
            "this server does not offer the Dynodoc CLI sign-in at this address (HTTP {status}). \
             Use the address you open Dynodoc with in the browser; if it is right, the server \
             needs updating."
        );
    }
    anyhow!("login failed ({status}): {reason}")
}

/// Resolve the server URL for `dynodoc login`:
/// explicit `[URL]` > saved remote in config > `DYNODOC_URL` > `https://app.dynodoc.online`.
pub(crate) fn resolve_login_url(
    explicit: Option<String>,
    cfg_remote: Option<&str>,
    env_url: Option<&str>,
) -> anyhow::Result<String> {
    if let Some(u) = explicit.filter(|s| !s.trim().is_empty()) {
        return Ok(u);
    }
    if let Some(r) = cfg_remote.map(str::trim).filter(|s| !s.is_empty()) {
        let p = Path::new(r);
        if p.is_file() {
            let bytes = std::fs::read(p)?;
            let remote: Remote = serde_json::from_slice(&bytes)?;
            return Ok(remote.url);
        }
        return Ok(r.to_owned());
    }
    if let Some(u) = env_url.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(u.to_owned());
    }
    Ok(DEFAULT_SERVER_URL.to_owned())
}

fn should_open_browser(
    no_browser: bool,
    is_tty: bool,
    is_ssh: bool,
    is_ci: bool,
    json_output: bool,
) -> bool {
    !no_browser && is_tty && !is_ssh && !is_ci && !json_output
}

pub async fn run(options: Options, json_output: bool) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = Config::load_for(&cwd)?;
    let ui_err = Ui::stderr();
    let ui_out = Ui::stdout();

    let env_url = std::env::var("DYNODOC_URL").ok();
    let raw_url = resolve_login_url(options.url, cfg.remote.as_deref(), env_url.as_deref())?;

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let base = api_base(&http, &raw_url, options.allow_loopback_http).await?;

    let key_path = if options.agent {
        match options.key.or(cfg.agent_key.clone()) {
            Some(p) => p,
            None => crate::config::default_agent_key_path()?,
        }
    } else {
        match cfg.resolve_key(options.key) {
            Some(p) => p,
            None => crate::config::default_device_key_path()?,
        }
    };
    if !key_path.exists() {
        if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating key directory {}", parent.display()))?;
        }
        let sources = Sources::current();
        let explicit_passphrase =
            options.passphrase || sources.file.is_some() || sources.env_file.is_some();
        let want_keystore = options.keystore || !explicit_passphrase;
        if !json_output {
            eprintln!(
                "Creating new encrypted {}key at {}...",
                if options.agent {
                    "AI agent "
                } else {
                    "device "
                },
                key_path.display()
            );
        }
        if want_keystore {
            match Provider::native() {
                Ok(provider) => {
                    if let Err(err) =
                        crate::device::keygen_file(&key_path, true, Some(provider), &sources)
                    {
                        if options.keystore {
                            return Err(err);
                        }
                        if !json_output {
                            eprintln!(
                                "Note: OS keystore unavailable ({err}); falling back to passphrase encryption."
                            );
                        }
                        crate::device::keygen_file(&key_path, true, None, &sources)?;
                    }
                }
                Err(err) if options.keystore => return Err(err),
                Err(_) => {
                    crate::device::keygen_file(&key_path, true, None, &sources)?;
                }
            }
        } else {
            crate::device::keygen_file(&key_path, true, None, &sources)?;
        }
    }

    let signer = crate::signing::load_signer(&key_path)?;
    let public_key_hex = hex::encode(signer.public_key_bytes());
    let default_label = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|h| {
            let what = if options.agent {
                "AI agent"
            } else {
                "dynodoc-cli"
            };
            format!("{what} ({})", h.trim())
        });
    let label = options.label.or(default_label);

    let start_url = base.join("auth/cli-login/start")?;
    let start_res = http
        .post(start_url)
        .json(&StartRequest {
            public_key: &public_key_hex,
            label: label.as_deref(),
            class: options.agent.then_some("agent"),
        })
        .send()
        .await
        .context("connecting to Dynodoc server")?;

    if !start_res.status().is_success() {
        let status = start_res.status();
        let text = start_res.text().await.unwrap_or_default();
        return Err(refused(status, &text, &key_path, options.agent));
    }
    let started: StartResponse = start_res
        .json()
        .await
        .context("reading login start response")?;

    // The approval page is on the server's own origin, whatever path the API is served at.
    ensure!(
        started.verification_path.starts_with('/') && !started.verification_path.starts_with("//"),
        "the server sent an unexpected verification path"
    );
    let verify_url = base.join(&started.verification_path)?.to_string();

    // On stderr even with --json (stdout carries only the result): the person needs both to
    // compare them with what the approval page shows.
    let fp = key_fingerprint(&public_key_hex);
    let mut rows: Vec<(&str, String)> = vec![
        ("Pairing code", ui_err.accent(&started.user_code)),
        ("Key fingerprint", ui_err.bold(&fp)),
    ];
    if options.agent {
        rows.push((
            "Key class",
            "AI agent (reads nothing until you grant it a project)".into(),
        ));
    }
    // The receipt key this login pins (trust on first use over HTTPS): shown in full so it can
    // be compared with the key the operator publishes (docs RECEIPT-AUTHORITY-DECISION).
    if let Some(receipt) = &started.authority_public_key {
        rows.push((
            "Receipt authority",
            format!("{receipt} (compare with your operator's published key)"),
        ));
    }
    rows.push(("Verify URL", ui_err.cyan(&verify_url)));
    eprintln!();
    eprintln!(
        "{}",
        ui_err.kv_panel(Some("Approve sign-in in your browser"), &rows)
    );
    eprintln!(
        "  {}",
        ui_err.hint("Check that the browser shows the same pairing code and fingerprint.")
    );
    eprintln!();

    let is_ssh =
        std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some();
    let is_ci = std::env::var_os("CI").is_some_and(|v| !v.is_empty());
    let is_tty = std::io::stdout().is_terminal() && std::io::stdin().is_terminal();
    if should_open_browser(options.no_browser, is_tty, is_ssh, is_ci, json_output) {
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

        if res.status() == StatusCode::FORBIDDEN {
            anyhow::bail!("CLI login was denied in the browser");
        }
        if res.status() == StatusCode::UNAUTHORIZED {
            anyhow::bail!("CLI login expired or was invalidated; run `dynodoc login` again");
        }
        if !res.status().is_success() {
            let status = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(refused(status, &text, &key_path, options.agent));
        }
        let body: PollResponse = res.json().await.context("reading login poll response")?;
        if body.status == "approved" {
            break body;
        }
    };

    // Always a pinned remote.json: `mcp` and history commands read it. A server without a receipt
    // authority yet gets an empty key, which history sync refuses with an explanation.
    if started.authority_public_key.is_none() {
        eprintln!(
            "Note: this server is not set up for sending and receiving files with this tool yet, so `dynodoc sync` will not work. Ask the person who runs it to turn on history sync (`engine-admin install-ref-authority`), then sign in again. Signing in and AI tools work now."
        );
    }
    let remote = Remote {
        version: 1,
        url: base.as_str().to_owned(),
        authority: started.authority,
        public_key: started.authority_public_key.unwrap_or_default(),
    };
    let remote_path = crate::config::default_remote_path()?;
    if let Some(parent) = remote_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&remote_path, serde_json::to_vec_pretty(&remote)?)
        .with_context(|| format!("writing {}", remote_path.display()))?;
    let remote_value = remote_path.to_string_lossy().into_owned();

    crate::config::set_key_for(&cwd, true, "remote", &remote_value)?;
    // An agent key never becomes the person's own `key` (history commands sign with that).
    let key_setting = if options.agent { "agent_key" } else { "key" };
    crate::config::set_key_for(&cwd, true, key_setting, &key_path.to_string_lossy())?;

    let class = approved
        .class
        .as_deref()
        .unwrap_or(if options.agent { "agent" } else { "person" });
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "approved",
                "email": approved.email,
                "identity_id": approved.identity_id,
                "key_id": approved.key_id,
                "project_access": approved.project_access,
                "class": class,
                "reused": approved.reused,
                "key_path": key_path,
                "remote": remote_value,
            }))?
        );
    } else {
        let key_id = approved
            .key_id
            .map_or_else(|| "enrolled".into(), |u| u.to_string());
        let who = approved.email.as_deref().unwrap_or("account");
        if class == "agent" {
            println!(
                "{}",
                ui_out.ok(&format!("AI agent key {key_id} connected for {who}"))
            );
            println!(
                "  {}",
                ui_out.hint(
                    "Grant this key Read documents in Profile > Signing keys before connecting your AI client."
                )
            );
            println!("  {}", ui_out.next_step("dynodoc agent connect all"));
            println!("  {}", ui_out.next_step("dynodoc doctor"));
        } else {
            println!(
                "{}",
                ui_out.ok(&format!(
                    "Signed in as {who} (key {key_id}, access: {})",
                    approved.project_access.as_deref().unwrap_or("granted")
                ))
            );
            println!(
                "{}",
                ui_out.kv_panel(
                    None,
                    &[
                        ("server", base.as_str().to_owned()),
                        ("key", key_path.display().to_string()),
                    ]
                )
            );
            println!("  {}", ui_out.next_step("dynodoc doctor"));
        }
        if approved.reused {
            println!(
                "{}",
                ui_out.info(
                    "This key was already connected to your account; nothing new was enrolled."
                )
            );
        }
    }

    Ok(())
}

fn open_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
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

    /// Both login tests point `XDG_CONFIG_HOME` at their own directory; one at a time.
    static XDG: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn login_completes_with_proof_of_possession_and_pins_remote() {
        let _xdg = XDG.lock().await;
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
                agent: false,
                keystore: false,
                passphrase: false,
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

    /// The engine's `cli_login::key_fingerprint` test has the same vector, so the terminal and
    /// the approval page always show the same fingerprint.
    #[test]
    fn fingerprint_matches_the_approval_page() {
        assert_eq!(key_fingerprint(&"ab".repeat(32)), "271a-413b-d339-c570");
    }

    async fn serve(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        (
            url,
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() }),
        )
    }

    #[tokio::test]
    async fn a_web_server_origin_resolves_to_its_device_relay_and_anything_else_stays() {
        use axum::routing::get;
        let http = reqwest::Client::new();
        // A Dynodoc web server: the relay answers capabilities with JSON.
        let web = Router::new().route(
            "/api/device/capabilities",
            get(|| async { Json(json!({"installation": Uuid::nil()})) }),
        );
        let (url, srv) = serve(web).await;
        let base = api_base(&http, &url, true).await.unwrap();
        assert_eq!(base.as_str(), format!("{url}/api/device/"));
        // A path the person gave is the base, as given (a trailing slash is added).
        let given = api_base(&http, &format!("{url}/api/device"), true)
            .await
            .unwrap();
        assert_eq!(given.as_str(), format!("{url}/api/device/"));
        srv.abort();
        // An engine API served directly (no relay): the origin is the base.
        let engine = Router::new().route("/capabilities", get(|| async { Json(json!({})) }));
        let (url, srv) = serve(engine).await;
        assert_eq!(
            api_base(&http, &url, true).await.unwrap().as_str(),
            format!("{url}/")
        );
        srv.abort();
        assert!(api_base(&http, "http://example.test", false).await.is_err());
    }

    #[test]
    fn refusals_say_what_to_do() {
        let key = Path::new("/home/me/.config/dynodoc/keys/agent.key");
        let conflict = refused(
            StatusCode::CONFLICT,
            r#"{"error":"This key is enrolled as a person key; use a separate key for the agent login"}"#,
            key,
            true,
        )
        .to_string();
        assert!(conflict.contains("enrolled as a person key"), "{conflict}");
        assert!(conflict.contains("agent.key") && conflict.contains("dynodoc login --agent"));
        let html = refused(StatusCode::FORBIDDEN, "Invalid origin", key, false).to_string();
        assert!(
            html.contains("does not offer the Dynodoc CLI sign-in"),
            "{html}"
        );
    }

    #[tokio::test]
    async fn agent_login_asks_for_an_agent_key_and_saves_it_as_agent_key() {
        let _xdg = XDG.lock().await;
        let dir = std::env::temp_dir().join(format!("dynodoc-login-agent-{}", Uuid::new_v4()));
        let xdg = dir.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let key_path = dir.join("agent.key");
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        crate::private_file::write_new(&key_path, pkcs8.as_ref()).unwrap();
        let app = Router::new()
            .route(
                "/api/device/capabilities",
                axum::routing::get(|| async { Json(json!({})) }),
            )
            .route(
                "/api/device/auth/cli-login/start",
                post(|Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(body["class"], "agent");
                    Json(json!({
                        "device_code": "d".repeat(64),
                        "user_code": "ABCD-EFGH",
                        "verification_path": "/cli-login?code=ABCD-EFGH",
                        "expires_in": 300,
                        "interval": 1,
                        "challenge": "c".repeat(64),
                        "authority": Uuid::new_v4(),
                        "authority_public_key": null,
                    }))
                }),
            )
            .route(
                "/api/device/auth/cli-login/poll",
                post(|| async {
                    Json(json!({
                        "status": "approved",
                        "key_id": Uuid::new_v4(),
                        "identity_id": Uuid::new_v4(),
                        "email": "alice@example.com",
                        "project_access": "granted",
                        "class": "agent",
                    }))
                }),
            );
        let (url, srv) = serve(app).await;
        let prev_xdg = std::env::var_os("XDG_CONFIG_HOME");
        std::env::set_var("XDG_CONFIG_HOME", &xdg);
        let res = run(
            Options {
                url: Some(url.clone()),
                agent: true,
                keystore: false,
                passphrase: false,
                key: Some(key_path.clone()),
                label: None,
                no_browser: true,
                allow_loopback_http: true,
            },
            true,
        )
        .await;
        let config = std::fs::read_to_string(xdg.join("dynodoc").join("config.toml"));
        let remote = std::fs::read(xdg.join("dynodoc").join("remote.json"));
        match prev_xdg {
            Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
            None => std::env::remove_var("XDG_CONFIG_HOME"),
        }
        srv.abort();
        res.unwrap();
        let config = config.unwrap();
        assert!(config.contains("agent_key"), "{config}");
        assert!(
            !config.lines().any(|l| l.trim_start().starts_with("key ")),
            "{config}"
        );
        let remote: Remote = serde_json::from_slice(&remote.unwrap()).unwrap();
        assert_eq!(remote.url, format!("{url}/api/device/"));
        // No receipt authority on this server: still pinned (MCP needs it), with no key.
        assert!(remote.public_key.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_url_defaults_precedence_and_browser_guard() {
        assert_eq!(
            resolve_login_url(
                Some("https://explicit.example".into()),
                Some("https://cfg.example"),
                Some("https://env.example"),
            )
            .unwrap(),
            "https://explicit.example"
        );
        assert_eq!(
            resolve_login_url(
                None,
                Some("https://cfg.example"),
                Some("https://env.example")
            )
            .unwrap(),
            "https://cfg.example"
        );
        assert_eq!(
            resolve_login_url(None, None, Some("https://env.example")).unwrap(),
            "https://env.example"
        );
        assert_eq!(
            resolve_login_url(None, None, None).unwrap(),
            DEFAULT_SERVER_URL
        );

        // Browser opens ONLY in interactive local TTY human runs without --no-open.
        assert!(should_open_browser(false, true, false, false, false));
        assert!(!should_open_browser(true, true, false, false, false));
        assert!(!should_open_browser(false, false, false, false, false));
        assert!(!should_open_browser(false, true, true, false, false));
        assert!(!should_open_browser(false, true, false, true, false));
        assert!(!should_open_browser(false, true, false, false, true));
    }
}
