//! `dynodoc mcp`: the MCP server for AI agents, over standard input and output. Read-only
//! unless `--write` is given.
//!
//! **Writing is opt-in.** Without `--write` the session asks for `content:read` and for
//! nothing else, and the server lists seven read tools (`files`, `outline`, `read`, `find`,
//! `diff`, `status`, `memory`). With it the session also asks for `content:propose` and
//! `content:submit`, and the server lists 10 tools total (`propose`, `submit`, and `remember`
//! added). If the service refuses that set because the key was not granted write scopes, the
//! session falls back to `content:read` alone and marks its tokens read-only.
//!
//! Standard output carries protocol messages and nothing else during stdio serving.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]

use std::{
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{anyhow, ensure, Context};
use clap::{Args, Subcommand};
use engine_core::repository::device_session::{SessionChallenge, SessionProof, TOKEN_TTL_SECONDS};
use engine_mcp::{
    parse_base, BackendConfig, HttpBackend, Profile, Server, Session, SessionError, Token,
};
use reqwest::{Method, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::sync::http::Remote;

pub mod setup;

/// The scope of an agent key's read session (protocol spec 14.2). The service refuses it
/// for a key that was not enrolled as an agent key and granted this project.
const SCOPES: [&str; 1] = ["content:read"];
/// With `--write`: the write scopes, each held beside the read scope (a preview of a proposal
/// shows the text it changes, so the service refuses a write scope without `content:read`).
const WRITE_SCOPES: [&str; 3] = ["content:read", "content:propose", "content:submit"];
/// Renew this long before the stated expiry (a quarter of the lifetime at most).
const RENEW_MARGIN: Duration = Duration::from_secs(120);
/// A token the service rejects this soon after issuing it is rejected for a reason a new
/// one will not fix (a revoked grant, a key of the wrong class): do not ask again.
const MIN_RENEW_GAP: Duration = Duration::from_secs(3);

#[derive(Args)]
pub struct Options {
    /// Independently prepared JSON with version, url, authority and public_key (or `DYNODOC_REMOTE`).
    #[arg(long, global = true, env = "DYNODOC_REMOTE")]
    remote: Option<PathBuf>,
    /// Project UUID to connect to (or `DYNODOC_PROJECT`).
    #[arg(long, global = true, env = "DYNODOC_PROJECT")]
    project: Option<Uuid>,
    /// Enrolled Ed25519 agent key file (or `DYNODOC_KEY`).
    #[arg(long, global = true, env = "DYNODOC_KEY")]
    key: Option<PathBuf>,
    /// Synthetic local tests only. HTTPS is required for other addresses.
    #[arg(long, global = true)]
    allow_loopback_http: bool,
    /// Also offer the tools propose, submit, and remember (or set DYNODOC_WRITE=on|yes|true|1).
    #[arg(long, global = true)]
    write: bool,
    /// With --write: the desktop app's confirmation file (`mcp-confirm.json`).
    #[arg(long, global = true, env = "DYNODOC_CONFIRM_FILE")]
    confirm_file: Option<PathBuf>,
    #[command(subcommand)]
    action: Option<McpAction>,
}

#[derive(Subcommand)]
pub enum McpAction {
    /// Start the MCP stdio server (same as bare `dynodoc mcp`; read-only unless `--write`).
    Serve,
    /// Check remote.json, server reachability, key unlock, the key's class and project grant, the
    /// agent routes, write scopes, and confirmation channel.
    Doctor,
    /// Print OS-escaped MCP client configuration for a supported AI client.
    Setup {
        /// Target AI client.
        #[arg(value_enum)]
        client: setup::SetupClient,
        /// Preview without making any changes on disk.
        #[arg(long)]
        dry_run: bool,
        /// Include proposal/write flags (`--write` / `DYNODOC_WRITE=on`) in generated config.
        #[arg(long)]
        write: bool,
    },
}

/// `DYNODOC_WRITE` as an operator would set it: on, yes, true or 1 turn writing on. Anything
/// else (off, no, false, 0, empty, a word nobody expects) leaves it off, so a mistake errs
/// toward the read-only server. The Claude Code plugin passes this variable through.
fn write_from_environment() -> bool {
    write_wanted(std::env::var("DYNODOC_WRITE").ok().as_deref())
}

fn write_wanted(value: Option<&str>) -> bool {
    value.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "on" | "yes" | "true"
        )
    })
}

pub(super) fn read_capped(path: &Path, cap: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= cap, "input exceeds byte limit");
    Ok(bytes)
}

pub async fn run(options: Options, json: bool) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let resolved_remote = options.remote.or_else(|| cfg.remote.map(PathBuf::from));
    let resolved_project = options.project.or(cfg.project);
    // The agent key `dynodoc login --agent` enrolled; a person's key (`key`) can never read through
    // MCP, but stays the fallback so `mcp doctor` can say so.
    let resolved_key = options.key.or(cfg.agent_key).or(cfg.key);

    if let Some(action) = options.action {
        match action {
            McpAction::Serve => {}
            McpAction::Doctor => {
                let write = options.write || write_from_environment();
                return setup::run_doctor(setup::DoctorArgs {
                    remote: resolved_remote.as_deref(),
                    project: resolved_project,
                    key: resolved_key.as_deref(),
                    confirm_file: options.confirm_file.as_deref(),
                    allow_loopback_http: options.allow_loopback_http,
                    write,
                    json,
                })
                .await;
            }
            McpAction::Setup {
                client,
                dry_run,
                write,
            } => {
                return setup::run_setup(
                    client,
                    dry_run,
                    write || options.write,
                    resolved_remote.as_deref(),
                    resolved_project,
                    resolved_key.as_deref(),
                );
            }
        }
    }

    let remote_path = resolved_remote
        .ok_or_else(|| anyhow!("--remote (or DYNODOC_REMOTE / config) is required"))?;
    let project = resolved_project
        .ok_or_else(|| anyhow!("--project (or DYNODOC_PROJECT / config) is required"))?;
    let key_path =
        resolved_key.ok_or_else(|| anyhow!("--key (or DYNODOC_KEY / config) is required"))?;

    let write = options.write || write_from_environment();
    let remote: Remote = serde_json::from_slice(
        &read_capped(&remote_path, 8192).context("cannot read the --remote file")?,
    )
    .context("the --remote file is not valid")?;
    ensure!(
        remote.version == 1 && !remote.authority.is_nil() && !project.is_nil(),
        "invalid remote scope/version"
    );
    let base = parse_base(&remote.url, options.allow_loopback_http)?;
    // Before anything is served: a wrong path or passphrase should stop the launch with a
    // message on stderr, not surface as a tool error on every call.
    let key = crate::signing::SharedSigner::load(&key_path)?;
    let owned = |scopes: &[&str]| scopes.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let mut session = DeviceSession::new(
        base.clone(),
        project,
        remote.authority,
        key,
        owned(if write { &WRITE_SCOPES } else { &SCOPES }),
    )?;
    if write {
        session = session.with_read_fallback(owned(&SCOPES));
    }
    let backend = HttpBackend::new(BackendConfig::new(base, project), session)?;
    let (profile, mode) = if write {
        (Profile::full(), "read and propose")
    } else {
        (Profile::read_only(), "read-only")
    };
    tracing::info!(project = %project, mode, "dynodoc MCP server ready on stdio");
    let server = if write {
        let confirmer = confirm::Confirmer {
            project,
            file: options.confirm_file.or_else(confirm::default_file),
        };
        Server::with_human_confirmation(backend, profile, std::sync::Arc::new(confirmer))
    } else {
        Server::new(backend, profile)
    };
    server
        .serve_stdio()
        .await
        .context("standard input/output failed")?;
    tracing::info!("standard input closed; stopping");
    Ok(())
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct State {
    /// The service refused the write scopes and the session runs on the read scope alone.
    read_only: bool,
    token: Option<Token>,
    /// When to replace the token before it is refused.
    renew_at: Option<Instant>,
    issued_at: Option<Instant>,
    /// Incremented per issue, so that a call whose request was rejected can tell whether
    /// another call has already replaced the token.
    generation: u64,
}

/// A project device session kept in memory for one agent key.
pub(crate) struct DeviceSession {
    http: reqwest::Client,
    base: Url,
    project: Uuid,
    authority: Uuid,
    /// A key file or a PKCS#11 token key (`pkcs11:` URI).
    key: crate::signing::SharedSigner,
    scopes: Vec<String>,
    /// What to ask for instead when the service refuses `scopes` (the read scope, for a
    /// session that asked for the write scopes); `None` for a session with nothing to fall
    /// back to.
    fallback: Option<Vec<String>>,
    /// See [`MIN_RENEW_GAP`]; a field so that the tests need not wait for it.
    renew_gap: Duration,
    /// Held across the network round trip on purpose: concurrent callers wait for one
    /// renewal instead of each asking for a session.
    state: tokio::sync::Mutex<State>,
}

impl DeviceSession {
    pub(crate) fn new(
        base: Url,
        project: Uuid,
        authority: Uuid,
        key: crate::signing::SharedSigner,
        scopes: Vec<String>,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent("dynodoc-cli-mcp/0.1")
            .build()?;
        Ok(Self {
            http,
            base,
            project,
            authority,
            key,
            scopes,
            fallback: None,
            renew_gap: MIN_RENEW_GAP,
            state: tokio::sync::Mutex::new(State {
                read_only: false,
                token: None,
                renew_at: None,
                issued_at: None,
                generation: 0,
            }),
        })
    }

    /// Ask for `scopes` instead when the service refuses the ones this session wants.
    fn with_read_fallback(mut self, scopes: Vec<String>) -> Self {
        self.fallback = Some(scopes);
        self
    }

    /// An unauthenticated JSON `POST` below the API base. A refusal by the service (any
    /// `4xx` but a timeout or a rate limit) is final; anything else may pass.
    async fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T, SessionError> {
        let unavailable = |what: &str| {
            tracing::warn!(what, "device-session request failed");
            SessionError::Unavailable
        };
        let url = self
            .base
            .join(path)
            .map_err(|_| unavailable("bad request URL"))?;
        let mut response = self
            .http
            .request(Method::POST, url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(body).map_err(|_| unavailable("encode"))?)
            .send()
            .await
            .map_err(|_| unavailable("send"))?;
        let status = response.status();
        if !status.is_success() {
            tracing::warn!(status = status.as_u16(), "device sign-in refused or failed");
            return Err(
                if status.is_client_error()
                    && status != StatusCode::TOO_MANY_REQUESTS
                    && status != StatusCode::REQUEST_TIMEOUT
                {
                    SessionError::Refused
                } else {
                    SessionError::Unavailable
                },
            );
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| unavailable("read"))? {
            if bytes.len() + chunk.len() > 16 * 1024 {
                return Err(unavailable("response too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| unavailable("response is not valid"))
    }

    /// One challenge and its answer. The challenge is checked against the independently
    /// configured installation, project, key and scopes before anything is signed.
    pub(crate) async fn obtain(
        &self,
        scopes: &[String],
    ) -> Result<(String, Duration), SessionError> {
        #[derive(Deserialize)]
        struct Issued {
            challenge: SessionChallenge,
            mac: String,
        }
        #[derive(Deserialize)]
        struct Granted {
            access_token: String,
            expires_in: u64,
        }
        let issued: Issued = self
            .post(
                &format!("projects/{}/device-sessions/challenge", self.project),
                &json!({
                    "public_key": lower_hex(&engine_core::repository::Signer::public_key_bytes(&self.key)),
                    "scopes": scopes,
                }),
            )
            .await?;
        let proof = SessionProof::sign(
            issued.challenge,
            issued.mac,
            self.authority,
            self.project,
            scopes,
            &self.key,
        )
        .map_err(|_| {
            tracing::error!(
                "the device-session challenge differs from the configured installation, \
                 project, key or scopes; nothing was signed"
            );
            SessionError::Refused
        })?;
        let granted: Granted = self
            .post(
                &format!("projects/{}/device-sessions", self.project),
                &json!(proof),
            )
            .await?;
        if granted.expires_in == 0 || granted.expires_in > TOKEN_TTL_SECONDS as u64 {
            tracing::error!("unexpected device-session lifetime");
            return Err(SessionError::Unavailable);
        }
        Ok((
            granted.access_token,
            Duration::from_secs(granted.expires_in),
        ))
    }

    async fn renew(&self, state: &mut State) -> Result<(), SessionError> {
        let fallback = self.fallback.as_ref();
        let (secret, lifetime) = match fallback.filter(|_| state.read_only) {
            Some(read) => self.obtain(read).await?,
            None => match (self.obtain(&self.scopes).await, fallback) {
                // The service will not issue the write scopes to this key (not granted, or a
                // project that does not allow them): run on the read scope and say so.
                (Err(SessionError::Refused), Some(read)) => {
                    tracing::warn!(
                        "no session with the write scopes; serving read-only. Grant the key \
                         content:propose and content:submit, then restart"
                    );
                    state.read_only = true;
                    self.obtain(read).await?
                }
                (result, _) => result?,
            },
        };
        let margin = RENEW_MARGIN.min(lifetime / 4);
        let now = Instant::now();
        state.generation += 1;
        let mut token = Token::new(secret, state.generation);
        // A token that was not asked to carry the write scopes does not.
        if state.read_only || !self.scopes.iter().any(|s| s == "content:propose") {
            token = token.without_writes();
        }
        state.token = Some(token);
        state.issued_at = Some(now);
        state.renew_at = now.checked_add(lifetime - margin);
        tracing::info!(generation = state.generation, "device session issued");
        Ok(())
    }
}

impl Session for DeviceSession {
    async fn token(&self) -> Result<Token, SessionError> {
        let mut state = self.state.lock().await;
        let stale = state.token.is_none() || state.renew_at.is_some_and(|at| Instant::now() >= at);
        if stale {
            self.renew(&mut state).await?;
        }
        state.token.clone().ok_or(SessionError::Unavailable)
    }

    async fn rejected(&self, rejected: &Token) -> Result<(), SessionError> {
        let mut state = self.state.lock().await;
        if state.generation != rejected.generation() {
            return Ok(()); // another call already replaced it
        }
        if state
            .issued_at
            .is_some_and(|at| at.elapsed() < self.renew_gap)
        {
            tracing::warn!("a new device session was rejected at once; not asking for another");
            return Err(SessionError::Refused);
        }
        self.renew(&mut state).await
    }
}

pub(crate) mod confirm;
#[cfg(test)]
mod tests;
