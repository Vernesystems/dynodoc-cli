//! `dynodoc api get <path>`: one read of the engine API for scripts and the terminal UI.
//!
//! The CLI signs a project device session with the configured key (the same challenge and
//! proof as `mcp` and sync), sends one `GET` below the pinned API base and prints the answer.
//! The token stays in memory and is never printed. Only `GET` and the read scopes exist here:
//! `project:read`, `history:read` and `events:read` (a file's full edit history, granted
//! explicitly) with the person's key, or `content:read` with the AI agent's key (the two never
//! mix in one session; the server refuses that too).

use std::{io::Write as _, path::PathBuf, time::Duration};

use anyhow::{anyhow, bail, ensure, Context as _};
use clap::Subcommand;
use uuid::Uuid;

use crate::sync::http::Remote;

/// Scopes a read may ask for. Every write scope is refused before anything is signed.
const READ_SCOPES: [&str; 4] = [
    "project:read",
    "history:read",
    "events:read",
    "content:read",
];
/// Largest answer printed.
const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;

#[derive(Subcommand)]
pub enum ApiAction {
    /// GET a path below the API base, e.g. `projects/<project>/files` (prints the JSON answer).
    Get {
        /// Path relative to the API base, with an optional query (`projects/<id>/activity?limit=20`).
        path: String,
        /// Read scope for the device session: project:read (default), history:read, events:read
        /// (`projects/<id>/documents/<file>/events`), or content:read (an AI agent key). Repeat
        /// for several person scopes.
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,
        /// Pinned remote.json (defaults to the configured remote).
        #[arg(long, env = "DYNODOC_REMOTE")]
        remote: Option<PathBuf>,
        /// Signing key (defaults to `agent_key` for content:read, else the configured key).
        #[arg(long, env = "DYNODOC_KEY")]
        key: Option<PathBuf>,
        /// Synthetic local tests only. HTTPS is required for other addresses.
        #[arg(long)]
        allow_loopback_http: bool,
    },
}

/// The scopes to ask for: read scopes only, and the agent scope alone.
fn checked_scopes(asked: Vec<String>) -> anyhow::Result<Vec<String>> {
    let mut scopes = if asked.is_empty() {
        vec!["project:read".to_owned()]
    } else {
        asked
    };
    scopes.sort();
    scopes.dedup();
    for scope in &scopes {
        ensure!(
            READ_SCOPES.contains(&scope.as_str()),
            "`{scope}` is not a read scope; `dynodoc api get` accepts only {}",
            READ_SCOPES.join(", ")
        );
    }
    ensure!(
        scopes.len() == 1 || !scopes.iter().any(|s| s == "content:read"),
        "content:read belongs to an AI agent key and cannot be combined with a person's scope"
    );
    Ok(scopes)
}

/// A path that stays below the API base: relative, no `..` or empty segments, no fragment.
fn checked_path(path: &str) -> anyhow::Result<&str> {
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    ensure!(
        !route.is_empty()
            && !route.starts_with('/')
            && !route.contains('\\')
            && !path.contains('#')
            && !path.contains("://")
            && route.split('/').all(|s| {
                // URL parsing also treats `%2e` as a dot, so `%2e%2e` would climb too.
                let s = s.to_ascii_lowercase().replace("%2e", ".");
                !s.is_empty() && s != "." && s != ".."
            }),
        "the path must be relative to the API base, like `projects/<id>/files`"
    );
    ensure!(
        query.bytes().all(|b| b.is_ascii_graphic()),
        "the query must be plain URL-encoded text"
    );
    Ok(path)
}

pub async fn run(action: ApiAction, project: Option<Uuid>) -> anyhow::Result<()> {
    let ApiAction::Get {
        path,
        scopes,
        remote,
        key,
        allow_loopback_http,
    } = action;
    let scopes = checked_scopes(scopes)?;
    let path = checked_path(&path)?;
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let project = project
        .or(cfg.project)
        .ok_or_else(|| anyhow!("--project (or DYNODOC_PROJECT / config) is required"))?;
    let remote_path = remote
        .or_else(|| cfg.remote.clone().map(PathBuf::from))
        .ok_or_else(|| anyhow!("no remote: run `dynodoc login <URL>` first"))?;
    let remote: Remote = serde_json::from_slice(
        &crate::mcp::read_capped(&remote_path, 8192)
            .with_context(|| format!("cannot read the remote file {}", remote_path.display()))?,
    )
    .context("the remote file is not valid")?;
    ensure!(
        remote.version == 1 && !remote.authority.is_nil(),
        "invalid remote scope/version"
    );
    let base = engine_mcp::parse_base(&remote.url, allow_loopback_http)?;
    let agent = scopes.iter().any(|s| s == "content:read");
    let key_path = match key {
        Some(path) => path,
        None if agent => cfg.agent_key.clone().ok_or_else(|| {
            anyhow!("content:read needs an AI agent key: run `dynodoc login --agent`")
        })?,
        None => cfg
            .resolve_key(None)
            .ok_or_else(|| anyhow!("no signing key: run `dynodoc login <URL>`"))?,
    };
    let signer = crate::signing::SharedSigner::load(&key_path)?;
    let session = crate::mcp::DeviceSession::new(
        base.clone(),
        project,
        remote.authority,
        signer,
        scopes.clone(),
    )?;
    let body = fetch(&session, &base, &scopes, path).await?;
    let mut out = std::io::stdout().lock();
    out.write_all(&body)?;
    if !body.ends_with(b"\n") {
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Sign a session with `scopes`, send one `GET` of `path` below `base` and return the answer.
pub(crate) async fn fetch(
    session: &crate::mcp::DeviceSession,
    base: &reqwest::Url,
    scopes: &[String],
    path: &str,
) -> anyhow::Result<Vec<u8>> {
    let (token, _) = session.obtain(scopes).await.map_err(|err| match err {
        engine_mcp::SessionError::Refused => anyhow!(
            "the server refused a session with {} (no grant for this key, or the key's class \
             does not allow these scopes; `dynodoc mcp doctor` explains)",
            scopes.join(", ")
        ),
        _ => anyhow!("the server could not be reached or did not answer"),
    })?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("dynodoc-cli/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let mut response = http
        .get(base.join(path)?)
        .bearer_auth(&token)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .context("the request failed")?;
    drop(token);
    let status = response.status();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.context("reading the answer")? {
        ensure!(
            body.len() + chunk.len() <= MAX_ANSWER_BYTES,
            "the answer is larger than {MAX_ANSWER_BYTES} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    if !status.is_success() {
        let reason: String = String::from_utf8_lossy(&body).chars().take(300).collect();
        bail!("GET {path}: HTTP {}: {reason}", status.as_u16());
    }
    Ok(body)
}

/// Convenience helper for in-process `project:read` GET calls (used by the built-in TUI).
pub(crate) async fn fetch_project_read(
    cwd: &std::path::Path,
    project: Uuid,
    path: &str,
    allow_loopback_http: bool,
) -> anyhow::Result<Vec<u8>> {
    let path = checked_path(path)?;
    let cfg = crate::config::Config::load_for(cwd)?;
    let remote_path = cfg
        .remote
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("no remote configured — sign in first"))?;
    let remote: Remote = serde_json::from_slice(
        &crate::mcp::read_capped(&remote_path, 8192)
            .with_context(|| format!("cannot read remote file {}", remote_path.display()))?,
    )
    .context("the remote file is not valid")?;
    ensure!(
        remote.version == 1 && !remote.authority.is_nil(),
        "invalid remote scope/version"
    );
    let base = engine_mcp::parse_base(&remote.url, allow_loopback_http)?;
    let key_path = cfg
        .resolve_key(None)
        .ok_or_else(|| anyhow!("no signing key configured — sign in first"))?;
    let signer = crate::signing::SharedSigner::load(&key_path)?;
    let scopes = vec!["project:read".to_owned()];
    let session = crate::mcp::DeviceSession::new(
        base.clone(),
        project,
        remote.authority,
        signer,
        scopes.clone(),
    )?;
    fetch(&session, &base, &scopes, path).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_read_scopes_and_never_mixed_classes() {
        assert_eq!(checked_scopes(vec![]).unwrap(), ["project:read"]);
        assert_eq!(
            checked_scopes(vec![
                "history:read".into(),
                "project:read".into(),
                "history:read".into()
            ])
            .unwrap(),
            ["history:read", "project:read"]
        );
        assert_eq!(
            checked_scopes(vec!["project:read".into(), "events:read".into()]).unwrap(),
            ["events:read", "project:read"]
        );
        assert_eq!(
            checked_scopes(vec!["content:read".into()]).unwrap(),
            ["content:read"]
        );
        for refused in [
            vec!["history:write".to_owned()],
            vec!["history:review".to_owned()],
            vec!["content:propose".to_owned()],
            vec!["content:read".to_owned(), "project:read".to_owned()],
            vec!["content:read".to_owned(), "events:read".to_owned()],
            vec!["admin".to_owned()],
        ] {
            assert!(checked_scopes(refused.clone()).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn paths_stay_below_the_api_base() {
        for ok in [
            "projects/11111111-2222-4333-8444-555555555555/files",
            "projects/x/activity?limit=20&after=abc%20d",
            "history/log",
        ] {
            assert_eq!(checked_path(ok).unwrap(), ok);
        }
        for bad in [
            "",
            "/projects/x",
            "//evil.test/x",
            "https://evil.test/x",
            "projects/../auth/me",
            "projects/%2e%2e/auth/me",
            "projects/.%2E/x",
            "projects/./x",
            "projects//x",
            "projects\\x",
            "projects/x#frag",
            "projects/x?a=b c",
        ] {
            assert!(checked_path(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_joined_path_never_leaves_the_base() {
        let base = engine_mcp::parse_base("https://app.example/api/device/", false).unwrap();
        let url = base
            .join(checked_path("projects/x/files?limit=2").unwrap())
            .unwrap();
        assert_eq!(
            url.as_str(),
            "https://app.example/api/device/projects/x/files?limit=2"
        );
    }
}
