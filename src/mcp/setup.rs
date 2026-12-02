#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{
    io::IsTerminal as _,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Context as _;
use clap::ValueEnum;
use engine_core::repository::Signer as _;
use engine_mcp::parse_base;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::sync::http::Remote;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SetupClient {
    ClaudeCode,
    ClaudeDesktop,
    Cursor,
    Vscode,
    Codex,
    GeminiCli,
}

pub struct DoctorArgs<'a> {
    pub remote: Option<&'a Path>,
    pub project: Option<Uuid>,
    pub key: Option<&'a Path>,
    pub confirm_file: Option<&'a Path>,
    pub allow_loopback_http: bool,
    pub write: bool,
    /// Print one JSON document instead of `[PASS]` lines.
    pub json: bool,
}

/// What `mcp doctor` found: each line printed as `[PASS] ...`, or with `--json` collected as
/// `{"level": "pass"|"warn"|"fail", "message"}` and printed once as a single JSON document.
struct Report {
    json: bool,
    checks: Vec<Value>,
}

impl Report {
    fn say(&mut self, line: impl Into<String>) {
        let line = line.into();
        if !self.json {
            println!("{line}");
        }
        let (level, message) = line
            .strip_prefix('[')
            .and_then(|rest| rest.split_once("] "))
            .map_or(("info".to_owned(), line.as_str()), |(level, message)| {
                (level.to_ascii_lowercase(), message)
            });
        self.checks
            .push(json!({"level": level, "message": message}));
    }
}

pub async fn run_doctor(args: DoctorArgs<'_>) -> anyhow::Result<()> {
    let mut failures = 0usize;
    let mut r = Report {
        json: args.json,
        checks: Vec::new(),
    };

    let remote_path = args.remote.ok_or_else(|| {
        anyhow::anyhow!("--remote (or DYNODOC_REMOTE / .dynodoc/config.toml) is not set")
    });
    let mut parsed_base = None;
    let mut authority = None;
    match remote_path {
        Ok(path) => match super::read_capped(path, 8192)
            .with_context(|| format!("cannot read remote file {}", path.display()))
            .and_then(|bytes| {
                serde_json::from_slice::<Remote>(&bytes).context("invalid remote.json JSON")
            })
            .and_then(|remote| {
                anyhow::ensure!(
                    remote.version == 1 && !remote.authority.is_nil(),
                    "remote.json has invalid version or authority UUID"
                );
                let url = parse_base(&remote.url, args.allow_loopback_http)
                    .map_err(|e| anyhow::anyhow!("remote url invalid: {e}"))?;
                Ok((remote, url))
            }) {
            Ok((remote, url)) => {
                r.say(format!(
                    "[PASS] remote.json valid ({}, authority {})",
                    remote.url, remote.authority
                ));
                parsed_base = Some(url);
                authority = Some(remote.authority);
            }
            Err(err) => {
                failures += 1;
                r.say(format!("[FAIL] remote.json: {err}"));
            }
        },
        Err(err) => {
            failures += 1;
            r.say(format!("[FAIL] remote.json: {err}"));
        }
    }

    if let Some(base) = parsed_base.clone() {
        let cap_url = base
            .join("capabilities")
            .context("building capabilities URL")?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?;
        match http.get(cap_url.clone()).send().await {
            Ok(resp) if resp.status().is_success() => {
                r.say(format!(
                    "[PASS] GET {} -> HTTP {}",
                    cap_url,
                    resp.status().as_u16()
                ));
            }
            Ok(resp) => {
                r.say(format!(
                    "[WARN] GET {} -> HTTP {} (server reachable, check gateway/route config)",
                    cap_url,
                    resp.status().as_u16()
                ));
            }
            Err(err) => {
                failures += 1;
                r.say(format!("[FAIL] GET {} unreachable: {}", cap_url, err));
            }
        }
    } else {
        failures += 1;
        r.say("[FAIL] GET /capabilities skipped (no valid remote.json)");
    }

    let mut loaded = None;
    match args.key {
        Some(path) => match crate::signing::SharedSigner::load(path) {
            Ok(signer) => {
                let pub_hex: String = signer
                    .public_key_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                r.say(format!(
                    "[PASS] key loaded from {} (public key {})",
                    path.display(),
                    pub_hex
                ));
                loaded = Some(signer);
            }
            Err(err) => {
                failures += 1;
                r.say(format!("[FAIL] key {}: {err}", path.display()));
            }
        },
        None => {
            failures += 1;
            r.say("[FAIL] key: --key (or DYNODOC_KEY / .dynodoc/config.toml) is not set");
        }
    }

    if let Some(project) = args.project {
        if args.write {
            r.say(format!(
                "[WARN] write mode enabled for project {project}: ensure this key has BOTH `content:propose` and `content:submit` scopes in Profile > Signing keys"
            ));
        } else {
            r.say(format!(
                "[PASS] project {project} configured in read-only mode"
            ));
        }
    } else {
        r.say("[WARN] project UUID not set (--project or DYNODOC_PROJECT)");
    }

    if let (Some(base), Some(authority), Some(key), Some(project)) =
        (parsed_base, authority, loaded, args.project)
    {
        failures += check_agent_access(&mut r, base, authority, key, project).await;
    }

    let confirm_found = args
        .confirm_file
        .map(PathBuf::from)
        .or_else(super::confirm::default_file);
    match confirm_found {
        Some(path) if path.is_file() => {
            r.say(format!(
                "[PASS] desktop confirmation channel found at {}",
                path.display()
            ));
        }
        _ => {
            if cfg!(windows) || cfg!(target_os = "macos") {
                r.say("[PASS] native OS confirmation dialog available when desktop app is closed");
            } else {
                let has_linux_dialog = command_exists("zenity") || command_exists("kdialog");
                if has_linux_dialog {
                    r.say("[PASS] Linux dialog tool (zenity/kdialog) found on PATH");
                } else {
                    r.say("[WARN] neither Dynodoc desktop app (mcp-confirm.json) nor zenity/kdialog found; --write calls will be declined");
                }
            }
        }
    }

    if r.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": failures == 0,
                "failures": failures,
                "checks": r.checks,
            }))?
        );
    }
    anyhow::ensure!(failures == 0, "mcp doctor reported {failures} failure(s)");
    Ok(())
}

/// Whether the key can do what the MCP server needs on `project`: a `content:read` device session
/// and an answer from the agent routes. A key `dynodoc login` enrolled is a person's key, which the
/// service never gives the content scopes (decision 026); say so instead of a bare 403.
async fn check_agent_access(
    r: &mut Report,
    base: reqwest::Url,
    authority: Uuid,
    key: crate::signing::SharedSigner,
    project: Uuid,
) -> usize {
    let read = vec!["content:read".to_owned()];
    let session =
        match super::DeviceSession::new(base.clone(), project, authority, key, read.clone()) {
            Ok(session) => session,
            Err(err) => {
                r.say(format!("[FAIL] device session: {err}"));
                return 1;
            }
        };
    let token = match session.obtain(&read).await {
        Ok((token, _)) => {
            r.say(format!(
                "[PASS] the key holds content:read on project {project} (device session issued)"
            ));
            token
        }
        Err(engine_mcp::SessionError::Refused) => {
            // A person's key may still reach the project with a person scope: then it is one.
            let person = session.obtain(&["project:read".to_owned()]).await.is_ok();
            if person {
                r.say(format!(
                    "[FAIL] this is a person's key (the kind `dynodoc login` enrols). A person's key can never read documents through MCP. Run `dynodoc login --agent` to enrol a separate AI agent key, grant it Read documents on project {project} in Profile > Signing keys, then run `dynodoc mcp setup` again."
                ));
            } else {
                r.say(format!(
                    "[FAIL] the key has no content:read grant on project {project}. For an AI agent key: Profile > Signing keys > Grant a project > Read documents. A key from plain `dynodoc login` is a person's key and can never read through MCP: run `dynodoc login --agent` for an agent key."
                ));
            }
            return 1;
        }
        Err(_) => {
            r.say(format!("[FAIL] device session for project {project}: the server could not be reached or did not answer"));
            return 1;
        }
    };
    let Ok(url) = base.join(&format!("projects/{project}/agent/access")) else {
        return 1;
    };
    let answer = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map(|http| {
            http.get(url)
                .bearer_auth(&token)
                .header(reqwest::header::ACCEPT, "application/json")
                .send()
        });
    let response = match answer {
        Ok(pending) => pending.await,
        Err(err) => {
            r.say(format!("[FAIL] agent routes: {err}"));
            return 1;
        }
    };
    match response {
        Ok(resp) if resp.status().is_success() => {
            r.say(format!(
                "[PASS] the agent routes answer for project {project} (AI agents are on)"
            ));
            0
        }
        Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
            r.say("[FAIL] this server does not serve the agent routes (its operator has the agent gateway off)");
            1
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            let reason: String = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_owned))
                .unwrap_or(body)
                .chars()
                .take(200)
                .collect();
            r.say(format!(
                "[FAIL] the agent routes refused project {project} (HTTP {status}: {reason}). If AI agents are off for the project, an owner or manager turns them on in Project Settings > AI agents."
            ));
            1
        }
        Err(err) => {
            r.say(format!("[FAIL] agent routes unreachable: {err}"));
            1
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

#[cfg(any(windows, target_os = "macos"))]
fn command_exists(_name: &str) -> bool {
    true
}

pub fn run_setup(
    client: SetupClient,
    dry_run: bool,
    write: bool,
    remote: Option<&Path>,
    project: Option<Uuid>,
    key: Option<&Path>,
) -> anyhow::Result<()> {
    let normalize = |p: &Path| -> String { p.to_string_lossy().replace('\\', "/") };
    let remote_str = remote
        .map(normalize)
        .unwrap_or_else(|| "/path/to/remote.json".to_string());
    let project_str = project
        .map(|u| u.to_string())
        .unwrap_or_else(|| "<project-uuid>".to_string());
    let key_str = key
        .map(normalize)
        .unwrap_or_else(|| "/path/to/agent.key".to_string());

    let mut args = vec!["mcp".to_string()];
    if write {
        args.push("--write".to_string());
    }
    args.extend([
        "--remote".to_string(),
        remote_str.clone(),
        "--project".to_string(),
        project_str.clone(),
        "--key".to_string(),
        key_str.clone(),
    ]);

    match client {
        SetupClient::ClaudeCode => {
            if std::io::stderr().is_terminal() || dry_run {
                eprintln!("# Run in your shell to register Dynodoc in Claude Code:");
            }
            println!("claude mcp add dynodoc -- dynodoc {}", args.join(" "));
            println!("\n# Or using the Claude Code plugin with environment variables:");
            println!("export DYNODOC_REMOTE=\"{remote_str}\"");
            println!("export DYNODOC_PROJECT=\"{project_str}\"");
            println!("export DYNODOC_KEY=\"{key_str}\"");
            if write {
                println!("export DYNODOC_WRITE=on");
            }
        }
        SetupClient::ClaudeDesktop => {
            let target = if cfg!(windows) {
                "%APPDATA%\\Claude\\claude_desktop_config.json"
            } else if cfg!(target_os = "macos") {
                "~/Library/Application Support/Claude/claude_desktop_config.json"
            } else {
                "~/.config/Claude/claude_desktop_config.json"
            };
            let payload = json!({
                "mcpServers": {
                    "dynodoc": {
                        "command": "dynodoc",
                        "args": args
                    }
                }
            });
            eprintln!("# Merge into {target}:");
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        SetupClient::Cursor => {
            let payload = json!({
                "mcpServers": {
                    "dynodoc": {
                        "command": "dynodoc",
                        "args": args
                    }
                }
            });
            eprintln!("# Save to .cursor/mcp.json (or ~/.cursor/mcp.json):");
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        SetupClient::Vscode => {
            let payload: Value = json!({
                "servers": {
                    "dynodoc": {
                        "type": "stdio",
                        "command": "dynodoc",
                        "args": args
                    }
                }
            });
            eprintln!("# Save to .vscode/mcp.json:");
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        SetupClient::Codex => {
            let toml_args = args
                .iter()
                .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
                .collect::<Vec<_>>()
                .join(", ");
            let timeout = if write { 180 } else { 60 };
            eprintln!("# Append to ~/.codex/config.toml (or .codex/config.toml):");
            println!(
                "[mcp_servers.dynodoc]\ncommand = \"dynodoc\"\nargs = [{toml_args}]\ntool_timeout_sec = {timeout}\ndefault_tools_approval_mode = \"writes\""
            );
        }
        SetupClient::GeminiCli => {
            eprintln!("# Save to ~/.gemini/settings.json (or install the gemini-cli extension):");
            let mut env_obj = serde_json::Map::new();
            env_obj.insert("DYNODOC_REMOTE".into(), Value::String(remote_str));
            env_obj.insert("DYNODOC_PROJECT".into(), Value::String(project_str));
            env_obj.insert("DYNODOC_KEY".into(), Value::String(key_str));
            if write {
                env_obj.insert("DYNODOC_WRITE".into(), Value::String("on".into()));
            }
            let payload = json!({
                "mcpServers": {
                    "dynodoc": {
                        "command": "dynodoc",
                        "args": ["mcp"],
                        "env": env_obj,
                        "timeout": 180000
                    }
                }
            });
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
    }
    if dry_run {
        eprintln!("# Dry run: no files were written.");
    }
    Ok(())
}
