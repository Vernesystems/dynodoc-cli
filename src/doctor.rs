//! One-command workspace & environment health check (`dynodoc doctor`).
//!
//! Checks CLI version, OS keystore availability, configured signing/agent keys (without
//! unlocking them), saved remote & server `/healthz` + `/capabilities` reachability, local
//! repository/branch/staged state, and detected AI agent MCP configs.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use serde::Serialize;
use serde_json::json;
use uuid::Uuid;

use crate::sync::http::Remote;
use crate::ui::{Level, Ui};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Err,
    Info,
}

impl CheckStatus {
    fn as_level(self) -> Level {
        match self {
            Self::Ok => Level::Ok,
            Self::Warn => Level::Warn,
            Self::Err => Level::Err,
            Self::Info => Level::Info,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub label: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

pub async fn run(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    allow_loopback_http: bool,
    offline: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let (checks, agents) =
        collect_report(&cwd, repo_opt, project_opt, allow_loopback_http, offline).await?;

    let ok_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Ok)
        .count();
    let warn_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let err_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Err)
        .count();
    let info_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Info)
        .count();

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": err_count == 0,
                "version": env!("CARGO_PKG_VERSION"),
                "summary": {
                    "ok": ok_count,
                    "warn": warn_count,
                    "err": err_count,
                    "info": info_count,
                },
                "checks": checks,
                "agents": agents,
            }))?
        );
    } else {
        let ui = Ui::stdout();
        println!("{}", ui.heading("Dynodoc Doctor"));
        println!();
        let label_width = checks.iter().map(|c| c.label.len()).max().unwrap_or(0);
        for c in &checks {
            let pad = " ".repeat(label_width.saturating_sub(c.label.len()));
            println!(
                "{}",
                ui.status_line(
                    c.status.as_level(),
                    &format!("{}{pad}  {}", ui.bold(c.label), c.detail)
                )
            );
            if let Some(ref fix) = c.fix {
                println!("       {}", ui.next_step(fix));
            }
        }
        println!();
        let summary = format!("{ok_count} ok, {warn_count} warn, {err_count} err");
        if err_count == 0 {
            println!("{}", ui.ok(&format!("Doctor complete ({summary})")));
        } else {
            println!("{}", ui.err(&format!("Doctor found issues ({summary})")));
        }
    }

    anyhow::ensure!(err_count == 0, "doctor reported {err_count} error(s)");
    Ok(())
}

/// Collect structured health checks and detected AI agent configs for CLI and TUI reuse.
pub(crate) async fn collect_report(
    cwd: &Path,
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    allow_loopback_http: bool,
    offline: bool,
) -> anyhow::Result<(Vec<Check>, Vec<crate::agent::AgentStatus>)> {
    let cfg = crate::config::Config::load_for(cwd)?;
    let mut checks: Vec<Check> = Vec::new();

    // 1. CLI version
    checks.push(Check {
        id: "cli_version",
        label: "CLI",
        status: CheckStatus::Ok,
        detail: format!(
            "dynodoc v{} ({}/{})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
        fix: None,
    });

    // 2. OS keystore availability
    checks.push(check_keystore());

    // 3. Configured person signing key (inspected without unlocking)
    let person_key = cfg.resolve_key(None);
    checks.push(check_key(
        "signing_key",
        "Signing key",
        person_key.as_deref(),
        false,
    ));

    // 4. Configured AI agent key
    let agent_key = cfg.agent_key.clone().or_else(|| {
        crate::config::default_agent_key_path()
            .ok()
            .filter(|p| p.is_file())
    });
    checks.push(check_key(
        "agent_key",
        "Agent key",
        agent_key.as_deref(),
        true,
    ));

    // 5. Saved remote & server reachability (/healthz + capabilities)
    let mut remote_base: Option<reqwest::Url> = None;
    match cfg.remote.as_deref() {
        None => {
            checks.push(Check {
                id: "remote",
                label: "Remote",
                status: CheckStatus::Warn,
                detail: "no remote server configured".into(),
                fix: Some("dynodoc login".into()),
            });
        }
        Some(raw) => {
            let path = Path::new(raw);
            if path.is_file() {
                match std::fs::read(path)
                    .with_context(|| format!("reading {}", path.display()))
                    .and_then(|bytes| {
                        serde_json::from_slice::<Remote>(&bytes)
                            .with_context(|| format!("parsing {}", path.display()))
                    }) {
                    Ok(remote) => match engine_mcp::parse_base(&remote.url, allow_loopback_http) {
                        Ok(url) => {
                            let (status, note) = if remote.public_key.trim().is_empty() {
                                (
                                    CheckStatus::Warn,
                                    " (no receipt authority key yet; MCP works, signed sync awaits authority)",
                                )
                            } else {
                                (CheckStatus::Ok, "")
                            };
                            checks.push(Check {
                                id: "remote",
                                label: "Remote",
                                status,
                                detail: format!(
                                    "{} (authority {}){note}",
                                    remote.url, remote.authority
                                ),
                                fix: None,
                            });
                            remote_base = Some(url);
                        }
                        Err(err) => {
                            checks.push(Check {
                                id: "remote",
                                label: "Remote",
                                status: CheckStatus::Err,
                                detail: format!("invalid remote URL {}: {err}", remote.url),
                                fix: Some("dynodoc login".into()),
                            });
                        }
                    },
                    Err(err) => {
                        checks.push(Check {
                            id: "remote",
                            label: "Remote",
                            status: CheckStatus::Err,
                            detail: format!("invalid remote file: {err}"),
                            fix: Some("dynodoc login".into()),
                        });
                    }
                }
            } else if raw.starts_with("http://") || raw.starts_with("https://") {
                match engine_mcp::parse_base(raw, allow_loopback_http) {
                    Ok(url) => {
                        checks.push(Check {
                            id: "remote",
                            label: "Remote",
                            status: CheckStatus::Warn,
                            detail: format!("{raw} (unpinned URL; run login to pin remote.json)"),
                            fix: Some(format!("dynodoc login {raw}")),
                        });
                        remote_base = Some(url);
                    }
                    Err(err) => {
                        checks.push(Check {
                            id: "remote",
                            label: "Remote",
                            status: CheckStatus::Err,
                            detail: format!("invalid remote URL {raw}: {err}"),
                            fix: Some("dynodoc login".into()),
                        });
                    }
                }
            } else {
                checks.push(Check {
                    id: "remote",
                    label: "Remote",
                    status: CheckStatus::Err,
                    detail: format!("configured remote file missing: {raw}"),
                    fix: Some("dynodoc login".into()),
                });
            }
        }
    }

    if let Some(base) = remote_base {
        if offline {
            checks.push(Check {
                id: "server_healthz",
                label: "Server /healthz",
                status: CheckStatus::Info,
                detail: "skipped (--offline)".into(),
                fix: None,
            });
            checks.push(Check {
                id: "server_capabilities",
                label: "Capabilities",
                status: CheckStatus::Info,
                detail: "skipped (--offline)".into(),
                fix: None,
            });
        } else {
            let http = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .connect_timeout(Duration::from_secs(3))
                .timeout(Duration::from_secs(5))
                .build()?;
            checks.push(probe_healthz(&http, &base).await);
            checks.push(probe_capabilities(&http, &base).await);
        }
    }

    // 6. Local repository / branch / staged state
    let explicit_repo = repo_opt.or(cfg.repo.clone());
    let discovered_repo = match explicit_repo.clone() {
        Some(p) => Some(p),
        None => crate::repository::discover_repo()?,
    };
    let branch = std::env::var("DYNODOC_BRANCH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(cfg.branch.clone())
        .unwrap_or_else(|| "main".to_owned());

    match discovered_repo {
        Some(path) if path.is_file() => {
            let project = match project_opt.or(cfg.project) {
                Some(p) => Ok(p),
                None => crate::repository::inspect_project(&path).await,
            };
            match project {
                Ok(pid) => {
                    let repo =
                        engine_core::repository::local::LocalRepository::open(&path, pid).await;
                    match repo {
                        Ok(repo) => {
                            let branches = repo.branches().await.unwrap_or_default();
                            let head = repo.head(&branch).await.ok().flatten();
                            repo.close().await;
                            let staged = crate::stage::load_stage(&path)
                                .map(|s| s.entries.len())
                                .unwrap_or(0);
                            let head_desc = match head {
                                Some(h) => {
                                    let s = h.commit.as_str();
                                    format!("@ {}", &s[..s.len().min(12)])
                                }
                                None => "(no commits)".into(),
                            };
                            checks.push(Check {
                                id: "repository",
                                label: "Repository",
                                status: CheckStatus::Ok,
                                detail: format!(
                                    "{} (project {pid}, branch {branch} {head_desc}, {} branch{}, {} staged)",
                                    path.display(),
                                    branches.len(),
                                    if branches.len() == 1 { "" } else { "es" },
                                    staged,
                                ),
                                fix: None,
                            });
                            if staged > 0 {
                                checks.push(Check {
                                    id: "staged",
                                    label: "Staged",
                                    status: CheckStatus::Info,
                                    detail: format!(
                                        "{staged} file{} staged and ready to commit",
                                        if staged == 1 { "" } else { "s" }
                                    ),
                                    fix: Some("dynodoc commit -m \"Update documents\"".into()),
                                });
                            }
                        }
                        Err(err) => {
                            checks.push(Check {
                                id: "repository",
                                label: "Repository",
                                status: CheckStatus::Err,
                                detail: format!("failed to open {}: {err}", path.display()),
                                fix: Some("dynodoc init".into()),
                            });
                        }
                    }
                }
                Err(err) => {
                    checks.push(Check {
                        id: "repository",
                        label: "Repository",
                        status: CheckStatus::Err,
                        detail: format!("cannot read project from {}: {err}", path.display()),
                        fix: Some("dynodoc init".into()),
                    });
                }
            }
        }
        Some(missing) => {
            checks.push(Check {
                id: "repository",
                label: "Repository",
                status: CheckStatus::Err,
                detail: format!("configured repository missing at {}", missing.display()),
                fix: Some("dynodoc init".into()),
            });
        }
        None => {
            checks.push(Check {
                id: "repository",
                label: "Repository",
                status: CheckStatus::Info,
                detail: "no local repository in this folder".into(),
                fix: Some("dynodoc init".into()),
            });
        }
    }

    // 7. Detected AI agent MCP configs
    let agents = crate::agent::detect_all(cwd, None);
    let installed: Vec<&str> = agents
        .iter()
        .filter(|a| a.installed)
        .map(|a| a.client)
        .collect();
    let connected: Vec<&str> = agents
        .iter()
        .filter(|a| a.connected)
        .map(|a| a.client)
        .collect();
    let unconnected_installed = installed.len().saturating_sub(connected.len());
    if !connected.is_empty() {
        checks.push(Check {
            id: "agents",
            label: "AI agents",
            status: CheckStatus::Ok,
            detail: format!(
                "{} connected ({}) out of {} detected",
                connected.len(),
                connected.join(", "),
                installed.len()
            ),
            fix: (unconnected_installed > 0).then(|| "dynodoc agent connect all".into()),
        });
    } else if !installed.is_empty() {
        checks.push(Check {
            id: "agents",
            label: "AI agents",
            status: CheckStatus::Warn,
            detail: format!(
                "{} detected ({}), none connected to Dynodoc MCP",
                installed.len(),
                installed.join(", ")
            ),
            fix: Some("dynodoc agent connect all".into()),
        });
    } else {
        checks.push(Check {
            id: "agents",
            label: "AI agents",
            status: CheckStatus::Info,
            detail: "no local AI clients detected automatically".into(),
            fix: Some("dynodoc agent list".into()),
        });
    }

    Ok((checks, agents))
}

fn check_keystore() -> Check {
    match crate::keystore::Provider::native() {
        Ok(provider) => {
            #[cfg(target_os = "linux")]
            let available = command_exists("secret-tool");
            #[cfg(target_os = "macos")]
            let available = Path::new("/usr/bin/security").is_file();
            #[cfg(windows)]
            let available = true;
            #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
            let available = false;

            if available {
                Check {
                    id: "keystore",
                    label: "OS keystore",
                    status: CheckStatus::Ok,
                    detail: format!("available ({})", provider.name()),
                    fix: None,
                }
            } else {
                Check {
                    id: "keystore",
                    label: "OS keystore",
                    status: CheckStatus::Warn,
                    detail: format!(
                        "{} helper not found; passphrase mode will be used",
                        provider.name()
                    ),
                    fix: Some("dynodoc login --passphrase".into()),
                }
            }
        }
        Err(_) => Check {
            id: "keystore",
            label: "OS keystore",
            status: CheckStatus::Warn,
            detail: "not supported on this OS; passphrase mode will be used".into(),
            fix: Some("dynodoc login --passphrase".into()),
        },
    }
}

#[cfg(target_os = "linux")]
fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
}

fn check_key(id: &'static str, label: &'static str, path: Option<&Path>, is_agent: bool) -> Check {
    let login_cmd = if is_agent {
        "dynodoc login --agent"
    } else {
        "dynodoc login"
    };
    let Some(path) = path else {
        return Check {
            id,
            label,
            status: if is_agent {
                CheckStatus::Info
            } else {
                CheckStatus::Warn
            },
            detail: if is_agent {
                "not enrolled (optional; needed for AI agent MCP)".into()
            } else {
                "not configured".into()
            },
            fix: Some(login_cmd.into()),
        };
    };
    let (protection, pubkey) = crate::signing::describe(path);
    match protection.as_str() {
        "missing" => Check {
            id,
            label,
            status: if is_agent {
                CheckStatus::Warn
            } else {
                CheckStatus::Err
            },
            detail: format!("configured key file missing: {}", path.display()),
            fix: Some(login_cmd.into()),
        },
        "unreadable" => Check {
            id,
            label,
            status: CheckStatus::Err,
            detail: format!("key file unreadable or invalid: {}", path.display()),
            fix: Some(login_cmd.into()),
        },
        _ => {
            let fp = pubkey
                .as_deref()
                .map(|pk| format!(", fingerprint {}", crate::login::key_fingerprint(pk)))
                .unwrap_or_default();
            Check {
                id,
                label,
                status: CheckStatus::Ok,
                detail: format!("{} ({protection}{fp})", path.display()),
                fix: None,
            }
        }
    }
}

async fn probe_healthz(http: &reqwest::Client, base: &reqwest::Url) -> Check {
    let origin_healthz = base.join("/healthz");
    let rel_healthz = base.join("healthz");
    let primary = match origin_healthz {
        Ok(u) => u,
        Err(err) => {
            return Check {
                id: "server_healthz",
                label: "Server /healthz",
                status: CheckStatus::Err,
                detail: format!("invalid healthz URL: {err}"),
                fix: Some("dynodoc login".into()),
            };
        }
    };
    match http.get(primary.clone()).send().await {
        Ok(resp) if resp.status().is_success() => Check {
            id: "server_healthz",
            label: "Server /healthz",
            status: CheckStatus::Ok,
            detail: format!("GET {primary} -> HTTP {}", resp.status().as_u16()),
            fix: None,
        },
        Ok(resp) => {
            // If the API is mounted under a prefix (e.g. /api/device/), also check <base>healthz.
            if let Ok(alt) = rel_healthz {
                if alt != primary {
                    if let Ok(r2) = http.get(alt.clone()).send().await {
                        if r2.status().is_success() {
                            return Check {
                                id: "server_healthz",
                                label: "Server /healthz",
                                status: CheckStatus::Ok,
                                detail: format!("GET {alt} -> HTTP {}", r2.status().as_u16()),
                                fix: None,
                            };
                        }
                    }
                }
            }
            Check {
                id: "server_healthz",
                label: "Server /healthz",
                status: CheckStatus::Warn,
                detail: format!("GET {primary} -> HTTP {}", resp.status().as_u16()),
                fix: None,
            }
        }
        Err(err) => Check {
            id: "server_healthz",
            label: "Server /healthz",
            status: CheckStatus::Err,
            detail: format!("GET {primary} unreachable: {err}"),
            fix: Some("dynodoc login".into()),
        },
    }
}

async fn probe_capabilities(http: &reqwest::Client, base: &reqwest::Url) -> Check {
    let cap_url = match base.join("capabilities") {
        Ok(u) => u,
        Err(err) => {
            return Check {
                id: "server_capabilities",
                label: "Capabilities",
                status: CheckStatus::Err,
                detail: format!("invalid capabilities URL: {err}"),
                fix: Some("dynodoc login".into()),
            };
        }
    };
    match http.get(cap_url.clone()).send().await {
        Ok(resp) if resp.status().is_success() => Check {
            id: "server_capabilities",
            label: "Capabilities",
            status: CheckStatus::Ok,
            detail: format!("GET {cap_url} -> HTTP {}", resp.status().as_u16()),
            fix: None,
        },
        Ok(resp) => Check {
            id: "server_capabilities",
            label: "Capabilities",
            status: CheckStatus::Warn,
            detail: format!("GET {cap_url} -> HTTP {}", resp.status().as_u16()),
            fix: Some("dynodoc login".into()),
        },
        Err(err) => Check {
            id: "server_capabilities",
            label: "Capabilities",
            status: CheckStatus::Err,
            detail: format!("GET {cap_url} unreachable: {err}"),
            fix: Some("dynodoc login".into()),
        },
    }
}
