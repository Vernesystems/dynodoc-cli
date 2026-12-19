//! One-command AI agent MCP connectors (`dynodoc agent list|connect|disconnect`).
//!
//! Writes and removes ONLY the `dynodoc` MCP server entry in supported client configuration
//! files, preserving all sibling MCP servers and unrelated keys, creating a `.bak` backup
//! before every modification, and using atomic temp-file replacement.
//!
//! **Security boundary:** connected MCP entries run `dynodoc mcp serve` in **read-only** mode
//! by default. `"--write"` is ONLY added when the caller explicitly passes `--write`.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, ensure, Context as _};
use clap::{Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::ui::{PillKind, Ui};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentClient {
    ClaudeCode,
    ClaudeDesktop,
    Codex,
    Cursor,
    Vscode,
    Windsurf,
    Antigravity,
}

impl AgentClient {
    pub const ALL: [AgentClient; 7] = [
        AgentClient::ClaudeCode,
        AgentClient::ClaudeDesktop,
        AgentClient::Codex,
        AgentClient::Cursor,
        AgentClient::Vscode,
        AgentClient::Windsurf,
        AgentClient::Antigravity,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Codex => "codex",
            Self::Cursor => "cursor",
            Self::Vscode => "vscode",
            Self::Windsurf => "windsurf",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Codex => "OpenAI Codex",
            Self::Cursor => "Cursor",
            Self::Vscode => "VS Code",
            Self::Windsurf => "Windsurf",
            Self::Antigravity => "Antigravity",
        }
    }

    fn is_toml(self) -> bool {
        matches!(self, Self::Codex)
    }

    fn json_servers_key(self) -> &'static str {
        match self {
            Self::Vscode => "servers",
            _ => "mcpServers",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ConnectTarget {
    ClaudeCode,
    ClaudeDesktop,
    Codex,
    Cursor,
    Vscode,
    Windsurf,
    Antigravity,
    All,
}

impl ConnectTarget {
    fn as_client(self) -> Option<AgentClient> {
        Some(match self {
            Self::ClaudeCode => AgentClient::ClaudeCode,
            Self::ClaudeDesktop => AgentClient::ClaudeDesktop,
            Self::Codex => AgentClient::Codex,
            Self::Cursor => AgentClient::Cursor,
            Self::Vscode => AgentClient::Vscode,
            Self::Windsurf => AgentClient::Windsurf,
            Self::Antigravity => AgentClient::Antigravity,
            Self::All => return None,
        })
    }
}

#[derive(Subcommand)]
pub enum AgentAction {
    /// Auto-detect installed AI clients and show whether Dynodoc MCP is connected.
    List {
        /// Optional workspace directory for workspace-scoped clients (`vscode`, project `claude-code`).
        #[arg(long)]
        project_dir: Option<PathBuf>,
    },
    /// Connect Dynodoc MCP (`dynodoc mcp serve`, read-only by default) to one or all detected AI clients.
    Connect {
        /// Target AI client (`claude-code`, `claude-desktop`, `codex`, `cursor`, `vscode`, `windsurf`, `antigravity`, or `all`).
        #[arg(value_enum)]
        client: ConnectTarget,
        /// Workspace directory for project-scoped config (`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`).
        #[arg(long)]
        project_dir: Option<PathBuf>,
        /// Explicitly opt in to proposal/write tools (`--write`); off by default (read-only).
        #[arg(long)]
        write: bool,
        /// Preview the resulting config without modifying any files on disk.
        #[arg(long)]
        dry_run: bool,
        /// Override the target config file path directly (for custom locations or isolated testing).
        #[arg(long)]
        config_path: Option<PathBuf>,
    },
    /// Remove only the `dynodoc` MCP server entry from an AI client's configuration.
    Disconnect {
        /// Target AI client to disconnect.
        #[arg(value_enum)]
        client: AgentClient,
        /// Workspace directory for project-scoped config.
        #[arg(long)]
        project_dir: Option<PathBuf>,
        /// Preview the resulting config without modifying any files on disk.
        #[arg(long)]
        dry_run: bool,
        /// Override the target config file path directly.
        #[arg(long)]
        config_path: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentStatus {
    pub client: &'static str,
    pub name: &'static str,
    pub installed: bool,
    pub connected: bool,
    pub write_enabled: bool,
    pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
struct MutationResult {
    client: &'static str,
    name: &'static str,
    action: &'static str,
    config_path: PathBuf,
    backup_path: Option<PathBuf>,
    write_enabled: bool,
    dry_run: bool,
    changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview: Option<String>,
}

pub fn run(action: AgentAction, json_output: bool) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let ui = Ui::stdout();
    match action {
        AgentAction::List { project_dir } => {
            let statuses = detect_all(&cwd, project_dir.as_deref());
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "agents": statuses }))?
                );
                return Ok(());
            }
            println!("{}", ui.brand_header("AI agent MCP connectors"));
            println!();
            let rows: Vec<Vec<String>> = statuses
                .iter()
                .map(|s| {
                    let state = if s.connected {
                        if s.write_enabled {
                            ui.pill(PillKind::Warn, "connected · write")
                        } else {
                            ui.pill(PillKind::Agent, "connected · RO")
                        }
                    } else if s.installed {
                        ui.pill(PillKind::Info, "detected")
                    } else {
                        ui.dim("not found")
                    };
                    let path_str = s
                        .config_path
                        .as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "-".into());
                    vec![
                        s.client.to_owned(),
                        s.name.to_owned(),
                        state,
                        ui.dim(&path_str),
                    ]
                })
                .collect();
            println!(
                "{}",
                ui.table(&["Client", "Name", "Status", "Config"], &rows)
            );
            let detected_unconnected = statuses.iter().any(|s| s.installed && !s.connected);
            if detected_unconnected {
                println!();
                println!("{}", ui.next_step("dynodoc agent connect all"));
            } else if statuses.iter().all(|s| !s.connected) {
                println!();
                println!("{}", ui.next_step("dynodoc agent connect <client>"));
            }
            Ok(())
        }
        AgentAction::Connect {
            client,
            project_dir,
            write,
            dry_run,
            config_path,
        } => {
            if config_path.is_some() && client == ConnectTarget::All {
                bail!("--config-path cannot be combined with `all`; pick a specific client");
            }
            let targets: Vec<(AgentClient, PathBuf)> = match client.as_client() {
                Some(c) => {
                    let path = match config_path {
                        Some(p) => p,
                        None => default_config_path(c, &cwd, project_dir.as_deref())?,
                    };
                    vec![(c, path)]
                }
                None => {
                    let detected = detect_all(&cwd, project_dir.as_deref());
                    detected
                        .into_iter()
                        .filter(|s| s.installed)
                        .filter_map(|s| {
                            let c = AgentClient::ALL
                                .into_iter()
                                .find(|cand| cand.slug() == s.client)?;
                            Some((c, s.config_path?))
                        })
                        .collect()
                }
            };

            if targets.is_empty() {
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "results": [],
                            "message": "no installed AI clients detected"
                        }))?
                    );
                } else {
                    println!(
                        "{}",
                        ui.warn("No installed AI clients were automatically detected.")
                    );
                    println!("{}", ui.next_step("dynodoc agent connect cursor"));
                }
                return Ok(());
            }

            let binary = resolve_dynodoc_binary();
            let mut results = Vec::with_capacity(targets.len());
            for (c, path) in targets {
                let res = connect_one(c, &path, &binary, write, dry_run)?;
                results.push(res);
            }

            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "results": results }))?
                );
            } else {
                for r in &results {
                    let mode = if r.write_enabled {
                        "read + propose (--write)"
                    } else {
                        "read-only"
                    };
                    if r.dry_run {
                        println!(
                            "{}",
                            ui.info(&format!(
                                "[dry-run] Would connect {} ({mode}) -> {}",
                                r.name,
                                r.config_path.display()
                            ))
                        );
                        if let Some(ref preview) = r.preview {
                            println!("{preview}");
                        }
                    } else {
                        println!(
                            "{}",
                            ui.ok(&format!(
                                "Connected {} ({mode}) -> {}",
                                r.name,
                                r.config_path.display()
                            ))
                        );
                        if let Some(ref bak) = r.backup_path {
                            println!("  {}", ui.hint(&format!("backup: {}", bak.display())));
                        }
                    }
                }
                if !dry_run {
                    println!();
                    println!("{}", ui.next_step("dynodoc doctor"));
                }
            }
            Ok(())
        }
        AgentAction::Disconnect {
            client,
            project_dir,
            dry_run,
            config_path,
        } => {
            let path = match config_path {
                Some(p) => p,
                None => default_config_path(client, &cwd, project_dir.as_deref())?,
            };
            let res = disconnect_one(client, &path, dry_run)?;
            if json_output {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if !res.changed {
                println!(
                    "{}",
                    ui.info(&format!(
                        "{} is not connected in {}",
                        res.name,
                        res.config_path.display()
                    ))
                );
            } else if res.dry_run {
                println!(
                    "{}",
                    ui.info(&format!(
                        "[dry-run] Would disconnect {} from {}",
                        res.name,
                        res.config_path.display()
                    ))
                );
                if let Some(ref preview) = res.preview {
                    println!("{preview}");
                }
            } else {
                println!(
                    "{}",
                    ui.ok(&format!(
                        "Disconnected {} from {}",
                        res.name,
                        res.config_path.display()
                    ))
                );
                if let Some(ref bak) = res.backup_path {
                    println!("  {}", ui.hint(&format!("backup: {}", bak.display())));
                }
            }
            Ok(())
        }
    }
}

/// Detect installation & Dynodoc MCP connection status for every supported AI client.
pub fn detect_all(cwd: &Path, project_dir: Option<&Path>) -> Vec<AgentStatus> {
    AgentClient::ALL
        .into_iter()
        .map(|client| detect_client(client, cwd, project_dir))
        .collect()
}

/// Connect one client by slug (used by the TUI for one-key read-only connect).
pub(crate) fn connect_by_slug(
    slug: &str,
    cwd: &Path,
    project_dir: Option<&Path>,
    config_override: Option<&Path>,
    write: bool,
) -> anyhow::Result<PathBuf> {
    let client = AgentClient::ALL
        .into_iter()
        .find(|c| c.slug() == slug)
        .ok_or_else(|| anyhow!("unknown AI agent client `{slug}`"))?;
    let path = match config_override {
        Some(p) => p.to_path_buf(),
        None => default_config_path(client, cwd, project_dir)?,
    };
    let binary = resolve_dynodoc_binary();
    let res = connect_one(client, &path, &binary, write, false)?;
    Ok(res.config_path)
}

/// Disconnect one client by slug (used by the TUI for one-key disconnect).
pub(crate) fn disconnect_by_slug(
    slug: &str,
    cwd: &Path,
    project_dir: Option<&Path>,
    config_override: Option<&Path>,
) -> anyhow::Result<(PathBuf, bool)> {
    let client = AgentClient::ALL
        .into_iter()
        .find(|c| c.slug() == slug)
        .ok_or_else(|| anyhow!("unknown AI agent client `{slug}`"))?;
    let path = match config_override {
        Some(p) => p.to_path_buf(),
        None => default_config_path(client, cwd, project_dir)?,
    };
    let res = disconnect_one(client, &path, false)?;
    Ok((res.config_path, res.changed))
}

fn detect_client(client: AgentClient, cwd: &Path, project_dir: Option<&Path>) -> AgentStatus {
    let config_path = default_config_path_opt(client, cwd, project_dir);
    let (connected, write_enabled) = config_path
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|text| inspect_config(&text, client))
        .unwrap_or((false, false));

    let installed = connected || is_client_installed(client, config_path.as_deref(), cwd);

    AgentStatus {
        client: client.slug(),
        name: client.display_name(),
        installed,
        connected,
        write_enabled,
        config_path,
    }
}

fn is_client_installed(client: AgentClient, config_path: Option<&Path>, cwd: &Path) -> bool {
    if let Some(path) = config_path {
        if path.is_file() {
            return true;
        }
        // For user-scoped clients, presence of the client's config directory indicates installation.
        if !matches!(client, AgentClient::ClaudeCode | AgentClient::Vscode) {
            if let Some(parent) = path.parent() {
                if parent.is_dir() {
                    return true;
                }
            }
        }
    }
    match client {
        AgentClient::ClaudeCode => {
            home_dir()
                .is_some_and(|h| h.join(".claude").is_dir() || h.join(".claude.json").is_file())
                || cwd.join(".mcp.json").is_file()
                || command_on_path("claude")
        }
        AgentClient::Codex => command_on_path("codex"),
        AgentClient::Cursor => command_on_path("cursor"),
        AgentClient::Vscode => cwd.join(".vscode").is_dir() || command_on_path("code"),
        AgentClient::Windsurf => command_on_path("windsurf"),
        AgentClient::ClaudeDesktop | AgentClient::Antigravity => false,
    }
}

fn command_on_path(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        if dir.join(name).is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                if dir.join(format!("{name}.{ext}")).is_file() {
                    return true;
                }
            }
        }
        false
    })
}

fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

fn default_config_path_opt(
    client: AgentClient,
    cwd: &Path,
    project_dir: Option<&Path>,
) -> Option<PathBuf> {
    match client {
        AgentClient::ClaudeCode => {
            if let Some(dir) = project_dir {
                return Some(dir.join(".mcp.json"));
            }
            let workspace_mcp = cwd.join(".mcp.json");
            if workspace_mcp.is_file() {
                return Some(workspace_mcp);
            }
            home_dir().map(|h| h.join(".claude.json"))
        }
        AgentClient::ClaudeDesktop => {
            #[cfg(windows)]
            {
                std::env::var_os("APPDATA")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| home_dir().map(|h| h.join("AppData").join("Roaming")))
                    .map(|base| base.join("Claude").join("claude_desktop_config.json"))
            }
            #[cfg(target_os = "macos")]
            {
                home_dir().map(|h| {
                    h.join("Library")
                        .join("Application Support")
                        .join("Claude")
                        .join("claude_desktop_config.json")
                })
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                std::env::var_os("XDG_CONFIG_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| home_dir().map(|h| h.join(".config")))
                    .map(|base| base.join("Claude").join("claude_desktop_config.json"))
            }
        }
        AgentClient::Codex => home_dir().map(|h| h.join(".codex").join("config.toml")),
        AgentClient::Cursor => {
            if let Some(dir) = project_dir {
                Some(dir.join(".cursor").join("mcp.json"))
            } else {
                home_dir().map(|h| h.join(".cursor").join("mcp.json"))
            }
        }
        AgentClient::Vscode => Some(project_dir.unwrap_or(cwd).join(".vscode").join("mcp.json")),
        AgentClient::Windsurf => {
            home_dir().map(|h| h.join(".codeium").join("windsurf").join("mcp_config.json"))
        }
        AgentClient::Antigravity => home_dir().map(|h| {
            h.join(".gemini")
                .join("antigravity")
                .join("mcp_config.json")
        }),
    }
}

fn default_config_path(
    client: AgentClient,
    cwd: &Path,
    project_dir: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    default_config_path_opt(client, cwd, project_dir).ok_or_else(|| {
        anyhow!(
            "cannot determine config path for {} (set HOME / USERPROFILE or pass --config-path)",
            client.slug()
        )
    })
}

/// Resolve the `dynodoc` executable path cleanly for MCP client configs.
pub fn resolve_dynodoc_binary() -> String {
    if let Ok(exe) = std::env::current_exe() {
        let s = exe.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return stripped.to_owned();
        }
        return s.into_owned();
    }
    "dynodoc".to_owned()
}

fn mcp_args(write: bool) -> Vec<String> {
    let mut args = vec!["mcp".to_owned(), "serve".to_owned()];
    if write {
        args.push("--write".to_owned());
    }
    args
}

fn connect_one(
    client: AgentClient,
    path: &Path,
    binary: &str,
    write: bool,
    dry_run: bool,
) -> anyhow::Result<MutationResult> {
    let existing = if path.is_file() {
        Some(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading existing config {}", path.display()))?,
        )
    } else {
        None
    };

    let args = mcp_args(write);
    let updated = if client.is_toml() {
        upsert_codex_toml(existing.as_deref().unwrap_or(""), binary, &args)
    } else {
        upsert_json_config(existing.as_deref(), client, binary, &args)?
    };

    let changed = existing.as_deref() != Some(updated.as_str());
    let backup_path = if dry_run {
        None
    } else {
        write_atomic_with_backup(path, &updated)?
    };

    Ok(MutationResult {
        client: client.slug(),
        name: client.display_name(),
        action: "connect",
        config_path: path.to_path_buf(),
        backup_path,
        write_enabled: write,
        dry_run,
        changed,
        preview: dry_run.then_some(updated),
    })
}

fn disconnect_one(
    client: AgentClient,
    path: &Path,
    dry_run: bool,
) -> anyhow::Result<MutationResult> {
    if !path.is_file() {
        return Ok(MutationResult {
            client: client.slug(),
            name: client.display_name(),
            action: "disconnect",
            config_path: path.to_path_buf(),
            backup_path: None,
            write_enabled: false,
            dry_run,
            changed: false,
            preview: None,
        });
    }
    let existing = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    let (updated, removed) = if client.is_toml() {
        remove_codex_dynodoc_section(&existing)
    } else {
        remove_json_config(&existing, client)?
    };

    let backup_path = if !removed || dry_run {
        None
    } else {
        write_atomic_with_backup(path, &updated)?
    };

    Ok(MutationResult {
        client: client.slug(),
        name: client.display_name(),
        action: "disconnect",
        config_path: path.to_path_buf(),
        backup_path,
        write_enabled: false,
        dry_run,
        changed: removed,
        preview: (dry_run && removed).then_some(updated),
    })
}

fn inspect_config(text: &str, client: AgentClient) -> (bool, bool) {
    if client.is_toml() {
        inspect_codex_toml(text)
    } else {
        inspect_json_config(text, client)
    }
}

fn inspect_json_config(text: &str, client: AgentClient) -> (bool, bool) {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return (false, false);
    };
    let Some(entry) = val
        .get(client.json_servers_key())
        .and_then(|s| s.get("dynodoc"))
    else {
        return (false, false);
    };
    let write_arg = entry
        .get("args")
        .and_then(|a| a.as_array())
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("--write")));
    let write_env = entry
        .get("env")
        .and_then(|e| e.get("DYNODOC_WRITE"))
        .and_then(|v| v.as_str())
        .is_some_and(is_truthy_write_env);
    (true, write_arg || write_env)
}

fn is_truthy_write_env(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "on" | "yes" | "true"
    )
}

fn upsert_json_config(
    existing: Option<&str>,
    client: AgentClient,
    binary: &str,
    args: &[String],
) -> anyhow::Result<String> {
    let mut root: Value = match existing {
        Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
            .with_context(|| format!("existing {} config is not valid JSON", client.slug()))?,
        _ => Value::Object(Map::new()),
    };
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow!("{} config root must be a JSON object", client.slug()))?;

    let key = client.json_servers_key();
    let servers = root_obj
        .entry(key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_obj = servers
        .as_object_mut()
        .ok_or_else(|| anyhow!("`{key}` in {} config must be a JSON object", client.slug()))?;

    let entry = if matches!(client, AgentClient::Vscode) {
        json!({
            "type": "stdio",
            "command": binary,
            "args": args,
        })
    } else {
        json!({
            "command": binary,
            "args": args,
        })
    };
    servers_obj.insert("dynodoc".to_owned(), entry);
    let mut out = serde_json::to_string_pretty(&root)?;
    out.push('\n');
    Ok(out)
}

fn remove_json_config(existing: &str, client: AgentClient) -> anyhow::Result<(String, bool)> {
    if existing.trim().is_empty() {
        return Ok((existing.to_owned(), false));
    }
    let mut root: Value = serde_json::from_str(existing)
        .with_context(|| format!("existing {} config is not valid JSON", client.slug()))?;
    let Some(root_obj) = root.as_object_mut() else {
        return Ok((existing.to_owned(), false));
    };
    let key = client.json_servers_key();
    let removed = root_obj
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .and_then(|servers| servers.remove("dynodoc"))
        .is_some();
    if !removed {
        return Ok((existing.to_owned(), false));
    }
    let mut out = serde_json::to_string_pretty(&root)?;
    out.push('\n');
    Ok(out).map(|s| (s, true))
}

// --- Surgical, comment-preserving TOML editor for `~/.codex/config.toml` ----------------------

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..i],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_header_segments(line: &str) -> Option<Vec<String>> {
    let trimmed = strip_toml_comment(line).trim();
    let inner = trimmed
        .strip_prefix("[[")
        .and_then(|s| s.strip_suffix("]]"))
        .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))?
        .trim();
    if inner.is_empty() {
        return None;
    }
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => cur.push(ch),
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '.' => {
                    segments.push(cur.trim().to_owned());
                    cur.clear();
                }
                _ => cur.push(ch),
            }
        }
    }
    segments.push(cur.trim().to_owned());
    Some(segments)
}

fn is_dynodoc_codex_table(segments: &[String]) -> bool {
    segments.len() >= 2 && segments[0] == "mcp_servers" && segments[1] == "dynodoc"
}

fn inspect_codex_toml(text: &str) -> (bool, bool) {
    let mut connected = false;
    let mut write_enabled = false;
    let mut in_dynodoc = false;
    let mut in_dynodoc_env = false;

    for line in text.lines() {
        if let Some(segs) = parse_toml_header_segments(line) {
            if is_dynodoc_codex_table(&segs) {
                connected = true;
                in_dynodoc = segs.len() == 2;
                in_dynodoc_env = segs.len() == 3 && segs[2] == "env";
            } else {
                in_dynodoc = false;
                in_dynodoc_env = false;
            }
            continue;
        }
        let code = strip_toml_comment(line).trim();
        if in_dynodoc {
            if let Some((k, v)) = code.split_once('=') {
                if k.trim() == "args" && (v.contains("\"--write\"") || v.contains("'--write'")) {
                    write_enabled = true;
                }
            }
        } else if in_dynodoc_env {
            if let Some((k, v)) = code.split_once('=') {
                if k.trim() == "DYNODOC_WRITE" {
                    let unquoted = v.trim().trim_matches('"').trim_matches('\'');
                    if is_truthy_write_env(unquoted) {
                        write_enabled = true;
                    }
                }
            }
        }
    }
    (connected, write_enabled)
}

fn remove_codex_dynodoc_section(text: &str) -> (String, bool) {
    let mut kept: Vec<&str> = Vec::new();
    let mut skipping = false;
    let mut removed = false;

    for line in text.lines() {
        if let Some(segs) = parse_toml_header_segments(line) {
            if is_dynodoc_codex_table(&segs) {
                skipping = true;
                removed = true;
                continue;
            }
            skipping = false;
        }
        if !skipping {
            kept.push(line);
        }
    }

    if !removed {
        return (text.to_owned(), false);
    }

    // Collapse extra blank lines left behind by section removal.
    let mut cleaned: Vec<&str> = Vec::with_capacity(kept.len());
    let mut blank_run = 0usize;
    for line in kept {
        if line.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !cleaned.is_empty() {
                cleaned.push("");
            }
        } else {
            blank_run = 0;
            cleaned.push(line);
        }
    }
    while cleaned.last().is_some_and(|l| l.trim().is_empty()) {
        cleaned.pop();
    }
    let mut out = cleaned.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, true)
}

fn escape_toml_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

fn upsert_codex_toml(existing: &str, binary: &str, args: &[String]) -> String {
    let (base, _) = remove_codex_dynodoc_section(existing);
    let mut out = base.trim_end().to_owned();
    if !out.is_empty() {
        out.push_str("\n\n");
    }
    let formatted_args: Vec<String> = args
        .iter()
        .map(|a| format!("\"{}\"", escape_toml_string(a)))
        .collect();
    out.push_str("[mcp_servers.dynodoc]\n");
    out.push_str(&format!("command = \"{}\"\n", escape_toml_string(binary)));
    out.push_str(&format!("args = [{}]\n", formatted_args.join(", ")));
    out
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn write_atomic_with_backup(path: &Path, content: &str) -> anyhow::Result<Option<PathBuf>> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }
    let backup = if path.exists() {
        let bak = backup_path_for(path);
        std::fs::copy(path, &bak).with_context(|| {
            format!(
                "creating backup {} before modifying {}",
                bak.display(),
                path.display()
            )
        })?;
        Some(bak)
    } else {
        None
    };

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "config".into()),
        std::process::id(),
        uuid::Uuid::new_v4()
    );
    let tmp = path.with_file_name(tmp_name);
    {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("creating temporary file {}", tmp.display()))?;
        file.write_all(content.as_bytes())
            .with_context(|| format!("writing temporary file {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing temporary file {}", tmp.display()))?;
    }
    ensure!(tmp.is_file(), "temporary file disappeared before rename");
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("replacing {}", path.display()));
    }
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dynodoc-agent-{tag}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn json_connect_disconnect_preserves_siblings_creates_backup_and_defaults_read_only() {
        let dir = temp_dir("json");
        let cfg = dir.join("mcp.json");
        let initial = serde_json::to_string_pretty(&json!({
            "theme": "dark",
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "fs-server"]
                }
            }
        }))
        .unwrap();
        std::fs::write(&cfg, &initial).unwrap();

        // Dry run touches nothing.
        let dry = connect_one(AgentClient::Cursor, &cfg, "/bin/dynodoc", false, true).unwrap();
        assert!(dry.dry_run);
        assert!(dry.backup_path.is_none());
        assert!(!backup_path_for(&cfg).exists());
        assert_eq!(std::fs::read_to_string(&cfg).unwrap(), initial);

        // Real read-only connect writes entry, preserves siblings, and creates .bak.
        let res = connect_one(AgentClient::Cursor, &cfg, "/bin/dynodoc", false, false).unwrap();
        assert!(res.changed);
        assert!(!res.write_enabled);
        assert_eq!(
            res.backup_path.as_deref(),
            Some(backup_path_for(&cfg).as_path())
        );
        assert_eq!(
            std::fs::read_to_string(backup_path_for(&cfg)).unwrap(),
            initial
        );

        let after_connect: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(after_connect["theme"], "dark");
        assert_eq!(after_connect["mcpServers"]["filesystem"]["command"], "npx");
        assert_eq!(
            after_connect["mcpServers"]["dynodoc"]["command"],
            "/bin/dynodoc"
        );
        assert_eq!(
            after_connect["mcpServers"]["dynodoc"]["args"],
            json!(["mcp", "serve"])
        );
        assert_eq!(
            inspect_json_config(&std::fs::read_to_string(&cfg).unwrap(), AgentClient::Cursor),
            (true, false)
        );

        // Explicit --write adds "--write".
        let res_w = connect_one(AgentClient::Cursor, &cfg, "/bin/dynodoc", true, false).unwrap();
        assert!(res_w.write_enabled);
        let after_write: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(
            after_write["mcpServers"]["dynodoc"]["args"],
            json!(["mcp", "serve", "--write"])
        );
        assert_eq!(
            inspect_json_config(&std::fs::read_to_string(&cfg).unwrap(), AgentClient::Cursor),
            (true, true)
        );

        // Disconnect removes ONLY dynodoc.
        let disc = disconnect_one(AgentClient::Cursor, &cfg, false).unwrap();
        assert!(disc.changed);
        let after_disc: Value =
            serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(after_disc["theme"], "dark");
        assert_eq!(after_disc["mcpServers"]["filesystem"]["command"], "npx");
        assert!(after_disc["mcpServers"].get("dynodoc").is_none());
        assert_eq!(
            inspect_json_config(&std::fs::read_to_string(&cfg).unwrap(), AgentClient::Cursor),
            (false, false)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vscode_uses_servers_key_and_stdio_type() {
        let dir = temp_dir("vscode");
        let cfg = dir.join(".vscode").join("mcp.json");
        let res = connect_one(AgentClient::Vscode, &cfg, "dynodoc", false, false).unwrap();
        assert!(res.changed);
        assert!(res.backup_path.is_none()); // new file -> no backup needed
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(parsed["servers"]["dynodoc"]["type"], "stdio");
        assert_eq!(parsed["servers"]["dynodoc"]["command"], "dynodoc");
        assert_eq!(
            parsed["servers"]["dynodoc"]["args"],
            json!(["mcp", "serve"])
        );
        assert_eq!(
            inspect_json_config(&std::fs::read_to_string(&cfg).unwrap(), AgentClient::Vscode),
            (true, false)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_toml_connect_disconnect_preserves_comments_and_siblings() {
        let dir = temp_dir("codex");
        let cfg = dir.join("config.toml");
        let initial = "\
# User Codex config
model = \"gpt-5\"

[mcp_servers.github]
command = \"github-mcp\"
args = [\"stdio\"]
";
        std::fs::write(&cfg, initial).unwrap();

        let res = connect_one(
            AgentClient::Codex,
            &cfg,
            r"C:\Program Files\Dynodoc\dynodoc.exe",
            false,
            false,
        )
        .unwrap();
        assert!(res.changed);
        assert!(backup_path_for(&cfg).is_file());
        let text = std::fs::read_to_string(&cfg).unwrap();
        assert!(text.contains("# User Codex config"), "{text}");
        assert!(text.contains("model = \"gpt-5\""), "{text}");
        assert!(text.contains("[mcp_servers.github]"), "{text}");
        assert!(text.contains("[mcp_servers.dynodoc]"), "{text}");
        assert!(
            text.contains(r#"command = "C:\\Program Files\\Dynodoc\\dynodoc.exe""#),
            "{text}"
        );
        assert!(text.contains(r#"args = ["mcp", "serve"]"#), "{text}");
        assert!(!text.contains("--write"), "{text}");
        assert_eq!(inspect_codex_toml(&text), (true, false));

        // Reconnect with --write updates cleanly without duplicating the table.
        connect_one(AgentClient::Codex, &cfg, "/usr/bin/dynodoc", true, false).unwrap();
        let text_w = std::fs::read_to_string(&cfg).unwrap();
        assert_eq!(
            text_w.matches("[mcp_servers.dynodoc]").count(),
            1,
            "{text_w}"
        );
        assert!(
            text_w.contains(r#"args = ["mcp", "serve", "--write"]"#),
            "{text_w}"
        );
        assert_eq!(inspect_codex_toml(&text_w), (true, true));

        // Disconnect removes ONLY dynodoc and keeps github + comments intact.
        let disc = disconnect_one(AgentClient::Codex, &cfg, false).unwrap();
        assert!(disc.changed);
        let text_after = std::fs::read_to_string(&cfg).unwrap();
        assert!(text_after.contains("# User Codex config"), "{text_after}");
        assert!(text_after.contains("[mcp_servers.github]"), "{text_after}");
        assert!(
            !text_after.contains("[mcp_servers.dynodoc]"),
            "{text_after}"
        );
        assert_eq!(inspect_codex_toml(&text_after), (false, false));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
