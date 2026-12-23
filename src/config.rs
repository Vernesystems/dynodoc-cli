//! Configuration and default path resolution for the `dynodoc` CLI.
//!
//! Precedence: CLI flag > `DYNODOC_*` environment variable > local `.dynodoc/config.toml`
//! > user `~/.config/dynodoc/config.toml` > built-in defaults (`.dynodoc/repo.sqlite`,
//! > `.dynodoc/receipts.sqlite`, branch `main`).
use anyhow::{anyhow, Context as _};
use clap::Subcommand;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Subcommand)]
pub enum ConfigAction {
    /// Show resolved configuration and where each setting came from.
    #[command(visible_alias = "list")]
    Show,
    /// Save a configuration setting (`repo`, `project`, `remote`, `journal`, `branch`, `key`, `agent_key`).
    Set {
        /// Setting name (`repo`, `project`, `remote`, `journal`, `branch`, `key`, `agent_key`).
        key: String,
        /// Setting value.
        value: String,
        /// Write to user-global config (`~/.config/dynodoc/config.toml`) instead of `.dynodoc/config.toml`.
        #[arg(long)]
        global: bool,
    },
    /// Remove a configuration setting.
    Unset {
        /// Setting name (`repo`, `project`, `remote`, `journal`, `branch`, `key`, `agent_key`).
        key: String,
        /// Remove from user-global config (`~/.config/dynodoc/config.toml`) instead of `.dynodoc/config.toml`.
        #[arg(long)]
        global: bool,
    },
}

/// `agent_key`: the AI-agent key `dynodoc mcp` signs with (`dynodoc login --agent` sets it);
/// `key` stays the person's own key for history commands.
const VALID_KEYS: [&str; 9] = [
    "repo",
    "project",
    "remote",
    "journal",
    "branch",
    "key",
    "agent_key",
    "local_originals_only",
    "allow_compression",
];

pub fn run(action: ConfigAction, json_output: bool) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    match action {
        ConfigAction::Show => {
            let cfg = Config::load_for(&cwd)?;
            let local_path = find_local_config(&cwd);
            let global_path = user_config_path();
            if json_output {
                let out = serde_json::json!({
                    "repo": cfg.repo,
                    "project": cfg.project,
                    "remote": cfg.remote,
                    "journal": cfg.journal,
                    "branch": cfg.branch,
                    "key": cfg.key,
                    "agent_key": cfg.agent_key,
                    "local_originals_only": cfg.local_originals_only,
                    "allow_compression": cfg.allow_compression,
                    "local_config": local_path,
                    "global_config": global_path,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "repo:    {}",
                    cfg.repo.as_deref().map_or_else(
                        || "(auto-discover .dynodoc/repo.sqlite)".into(),
                        |p| p.display().to_string()
                    )
                );
                println!(
                    "project: {}",
                    cfg.project
                        .map_or_else(|| "(from repo or --project)".into(), |p| p.to_string())
                );
                println!(
                    "remote:  {}",
                    cfg.remote
                        .as_deref()
                        .unwrap_or("(not set — run `dynodoc login <URL>`)")
                );
                println!(
                    "journal: {}",
                    cfg.journal.as_deref().map_or_else(
                        || "(auto-discover receipts.sqlite)".into(),
                        |p| p.display().to_string()
                    )
                );
                println!(
                    "branch:  {}",
                    cfg.branch.as_deref().unwrap_or("main (default)")
                );
                println!(
                    "key:     {}",
                    cfg.key.as_deref().map_or_else(
                        || "(default ~/.config/dynodoc/keys/device.key)".into(),
                        |p| p.display().to_string()
                    )
                );
                println!(
                    "agent:   {}",
                    cfg.agent_key.as_deref().map_or_else(
                        || "(not set; `dynodoc login --agent` enrols one for MCP)".into(),
                        |p| p.display().to_string()
                    )
                );
                if let Some(p) = local_path {
                    println!("local:   {}", p.display());
                }
                if let Some(p) = global_path.filter(|p| p.is_file()) {
                    println!("global:  {}", p.display());
                }
            }
        }
        ConfigAction::Set { key, value, global } => {
            let path = set_key_for(&cwd, global, &key, &value)?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "file": path,
                        "key": key,
                        "value": value,
                    }))?
                );
            } else {
                println!("Saved `{key}` to {}", path.display());
            }
        }
        ConfigAction::Unset { key, global } => {
            let path = unset_key_for(&cwd, global, &key)?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "file": path,
                        "unset": key,
                    }))?
                );
            } else {
                println!("Removed `{key}` from {}", path.display());
            }
        }
    }
    Ok(())
}

#[derive(Debug, Default, Clone)]
pub struct Config {
    pub repo: Option<PathBuf>,
    pub project: Option<Uuid>,
    pub remote: Option<String>,
    pub journal: Option<PathBuf>,
    pub branch: Option<String>,
    pub key: Option<PathBuf>,
    pub agent_key: Option<PathBuf>,
    pub local_originals_only: Option<bool>,
    pub allow_compression: Option<bool>,
}

impl Config {
    /// Load user-global config overlaid by the nearest `.dynodoc/config.toml` above `start_dir`.
    pub fn load_for(start_dir: &Path) -> anyhow::Result<Self> {
        let mut out = Self::default();
        if let Some(user_cfg) = user_config_path() {
            if user_cfg.is_file() {
                out.merge_file(&user_cfg)?;
            }
        }
        if let Some(local_cfg) = find_local_config(start_dir) {
            out.merge_file(&local_cfg)?;
        }
        Ok(out)
    }

    /// Resolve a signing key path from explicit flag/env, config, or the default device key if present.
    pub fn resolve_key(&self, explicit: Option<PathBuf>) -> Option<PathBuf> {
        if let Some(p) = explicit {
            return Some(p);
        }
        if let Ok(env_key) = std::env::var("DYNODOC_KEY") {
            let trimmed = env_key.trim();
            if !trimmed.is_empty() {
                return Some(PathBuf::from(trimmed));
            }
        }
        if let Some(p) = &self.key {
            return Some(p.clone());
        }
        default_device_key_path().ok().filter(|p| p.is_file())
    }

    fn merge_file(&mut self, path: &Path) -> anyhow::Result<()> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        for (idx, line) in raw.lines().enumerate() {
            let line = strip_comment(line).trim();
            if line.is_empty() || line.starts_with('[') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                anyhow::bail!("{}:{}: expected `key = \"value\"`", path.display(), idx + 1);
            };
            let key = key.trim();
            let val = parse_toml_string(val.trim()).with_context(|| {
                format!(
                    "{}:{}: invalid string value for `{key}`",
                    path.display(),
                    idx + 1
                )
            })?;
            let resolve_path = |raw_val: &str| {
                let p = PathBuf::from(raw_val);
                if p.is_absolute() {
                    p
                } else {
                    base_dir.join(p)
                }
            };
            match key {
                "repo" => self.repo = Some(resolve_path(&val)),
                "project" => {
                    self.project = Some(Uuid::parse_str(&val).with_context(|| {
                        format!("{}:{}: invalid UUID for `project`", path.display(), idx + 1)
                    })?);
                }
                "remote" => self.remote = Some(val),
                "journal" => self.journal = Some(resolve_path(&val)),
                "branch" => self.branch = Some(val),
                "key" => self.key = Some(resolve_path(&val)),
                "agent_key" => self.agent_key = Some(resolve_path(&val)),
                "local_originals_only" => {
                    self.local_originals_only = Some(parse_bool_str(&val).with_context(|| {
                        format!(
                            "{}:{}: expected \"true\" or \"false\" for `local_originals_only`",
                            path.display(),
                            idx + 1
                        )
                    })?);
                }
                "allow_compression" => {
                    self.allow_compression = Some(parse_bool_str(&val).with_context(|| {
                        format!(
                            "{}:{}: expected \"true\" or \"false\" for `allow_compression`",
                            path.display(),
                            idx + 1
                        )
                    })?);
                }
                other => anyhow::bail!(
                    "{}:{}: unknown config key `{other}` (expected one of: {})",
                    path.display(),
                    idx + 1,
                    VALID_KEYS.join(", ")
                ),
            }
        }
        Ok(())
    }
}

pub fn target_config_path(start_dir: &Path, global: bool) -> anyhow::Result<PathBuf> {
    if global {
        user_config_path().ok_or_else(|| {
            anyhow!("cannot determine user config directory; set HOME or XDG_CONFIG_HOME")
        })
    } else if let Some(existing) = find_local_config(start_dir) {
        Ok(existing)
    } else if let Some(dot) = find_local_dot_dir(start_dir) {
        Ok(dot.join("config.toml"))
    } else {
        Ok(start_dir.join(".dynodoc").join("config.toml"))
    }
}

pub fn set_key_for(
    start_dir: &Path,
    global: bool,
    key: &str,
    value: &str,
) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        VALID_KEYS.contains(&key),
        "unknown config key `{key}` (expected one of: {})",
        VALID_KEYS.join(", ")
    );
    if key == "project" {
        Uuid::parse_str(value).context("`project` must be a valid UUID")?;
    }
    if matches!(key, "local_originals_only" | "allow_compression") {
        parse_bool_str(value).with_context(|| format!("`{key}` must be \"true\" or \"false\""))?;
    }
    let path = target_config_path(start_dir, global)?;
    let mut entries = read_raw_entries(&path)?;
    entries.insert(key.to_owned(), value.to_owned());
    write_raw_entries(&path, &entries)?;
    Ok(path)
}

pub fn unset_key_for(start_dir: &Path, global: bool, key: &str) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(
        VALID_KEYS.contains(&key),
        "unknown config key `{key}` (expected one of: {})",
        VALID_KEYS.join(", ")
    );
    let path = target_config_path(start_dir, global)?;
    let mut entries = read_raw_entries(&path)?;
    entries.remove(key);
    write_raw_entries(&path, &entries)?;
    Ok(path)
}

fn read_raw_entries(path: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    if !path.is_file() {
        return Ok(out);
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading config file {}", path.display()))?;
    for (idx, line) in raw.lines().enumerate() {
        let line = strip_comment(line).trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            anyhow::bail!("{}:{}: expected `key = \"value\"`", path.display(), idx + 1);
        };
        let key = key.trim().to_owned();
        let val = parse_toml_string(val.trim())?;
        out.insert(key, val);
    }
    Ok(out)
}

fn write_raw_entries(path: &Path, entries: &BTreeMap<String, String>) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating config directory {}", parent.display()))?;
    }
    let mut text = String::new();
    for (k, v) in entries {
        let escaped = v
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\t', "\\t");
        text.push_str(&format!("{k} = \"{escaped}\"\n"));
    }
    std::fs::write(path, text)
        .with_context(|| format!("writing config file {}", path.display()))?;
    Ok(())
}

pub fn user_config_path() -> Option<PathBuf> {
    user_config_dir().map(|d| d.join("config.toml"))
}

pub fn default_remote_path() -> anyhow::Result<PathBuf> {
    let dir = user_config_dir()
        .ok_or_else(|| anyhow!("cannot determine user config directory; pass --out PATH"))?;
    Ok(dir.join("remote.json"))
}

pub fn default_device_key_path() -> anyhow::Result<PathBuf> {
    let dir = user_config_dir().ok_or_else(|| {
        anyhow!("cannot determine default key directory; pass --out PATH explicitly")
    })?;
    Ok(dir.join("keys").join("device.key"))
}

/// Where `dynodoc login --agent` keeps the AI agent's key: never the person's own key.
pub fn default_agent_key_path() -> anyhow::Result<PathBuf> {
    Ok(default_device_key_path()?.with_file_name("agent.key"))
}

pub fn user_config_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return Some(PathBuf::from(xdg).join("dynodoc"));
        }
    }
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return Some(PathBuf::from(appdata).join("dynodoc"));
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("dynodoc"))
}

fn find_local_dot_dir(start: &Path) -> Option<PathBuf> {
    let abs = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(start)
    };
    for dir in abs.ancestors() {
        let dot = dir.join(".dynodoc");
        if dot.is_dir() {
            return Some(dot);
        }
    }
    None
}

pub fn find_local_config(start: &Path) -> Option<PathBuf> {
    let abs = if start.is_absolute() {
        start.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(start)
    };
    for dir in abs.ancestors() {
        let candidate = dir.join(".dynodoc").join("config.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn parse_bool_str(raw: &str) -> anyhow::Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(anyhow!("expected true or false")),
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> anyhow::Result<String> {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => anyhow::bail!("unsupported escape `\\{other}`"),
                    None => anyhow::bail!("unterminated escape"),
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Ok(inner.to_owned());
    }
    Err(anyhow!("value must be quoted"))
}

/// Companion receipt journal next to a repository database (`receipts.sqlite`).
pub fn default_journal_for(repo_path: &Path) -> PathBuf {
    repo_path.with_file_name("receipts.sqlite")
}

/// Resolve a `--remote` value that may be either a `remote.json` path or an HTTP(S) URL.
pub fn resolve_remote_url(raw: &str, allow_loopback_http: bool) -> anyhow::Result<reqwest::Url> {
    let path = Path::new(raw);
    let url = if path.is_file() {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading remote file {}", path.display()))?;
        let remote: crate::sync::http::Remote = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing remote file {}", path.display()))?;
        remote.url
    } else {
        raw.to_owned()
    };
    engine_mcp::parse_base(&url, allow_loopback_http).map_err(|e| anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_local_toml_and_resolves_relative_paths() {
        let dir = std::env::temp_dir().join(format!("dynodoc-cfg-{}", Uuid::new_v4()));
        let dot = dir.join(".dynodoc");
        let sub = dir.join("sub").join("deep");
        std::fs::create_dir_all(&dot).unwrap();
        std::fs::create_dir_all(&sub).unwrap();
        let pid = Uuid::new_v4();
        std::fs::write(
            dot.join("config.toml"),
            format!(
                "# sample config\nrepo = \"repo.sqlite\"\nproject = \"{pid}\"\nremote = \"https://api.example/\"\nbranch = \"draft\"\nkey = 'keys/dev.key'\n"
            ),
        )
        .unwrap();
        let cfg = Config::load_for(&sub).unwrap();
        assert_eq!(cfg.project, Some(pid));
        assert_eq!(cfg.remote.as_deref(), Some("https://api.example/"));
        assert_eq!(cfg.branch.as_deref(), Some("draft"));
        assert_eq!(cfg.repo.as_deref(), Some(dot.join("repo.sqlite").as_path()));
        assert_eq!(cfg.key.as_deref(), Some(dot.join("keys/dev.key").as_path()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn set_and_unset_config_keys_roundtrip() {
        let dir = std::env::temp_dir().join(format!("dynodoc-cfg-rw-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let pid = Uuid::new_v4();
        set_key_for(&dir, false, "project", &pid.to_string()).unwrap();
        set_key_for(&dir, false, "branch", "review").unwrap();
        let cfg = Config::load_for(&dir).unwrap();
        assert_eq!(cfg.project, Some(pid));
        assert_eq!(cfg.branch.as_deref(), Some("review"));
        unset_key_for(&dir, false, "branch").unwrap();
        let cfg2 = Config::load_for(&dir).unwrap();
        assert_eq!(cfg2.branch, None);
        let _ = std::fs::remove_dir_all(dir);
    }
}
