//! Configuration and default path resolution for the `dynodoc` CLI.
//!
//! Precedence: CLI flag > `DYNODOC_*` environment variable > local `.dynodoc/config.toml`
//! > user `~/.config/dynodoc/config.toml` > built-in defaults (`.dynodoc/repo.sqlite`,
//! > `.dynodoc/receipts.sqlite`, branch `main`).
use anyhow::{anyhow, Context as _};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Default, Clone)]
pub struct Config {
    pub repo: Option<PathBuf>,
    pub project: Option<Uuid>,
    pub remote: Option<String>,
    pub journal: Option<PathBuf>,
    pub branch: Option<String>,
    pub key: Option<PathBuf>,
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
                other => anyhow::bail!(
                    "{}:{}: unknown config key `{other}` (expected one of: repo, project, remote, journal, branch, key)",
                    path.display(),
                    idx + 1
                ),
            }
        }
        Ok(())
    }
}

fn user_config_path() -> Option<PathBuf> {
    user_config_dir().map(|d| d.join("config.toml"))
}

pub fn default_device_key_path() -> anyhow::Result<PathBuf> {
    let dir = user_config_dir().ok_or_else(|| {
        anyhow!("cannot determine default key directory; pass --out PATH explicitly")
    })?;
    Ok(dir.join("keys").join("device.key"))
}

fn user_config_dir() -> Option<PathBuf> {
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

fn find_local_config(start: &Path) -> Option<PathBuf> {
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
}
