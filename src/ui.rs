//! Zero-dependency cross-platform terminal formatting helpers.
//!
//! Honors `NO_COLOR` (<https://no-color.org/>), `TERM=dumb`, and non-TTY stream detection via
//! [`std::io::IsTerminal`]. Callers producing `--json` output bypass this module entirely so
//! stdout stays 100% pure machine-readable JSON.

use std::io::IsTerminal as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Err,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ui {
    color: bool,
}

impl Ui {
    /// Formatter configured for standard output.
    pub fn stdout() -> Self {
        Self {
            color: color_enabled(std::io::stdout().is_terminal()),
        }
    }

    /// Formatter configured for standard error.
    pub fn stderr() -> Self {
        Self {
            color: color_enabled(std::io::stderr().is_terminal()),
        }
    }

    /// Always-plain formatter (no ANSI escapes), useful for non-TTY output and tests.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn plain() -> Self {
        Self { color: false }
    }

    /// Always-colored formatter, useful for tests verifying ANSI output.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn colored() -> Self {
        Self { color: true }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_colored(&self) -> bool {
        self.color
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if !self.color || text.is_empty() {
            text.to_owned()
        } else {
            format!("\x1b[{code}m{text}\x1b[0m")
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }

    pub fn cyan(&self, text: &str) -> String {
        self.paint("36", text)
    }

    pub fn accent(&self, text: &str) -> String {
        self.paint("1;36", text)
    }

    /// Fixed-width status symbol (`[ok]`, `[warn]`, `[err]`, `[info]`) that stays crisp and
    /// encoding-safe across Windows, macOS, and Linux terminals.
    pub fn badge(&self, level: Level) -> String {
        match level {
            Level::Ok => format!("{}  ", self.paint("1;32", "[ok]")),
            Level::Warn => self.paint("1;33", "[warn]"),
            Level::Err => format!("{} ", self.paint("1;31", "[err]")),
            Level::Info => self.paint("1;36", "[info]"),
        }
    }

    pub fn status_line(&self, level: Level, message: &str) -> String {
        format!("{} {message}", self.badge(level))
    }

    pub fn ok(&self, message: &str) -> String {
        self.status_line(Level::Ok, message)
    }

    pub fn warn(&self, message: &str) -> String {
        self.status_line(Level::Warn, message)
    }

    pub fn err(&self, message: &str) -> String {
        self.status_line(Level::Err, message)
    }

    pub fn info(&self, message: &str) -> String {
        self.status_line(Level::Info, message)
    }

    pub fn heading(&self, title: &str) -> String {
        self.bold(title)
    }

    pub fn hint(&self, text: &str) -> String {
        self.dim(text)
    }

    /// Actionable recovery or next-step guidance line: `Next: run \`dynodoc ...\``.
    pub fn next_step(&self, command: &str) -> String {
        format!(
            "{} {}",
            self.dim("Next: run"),
            self.cyan(&format!("`{command}`"))
        )
    }

    /// Render an aligned key-value panel with an optional bold heading.
    pub fn kv_panel(&self, title: Option<&str>, rows: &[(&str, String)]) -> String {
        let mut lines = Vec::new();
        if let Some(t) = title {
            lines.push(self.heading(t));
        }
        let key_width = rows
            .iter()
            .map(|(k, _)| k.chars().count())
            .max()
            .unwrap_or(0);
        for (key, value) in rows {
            let pad = " ".repeat(key_width.saturating_sub(key.chars().count()));
            let label = self.dim(&format!("{key}{pad}"));
            lines.push(format!("  {label}  {value}"));
        }
        lines.join("\n")
    }

    /// Render a compact aligned table that ignores ANSI escape sequences when measuring column widths.
    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) -> String {
        let cols = headers.len();
        if cols == 0 {
            return String::new();
        }
        let mut widths: Vec<usize> = headers.iter().map(|h| visible_width(h)).collect();
        for row in rows {
            for (i, cell) in row.iter().take(cols).enumerate() {
                widths[i] = widths[i].max(visible_width(cell));
            }
        }

        let mut lines = Vec::with_capacity(rows.len() + 2);
        let header_line: Vec<String> = headers
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let pad = if i + 1 == cols {
                    String::new()
                } else {
                    " ".repeat(widths[i].saturating_sub(visible_width(h)))
                };
                format!("{}{pad}", self.bold(h))
            })
            .collect();
        lines.push(header_line.join("  "));

        let rule_line: Vec<String> = widths
            .iter()
            .map(|&w| self.dim(&"-".repeat(w.max(1))))
            .collect();
        lines.push(rule_line.join("  "));

        for row in rows {
            let cells: Vec<String> = (0..cols)
                .map(|i| {
                    let cell = row.get(i).map(String::as_str).unwrap_or("");
                    if i + 1 == cols {
                        cell.to_owned()
                    } else {
                        let pad = " ".repeat(widths[i].saturating_sub(visible_width(cell)));
                        format!("{cell}{pad}")
                    }
                })
                .collect();
            lines.push(cells.join("  "));
        }
        lines.join("\n")
    }
}

/// Evaluate whether ANSI colors should be emitted for a stream with `is_tty`.
pub fn color_enabled(is_tty: bool) -> bool {
    let no_color = std::env::var("NO_COLOR").ok();
    let term = std::env::var("TERM").ok();
    color_enabled_with(is_tty, no_color.as_deref(), term.as_deref())
}

/// Pure color-policy decision for unit testing without mutating process environment variables.
pub fn color_enabled_with(is_tty: bool, no_color: Option<&str>, term: Option<&str>) -> bool {
    if !is_tty {
        return false;
    }
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if term.is_some_and(|t| t.eq_ignore_ascii_case("dumb")) {
        return false;
    }
    true
}

/// Remove ANSI CSI escape sequences (`\x1b[...m`) from `input`.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Character count of `input` excluding ANSI CSI escape sequences.
pub fn visible_width(input: &str) -> usize {
    strip_ansi(input).chars().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_and_non_tty_disable_ansi() {
        assert!(color_enabled_with(true, None, Some("xterm-256color")));
        assert!(color_enabled_with(true, Some(""), Some("xterm-256color")));
        assert!(!color_enabled_with(true, Some("1"), Some("xterm-256color")));
        assert!(!color_enabled_with(true, Some("true"), None));
        assert!(!color_enabled_with(false, None, Some("xterm-256color")));
        assert!(!color_enabled_with(true, None, Some("dumb")));
    }

    #[test]
    fn plain_mode_emits_zero_ansi_and_colored_strips_back_to_plain() {
        let plain = Ui::plain();
        let colored = Ui::colored();

        assert!(!plain.is_colored());
        assert!(colored.is_colored());

        for level in [Level::Ok, Level::Warn, Level::Err, Level::Info] {
            let p = plain.status_line(level, "ready");
            let c = colored.status_line(level, "ready");
            assert!(!p.contains('\x1b'), "plain output leaked ANSI: {p:?}");
            assert!(c.contains('\x1b'), "colored output missing ANSI: {c:?}");
            assert_eq!(strip_ansi(&c), p);
        }

        assert_eq!(
            plain.next_step("dynodoc login"),
            "Next: run `dynodoc login`"
        );
        assert_eq!(
            strip_ansi(&colored.next_step("dynodoc login")),
            "Next: run `dynodoc login`"
        );
    }

    #[test]
    fn kv_panel_and_table_align_cleanly_with_or_without_color() {
        let plain = Ui::plain();
        let panel = plain.kv_panel(
            Some("Workspace"),
            &[
                ("repo", ".dynodoc/repo.sqlite".into()),
                ("branch", "main".into()),
            ],
        );
        let lines: Vec<&str> = panel.lines().collect();
        assert_eq!(lines[0], "Workspace");
        assert_eq!(lines[1], "  repo    .dynodoc/repo.sqlite");
        assert_eq!(lines[2], "  branch  main");

        let colored = Ui::colored();
        let tbl = colored.table(
            &["Client", "Status", "Config"],
            &[
                vec![
                    "cursor".into(),
                    colored.green("connected"),
                    "~/.cursor/mcp.json".into(),
                ],
                vec![
                    "claude-desktop".into(),
                    colored.dim("not connected"),
                    "claude_desktop_config.json".into(),
                ],
            ],
        );
        let stripped = strip_ansi(&tbl);
        let tlines: Vec<&str> = stripped.lines().collect();
        assert_eq!(tlines.len(), 4);
        // Header and rows align on the same column start for "Config".
        let config_col = tlines[0].find("Config").unwrap();
        assert_eq!(tlines[2].find("~/.cursor/mcp.json"), Some(config_col));
        assert_eq!(
            tlines[3].find("claude_desktop_config.json"),
            Some(config_col)
        );
    }
}
