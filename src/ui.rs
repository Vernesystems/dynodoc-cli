//! Adaptive Paper & Ink (light) / Restrained Slate (dark) terminal styling for CLI & TUI.
//!
//! Shares one single source of truth for RGB design tokens between non-TUI CLI commands (`Ui`)
//! and the built-in full-screen interactive `ratatui` TUI (`tui.rs`).
//!
//! Honors `NO_COLOR` (<https://no-color.org/>), `TERM=dumb`, `DYNODOC_THEME=light|dark|auto`,
//! `COLORTERM`, `COLORFGBG`, and non-TTY stream detection via [`std::io::IsTerminal`]. Callers
//! producing `--json` output bypass this module entirely so stdout stays 100% pure JSON.

use std::io::IsTerminal as _;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Auto,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn from_env() -> Self {
        let val = std::env::var("DYNODOC_THEME").ok();
        Self::parse(val.as_deref())
    }

    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("light") | Some("paper") => Self::Light,
            Some("dark") | Some("slate") => Self::Dark,
            _ => Self::Auto,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Dark,
            Self::Dark => Self::Light,
            Self::Light => Self::Auto,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorProfile {
    Plain,
    Ansi16,
    TrueColor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub is_dark: bool,
    pub accent: Rgb,
    pub brand_bg: Rgb,
    pub on_solid: Rgb,
    pub focus: Rgb,
    pub muted: Rgb,
    pub border: Rgb,
    pub sel_bg: Rgb,
    pub ok: Rgb,
    pub warn: Rgb,
    pub danger: Rgb,
    pub agent: Rgb,

    // Subtle status pill pairs (fg, bg) meeting >= 4.5:1 contrast.
    pub pill_ok_fg: Rgb,
    pub pill_ok_bg: Rgb,
    pub pill_info_fg: Rgb,
    pub pill_info_bg: Rgb,
    pub pill_warn_fg: Rgb,
    pub pill_warn_bg: Rgb,
    pub pill_bad_fg: Rgb,
    pub pill_bad_bg: Rgb,
    pub pill_agent_fg: Rgb,
    pub pill_agent_bg: Rgb,
    pub pill_neu_fg: Rgb,
    pub pill_neu_bg: Rgb,

    // Block diff surfaces.
    pub add_fg: Rgb,
    pub add_bg: Rgb,
    pub del_fg: Rgb,
    pub del_bg: Rgb,

    // Document-family badge chips.
    pub chip_word: Rgb,
    pub chip_excel: Rgb,
    pub chip_ppt: Rgb,
    pub chip_odf: Rgb,
    pub chip_md: Rgb,
}

/// Warm Paper & Ink palette for light terminals (ported from `dynodoc-tui`).
pub const PAPER_LIGHT: Palette = Palette {
    is_dark: false,
    accent: Rgb(0x1d, 0x56, 0xa8),
    brand_bg: Rgb(0x1d, 0x56, 0xa8),
    on_solid: Rgb(0xff, 0xff, 0xff),
    focus: Rgb(0x1d, 0x56, 0xa8),
    muted: Rgb(0x5a, 0x63, 0x6e),
    border: Rgb(0xc8, 0xc0, 0xb2),
    sel_bg: Rgb(0xe4, 0xed, 0xf9),
    ok: Rgb(0x10, 0x69, 0x38),
    warn: Rgb(0x7c, 0x50, 0x0f),
    danger: Rgb(0xa6, 0x24, 0x35),
    agent: Rgb(0x16, 0x68, 0x4d),

    pill_ok_fg: Rgb(0x0f, 0x5c, 0x31),
    pill_ok_bg: Rgb(0xdf, 0xf2, 0xe7),
    pill_info_fg: Rgb(0x19, 0x4a, 0x8f),
    pill_info_bg: Rgb(0xe0, 0xeb, 0xf9),
    pill_warn_fg: Rgb(0x72, 0x49, 0x0d),
    pill_warn_bg: Rgb(0xf6, 0xeb, 0xd2),
    pill_bad_fg: Rgb(0x98, 0x20, 0x30),
    pill_bad_bg: Rgb(0xfa, 0xe1, 0xe4),
    pill_agent_fg: Rgb(0x13, 0x5d, 0x45),
    pill_agent_bg: Rgb(0xdc, 0xf0, 0xe9),
    pill_neu_fg: Rgb(0x36, 0x40, 0x4c),
    pill_neu_bg: Rgb(0xed, 0xe7, 0xdc),

    add_fg: Rgb(0x1b, 0x58, 0x31),
    add_bg: Rgb(0xdc, 0xf3, 0xe3),
    del_fg: Rgb(0x8a, 0x2f, 0x25),
    del_bg: Rgb(0xfb, 0xe3, 0xe1),

    chip_word: Rgb(0x18, 0x5a, 0xbd),
    chip_excel: Rgb(0x10, 0x7c, 0x41),
    chip_ppt: Rgb(0xc4, 0x3e, 0x1c),
    chip_odf: Rgb(0x5c, 0x4d, 0x9a),
    chip_md: Rgb(0x5a, 0x63, 0x6e),
};

/// Restrained Slate palette for dark terminals (ported from `dynodoc-tui`).
pub const SLATE_DARK: Palette = Palette {
    is_dark: true,
    accent: Rgb(0x76, 0xb0, 0xff),
    brand_bg: Rgb(0x2c, 0x68, 0xc9),
    on_solid: Rgb(0xff, 0xff, 0xff),
    focus: Rgb(0x76, 0xb0, 0xff),
    muted: Rgb(0x8d, 0x9d, 0xb0),
    border: Rgb(0x37, 0x46, 0x59),
    sel_bg: Rgb(0x1d, 0x31, 0x4d),
    ok: Rgb(0x64, 0xd8, 0x96),
    warn: Rgb(0xeb, 0xb9, 0x63),
    danger: Rgb(0xff, 0x8c, 0x97),
    agent: Rgb(0x62, 0xd6, 0xa8),

    pill_ok_fg: Rgb(0x76, 0xe4, 0xa5),
    pill_ok_bg: Rgb(0x15, 0x34, 0x25),
    pill_info_fg: Rgb(0x85, 0xb9, 0xff),
    pill_info_bg: Rgb(0x18, 0x2d, 0x4a),
    pill_warn_fg: Rgb(0xf0, 0xc2, 0x6d),
    pill_warn_bg: Rgb(0x39, 0x2b, 0x13),
    pill_bad_fg: Rgb(0xff, 0x94, 0x9e),
    pill_bad_bg: Rgb(0x3e, 0x1b, 0x22),
    pill_agent_fg: Rgb(0x67, 0xdd, 0xb0),
    pill_agent_bg: Rgb(0x14, 0x34, 0x2a),
    pill_neu_fg: Rgb(0xbc, 0xc9, 0xd8),
    pill_neu_bg: Rgb(0x23, 0x2e, 0x3d),

    add_fg: Rgb(0x8f, 0xe0, 0xad),
    add_bg: Rgb(0x16, 0x38, 0x24),
    del_fg: Rgb(0xff, 0xab, 0x9f),
    del_bg: Rgb(0x42, 0x20, 0x1d),

    chip_word: Rgb(0x2f, 0x6f, 0xd6),
    chip_excel: Rgb(0x17, 0x85, 0x48),
    chip_ppt: Rgb(0xc4, 0x3e, 0x1c),
    chip_odf: Rgb(0x8e, 0x7b, 0xe0),
    chip_md: Rgb(0x66, 0x78, 0x8c),
};

pub fn palette_for(is_dark: bool) -> Palette {
    if is_dark {
        SLATE_DARK
    } else {
        PAPER_LIGHT
    }
}

/// Detect whether the terminal prefers a dark palette (honoring `DYNODOC_THEME` and `COLORFGBG`).
pub fn detect_theme_is_dark(mode: ThemeMode) -> bool {
    match mode {
        ThemeMode::Light => false,
        ThemeMode::Dark => true,
        ThemeMode::Auto => {
            if let Ok(cfg) = std::env::var("COLORFGBG") {
                if let Some(bg) = cfg.rsplit(';').next().and_then(|s| s.parse::<u8>().ok()) {
                    return bg < 7 || bg == 8;
                }
            }
            true
        }
    }
}

/// Detect terminal color capability (`Plain`, `Ansi16`, or `TrueColor`).
pub fn detect_color_profile(is_tty: bool) -> ColorProfile {
    let no_color = std::env::var("NO_COLOR").ok();
    let term = std::env::var("TERM").ok();
    let colorterm = std::env::var("COLORTERM").ok();
    let term_program = std::env::var("TERM_PROGRAM").ok();
    let wt_session = std::env::var("WT_SESSION").ok();
    detect_color_profile_with(
        is_tty,
        no_color.as_deref(),
        term.as_deref(),
        colorterm.as_deref(),
        term_program.as_deref(),
        wt_session.as_deref(),
    )
}

pub fn detect_color_profile_with(
    is_tty: bool,
    no_color: Option<&str>,
    term: Option<&str>,
    colorterm: Option<&str>,
    term_program: Option<&str>,
    wt_session: Option<&str>,
) -> ColorProfile {
    if !color_enabled_with(is_tty, no_color, term) {
        return ColorProfile::Plain;
    }
    if let Some(ct) = colorterm {
        let low = ct.to_ascii_lowercase();
        if low.contains("truecolor") || low.contains("24bit") {
            return ColorProfile::TrueColor;
        }
    }
    if wt_session.is_some_and(|s| !s.is_empty()) {
        return ColorProfile::TrueColor;
    }
    if let Some(tp) = term_program {
        let low = tp.to_ascii_lowercase();
        if low.contains("iterm")
            || low.contains("wezterm")
            || low.contains("vscode")
            || low.contains("ghostty")
            || low.contains("alacritty")
            || low.contains("kitty")
            || low.contains("hyper")
            || low.contains("warp")
        {
            return ColorProfile::TrueColor;
        }
    }
    if let Some(t) = term {
        let low = t.to_ascii_lowercase();
        if low.contains("256color")
            || low.contains("truecolor")
            || low.contains("kitty")
            || low.contains("alacritty")
            || low.contains("foot")
            || low.contains("wezterm")
        {
            return ColorProfile::TrueColor;
        }
        if low.contains("16color") || low == "ansi" || low == "vt100" || low == "xterm" {
            return ColorProfile::Ansi16;
        }
    }
    // Modern Windows 10/11 ConPTY supports 24-bit ANSI sequences natively when TERM isn't constrained.
    #[cfg(windows)]
    {
        ColorProfile::TrueColor
    }
    #[cfg(not(windows))]
    {
        ColorProfile::Ansi16
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocKind {
    Word,
    Excel,
    PowerPoint,
    OpenDoc,
    Markdown,
    Other,
}

impl DocKind {
    pub fn of(path: &str) -> Self {
        let ext = Path::new(path)
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "docx" | "doc" | "rtf" => Self::Word,
            "xlsx" | "xls" | "csv" | "tsv" => Self::Excel,
            "pptx" | "ppt" => Self::PowerPoint,
            "odt" | "ods" | "odp" => Self::OpenDoc,
            "md" | "markdown" | "txt" | "tex" | "html" | "htm" => Self::Markdown,
            _ => Self::Other,
        }
    }

    pub fn glyph(self) -> &'static str {
        match self {
            Self::Word => "W",
            Self::Excel => "X",
            Self::PowerPoint => "P",
            Self::OpenDoc => "O",
            Self::Markdown => "M",
            Self::Other => "·",
        }
    }

    pub fn chip_color(self, p: &Palette) -> Option<Rgb> {
        match self {
            Self::Word => Some(p.chip_word),
            Self::Excel => Some(p.chip_excel),
            Self::PowerPoint => Some(p.chip_ppt),
            Self::OpenDoc => Some(p.chip_odf),
            Self::Markdown => Some(p.chip_md),
            Self::Other => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Err,
    Info,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PillKind {
    Ok,
    Info,
    Warn,
    Bad,
    Agent,
    Neutral,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ui {
    profile: ColorProfile,
    palette: Palette,
}

impl Ui {
    /// Formatter configured for standard output.
    pub fn stdout() -> Self {
        let profile = detect_color_profile(std::io::stdout().is_terminal());
        let palette = palette_for(detect_theme_is_dark(ThemeMode::from_env()));
        Self { profile, palette }
    }

    /// Formatter configured for standard error.
    pub fn stderr() -> Self {
        let profile = detect_color_profile(std::io::stderr().is_terminal());
        let palette = palette_for(detect_theme_is_dark(ThemeMode::from_env()));
        Self { profile, palette }
    }

    /// Always-plain formatter (no ANSI escapes), useful for non-TTY output and tests.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn plain() -> Self {
        Self {
            profile: ColorProfile::Plain,
            palette: SLATE_DARK,
        }
    }

    /// Always-colored formatter (TrueColor dark palette), useful for tests verifying ANSI output.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn colored() -> Self {
        Self {
            profile: ColorProfile::TrueColor,
            palette: SLATE_DARK,
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn is_colored(&self) -> bool {
        self.profile != ColorProfile::Plain
    }

    fn paint_ansi(&self, code: &str, text: &str) -> String {
        if self.profile == ColorProfile::Plain || text.is_empty() {
            text.to_owned()
        } else {
            format!("\x1b[{code}m{text}\x1b[0m")
        }
    }

    fn paint_fg(&self, rgb: Rgb, ansi_fallback: &str, bold: bool, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        match self.profile {
            ColorProfile::Plain => text.to_owned(),
            ColorProfile::Ansi16 => {
                if bold {
                    format!("\x1b[1;{ansi_fallback}m{text}\x1b[0m")
                } else {
                    format!("\x1b[{ansi_fallback}m{text}\x1b[0m")
                }
            }
            ColorProfile::TrueColor => {
                let prefix = if bold { "1;" } else { "" };
                format!(
                    "\x1b[{prefix}38;2;{};{};{}m{text}\x1b[0m",
                    rgb.0, rgb.1, rgb.2
                )
            }
        }
    }

    fn paint_fg_bg(&self, fg: Rgb, bg: Rgb, ansi_fallback: &str, bold: bool, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        match self.profile {
            ColorProfile::Plain => text.to_owned(),
            ColorProfile::Ansi16 => {
                if bold {
                    format!("\x1b[1;{ansi_fallback}m{text}\x1b[0m")
                } else {
                    format!("\x1b[{ansi_fallback}m{text}\x1b[0m")
                }
            }
            ColorProfile::TrueColor => {
                let prefix = if bold { "1;" } else { "" };
                format!(
                    "\x1b[{prefix}38;2;{};{};{};48;2;{};{};{}m{text}\x1b[0m",
                    fg.0, fg.1, fg.2, bg.0, bg.1, bg.2
                )
            }
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.paint_ansi("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint_fg(self.palette.muted, "2", false, text)
    }

    pub fn green(&self, text: &str) -> String {
        self.paint_fg(self.palette.ok, "32", false, text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.paint_fg(self.palette.warn, "33", false, text)
    }

    pub fn cyan(&self, text: &str) -> String {
        self.paint_fg(self.palette.accent, "36", false, text)
    }

    pub fn accent(&self, text: &str) -> String {
        self.paint_fg(self.palette.accent, "36", true, text)
    }

    /// Render a Lip Gloss-style brand banner: ` Dynodoc ` solid badge + subtitle + hairline rule.
    pub fn brand_header(&self, subtitle: &str) -> String {
        if self.profile == ColorProfile::Plain {
            return format!("Dynodoc {subtitle}");
        }
        let badge = self.paint_fg_bg(
            self.palette.on_solid,
            self.palette.brand_bg,
            "36",
            true,
            " Dynodoc ",
        );
        let sub = self.dim(&format!(" {subtitle} · v{}", env!("CARGO_PKG_VERSION")));
        format!("{badge}{sub}\n{}", self.rule(54))
    }

    /// Subtle horizontal hairline rule in the Paper & Ink border token.
    pub fn rule(&self, width: usize) -> String {
        let w = width.max(4);
        match self.profile {
            ColorProfile::Plain => "-".repeat(w),
            _ => self.paint_fg(self.palette.border, "2", false, &"─".repeat(w)),
        }
    }

    /// Render a Paper & Ink tinted status pill (` ok `, ` connected `, ` detected `, etc.).
    pub fn pill(&self, kind: PillKind, label: &str) -> String {
        let padded = format!(" {label} ");
        let (fg, bg, ansi) = match kind {
            PillKind::Ok => (self.palette.pill_ok_fg, self.palette.pill_ok_bg, "32"),
            PillKind::Info => (self.palette.pill_info_fg, self.palette.pill_info_bg, "36"),
            PillKind::Warn => (self.palette.pill_warn_fg, self.palette.pill_warn_bg, "33"),
            PillKind::Bad => (self.palette.pill_bad_fg, self.palette.pill_bad_bg, "31"),
            PillKind::Agent => (self.palette.pill_agent_fg, self.palette.pill_agent_bg, "32"),
            PillKind::Neutral => (self.palette.pill_neu_fg, self.palette.pill_neu_bg, "2"),
        };
        if self.profile == ColorProfile::Plain {
            return label.to_owned();
        }
        self.paint_fg_bg(fg, bg, ansi, true, &padded)
    }

    /// Document-family badge chip (` W `, ` X `, ` P `, ` O `, ` M `, ` · `).
    pub fn doc_chip(&self, path: &str) -> String {
        let kind = DocKind::of(path);
        let text = format!(" {} ", kind.glyph());
        match (self.profile, kind.chip_color(&self.palette)) {
            (ColorProfile::Plain, _) => format!("[{}]", kind.glyph()),
            (_, Some(bg)) => self.paint_fg_bg(self.palette.on_solid, bg, "36", true, &text),
            (_, None) => self.dim(&text),
        }
    }

    /// Fixed-width status badge (`[ok]`, `[warn]`, `[err]`, `[info]`) rendered as a tinted
    /// Paper & Ink pill in TrueColor while stripping cleanly back to fixed-width ASCII.
    pub fn badge(&self, level: Level) -> String {
        match level {
            Level::Ok => format!(
                "{}  ",
                self.paint_fg_bg(
                    self.palette.pill_ok_fg,
                    self.palette.pill_ok_bg,
                    "32",
                    true,
                    "[ok]",
                )
            ),
            Level::Warn => self.paint_fg_bg(
                self.palette.pill_warn_fg,
                self.palette.pill_warn_bg,
                "33",
                true,
                "[warn]",
            ),
            Level::Err => format!(
                "{} ",
                self.paint_fg_bg(
                    self.palette.pill_bad_fg,
                    self.palette.pill_bad_bg,
                    "31",
                    true,
                    "[err]",
                )
            ),
            Level::Info => self.paint_fg_bg(
                self.palette.pill_info_fg,
                self.palette.pill_info_bg,
                "36",
                true,
                "[info]",
            ),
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
        self.paint_fg(self.palette.accent, "36", true, title)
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

    /// Render an aligned key-value panel. In colored TTY mode, wraps rows in a rounded
    /// Paper & Ink card (`╭─ Title ─╮` / `╰───╯`); in plain mode, keeps clean aligned rows.
    pub fn kv_panel(&self, title: Option<&str>, rows: &[(&str, String)]) -> String {
        let key_width = rows
            .iter()
            .map(|(k, _)| k.chars().count())
            .max()
            .unwrap_or(0);

        if self.profile == ColorProfile::Plain {
            let mut lines = Vec::new();
            if let Some(t) = title {
                lines.push(t.to_owned());
            }
            for (key, value) in rows {
                let pad = " ".repeat(key_width.saturating_sub(key.chars().count()));
                lines.push(format!("  {key}{pad}  {value}"));
            }
            return lines.join("\n");
        }

        let formatted: Vec<String> = rows
            .iter()
            .map(|(key, value)| {
                let pad = " ".repeat(key_width.saturating_sub(key.chars().count()));
                format!("{}  {value}", self.dim(&format!("{key}{pad}")))
            })
            .collect();
        let title_str = title.unwrap_or("");
        let max_row = formatted
            .iter()
            .map(|l| visible_width(l))
            .max()
            .unwrap_or(0);
        let min_title = if title_str.is_empty() {
            0
        } else {
            visible_width(title_str) + 4
        };
        let inner_w = max_row.max(min_title).max(32);

        let b = |s: &str| self.paint_fg(self.palette.border, "2", false, s);
        let mut out = Vec::with_capacity(formatted.len() + 2);
        if title_str.is_empty() {
            out.push(b(&format!("╭{}╮", "─".repeat(inner_w + 2))));
        } else {
            let t_w = visible_width(title_str);
            let fill = inner_w.saturating_sub(t_w + 2);
            out.push(format!(
                "{}{}{}",
                b("╭─ "),
                self.accent(title_str),
                b(&format!(" {}╮", "─".repeat(fill + 1)))
            ));
        }
        for line in formatted {
            let pad = " ".repeat(inner_w.saturating_sub(visible_width(&line)));
            out.push(format!("{} {line}{pad} {}", b("│"), b("│")));
        }
        out.push(b(&format!("╰{}╯", "─".repeat(inner_w + 2))));
        out.join("\n")
    }

    /// Render a compact aligned table that ignores ANSI escape sequences when measuring widths.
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
                format!("{}{pad}", self.heading(h))
            })
            .collect();
        lines.push(header_line.join("  "));

        let rule_ch = if self.profile == ColorProfile::Plain {
            "-"
        } else {
            "─"
        };
        let rule_line: Vec<String> = widths
            .iter()
            .map(|&w| self.paint_fg(self.palette.border, "2", false, &rule_ch.repeat(w.max(1))))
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

    /// Apply Paper & Ink diff tints (`+` add, `-` delete, `@@` hunk) to a unified diff string.
    pub fn colorize_diff(&self, unified: &str) -> String {
        if self.profile == ColorProfile::Plain {
            return unified.to_owned();
        }
        let mut out = String::with_capacity(unified.len() + 256);
        for line in unified.split_inclusive('\n') {
            let (body, nl) = match line.strip_suffix('\n') {
                Some(b) => (b, "\n"),
                None => (line, ""),
            };
            let styled = if body.starts_with("+++") || body.starts_with("---") {
                self.dim(body)
            } else if body.starts_with("@@") {
                self.accent(body)
            } else if body.starts_with('+') {
                self.paint_fg_bg(self.palette.add_fg, self.palette.add_bg, "32", false, body)
            } else if body.starts_with('-') {
                self.paint_fg_bg(self.palette.del_fg, self.palette.del_bg, "31", false, body)
            } else {
                body.to_owned()
            };
            out.push_str(&styled);
            out.push_str(nl);
        }
        out
    }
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
    fn color_profile_detects_truecolor_and_honors_no_color() {
        assert_eq!(
            detect_color_profile_with(
                true,
                None,
                Some("xterm-256color"),
                Some("truecolor"),
                None,
                None
            ),
            ColorProfile::TrueColor
        );
        assert_eq!(
            detect_color_profile_with(
                true,
                Some("1"),
                Some("xterm-256color"),
                Some("truecolor"),
                None,
                None
            ),
            ColorProfile::Plain
        );
        assert_eq!(
            detect_color_profile_with(
                false,
                None,
                Some("xterm-256color"),
                Some("truecolor"),
                None,
                None
            ),
            ColorProfile::Plain
        );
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
        let card = strip_ansi(&colored.kv_panel(
            Some("Workspace"),
            &[
                ("repo", ".dynodoc/repo.sqlite".into()),
                ("branch", "main".into()),
            ],
        ));
        assert!(card.starts_with("╭─ Workspace"), "{card}");
        assert!(card.contains("╰"), "{card}");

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
        let config_col = tlines[0].find("Config").unwrap();
        assert_eq!(tlines[2].find("~/.cursor/mcp.json"), Some(config_col));
        assert_eq!(
            tlines[3].find("claude_desktop_config.json"),
            Some(config_col)
        );
    }

    #[test]
    fn doc_chips_and_diff_colorizing_preserve_text() {
        assert_eq!(DocKind::of("contract.docx").glyph(), "W");
        assert_eq!(DocKind::of("budget.xlsx").glyph(), "X");
        assert_eq!(DocKind::of("deck.pptx").glyph(), "P");
        assert_eq!(DocKind::of("letter.odt").glyph(), "O");
        assert_eq!(DocKind::of("notes.md").glyph(), "M");
        assert_eq!(DocKind::of("unknown.bin").glyph(), "·");

        let diff = "--- a/doc.docx\n+++ b/doc.docx\n@@ -1 +1 @@\n-old\n+new\n";
        let colored = Ui::colored().colorize_diff(diff);
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), diff);
        assert_eq!(Ui::plain().colorize_diff(diff), diff);
    }
}
