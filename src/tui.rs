//! Built-in full-screen interactive terminal UI (`dynodoc tui`, or bare `dynodoc` on a TTY).
//!
//! Styled with Dynodoc's adaptive Paper & Ink (light) / Restrained Slate (dark) design tokens
//! shared with [`crate::ui`]: rounded focused panes, tinted status pills, document-family chips,
//! split/unified block-level diff viewer, interactive workspace file picker, live remote files &
//! activity panel, AI agent connectors, doctor checks, and a `Ctrl+K` command palette.
//!
//! Uses `ratatui` + `crossterm` with a strict terminal drop guard + panic hook so raw mode and
//! the alternate screen are always restored cleanly on exit, error, or panic.

use std::collections::BTreeSet;
use std::io::{self, IsTerminal as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use crossterm::{
    cursor::Show,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use engine_core::{repository::local::LocalRepository, shared_checkpoint::Address};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, BorderType, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table,
        TableState, Tabs, Wrap,
    },
    Frame, Terminal,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::agent::AgentStatus;
use crate::doctor::{Check, CheckStatus};
use crate::stage::StagedFile;
use crate::ui::{
    detect_color_profile, detect_theme_is_dark, palette_for, ColorProfile, DocKind, Palette,
    PillKind, Rgb, ThemeMode,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Overview = 0,
    History = 1,
    Diff = 2,
    Projects = 3,
    Agents = 4,
    Doctor = 5,
}

impl Tab {
    const ALL: [Tab; 6] = [
        Tab::Overview,
        Tab::History,
        Tab::Diff,
        Tab::Projects,
        Tab::Agents,
        Tab::Doctor,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview",
            Self::History => "2 History",
            Self::Diff => "3 Diff",
            Self::Projects => "4 Projects",
            Self::Agents => "5 AI Agents",
            Self::Doctor => "6 Doctor",
        }
    }

    fn next(self) -> Self {
        Self::ALL[(self as usize + 1) % Self::ALL.len()]
    }

    fn prev(self) -> Self {
        Self::ALL[(self as usize + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BannerKind {
    Ok,
    Info,
    Err,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffMode {
    Split,
    Unified,
}

impl DiffMode {
    fn toggle(self) -> Self {
        match self {
            Self::Split => Self::Unified,
            Self::Unified => Self::Split,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::Unified => "unified",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitSummary {
    pub address: String,
    pub parents: Vec<String>,
    pub author_key: String,
    pub date: String,
    pub message: String,
    pub files: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceFile {
    pub rel_path: String,
    pub size_bytes: u64,
    pub staged: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDiffView {
    pub path: String,
    pub from_short: String,
    pub to_short: String,
    pub is_identical: bool,
    pub summary: String,
    pub unified_lines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitDiffState {
    pub commit_short: String,
    pub commit_message: String,
    pub files: Vec<FileDiffView>,
    pub file_idx: usize,
    pub scroll: u16,
    pub mode: DiffMode,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ServerFileSummary {
    pub title: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct TeamActivityItem {
    #[serde(default)]
    pub at: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub actor_name: String,
    #[serde(default)]
    pub document_title: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub by_agent: bool,
}

#[derive(Clone, Debug, Default)]
pub struct WorkspaceSnapshot {
    pub cwd: PathBuf,
    pub server_url: Option<String>,
    pub signed_in: bool,
    pub key_path: Option<PathBuf>,
    pub key_protection: Option<String>,
    pub key_fingerprint: Option<String>,
    pub agent_key_path: Option<PathBuf>,
    pub agent_key_protection: Option<String>,
    pub repo_path: Option<PathBuf>,
    pub project: Option<Uuid>,
    pub branch: String,
    pub head_commit: Option<String>,
    pub branches: Vec<(String, String)>,
    pub staged: Vec<(String, StagedFile)>,
    pub workspace_files: Vec<WorkspaceFile>,
    pub commits: Vec<CommitSummary>,
    pub agents: Vec<AgentStatus>,
    pub doctor_checks: Vec<Check>,
    pub server_files: Vec<ServerFileSummary>,
    pub team_activity: Vec<TeamActivityItem>,
    pub server_loaded: bool,
    pub local_originals_only: bool,
    pub linked_bases: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PaletteCommandId {
    Login,
    Sync,
    Stage,
    LinkCopy,
    ApproveCommit,
    UnstageAll,
    Commit,
    DiffSelected,
    InitRepo,
    Clone,
    FetchServer,
    ConnectAllAgents,
    DoctorLive,
    ToggleTheme,
    Help,
    Quit,
}

struct PaletteCommand {
    id: PaletteCommandId,
    label: &'static str,
    hint: &'static str,
    shortcut: &'static str,
}

const PALETTE_COMMANDS: &[PaletteCommand] = &[
    PaletteCommand {
        id: PaletteCommandId::Stage,
        label: "Stage document file",
        hint: "Pick a workspace file or enter a path to stage",
        shortcut: "a",
    },
    PaletteCommand {
        id: PaletteCommandId::LinkCopy,
        label: "Link your local copy",
        hint: "Match and pin an original file on this computer only",
        shortcut: "l",
    },
    PaletteCommand {
        id: PaletteCommandId::ApproveCommit,
        label: "Approve changes",
        hint: "Record a verified approval for the selected version",
        shortcut: "a",
    },
    PaletteCommand {
        id: PaletteCommandId::Commit,
        label: "Commit staged files",
        hint: "Sign a new local commit on the current branch",
        shortcut: "c",
    },
    PaletteCommand {
        id: PaletteCommandId::Sync,
        label: "Sync current branch",
        hint: "Pull remote updates and push local commits",
        shortcut: "s",
    },
    PaletteCommand {
        id: PaletteCommandId::DiffSelected,
        label: "Diff selected commit",
        hint: "Inspect block-level split/unified changes",
        shortcut: "d",
    },
    PaletteCommand {
        id: PaletteCommandId::UnstageAll,
        label: "Unstage all files",
        hint: "Clear all entries from the staging index",
        shortcut: "u",
    },
    PaletteCommand {
        id: PaletteCommandId::Login,
        label: "Sign in with browser",
        hint: "Enroll OS-keystore device key & pin server",
        shortcut: "l",
    },
    PaletteCommand {
        id: PaletteCommandId::Clone,
        label: "Clone remote project",
        hint: "Connect a project UUID into a local folder",
        shortcut: "C",
    },
    PaletteCommand {
        id: PaletteCommandId::FetchServer,
        label: "Load server files & activity",
        hint: "Fetch project files & recent team events",
        shortcut: "f",
    },
    PaletteCommand {
        id: PaletteCommandId::InitRepo,
        label: "Initialize local repository",
        hint: "Create .dynodoc/repo.sqlite in this folder",
        shortcut: "i",
    },
    PaletteCommand {
        id: PaletteCommandId::ConnectAllAgents,
        label: "Connect all detected AI agents",
        hint: "Configure read-only MCP across local agents",
        shortcut: "A",
    },
    PaletteCommand {
        id: PaletteCommandId::DoctorLive,
        label: "Run live doctor checks",
        hint: "Probe keystore, keys, server & AI agents",
        shortcut: "r",
    },
    PaletteCommand {
        id: PaletteCommandId::ToggleTheme,
        label: "Switch color theme",
        hint: "Cycle auto / dark (Slate) / light (Paper)",
        shortcut: "t",
    },
    PaletteCommand {
        id: PaletteCommandId::Help,
        label: "Keyboard shortcuts",
        hint: "Show all navigation and action shortcuts",
        shortcut: "?",
    },
    PaletteCommand {
        id: PaletteCommandId::Quit,
        label: "Quit Dynodoc",
        hint: "Exit interactive terminal UI cleanly",
        shortcut: "q",
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    None,
    StageFile {
        input: String,
        selected: usize,
    },
    LinkFile {
        input: String,
        selected: usize,
    },
    CommitMessage {
        input: String,
    },
    LoginUrl {
        input: String,
    },
    CloneProject {
        url: String,
        project: String,
        dir: String,
        field: usize,
    },
    CommandPalette {
        query: String,
        selected: usize,
    },
    Help,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingAction {
    None,
    InitRepo,
    StageFile(String),
    LinkFile(String),
    ApproveCommit(usize),
    UnstageAll,
    Commit(String),
    Sync,
    LoginBrowser(String),
    Clone {
        url: String,
        project: String,
        dir: String,
    },
    LoadCommitDiff(usize),
    FetchServerOverview,
    ConnectAgent(String),
    ConnectAllAgents,
    DisconnectAgent(String),
    RefreshDoctorLive,
    RefreshAll,
}

#[derive(Clone, Copy, Debug)]
struct TuiStyle {
    profile: ColorProfile,
    palette: Palette,
}

impl TuiStyle {
    fn new(profile: ColorProfile, theme_mode: ThemeMode) -> Self {
        Self {
            profile,
            palette: palette_for(detect_theme_is_dark(theme_mode)),
        }
    }

    fn rgb(&self, c: Rgb, ansi: Color) -> Color {
        match self.profile {
            ColorProfile::Plain => Color::Reset,
            ColorProfile::Ansi16 => ansi,
            ColorProfile::TrueColor => Color::Rgb(c.0, c.1, c.2),
        }
    }

    fn accent(&self) -> Color {
        self.rgb(self.palette.accent, Color::Cyan)
    }

    fn focus(&self) -> Color {
        self.rgb(self.palette.focus, Color::Cyan)
    }

    fn muted(&self) -> Color {
        self.rgb(self.palette.muted, Color::DarkGray)
    }

    fn border(&self) -> Color {
        self.rgb(self.palette.border, Color::DarkGray)
    }

    fn ok(&self) -> Color {
        self.rgb(self.palette.ok, Color::Green)
    }

    fn warn(&self) -> Color {
        self.rgb(self.palette.warn, Color::Yellow)
    }

    fn selection_style(&self) -> Style {
        match self.profile {
            ColorProfile::TrueColor => Style::default()
                .bg(Color::Rgb(
                    self.palette.sel_bg.0,
                    self.palette.sel_bg.1,
                    self.palette.sel_bg.2,
                ))
                .add_modifier(Modifier::BOLD),
            _ => Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD),
        }
    }

    fn brand_span(&self, text: &str) -> Span<'static> {
        match self.profile {
            ColorProfile::TrueColor => Span::styled(
                text.to_owned(),
                Style::default()
                    .fg(Color::Rgb(
                        self.palette.on_solid.0,
                        self.palette.on_solid.1,
                        self.palette.on_solid.2,
                    ))
                    .bg(Color::Rgb(
                        self.palette.brand_bg.0,
                        self.palette.brand_bg.1,
                        self.palette.brand_bg.2,
                    ))
                    .add_modifier(Modifier::BOLD),
            ),
            ColorProfile::Ansi16 => Span::styled(
                text.to_owned(),
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Blue)
                    .add_modifier(Modifier::BOLD),
            ),
            ColorProfile::Plain => Span::styled(
                text.to_owned(),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        }
    }

    fn pill(&self, kind: PillKind, label: &str) -> Span<'static> {
        let padded = format!(" {label} ");
        let (fg, bg, ansi) = match kind {
            PillKind::Ok => (
                self.palette.pill_ok_fg,
                self.palette.pill_ok_bg,
                Color::Green,
            ),
            PillKind::Info => (
                self.palette.pill_info_fg,
                self.palette.pill_info_bg,
                Color::Cyan,
            ),
            PillKind::Warn => (
                self.palette.pill_warn_fg,
                self.palette.pill_warn_bg,
                Color::Yellow,
            ),
            PillKind::Bad => (
                self.palette.pill_bad_fg,
                self.palette.pill_bad_bg,
                Color::Red,
            ),
            PillKind::Agent => (
                self.palette.pill_agent_fg,
                self.palette.pill_agent_bg,
                Color::Green,
            ),
            PillKind::Neutral => (
                self.palette.pill_neu_fg,
                self.palette.pill_neu_bg,
                Color::DarkGray,
            ),
        };
        match self.profile {
            ColorProfile::TrueColor => Span::styled(
                padded,
                Style::default()
                    .fg(Color::Rgb(fg.0, fg.1, fg.2))
                    .bg(Color::Rgb(bg.0, bg.1, bg.2))
                    .add_modifier(Modifier::BOLD),
            ),
            ColorProfile::Ansi16 => Span::styled(
                padded,
                Style::default().fg(ansi).add_modifier(Modifier::BOLD),
            ),
            ColorProfile::Plain => Span::raw(format!("[{label}]")),
        }
    }

    fn doc_chip(&self, path: &str) -> Span<'static> {
        let kind = DocKind::of(path);
        let glyph = format!(" {} ", kind.glyph());
        match (self.profile, kind.chip_color(&self.palette)) {
            (ColorProfile::TrueColor, Some(bg)) => Span::styled(
                glyph,
                Style::default()
                    .fg(Color::Rgb(
                        self.palette.on_solid.0,
                        self.palette.on_solid.1,
                        self.palette.on_solid.2,
                    ))
                    .bg(Color::Rgb(bg.0, bg.1, bg.2))
                    .add_modifier(Modifier::BOLD),
            ),
            (ColorProfile::Ansi16, Some(_)) => Span::styled(
                glyph,
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            _ => Span::styled(glyph, Style::default().fg(self.muted())),
        }
    }

    fn diff_add_style(&self) -> Style {
        match self.profile {
            ColorProfile::TrueColor => Style::default()
                .fg(Color::Rgb(
                    self.palette.add_fg.0,
                    self.palette.add_fg.1,
                    self.palette.add_fg.2,
                ))
                .bg(Color::Rgb(
                    self.palette.add_bg.0,
                    self.palette.add_bg.1,
                    self.palette.add_bg.2,
                )),
            ColorProfile::Ansi16 => Style::default().fg(Color::Green),
            ColorProfile::Plain => Style::default(),
        }
    }

    fn diff_del_style(&self) -> Style {
        match self.profile {
            ColorProfile::TrueColor => Style::default()
                .fg(Color::Rgb(
                    self.palette.del_fg.0,
                    self.palette.del_fg.1,
                    self.palette.del_fg.2,
                ))
                .bg(Color::Rgb(
                    self.palette.del_bg.0,
                    self.palette.del_bg.1,
                    self.palette.del_bg.2,
                )),
            ColorProfile::Ansi16 => Style::default().fg(Color::Red),
            ColorProfile::Plain => Style::default(),
        }
    }

    fn pane_block(&self, title: impl Into<String>, active: bool) -> Block<'static> {
        let title_str = title.into();
        let (prefix, title_style, border_col) = if active {
            (
                "▸ ",
                Style::default()
                    .fg(self.accent())
                    .add_modifier(Modifier::BOLD),
                self.focus(),
            )
        } else {
            ("  ", Style::default().fg(self.muted()), self.border())
        };
        Block::default()
            .title(Span::styled(format!(" {prefix}{title_str} "), title_style))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(border_col))
    }

    fn modal_block(&self, title: impl Into<String>) -> Block<'static> {
        let title_str = title.into();
        Block::default()
            .title(Span::styled(
                format!(" ▸ {title_str} "),
                Style::default()
                    .fg(self.accent())
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(self.focus()))
    }
}

pub struct App {
    pub snapshot: WorkspaceSnapshot,
    pub show_welcome: bool,
    pub tab: Tab,
    pub theme_mode: ThemeMode,
    pub color_profile: ColorProfile,
    pub staged_idx: usize,
    pub history_idx: usize,
    pub agent_idx: usize,
    pub doctor_idx: usize,
    pub diff: Option<CommitDiffState>,
    pub prompt: Prompt,
    pub banner: Option<(BannerKind, String)>,
    pub should_quit: bool,
}

impl App {
    pub fn new(snapshot: WorkspaceSnapshot) -> Self {
        let show_welcome = !snapshot.signed_in && snapshot.repo_path.is_none();
        Self {
            snapshot,
            show_welcome,
            tab: Tab::Overview,
            theme_mode: ThemeMode::from_env(),
            color_profile: detect_color_profile(io::stdout().is_terminal()),
            staged_idx: 0,
            history_idx: 0,
            agent_idx: 0,
            doctor_idx: 0,
            diff: None,
            prompt: Prompt::None,
            banner: None,
            should_quit: false,
        }
    }

    fn style(&self) -> TuiStyle {
        TuiStyle::new(self.color_profile, self.theme_mode)
    }

    pub fn set_banner(&mut self, kind: BannerKind, msg: impl Into<String>) {
        self.banner = Some((kind, msg.into()));
    }

    pub fn update_snapshot(&mut self, mut snapshot: WorkspaceSnapshot) {
        // Preserve already-fetched server overview across quick local refreshes when on the same project.
        if !snapshot.server_loaded
            && self.snapshot.server_loaded
            && snapshot.project == self.snapshot.project
            && snapshot.server_url == self.snapshot.server_url
        {
            snapshot.server_files = self.snapshot.server_files.clone();
            snapshot.team_activity = self.snapshot.team_activity.clone();
            snapshot.server_loaded = true;
        }
        let has_setup = snapshot.signed_in || snapshot.repo_path.is_some();
        self.snapshot = snapshot;
        if has_setup {
            self.show_welcome = false;
        }
        self.clamp_indices();
    }

    fn clamp_indices(&mut self) {
        self.staged_idx = clamp_idx(self.staged_idx, self.snapshot.staged.len());
        self.history_idx = clamp_idx(self.history_idx, self.snapshot.commits.len());
        self.agent_idx = clamp_idx(self.agent_idx, self.snapshot.agents.len());
        self.doctor_idx = clamp_idx(self.doctor_idx, self.snapshot.doctor_checks.len());
    }

    fn filtered_workspace_files<'a>(&'a self, query: &str) -> Vec<&'a WorkspaceFile> {
        let q = query.trim().to_ascii_lowercase();
        self.snapshot
            .workspace_files
            .iter()
            .filter(|f| q.is_empty() || f.rel_path.to_ascii_lowercase().contains(&q))
            .collect()
    }

    fn filtered_palette_commands(query: &str) -> Vec<&'static PaletteCommand> {
        let q = query.trim().to_ascii_lowercase();
        PALETTE_COMMANDS
            .iter()
            .filter(|c| {
                q.is_empty()
                    || c.label.to_ascii_lowercase().contains(&q)
                    || c.hint.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Handle one keyboard event and return any side-effect action to execute.
    pub fn handle_key(&mut self, key: KeyEvent) -> PendingAction {
        if key.kind != KeyEventKind::Press {
            return PendingAction::None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return PendingAction::None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('k') {
            self.prompt = match self.prompt {
                Prompt::CommandPalette { .. } => Prompt::None,
                _ => Prompt::CommandPalette {
                    query: String::new(),
                    selected: 0,
                },
            };
            return PendingAction::None;
        }

        if self.prompt != Prompt::None {
            return self.handle_prompt_key(key);
        }

        if self.show_welcome {
            return self.handle_welcome_key(key);
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                PendingAction::None
            }
            KeyCode::Esc => {
                if self.tab == Tab::Diff {
                    self.tab = Tab::History;
                } else {
                    self.should_quit = true;
                }
                PendingAction::None
            }
            KeyCode::Char('?') => {
                self.prompt = Prompt::Help;
                PendingAction::None
            }
            KeyCode::Char(':') => {
                self.prompt = Prompt::CommandPalette {
                    query: String::new(),
                    selected: 0,
                };
                PendingAction::None
            }
            KeyCode::Char('t') => {
                self.theme_mode = self.theme_mode.next();
                self.set_banner(
                    BannerKind::Info,
                    format!(
                        "Theme switched to {} ({}).",
                        self.theme_mode.label(),
                        if detect_theme_is_dark(self.theme_mode) {
                            "Restrained Slate"
                        } else {
                            "Paper & Ink"
                        }
                    ),
                );
                PendingAction::None
            }
            KeyCode::Char('1') => {
                self.tab = Tab::Overview;
                PendingAction::None
            }
            KeyCode::Char('2') => {
                self.tab = Tab::History;
                PendingAction::None
            }
            KeyCode::Char('3') => {
                self.tab = Tab::Diff;
                if self.diff.is_none() && !self.snapshot.commits.is_empty() {
                    PendingAction::LoadCommitDiff(self.history_idx)
                } else {
                    PendingAction::None
                }
            }
            KeyCode::Char('4') => {
                self.tab = Tab::Projects;
                PendingAction::None
            }
            KeyCode::Char('5') => {
                self.tab = Tab::Agents;
                PendingAction::None
            }
            KeyCode::Char('6') => {
                self.tab = Tab::Doctor;
                PendingAction::RefreshDoctorLive
            }
            KeyCode::Tab | KeyCode::Right => {
                self.tab = self.tab.next();
                self.on_tab_entered()
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.tab = self.tab.prev();
                self.on_tab_entered()
            }
            KeyCode::Char('r') => {
                if self.tab == Tab::Doctor {
                    PendingAction::RefreshDoctorLive
                } else {
                    PendingAction::RefreshAll
                }
            }
            KeyCode::Char('l') => {
                if self.tab == Tab::Overview && self.snapshot.local_originals_only {
                    self.prompt = Prompt::LinkFile {
                        input: String::new(),
                        selected: 0,
                    };
                } else {
                    self.open_login_prompt();
                }
                PendingAction::None
            }
            KeyCode::Char('L') => {
                self.prompt = Prompt::LinkFile {
                    input: String::new(),
                    selected: 0,
                };
                PendingAction::None
            }
            KeyCode::Char('C') => {
                self.open_clone_prompt();
                PendingAction::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection(1);
                PendingAction::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection(-1);
                PendingAction::None
            }
            KeyCode::PageDown => {
                self.move_selection(10);
                PendingAction::None
            }
            KeyCode::PageUp => {
                self.move_selection(-10);
                PendingAction::None
            }
            _ => self.handle_tab_key(key.code),
        }
    }

    fn on_tab_entered(&mut self) -> PendingAction {
        match self.tab {
            Tab::Doctor => PendingAction::RefreshDoctorLive,
            Tab::Diff if self.diff.is_none() && !self.snapshot.commits.is_empty() => {
                PendingAction::LoadCommitDiff(self.history_idx)
            }
            _ => PendingAction::None,
        }
    }

    fn handle_welcome_key(&mut self, key: KeyEvent) -> PendingAction {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.should_quit = true;
                PendingAction::None
            }
            KeyCode::Char('?') => {
                self.prompt = Prompt::Help;
                PendingAction::None
            }
            KeyCode::Char('t') => {
                self.theme_mode = self.theme_mode.next();
                PendingAction::None
            }
            KeyCode::Char('l') => {
                if self.tab == Tab::Overview && self.snapshot.local_originals_only {
                    self.prompt = Prompt::LinkFile {
                        input: String::new(),
                        selected: 0,
                    };
                } else {
                    self.open_login_prompt();
                }
                PendingAction::None
            }
            KeyCode::Char('L') => {
                self.prompt = Prompt::LinkFile {
                    input: String::new(),
                    selected: 0,
                };
                PendingAction::None
            }
            KeyCode::Char('i') => {
                self.show_welcome = false;
                self.tab = Tab::Overview;
                PendingAction::InitRepo
            }
            KeyCode::Char('c') | KeyCode::Char('C') => {
                self.open_clone_prompt();
                PendingAction::None
            }
            KeyCode::Char('d') => {
                self.show_welcome = false;
                self.tab = Tab::Doctor;
                PendingAction::RefreshDoctorLive
            }
            KeyCode::Char('a') => {
                self.show_welcome = false;
                self.tab = Tab::Agents;
                PendingAction::None
            }
            KeyCode::Enter | KeyCode::Char('1') => {
                self.show_welcome = false;
                self.tab = Tab::Overview;
                PendingAction::None
            }
            KeyCode::Char('2') => {
                self.show_welcome = false;
                self.tab = Tab::History;
                PendingAction::None
            }
            KeyCode::Char('3') => {
                self.show_welcome = false;
                self.tab = Tab::Diff;
                PendingAction::None
            }
            KeyCode::Char('4') => {
                self.show_welcome = false;
                self.tab = Tab::Projects;
                PendingAction::None
            }
            KeyCode::Char('5') => {
                self.show_welcome = false;
                self.tab = Tab::Agents;
                PendingAction::None
            }
            KeyCode::Char('6') => {
                self.show_welcome = false;
                self.tab = Tab::Doctor;
                PendingAction::RefreshDoctorLive
            }
            _ => PendingAction::None,
        }
    }

    fn handle_tab_key(&mut self, code: KeyCode) -> PendingAction {
        match self.tab {
            Tab::Overview => match code {
                KeyCode::Char('i') => PendingAction::InitRepo,
                KeyCode::Char('a') => {
                    self.prompt = Prompt::StageFile {
                        input: String::new(),
                        selected: 0,
                    };
                    PendingAction::None
                }
                KeyCode::Char('u') => PendingAction::UnstageAll,
                KeyCode::Char('c') => {
                    self.prompt = Prompt::CommitMessage {
                        input: String::new(),
                    };
                    PendingAction::None
                }
                KeyCode::Char('s') => PendingAction::Sync,
                _ => PendingAction::None,
            },
            Tab::History => match code {
                KeyCode::Char('d') | KeyCode::Enter if !self.snapshot.commits.is_empty() => {
                    PendingAction::LoadCommitDiff(self.history_idx)
                }
                KeyCode::Char('a') if !self.snapshot.commits.is_empty() => {
                    PendingAction::ApproveCommit(self.history_idx)
                }
                _ => PendingAction::None,
            },
            Tab::Diff => match code {
                KeyCode::Char('a') if !self.snapshot.commits.is_empty() => {
                    PendingAction::ApproveCommit(self.history_idx)
                }
                KeyCode::Char('s') => {
                    if let Some(ref mut d) = self.diff {
                        d.mode = d.mode.toggle();
                    }
                    PendingAction::None
                }
                KeyCode::Char('f') | KeyCode::Char(']') => {
                    if let Some(ref mut d) = self.diff {
                        if !d.files.is_empty() {
                            d.file_idx = (d.file_idx + 1) % d.files.len();
                            d.scroll = 0;
                        }
                    }
                    PendingAction::None
                }
                KeyCode::Char('[') => {
                    if let Some(ref mut d) = self.diff {
                        if !d.files.is_empty() {
                            d.file_idx = (d.file_idx + d.files.len() - 1) % d.files.len();
                            d.scroll = 0;
                        }
                    }
                    PendingAction::None
                }
                _ => PendingAction::None,
            },
            Tab::Projects => match code {
                KeyCode::Char('c') => {
                    self.open_clone_prompt();
                    PendingAction::None
                }
                KeyCode::Char('f') => PendingAction::FetchServerOverview,
                KeyCode::Char('s') => PendingAction::Sync,
                _ => PendingAction::None,
            },
            Tab::Agents => match code {
                KeyCode::Enter | KeyCode::Char(' ') => self
                    .snapshot
                    .agents
                    .get(self.agent_idx)
                    .map(|a| PendingAction::ConnectAgent(a.client.to_owned()))
                    .unwrap_or(PendingAction::None),
                KeyCode::Char('A') => PendingAction::ConnectAllAgents,
                KeyCode::Char('x') => self
                    .snapshot
                    .agents
                    .get(self.agent_idx)
                    .map(|a| PendingAction::DisconnectAgent(a.client.to_owned()))
                    .unwrap_or(PendingAction::None),
                _ => PendingAction::None,
            },
            Tab::Doctor => PendingAction::None,
        }
    }

    fn execute_palette_command(&mut self, id: PaletteCommandId) -> PendingAction {
        self.show_welcome = false;
        match id {
            PaletteCommandId::Stage => {
                self.tab = Tab::Overview;
                self.prompt = Prompt::StageFile {
                    input: String::new(),
                    selected: 0,
                };
                PendingAction::None
            }
            PaletteCommandId::LinkCopy => {
                self.tab = Tab::Overview;
                self.prompt = Prompt::LinkFile {
                    input: String::new(),
                    selected: 0,
                };
                PendingAction::None
            }
            PaletteCommandId::ApproveCommit => {
                if self.snapshot.commits.is_empty() {
                    self.set_banner(BannerKind::Info, "No saved versions to approve yet.");
                    PendingAction::None
                } else {
                    PendingAction::ApproveCommit(self.history_idx)
                }
            }
            PaletteCommandId::UnstageAll => {
                self.tab = Tab::Overview;
                PendingAction::UnstageAll
            }
            PaletteCommandId::Commit => {
                self.tab = Tab::Overview;
                self.prompt = Prompt::CommitMessage {
                    input: String::new(),
                };
                PendingAction::None
            }
            PaletteCommandId::Sync => PendingAction::Sync,
            PaletteCommandId::DiffSelected => {
                if self.snapshot.commits.is_empty() {
                    self.set_banner(BannerKind::Info, "No commits to diff yet.");
                    PendingAction::None
                } else {
                    PendingAction::LoadCommitDiff(self.history_idx)
                }
            }
            PaletteCommandId::Login => {
                self.open_login_prompt();
                PendingAction::None
            }
            PaletteCommandId::Clone => {
                self.open_clone_prompt();
                PendingAction::None
            }
            PaletteCommandId::FetchServer => {
                self.tab = Tab::Projects;
                PendingAction::FetchServerOverview
            }
            PaletteCommandId::InitRepo => {
                self.tab = Tab::Overview;
                PendingAction::InitRepo
            }
            PaletteCommandId::ConnectAllAgents => {
                self.tab = Tab::Agents;
                PendingAction::ConnectAllAgents
            }
            PaletteCommandId::DoctorLive => {
                self.tab = Tab::Doctor;
                PendingAction::RefreshDoctorLive
            }
            PaletteCommandId::ToggleTheme => {
                self.theme_mode = self.theme_mode.next();
                self.set_banner(
                    BannerKind::Info,
                    format!("Theme switched to {}.", self.theme_mode.label()),
                );
                PendingAction::None
            }
            PaletteCommandId::Help => {
                self.prompt = Prompt::Help;
                PendingAction::None
            }
            PaletteCommandId::Quit => {
                self.should_quit = true;
                PendingAction::None
            }
        }
    }

    fn handle_prompt_key(&mut self, key: KeyEvent) -> PendingAction {
        if matches!(self.prompt, Prompt::Help) {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?') | KeyCode::Char('q')
            ) {
                self.prompt = Prompt::None;
            }
            return PendingAction::None;
        }

        match key.code {
            KeyCode::Esc => {
                self.prompt = Prompt::None;
                return PendingAction::None;
            }
            KeyCode::Down => match &mut self.prompt {
                Prompt::StageFile { input, selected } | Prompt::LinkFile { input, selected } => {
                    let q = input.trim().to_ascii_lowercase();
                    let count = self
                        .snapshot
                        .workspace_files
                        .iter()
                        .filter(|f| q.is_empty() || f.rel_path.to_ascii_lowercase().contains(&q))
                        .count();
                    *selected = shift_idx(*selected, count, 1);
                }
                Prompt::CommandPalette { query, selected } => {
                    let count = Self::filtered_palette_commands(query).len();
                    *selected = shift_idx(*selected, count, 1);
                }
                _ => {}
            },
            KeyCode::Up => match &mut self.prompt {
                Prompt::StageFile { input, selected } | Prompt::LinkFile { input, selected } => {
                    let q = input.trim().to_ascii_lowercase();
                    let count = self
                        .snapshot
                        .workspace_files
                        .iter()
                        .filter(|f| q.is_empty() || f.rel_path.to_ascii_lowercase().contains(&q))
                        .count();
                    *selected = shift_idx(*selected, count, -1);
                }
                Prompt::CommandPalette { query, selected } => {
                    let count = Self::filtered_palette_commands(query).len();
                    *selected = shift_idx(*selected, count, -1);
                }
                _ => {}
            },
            KeyCode::Enter => {
                let current = std::mem::replace(&mut self.prompt, Prompt::None);
                return match current {
                    Prompt::StageFile { input, selected } => {
                        let trimmed = input.trim().to_owned();
                        let chosen = self
                            .filtered_workspace_files(&trimmed)
                            .get(selected)
                            .map(|f| f.rel_path.clone())
                            .unwrap_or(trimmed);
                        if chosen.is_empty() {
                            self.set_banner(BannerKind::Info, "Stage cancelled (empty path).");
                            PendingAction::None
                        } else {
                            PendingAction::StageFile(chosen)
                        }
                    }
                    Prompt::LinkFile { input, selected } => {
                        let trimmed = input.trim().to_owned();
                        let chosen = self
                            .filtered_workspace_files(&trimmed)
                            .get(selected)
                            .map(|f| f.rel_path.clone())
                            .unwrap_or(trimmed);
                        if chosen.is_empty() {
                            self.set_banner(BannerKind::Info, "Link cancelled (empty path).");
                            PendingAction::None
                        } else {
                            PendingAction::LinkFile(chosen)
                        }
                    }
                    Prompt::CommandPalette { query, selected } => {
                        let matches = Self::filtered_palette_commands(&query);
                        if let Some(cmd) = matches.get(selected) {
                            self.execute_palette_command(cmd.id)
                        } else {
                            PendingAction::None
                        }
                    }
                    Prompt::CommitMessage { input } => {
                        let trimmed = input.trim().to_owned();
                        if trimmed.is_empty() {
                            self.set_banner(BannerKind::Err, "Commit message cannot be empty.");
                            PendingAction::None
                        } else {
                            PendingAction::Commit(trimmed)
                        }
                    }
                    Prompt::LoginUrl { input } => {
                        let url = input.trim().to_owned();
                        PendingAction::LoginBrowser(if url.is_empty() {
                            crate::login::DEFAULT_SERVER_URL.to_owned()
                        } else {
                            url
                        })
                    }
                    Prompt::CloneProject {
                        url,
                        project,
                        dir,
                        field,
                    } => {
                        if field < 2 && project.trim().is_empty() {
                            self.prompt = Prompt::CloneProject {
                                url,
                                project,
                                dir,
                                field: field + 1,
                            };
                            PendingAction::None
                        } else if project.trim().is_empty() {
                            self.set_banner(BannerKind::Err, "Project UUID is required to clone.");
                            PendingAction::None
                        } else {
                            PendingAction::Clone {
                                url: if url.trim().is_empty() {
                                    crate::login::DEFAULT_SERVER_URL.to_owned()
                                } else {
                                    url.trim().to_owned()
                                },
                                project: project.trim().to_owned(),
                                dir: dir.trim().to_owned(),
                            }
                        }
                    }
                    Prompt::None | Prompt::Help => PendingAction::None,
                };
            }
            KeyCode::Tab => {
                if let Prompt::CloneProject { ref mut field, .. } = self.prompt {
                    *field = (*field + 1) % 3;
                }
            }
            KeyCode::BackTab => {
                if let Prompt::CloneProject { ref mut field, .. } = self.prompt {
                    *field = (*field + 2) % 3;
                }
            }
            KeyCode::Backspace => match &mut self.prompt {
                Prompt::StageFile { input, selected } | Prompt::LinkFile { input, selected } => {
                    input.pop();
                    *selected = 0;
                }
                Prompt::CommandPalette { query, selected } => {
                    query.pop();
                    *selected = 0;
                }
                Prompt::CommitMessage { input } | Prompt::LoginUrl { input } => {
                    input.pop();
                }
                Prompt::CloneProject {
                    url,
                    project,
                    dir,
                    field,
                } => match *field {
                    0 => {
                        url.pop();
                    }
                    1 => {
                        project.pop();
                    }
                    _ => {
                        dir.pop();
                    }
                },
                Prompt::None | Prompt::Help => {}
            },
            KeyCode::Char(ch) => match &mut self.prompt {
                Prompt::StageFile { input, selected } | Prompt::LinkFile { input, selected } => {
                    input.push(ch);
                    *selected = 0;
                }
                Prompt::CommandPalette { query, selected } => {
                    query.push(ch);
                    *selected = 0;
                }
                Prompt::CommitMessage { input } | Prompt::LoginUrl { input } => input.push(ch),
                Prompt::CloneProject {
                    url,
                    project,
                    dir,
                    field,
                } => match *field {
                    0 => url.push(ch),
                    1 => project.push(ch),
                    _ => dir.push(ch),
                },
                Prompt::None | Prompt::Help => {}
            },
            _ => {}
        }
        PendingAction::None
    }

    fn open_login_prompt(&mut self) {
        let default_url = self
            .snapshot
            .server_url
            .clone()
            .unwrap_or_else(|| crate::login::DEFAULT_SERVER_URL.to_owned());
        self.prompt = Prompt::LoginUrl { input: default_url };
    }

    fn open_clone_prompt(&mut self) {
        let default_url = self
            .snapshot
            .server_url
            .clone()
            .unwrap_or_else(|| crate::login::DEFAULT_SERVER_URL.to_owned());
        self.prompt = Prompt::CloneProject {
            url: default_url,
            project: String::new(),
            dir: String::new(),
            field: 1,
        };
    }

    fn move_selection(&mut self, delta: isize) {
        match self.tab {
            Tab::Overview => {
                self.staged_idx = shift_idx(self.staged_idx, self.snapshot.staged.len(), delta);
            }
            Tab::History => {
                self.history_idx = shift_idx(self.history_idx, self.snapshot.commits.len(), delta);
            }
            Tab::Diff => {
                if let Some(ref mut d) = self.diff {
                    let next = (d.scroll as isize + delta).max(0) as u16;
                    d.scroll = next;
                }
            }
            Tab::Agents => {
                self.agent_idx = shift_idx(self.agent_idx, self.snapshot.agents.len(), delta);
            }
            Tab::Doctor => {
                self.doctor_idx =
                    shift_idx(self.doctor_idx, self.snapshot.doctor_checks.len(), delta);
            }
            Tab::Projects => {}
        }
    }
}

fn clamp_idx(cur: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        cur.min(len - 1)
    }
}

fn shift_idx(cur: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    let next = (cur as isize + delta).clamp(0, (len - 1) as isize);
    next as usize
}

/// Scan `cwd` (up to depth 2, ignoring hidden/build dirs) for supported document files.
fn scan_workspace_files(cwd: &Path, staged_paths: &BTreeSet<String>) -> Vec<WorkspaceFile> {
    const MAX_FILES: usize = 80;
    let mut out = Vec::new();
    scan_dir_rec(cwd, cwd, 0, staged_paths, &mut out, MAX_FILES);
    out.sort_by(|a, b| b.staged.cmp(&a.staged).then(a.rel_path.cmp(&b.rel_path)));
    out
}

fn scan_dir_rec(
    root: &Path,
    dir: &Path,
    depth: usize,
    staged: &BTreeSet<String>,
    out: &mut Vec<WorkspaceFile>,
    limit: usize,
) {
    if depth > 2 || out.len() >= limit {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.')
            || matches!(
                name_str.as_ref(),
                "node_modules" | "target" | "dist" | "build" | "__pycache__"
            )
        {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            scan_dir_rec(root, &path, depth + 1, staged, out, limit);
        } else if meta.is_file() {
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if crate::stage::is_supported_doc_ext(&ext) {
                if let Ok(rel) = path.strip_prefix(root) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    let is_staged = staged.contains(&rel_str);
                    out.push(WorkspaceFile {
                        rel_path: rel_str,
                        size_bytes: meta.len(),
                        staged: is_staged,
                    });
                }
            }
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Drop guard that unconditionally restores raw mode, alternate screen, and cursor visibility.
struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        Ok(Self { active: true })
    }

    fn leave(&mut self) {
        if self.active {
            self.active = false;
            restore_terminal_now();
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.leave();
    }
}

fn restore_terminal_now() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
}

/// Run the full-screen interactive Dynodoc TUI.
pub async fn run(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    allow_loopback_http: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "interactive TUI requires a terminal (TTY); pass a subcommand such as `dynodoc status` or `dynodoc doctor`"
    );

    let initial = load_snapshot(repo_opt.clone(), project_opt, allow_loopback_http, true).await?;
    let mut app = App::new(initial);

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal_now();
        prev_hook(info);
    }));

    let mut guard = TerminalGuard::enter().context("entering terminal UI mode")?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))
        .context("initializing terminal backend")?;
    terminal.clear()?;

    let run_result = async {
        loop {
            terminal.draw(|frame| draw(frame, &app))?;
            if app.should_quit {
                break;
            }
            if !event::poll(Duration::from_millis(120))? {
                continue;
            }
            let Event::Key(key) = event::read()? else {
                continue;
            };
            let action = app.handle_key(key);
            match action {
                PendingAction::None => {}
                PendingAction::RefreshAll => {
                    let snap =
                        load_snapshot(repo_opt.clone(), project_opt, allow_loopback_http, true)
                            .await?;
                    app.update_snapshot(snap);
                    app.set_banner(BannerKind::Info, "Refreshed workspace state.");
                }
                PendingAction::RefreshDoctorLive => {
                    let snap =
                        load_snapshot(repo_opt.clone(), project_opt, allow_loopback_http, false)
                            .await?;
                    app.update_snapshot(snap);
                    app.set_banner(BannerKind::Info, "Doctor checks updated.");
                }
                PendingAction::InitRepo => {
                    match init_repo_quiet(repo_opt.clone(), project_opt).await {
                        Ok(pid) => {
                            let snap = load_snapshot(
                                repo_opt.clone(),
                                project_opt,
                                allow_loopback_http,
                                true,
                            )
                            .await?;
                            app.update_snapshot(snap);
                            app.set_banner(
                                BannerKind::Ok,
                                format!("Initialized local repository (project {pid})."),
                            );
                        }
                        Err(err) => app.set_banner(BannerKind::Err, format!("Init failed: {err}")),
                    }
                }
                PendingAction::StageFile(path_str) => {
                    match crate::stage::stage_files_quiet(
                        repo_opt.clone(),
                        project_opt,
                        vec![PathBuf::from(&path_str)],
                    )
                    .await
                    {
                        Ok(added) => {
                            let snap = load_snapshot(
                                repo_opt.clone(),
                                project_opt,
                                allow_loopback_http,
                                true,
                            )
                            .await?;
                            app.update_snapshot(snap);
                            let count = added.len();
                            app.set_banner(
                                BannerKind::Ok,
                                format!(
                                    "Staged {path_str} ({count} file{}).",
                                    if count == 1 { "" } else { "s" }
                                ),
                            );
                        }
                        Err(err) => app.set_banner(BannerKind::Err, format!("Stage failed: {err}")),
                    }
                }
                PendingAction::LinkFile(path_str) => {
                    match crate::privacy::link_file_quiet(
                        repo_opt.clone(),
                        project_opt,
                        PathBuf::from(&path_str),
                        None,
                        None,
                    )
                    .await
                    {
                        Ok((_pin, msg)) => {
                            let snap = load_snapshot(
                                repo_opt.clone(),
                                project_opt,
                                allow_loopback_http,
                                true,
                            )
                            .await?;
                            app.update_snapshot(snap);
                            app.set_banner(BannerKind::Ok, msg);
                        }
                        Err(err) => {
                            app.set_banner(BannerKind::Err, format!("Link local copy failed: {err}"))
                        }
                    }
                }
                PendingAction::ApproveCommit(idx) => {
                    if let Some(commit) = app.snapshot.commits.get(idx).cloned() {
                        match crate::privacy::approve_commit_quiet(
                            repo_opt.clone(),
                            project_opt,
                            commit.address,
                            allow_loopback_http,
                        )
                        .await
                        {
                            Ok(msg) => app.set_banner(BannerKind::Ok, msg),
                            Err(err) => {
                                app.set_banner(BannerKind::Err, format!("Approval failed: {err}"))
                            }
                        }
                    } else {
                        app.set_banner(BannerKind::Info, "No version selected to approve.");
                    }
                }
                PendingAction::UnstageAll => {
                    match crate::stage::unstage_all_quiet(repo_opt.clone(), project_opt).await {
                        Ok(removed) => {
                            let snap = load_snapshot(
                                repo_opt.clone(),
                                project_opt,
                                allow_loopback_http,
                                true,
                            )
                            .await?;
                            app.update_snapshot(snap);
                            app.set_banner(
                                BannerKind::Info,
                                format!(
                                    "Cleared {removed} staged file{}.",
                                    if removed == 1 { "" } else { "s" }
                                ),
                            );
                        }
                        Err(err) => {
                            app.set_banner(BannerKind::Err, format!("Unstage failed: {err}"))
                        }
                    }
                }
                PendingAction::Commit(message) => {
                    match crate::stage::commit_staged_quiet(
                        repo_opt.clone(),
                        project_opt,
                        message.clone(),
                    )
                    .await
                    {
                        Ok((branch, short, count)) => {
                            let snap = load_snapshot(
                                repo_opt.clone(),
                                project_opt,
                                allow_loopback_http,
                                true,
                            )
                            .await?;
                            app.update_snapshot(snap);
                            app.diff = None;
                            app.set_banner(
                                BannerKind::Ok,
                                format!(
                                    "Committed [{branch} {short}] {message} ({count} file{}).",
                                    if count == 1 { "" } else { "s" }
                                ),
                            );
                        }
                        Err(err) => {
                            app.set_banner(BannerKind::Err, format!("Commit failed: {err}"))
                        }
                    }
                }
                PendingAction::Sync => {
                    match crate::sync::run_everyday_sync_summary(
                        repo_opt.clone(),
                        project_opt,
                        allow_loopback_http,
                    )
                    .await
                    {
                        Ok(summary) => {
                            let snap = load_snapshot(
                                repo_opt.clone(),
                                project_opt,
                                allow_loopback_http,
                                true,
                            )
                            .await?;
                            app.update_snapshot(snap);
                            let first_line = summary.lines().next().unwrap_or("Sync complete.");
                            app.set_banner(BannerKind::Ok, first_line.to_owned());
                        }
                        Err(err) => app.set_banner(BannerKind::Err, format!("Sync failed: {err}")),
                    }
                }
                PendingAction::LoadCommitDiff(idx) => {
                    match compute_commit_diff(&app.snapshot, idx).await {
                        Ok(state) => {
                            let n = state.files.len();
                            app.diff = Some(state);
                            app.tab = Tab::Diff;
                            app.set_banner(
                                BannerKind::Info,
                                format!(
                                    "Loaded block diff ({n} file{}). Press s for split/unified.",
                                    if n == 1 { "" } else { "s" }
                                ),
                            );
                        }
                        Err(err) => {
                            app.set_banner(BannerKind::Err, format!("Diff unavailable: {err}"))
                        }
                    }
                }
                PendingAction::FetchServerOverview => {
                    match fetch_server_overview(&app.snapshot, allow_loopback_http).await {
                        Ok((files, activity)) => {
                            let f_count = files.len();
                            let a_count = activity.len();
                            app.snapshot.server_files = files;
                            app.snapshot.team_activity = activity;
                            app.snapshot.server_loaded = true;
                            app.set_banner(
                                BannerKind::Ok,
                                format!(
                                    "Loaded {f_count} server file(s) and {a_count} recent team event(s)."
                                ),
                            );
                        }
                        Err(err) => {
                            app.set_banner(BannerKind::Err, format!("Server read failed: {err}"))
                        }
                    }
                }
                PendingAction::ConnectAgent(slug) => {
                    match crate::agent::connect_by_slug(&slug, &app.snapshot.cwd, None, None, false)
                    {
                        Ok(path) => {
                            let snap = load_snapshot(
                                repo_opt.clone(),
                                project_opt,
                                allow_loopback_http,
                                true,
                            )
                            .await?;
                            app.update_snapshot(snap);
                            app.set_banner(
                                BannerKind::Ok,
                                format!("Connected {slug} (read-only) -> {}", path.display()),
                            );
                        }
                        Err(err) => {
                            app.set_banner(BannerKind::Err, format!("Connect failed: {err}"))
                        }
                    }
                }
                PendingAction::ConnectAllAgents => {
                    let targets: Vec<&'static str> = app
                        .snapshot
                        .agents
                        .iter()
                        .filter(|a| a.installed && !a.connected)
                        .map(|a| a.client)
                        .collect();
                    let mut connected = 0usize;
                    let mut last_err = None;
                    for slug in targets {
                        match crate::agent::connect_by_slug(
                            slug,
                            &app.snapshot.cwd,
                            None,
                            None,
                            false,
                        ) {
                            Ok(_) => connected += 1,
                            Err(err) => last_err = Some(format!("{slug}: {err}")),
                        }
                    }
                    let snap =
                        load_snapshot(repo_opt.clone(), project_opt, allow_loopback_http, true)
                            .await?;
                    app.update_snapshot(snap);
                    if let Some(err) = last_err {
                        app.set_banner(
                            BannerKind::Err,
                            format!("Connected {connected}; error: {err}"),
                        );
                    } else if connected == 0 {
                        app.set_banner(
                            BannerKind::Info,
                            "All detected local AI agents are already connected.",
                        );
                    } else {
                        app.set_banner(
                            BannerKind::Ok,
                            format!(
                                "Connected {connected} detected AI agent{} (read-only).",
                                if connected == 1 { "" } else { "s" }
                            ),
                        );
                    }
                }
                PendingAction::DisconnectAgent(slug) => {
                    match crate::agent::disconnect_by_slug(&slug, &app.snapshot.cwd, None, None) {
                        Ok((path, changed)) => {
                            let snap = load_snapshot(
                                repo_opt.clone(),
                                project_opt,
                                allow_loopback_http,
                                true,
                            )
                            .await?;
                            app.update_snapshot(snap);
                            if changed {
                                app.set_banner(
                                    BannerKind::Ok,
                                    format!("Disconnected {slug} from {}", path.display()),
                                );
                            } else {
                                app.set_banner(
                                    BannerKind::Info,
                                    format!("{slug} is not connected."),
                                );
                            }
                        }
                        Err(err) => {
                            app.set_banner(BannerKind::Err, format!("Disconnect failed: {err}"))
                        }
                    }
                }
                PendingAction::LoginBrowser(url) => {
                    guard.leave();
                    let login_res = crate::login::run(
                        crate::login::Options {
                            url: Some(url.clone()),
                            agent: false,
                            keystore: false,
                            passphrase: false,
                            key: None,
                            label: None,
                            no_browser: false,
                            allow_loopback_http,
                        },
                        false,
                    )
                    .await;
                    guard = TerminalGuard::enter().context("re-entering terminal UI mode")?;
                    terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
                    terminal.clear()?;
                    let snap =
                        load_snapshot(repo_opt.clone(), project_opt, allow_loopback_http, true)
                            .await?;
                    app.update_snapshot(snap);
                    match login_res {
                        Ok(()) => {
                            app.set_banner(BannerKind::Ok, format!("Signed in to {url}."));
                        }
                        Err(err) => app.set_banner(BannerKind::Err, format!("Login failed: {err}")),
                    }
                }
                PendingAction::Clone { url, project, dir } => match Uuid::parse_str(&project) {
                    Ok(pid) => {
                        let dest = (!dir.is_empty()).then(|| PathBuf::from(&dir));
                        guard.leave();
                        let clone_res = crate::stage::run_clone(
                            url.clone(),
                            pid,
                            dest,
                            None,
                            allow_loopback_http,
                            false,
                            false,
                            false,
                        )
                        .await;
                        guard = TerminalGuard::enter().context("re-entering terminal UI mode")?;
                        terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
                        terminal.clear()?;
                        let snap =
                            load_snapshot(repo_opt.clone(), project_opt, allow_loopback_http, true)
                                .await?;
                        app.update_snapshot(snap);
                        match clone_res {
                            Ok(()) => app.set_banner(
                                BannerKind::Ok,
                                format!("Cloned project {pid} from {url}."),
                            ),
                            Err(err) => {
                                app.set_banner(BannerKind::Err, format!("Clone failed: {err}"))
                            }
                        }
                    }
                    Err(_) => {
                        app.set_banner(
                            BannerKind::Err,
                            format!("Invalid project UUID: `{project}`"),
                        );
                    }
                },
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;

    guard.leave();
    run_result
}

async fn compute_commit_diff(
    snap: &WorkspaceSnapshot,
    idx: usize,
) -> anyhow::Result<CommitDiffState> {
    let commit = snap
        .commits
        .get(idx)
        .ok_or_else(|| anyhow::anyhow!("no commit selected"))?;
    let repo_path = snap
        .repo_path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("no local repository open"))?;
    let project = snap
        .project
        .ok_or_else(|| anyhow::anyhow!("no project UUID configured"))?;
    let to_addr = Address::try_from(commit.address.clone())?;
    let to_short = commit.address[..commit.address.len().min(10)].to_owned();
    let parent_str = commit.parents.first().cloned();

    let repo = LocalRepository::open_read_only(repo_path, project).await?;
    let mut views = Vec::new();
    for path in &commit.files {
        if let Some(ref p_str) = parent_str {
            let from_addr = Address::try_from(p_str.clone())?;
            let from_short = p_str[..p_str.len().min(10)].to_owned();
            match repo.historical_diff(&from_addr, path, &to_addr, path).await {
                Ok(report) => {
                    let summary = if report.is_identical {
                        "unchanged".to_owned()
                    } else {
                        format!(
                            "{} block{} changed",
                            report.node_changes.len(),
                            if report.node_changes.len() == 1 {
                                ""
                            } else {
                                "s"
                            }
                        )
                    };
                    let unified_lines = if report.is_identical {
                        vec![format!(
                            "  No block changes between {from_short} and {to_short}."
                        )]
                    } else {
                        crate::content::readable_diff(&report.unified_diff)
                            .lines()
                            .map(str::to_owned)
                            .collect()
                    };
                    views.push(FileDiffView {
                        path: path.clone(),
                        from_short,
                        to_short: to_short.clone(),
                        is_identical: report.is_identical,
                        summary,
                        unified_lines,
                    });
                }
                Err(_) => {
                    views.push(FileDiffView {
                        path: path.clone(),
                        from_short,
                        to_short: to_short.clone(),
                        is_identical: false,
                        summary: "added in this commit".to_owned(),
                        unified_lines: vec![format!("+ Added file: {path}")],
                    });
                }
            }
        } else {
            views.push(FileDiffView {
                path: path.clone(),
                from_short: "root".to_owned(),
                to_short: to_short.clone(),
                is_identical: false,
                summary: "initial commit".to_owned(),
                unified_lines: vec![format!("+ Initial commit contains: {path}")],
            });
        }
    }
    repo.close().await;

    if views.is_empty() {
        views.push(FileDiffView {
            path: "(no files)".to_owned(),
            from_short: parent_str
                .as_deref()
                .map(|p| p[..p.len().min(10)].to_owned())
                .unwrap_or_else(|| "root".to_owned()),
            to_short: to_short.clone(),
            is_identical: true,
            summary: "empty commit".to_owned(),
            unified_lines: vec!["  This commit contains no tracked files.".to_owned()],
        });
    }

    Ok(CommitDiffState {
        commit_short: to_short,
        commit_message: commit.message.lines().next().unwrap_or("").to_owned(),
        files: views,
        file_idx: 0,
        scroll: 0,
        mode: DiffMode::Split,
    })
}

async fn fetch_server_overview(
    snap: &WorkspaceSnapshot,
    allow_loopback_http: bool,
) -> anyhow::Result<(Vec<ServerFileSummary>, Vec<TeamActivityItem>)> {
    let project = snap
        .project
        .ok_or_else(|| anyhow::anyhow!("no project UUID configured — clone or set project"))?;
    #[derive(Deserialize)]
    struct FilesPage {
        #[serde(default)]
        items: Vec<ServerFileSummary>,
    }
    #[derive(Deserialize)]
    struct ActivityPage {
        #[serde(default)]
        items: Vec<TeamActivityItem>,
    }

    let files_bytes = crate::api::fetch_project_read(
        &snap.cwd,
        project,
        &format!("projects/{project}/files"),
        allow_loopback_http,
    )
    .await?;
    let files_page: FilesPage =
        serde_json::from_slice(&files_bytes).context("parsing server files response")?;

    let activity_bytes = crate::api::fetch_project_read(
        &snap.cwd,
        project,
        &format!("projects/{project}/activity?limit=15"),
        allow_loopback_http,
    )
    .await?;
    let activity_page: ActivityPage =
        serde_json::from_slice(&activity_bytes).context("parsing server activity response")?;

    Ok((files_page.items, activity_page.items))
}

async fn init_repo_quiet(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
) -> anyhow::Result<Uuid> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let path = repo_opt
        .or(cfg.repo)
        .unwrap_or_else(|| cwd.join(".dynodoc").join("repo.sqlite"));
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let project = match project_opt.or(cfg.project) {
        Some(p) => p,
        None if path.is_file() => LocalRepository::inspect_project(&path).await?,
        None => Uuid::new_v4(),
    };
    let repo = LocalRepository::open(&path, project).await?;
    repo.close().await;
    Ok(project)
}

async fn load_snapshot(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    allow_loopback_http: bool,
    offline_doctor: bool,
) -> anyhow::Result<WorkspaceSnapshot> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;

    let server_url = cfg.remote.as_deref().and_then(|r| {
        let p = Path::new(r);
        if p.is_file() {
            std::fs::read(p)
                .ok()
                .and_then(|b| serde_json::from_slice::<crate::sync::http::Remote>(&b).ok())
                .map(|rem| rem.url)
        } else {
            Some(r.to_owned())
        }
    });

    let key_path = cfg.resolve_key(None);
    let (key_protection, key_fingerprint) = match key_path.as_deref() {
        Some(p) => {
            let (prot, pk) = crate::signing::describe(p);
            let fp = pk.as_deref().map(crate::login::key_fingerprint);
            (Some(prot), fp)
        }
        None => (None, None),
    };
    let signed_in = server_url.is_some()
        && key_protection
            .as_deref()
            .is_some_and(|p| p != "missing" && p != "unreadable");

    let agent_key_path = cfg.agent_key.clone().or_else(|| {
        crate::config::default_agent_key_path()
            .ok()
            .filter(|p| p.is_file())
    });
    let agent_key_protection = agent_key_path
        .as_deref()
        .map(|p| crate::signing::describe(p).0);

    let branch = std::env::var("DYNODOC_BRANCH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(cfg.branch.clone())
        .unwrap_or_else(|| "main".to_owned());

    let repo_path = repo_opt
        .clone()
        .or(cfg.repo.clone())
        .or_else(|| crate::repository::discover_repo().ok().flatten())
        .filter(|p| p.is_file());

    let mut project = project_opt.or(cfg.project);
    let mut head_commit = None;
    let mut branches = Vec::new();
    let mut staged = Vec::new();
    let mut commits = Vec::new();
    let local_originals_only = cfg.local_originals_only.unwrap_or(false);
    let mut linked_bases = 0usize;

    if let Some(ref path) = repo_path {
        if project.is_none() {
            project = crate::repository::inspect_project(path).await.ok();
        }
        if let Some(pid) = project {
            if let Ok(repo) = LocalRepository::open(path, pid).await {
                if let Ok(pins) = repo.list_local_bases().await {
                    linked_bases = pins.len();
                }
                if let Ok(branch_list) = repo.branches().await {
                    for (name, head) in branch_list {
                        branches.push((name, head.commit.as_str().to_owned()));
                    }
                }
                if let Ok(Some(h)) = repo.head(&branch).await {
                    head_commit = Some(h.commit.as_str().to_owned());
                    if let Ok(log) =
                        crate::repository::local_log(&repo, pid, &h.commit, Some(50), None, false)
                            .await
                    {
                        for entry in log.entries {
                            let files = repo
                                .commit(&entry.address)
                                .await
                                .map(|c| c.commit.files.keys().cloned().collect::<Vec<_>>())
                                .unwrap_or_default();
                            let message = match entry.message {
                                engine_core::repository::log::BoundedMessage::Value(m) => m,
                                engine_core::repository::log::BoundedMessage::Omitted(o) => {
                                    format!("[omitted: {} bytes]", o.bytes)
                                }
                            };
                            let date =
                                chrono::DateTime::from_timestamp_millis(entry.authored_at_ms)
                                    .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
                                    .unwrap_or_else(|| entry.authored_at_ms.to_string());
                            commits.push(CommitSummary {
                                address: entry.address.as_str().to_owned(),
                                parents: entry
                                    .parents
                                    .iter()
                                    .map(|p| p.as_str().to_owned())
                                    .collect(),
                                author_key: entry.author_key,
                                date,
                                message,
                                files,
                            });
                        }
                    }
                }
                repo.close().await;
            }
        }
        if let Ok(idx) = crate::stage::load_stage(path) {
            staged = idx.entries.into_iter().collect();
        }
    }

    let staged_set: BTreeSet<String> = staged.iter().map(|(p, _)| p.clone()).collect();
    let workspace_files = scan_workspace_files(&cwd, &staged_set);

    let (doctor_checks, agents) = crate::doctor::collect_report(
        &cwd,
        repo_opt,
        project_opt,
        allow_loopback_http,
        offline_doctor,
    )
    .await
    .unwrap_or_else(|_| (Vec::new(), crate::agent::detect_all(&cwd, None)));

    Ok(WorkspaceSnapshot {
        cwd,
        server_url,
        signed_in,
        key_path,
        key_protection,
        key_fingerprint,
        agent_key_path,
        agent_key_protection,
        repo_path,
        project,
        branch,
        head_commit,
        branches,
        staged,
        workspace_files,
        commits,
        agents,
        doctor_checks,
        server_files: Vec::new(),
        team_activity: Vec::new(),
        server_loaded: false,
        local_originals_only,
        linked_bases,
    })
}

/// Render the full TUI frame (pure function of `&App`, tested headlessly with `TestBackend`).
pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let st = app.style();
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),                                        // Brand top bar
            Constraint::Length(if app.show_welcome { 0 } else { 1 }),     // Clean tabs
            Constraint::Length(1),                                        // Hairline rule
            Constraint::Min(8),                                           // Main content
            Constraint::Length(if app.banner.is_some() { 3 } else { 2 }), // Rule + banner + hints
        ])
        .split(area);

    render_header(frame, chunks[0], app, &st);
    if !app.show_welcome {
        render_tabs(frame, chunks[1], app, &st);
    }
    render_rule(frame, chunks[2], &st);

    if app.show_welcome {
        render_welcome(frame, chunks[3], app, &st);
    } else {
        match app.tab {
            Tab::Overview => render_overview(frame, chunks[3], app, &st),
            Tab::History => render_history(frame, chunks[3], app, &st),
            Tab::Diff => render_diff(frame, chunks[3], app, &st),
            Tab::Projects => render_projects(frame, chunks[3], app, &st),
            Tab::Agents => render_agents(frame, chunks[3], app, &st),
            Tab::Doctor => render_doctor(frame, chunks[3], app, &st),
        }
    }

    render_footer(frame, chunks[4], app, &st);

    if app.prompt != Prompt::None {
        render_prompt_modal(frame, area, app, &st);
    }
}

fn render_rule(frame: &mut Frame<'_>, area: Rect, st: &TuiStyle) {
    let ch = if st.profile == ColorProfile::Plain {
        "-"
    } else {
        "─"
    };
    let line = Line::from(Span::styled(
        ch.repeat(area.width as usize),
        Style::default().fg(st.border()),
    ));
    frame.render_widget(Paragraph::new(line), area);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let snap = &app.snapshot;
    let host = snap
        .server_url
        .as_deref()
        .map(|u| {
            u.trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
        })
        .unwrap_or("local");

    let left_spans = vec![
        st.brand_span(" Dynodoc "),
        Span::styled(
            format!(" terminal · v{} ", env!("CARGO_PKG_VERSION")),
            Style::default().fg(st.muted()),
        ),
        Span::styled(
            format!("· {} ", snap.branch),
            Style::default().fg(st.accent()),
        ),
    ];

    let auth_pill = if snap.signed_in {
        st.pill(PillKind::Ok, &format!("● signed in · {host}"))
    } else {
        st.pill(PillKind::Neutral, "○ not signed in")
    };
    let staged_n = snap.staged.len();
    let staged_pill = if staged_n > 0 {
        Some(st.pill(PillKind::Info, &format!("{staged_n} staged")))
    } else {
        None
    };
    let privacy_pill = if snap.local_originals_only || snap.linked_bases > 0 {
        if snap.linked_bases > 0 {
            Some(st.pill(PillKind::Ok, "Protected · Local Originals Only"))
        } else {
            Some(st.pill(PillKind::Warn, "Link local file"))
        }
    } else {
        None
    };
    let verified_pill = if snap.signed_in && !snap.commits.is_empty() {
        Some(st.pill(PillKind::Ok, "Verified"))
    } else {
        None
    };

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(28), Constraint::Min(24)])
        .split(area);

    frame.render_widget(Paragraph::new(Line::from(left_spans)), cols[0]);

    let mut right = Vec::new();
    if let Some(pp) = privacy_pill {
        right.push(pp);
        right.push(Span::raw(" "));
    }
    if let Some(vp) = verified_pill {
        right.push(vp);
        right.push(Span::raw(" "));
    }
    if let Some(sp) = staged_pill {
        right.push(sp);
        right.push(Span::raw(" "));
    }
    right.push(auth_pill);
    frame.render_widget(
        Paragraph::new(Line::from(right)).alignment(ratatui::layout::Alignment::Right),
        cols[1],
    );
}

fn render_tabs(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let titles: Vec<Line<'_>> = Tab::ALL.iter().map(|t| Line::from(t.title())).collect();
    let tabs = Tabs::new(titles)
        .select(app.tab as usize)
        .style(Style::default().fg(st.muted()))
        .highlight_style(
            Style::default()
                .fg(st.accent())
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider(Span::styled("   ", Style::default().fg(st.border())));
    frame.render_widget(tabs, area);
}

fn render_welcome(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let key_span = |k: &'static str| {
        Span::styled(
            format!("  [{k}] "),
            Style::default()
                .fg(st.accent())
                .add_modifier(Modifier::BOLD),
        )
    };
    let lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::raw("  "),
            st.brand_span(" Dynodoc "),
            Span::styled(
                "  Signed document version control & read-only AI agent MCP workspace",
                Style::default().fg(st.muted()),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            key_span("l"),
            Span::styled(
                "Sign in with browser",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "   Enrol OS-keystore device key & pin remote server",
                Style::default().fg(st.muted()),
            ),
        ]),
        Line::from(vec![
            key_span("c"),
            Span::styled(
                "Clone project",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "          Connect a remote project UUID into a local folder",
                Style::default().fg(st.muted()),
            ),
        ]),
        Line::from(vec![
            key_span("i"),
            Span::styled(
                "Initialize local repo",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  Create .dynodoc/repo.sqlite in {}",
                    app.snapshot.cwd.display()
                ),
                Style::default().fg(st.muted()),
            ),
        ]),
        Line::from(vec![
            key_span("a"),
            Span::styled(
                "Connect AI agent",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "       Claude Code, Claude Desktop, Codex, Cursor, VS Code, Windsurf, Antigravity",
                Style::default().fg(st.muted()),
            ),
        ]),
        Line::from(vec![
            key_span("d"),
            Span::styled("Run doctor", Style::default().add_modifier(Modifier::BOLD)),
            Span::styled(
                "             Check keystore, keys, server & detected AI agents",
                Style::default().fg(st.muted()),
            ),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Press ", Style::default().fg(st.muted())),
            Span::styled(
                "Enter",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" or ", Style::default().fg(st.muted())),
            Span::styled(
                "1-6",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" for workspace tabs · ", Style::default().fg(st.muted())),
            Span::styled(
                "Ctrl+K",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" command palette · ", Style::default().fg(st.muted())),
            Span::styled(
                "t",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" switch theme", Style::default().fg(st.muted())),
        ]),
    ];
    let panel = Paragraph::new(lines)
        .block(st.pane_block("Zero-Setup Start", true))
        .wrap(Wrap { trim: false });
    frame.render_widget(panel, area);
}

fn split_two(area: Rect, left_pct: u16, right_pct: u16) -> std::rc::Rc<[Rect]> {
    let dir = if area.width < 84 {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    Layout::default()
        .direction(dir)
        .constraints([
            Constraint::Percentage(left_pct),
            Constraint::Percentage(right_pct),
        ])
        .split(area)
}

fn render_overview(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let cols = split_two(area, 43, 57);
    let snap = &app.snapshot;

    let repo_str = snap
        .repo_path
        .as_deref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "not initialized (press [i])".into());
    let proj_str = snap
        .project
        .map(|u| u.to_string())
        .unwrap_or_else(|| "—".into());
    let head_str = snap
        .head_commit
        .as_deref()
        .map(|c| c[..c.len().min(12)].to_owned())
        .unwrap_or_else(|| "no commits".into());
    let remote_span = match snap.server_url.as_deref() {
        Some(url) => st.pill(PillKind::Info, url),
        None => st.pill(PillKind::Neutral, "local only · press [l]"),
    };
    let key_span = match (&snap.key_path, &snap.key_protection) {
        (Some(_), Some(prot)) => {
            let fp = snap
                .key_fingerprint
                .as_deref()
                .map(|f| format!(" · {f}"))
                .unwrap_or_default();
            st.pill(PillKind::Ok, &format!("{prot}{fp}"))
        }
        _ => st.pill(PillKind::Warn, "none · press [l]"),
    };
    let agent_key_span = match (&snap.agent_key_path, &snap.agent_key_protection) {
        (Some(_), Some(prot)) => st.pill(PillKind::Agent, prot),
        _ => Span::styled(
            "not enrolled (`dynodoc login --agent`)",
            Style::default().fg(st.muted()),
        ),
    };

    let info_lines = vec![
        kv_line("Repository", repo_str, st),
        kv_line("Project", proj_str, st),
        Line::from(vec![
            Span::styled(
                format!("{:<13} ", "Branch"),
                Style::default().fg(st.muted()),
            ),
            Span::styled(
                snap.branch.clone(),
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(" @ {head_str}"), Style::default().fg(st.muted())),
        ]),
        kv_line(
            "Branches",
            format!(
                "{} local · {} tracked docs in folder",
                snap.branches.len(),
                snap.workspace_files.len()
            ),
            st,
        ),
        Line::from(vec![
            Span::styled(
                format!("{:<13} ", "Remote"),
                Style::default().fg(st.muted()),
            ),
            remote_span,
        ]),
        Line::from(vec![
            Span::styled(
                format!("{:<13} ", "Signing key"),
                Style::default().fg(st.muted()),
            ),
            key_span,
        ]),
        Line::from(vec![
            Span::styled(
                format!("{:<13} ", "Agent key"),
                Style::default().fg(st.muted()),
            ),
            agent_key_span,
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "[a]",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" stage · "),
            Span::styled(
                "[u]",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" unstage · "),
            Span::styled(
                "[c]",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" commit · "),
            Span::styled(
                "[s]",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" sync"),
        ]),
    ];

    let left = Paragraph::new(info_lines)
        .block(st.pane_block("Workspace", snap.staged.is_empty()))
        .wrap(Wrap { trim: false });
    frame.render_widget(left, cols[0]);

    // Right: Staged files table with document-family chips
    if snap.staged.is_empty() {
        let mut empty_lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No files staged yet.",
                Style::default().fg(st.muted()),
            )),
            Line::from(""),
            Line::from(vec![
                Span::raw("  Press "),
                Span::styled(
                    "[a]",
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" to open the interactive file picker."),
            ]),
        ];
        if !snap.workspace_files.is_empty() {
            empty_lines.push(Line::from(""));
            empty_lines.push(Line::from(Span::styled(
                format!("  Detected in folder ({}):", snap.workspace_files.len()),
                Style::default().fg(st.muted()),
            )));
            for f in snap.workspace_files.iter().take(6) {
                empty_lines.push(Line::from(vec![
                    Span::raw("  "),
                    st.doc_chip(&f.rel_path),
                    Span::raw(format!(" {} ", f.rel_path)),
                    Span::styled(format_bytes(f.size_bytes), Style::default().fg(st.muted())),
                ]));
            }
        }
        let empty = Paragraph::new(empty_lines)
            .block(st.pane_block("Staged Files (0)", false))
            .wrap(Wrap { trim: false });
        frame.render_widget(empty, cols[1]);
    } else {
        let rows: Vec<Row<'_>> = snap
            .staged
            .iter()
            .enumerate()
            .map(|(idx, (path, entry))| {
                let s = entry.state.as_str();
                let is_sel = idx == app.staged_idx;
                let row_st = if is_sel {
                    st.selection_style()
                } else {
                    Style::default()
                };
                let state_st = if is_sel {
                    row_st
                } else {
                    Style::default().fg(st.muted())
                };
                Row::new(vec![
                    Cell::from(Line::from(vec![
                        st.doc_chip(path),
                        Span::styled(format!(" {path}"), row_st),
                    ])),
                    Cell::from(Span::styled(entry.kind.clone(), row_st)),
                    Cell::from(Span::styled(entry.blocks.to_string(), row_st)),
                    Cell::from(Span::styled(s[..s.len().min(10)].to_owned(), state_st)),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Min(28),
                Constraint::Length(12),
                Constraint::Length(6),
                Constraint::Length(10),
            ],
        )
        .header(
            Row::new(["Document", "Kind", "Blocks", "State"]).style(
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(st.pane_block(format!("Staged Files ({})", snap.staged.len()), true));
        let mut state = TableState::default().with_selected(Some(app.staged_idx));
        frame.render_stateful_widget(table, cols[1], &mut state);
    }
}

fn render_history(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let snap = &app.snapshot;
    if snap.commits.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No commits on this branch yet.",
                Style::default().fg(st.muted()),
            )),
            Line::from(""),
            Line::from(vec![
                Span::raw("  Stage files on Overview ("),
                Span::styled(
                    "[a]",
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(") and commit ("),
                Span::styled(
                    "[c]",
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(") to build signed history."),
            ]),
        ])
        .block(st.pane_block(format!("History ({})", snap.branch), true));
        frame.render_widget(empty, area);
        return;
    }

    let cols = split_two(area, 48, 52);

    let items: Vec<ListItem<'_>> = snap
        .commits
        .iter()
        .map(|c| {
            let short = &c.address[..c.address.len().min(10)];
            let first = c.message.lines().next().unwrap_or("");
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{short} "),
                    Style::default().fg(st.warn()).add_modifier(Modifier::BOLD),
                ),
                Span::raw(first.to_owned()),
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(st.pane_block(
            format!("Commits ({}) · ✓ hash-chained", snap.commits.len()),
            true,
        ))
        .highlight_style(st.selection_style())
        .highlight_symbol("› ");
    let mut list_state = ListState::default().with_selected(Some(app.history_idx));
    frame.render_stateful_widget(list, cols[0], &mut list_state);

    let detail_lines = if let Some(c) = snap.commits.get(app.history_idx) {
        let mut lines = vec![
            Line::from(vec![
                Span::styled(
                    format!("{:<13} ", "Commit"),
                    Style::default().fg(st.muted()),
                ),
                Span::styled(c.address.clone(), Style::default().fg(st.warn())),
            ]),
            kv_line("Date", c.date.clone(), st),
            kv_line("Author key", c.author_key.clone(), st),
            kv_line(
                "Parents",
                if c.parents.is_empty() {
                    "(root commit)".into()
                } else {
                    c.parents
                        .iter()
                        .map(|p| &p[..p.len().min(12)])
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                st,
            ),
            Line::from(vec![
                Span::styled(
                    format!("{:<13} ", "Signature"),
                    Style::default().fg(st.muted()),
                ),
                st.pill(PillKind::Ok, "✓ signed commit"),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "Message",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            )),
        ];
        for msg_line in c.message.lines() {
            lines.push(Line::from(format!("  {msg_line}")));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Files ({})", c.files.len()),
            Style::default()
                .fg(st.accent())
                .add_modifier(Modifier::BOLD),
        )));
        for f in &c.files {
            lines.push(Line::from(vec![
                Span::raw("  "),
                st.doc_chip(f),
                Span::raw(format!(" {f}")),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Press ", Style::default().fg(st.muted())),
            Span::styled(
                "[d]",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" or ", Style::default().fg(st.muted())),
            Span::styled(
                "Enter",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                " to inspect block-level diff.",
                Style::default().fg(st.muted()),
            ),
        ]));
        lines
    } else {
        vec![Line::from("Select a commit to preview.")]
    };

    let preview = Paragraph::new(detail_lines)
        .block(st.pane_block("Commit Preview", false))
        .wrap(Wrap { trim: false });
    frame.render_widget(preview, cols[1]);
}

fn render_diff(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let Some(ref diff) = app.diff else {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No commit diff loaded yet.",
                Style::default().fg(st.muted()),
            )),
            Line::from(""),
            Line::from(vec![
                Span::raw("  Open "),
                Span::styled(
                    "[2 History]",
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" and press "),
                Span::styled(
                    "[d]",
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" or "),
                Span::styled(
                    "Enter",
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" on any commit to inspect block-level changes."),
            ]),
        ])
        .block(st.pane_block("Block Diff", true));
        frame.render_widget(empty, area);
        return;
    };

    let Some(file) = diff.files.get(diff.file_idx) else {
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5)])
        .split(area);

    let effective_mode = if area.width < 76 {
        DiffMode::Unified
    } else {
        diff.mode
    };
    let file_counter = if diff.files.len() > 1 {
        format!(" ({}/{})", diff.file_idx + 1, diff.files.len())
    } else {
        String::new()
    };
    let summary_pill = if file.is_identical {
        st.pill(PillKind::Neutral, &file.summary)
    } else {
        st.pill(PillKind::Info, &file.summary)
    };
    let header = Paragraph::new(Line::from(vec![
        Span::raw(" "),
        st.doc_chip(&file.path),
        Span::styled(
            format!(" {}{file_counter} ", file.path),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("{} → {}  ", file.from_short, file.to_short),
            Style::default().fg(st.muted()),
        ),
        summary_pill,
        Span::raw(" "),
        st.pill(PillKind::Neutral, effective_mode.label()),
    ]))
    .block(st.pane_block(
        format!("Diff · {} ({})", diff.commit_short, diff.commit_message),
        false,
    ));
    frame.render_widget(header, chunks[0]);

    let body_lines: Vec<Line<'static>> = match effective_mode {
        DiffMode::Unified => file
            .unified_lines
            .iter()
            .map(|l| style_unified_line(l, st))
            .collect(),
        DiffMode::Split => build_split_lines(
            &file.unified_lines,
            chunks[1].width.saturating_sub(2) as usize,
            st,
        ),
    };

    let diff_widget = Paragraph::new(body_lines)
        .block(st.pane_block(
            format!(
                "{} view (s: toggle split/unified, f: next file)",
                effective_mode.label()
            ),
            true,
        ))
        .scroll((diff.scroll, 0));
    frame.render_widget(diff_widget, chunks[1]);
}

fn style_unified_line(line: &str, st: &TuiStyle) -> Line<'static> {
    if line.starts_with("+++") || line.starts_with("---") {
        Line::from(Span::styled(
            line.to_owned(),
            Style::default().fg(st.muted()),
        ))
    } else if line.starts_with("@@") {
        Line::from(Span::styled(
            line.to_owned(),
            Style::default()
                .fg(st.accent())
                .add_modifier(Modifier::BOLD),
        ))
    } else if line.starts_with('+') {
        Line::from(Span::styled(line.to_owned(), st.diff_add_style()))
    } else if let Some(rest) = line.strip_prefix('-') {
        Line::from(Span::styled(format!("−{rest}"), st.diff_del_style()))
    } else {
        Line::from(Span::raw(line.to_owned()))
    }
}

fn build_split_lines(unified: &[String], inner_width: usize, st: &TuiStyle) -> Vec<Line<'static>> {
    let half = inner_width.saturating_sub(3) / 2;
    if half < 16 {
        return unified.iter().map(|l| style_unified_line(l, st)).collect();
    }
    let mut out = Vec::new();
    let mut dels: Vec<&str> = Vec::new();
    let mut adds: Vec<&str> = Vec::new();

    let flush_pairs = |dels: &mut Vec<&str>, adds: &mut Vec<&str>, out: &mut Vec<Line<'static>>| {
        let n = dels.len().max(adds.len());
        for i in 0..n {
            let left = dels
                .get(i)
                .copied()
                .map(|s| format!("−{}", s.strip_prefix('-').unwrap_or(s)));
            let right = adds.get(i).copied().map(|s| s.to_owned());
            let left_span = match left {
                Some(s) => Span::styled(fit_cell(&s, half), st.diff_del_style()),
                None => Span::raw(" ".repeat(half)),
            };
            let right_span = match right {
                Some(s) => Span::styled(fit_cell(&s, half), st.diff_add_style()),
                None => Span::raw(" ".repeat(half)),
            };
            out.push(Line::from(vec![
                left_span,
                Span::styled(" │ ", Style::default().fg(st.border())),
                right_span,
            ]));
        }
        dels.clear();
        adds.clear();
    };

    for line in unified {
        if line.starts_with("---") || line.starts_with("+++") {
            flush_pairs(&mut dels, &mut adds, &mut out);
            out.push(Line::from(Span::styled(
                line.clone(),
                Style::default().fg(st.muted()),
            )));
        } else if line.starts_with("@@") {
            flush_pairs(&mut dels, &mut adds, &mut out);
            out.push(Line::from(Span::styled(
                line.clone(),
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            )));
        } else if line.starts_with('-') {
            dels.push(line.as_str());
        } else if line.starts_with('+') {
            adds.push(line.as_str());
        } else {
            flush_pairs(&mut dels, &mut adds, &mut out);
            let cell = fit_cell(line, half);
            out.push(Line::from(vec![
                Span::raw(cell.clone()),
                Span::styled(" │ ", Style::default().fg(st.border())),
                Span::raw(cell),
            ]));
        }
    }
    flush_pairs(&mut dels, &mut adds, &mut out);
    out
}

fn fit_cell(text: &str, width: usize) -> String {
    let mut chars = text.chars();
    let taken: String = chars.by_ref().take(width).collect();
    if chars.next().is_some() && width > 1 {
        let mut trunc: String = taken.chars().take(width - 1).collect();
        trunc.push('…');
        trunc
    } else {
        let pad = width.saturating_sub(taken.chars().count());
        format!("{taken}{}", " ".repeat(pad))
    }
}

fn render_projects(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let cols = split_two(area, 48, 52);
    let snap = &app.snapshot;

    let left_lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{:<15} ", "Server"),
                Style::default().fg(st.muted()),
            ),
            match snap.server_url.as_deref() {
                Some(u) => st.pill(PillKind::Info, u),
                None => st.pill(PillKind::Neutral, "not configured · press [l]"),
            },
        ]),
        kv_line("Current folder", snap.cwd.display().to_string(), st),
        kv_line(
            "Project UUID",
            snap.project
                .map(|u| u.to_string())
                .unwrap_or_else(|| "none".into()),
            st,
        ),
        kv_line("Active branch", snap.branch.clone(), st),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "[C] ",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Clone a remote project by UUID"),
        ]),
        Line::from(vec![
            Span::styled(
                "[f] ",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Fetch live server files & recent team activity"),
        ]),
        Line::from(vec![
            Span::styled(
                "[s] ",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Sync current branch with remote"),
        ]),
        Line::from(vec![
            Span::styled(
                "[l] ",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Sign in / switch server"),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(left_lines)
            .block(st.pane_block("Project & Remote", true))
            .wrap(Wrap { trim: false }),
        cols[0],
    );

    let right_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(cols[1]);

    let rows: Vec<Row<'_>> = snap
        .branches
        .iter()
        .map(|(name, commit)| {
            let marker = if name == &snap.branch { "●" } else { " " };
            Row::new(vec![
                Cell::from(format!("{marker} {name}")),
                Cell::from(Span::styled(
                    commit[..commit.len().min(12)].to_owned(),
                    Style::default().fg(st.warn()),
                )),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [Constraint::Percentage(55), Constraint::Percentage(45)],
    )
    .header(
        Row::new(["Branch", "Head"]).style(
            Style::default()
                .fg(st.accent())
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(st.pane_block(format!("Local Branches ({})", snap.branches.len()), false));
    frame.render_widget(table, right_chunks[0]);

    let server_lines = if !snap.server_loaded {
        vec![
            Line::from(""),
            Line::from(Span::styled(
                if snap.signed_in && snap.project.is_some() {
                    "  Press [f] to fetch server files and team activity."
                } else {
                    "  Sign in ([l]) and open/clone a project to browse server files."
                },
                Style::default().fg(st.muted()),
            )),
        ]
    } else {
        let mut lines = Vec::new();
        if snap.server_files.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No files returned for this project.",
                Style::default().fg(st.muted()),
            )));
        } else {
            for f in snap.server_files.iter().take(6) {
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    st.doc_chip(&f.title),
                    Span::raw(format!(" {} ", f.title)),
                    st.pill(PillKind::Neutral, &f.role),
                ]));
            }
        }
        if !snap.team_activity.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " Recent team activity:",
                Style::default()
                    .fg(st.accent())
                    .add_modifier(Modifier::BOLD),
            )));
            for ev in snap.team_activity.iter().take(4) {
                let badge = if ev.by_agent {
                    st.pill(PillKind::Agent, "agent")
                } else {
                    st.pill(PillKind::Neutral, &ev.actor_name)
                };
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    badge,
                    Span::raw(format!(" {} {}", ev.document_title, ev.summary)),
                ]));
            }
        }
        lines
    };
    frame.render_widget(
        Paragraph::new(server_lines)
            .block(st.pane_block(
                format!("Server Files ({}) & Activity", snap.server_files.len()),
                false,
            ))
            .wrap(Wrap { trim: false }),
        right_chunks[1],
    );
}

fn render_agents(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let rows: Vec<Row<'_>> = app
        .snapshot
        .agents
        .iter()
        .map(|a| {
            let status_span = if a.connected {
                if a.write_enabled {
                    st.pill(PillKind::Warn, "connected (write)")
                } else {
                    st.pill(PillKind::Agent, "connected (read-only)")
                }
            } else if a.installed {
                st.pill(PillKind::Info, "detected")
            } else {
                Span::styled(" not found ", Style::default().fg(st.muted()))
            };
            let cfg = a
                .config_path
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "—".into());
            Row::new(vec![
                Cell::from(Span::styled(
                    a.client,
                    Style::default().add_modifier(Modifier::BOLD),
                )),
                Cell::from(a.name),
                Cell::from(Line::from(status_span)),
                Cell::from(Span::styled(cfg, Style::default().fg(st.muted()))),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(16),
            Constraint::Length(25),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(["Client", "Name", "Status", "Config"]).style(
            Style::default()
                .fg(st.accent())
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(st.pane_block(
        "AI Agent Connectors (Enter: connect RO · A: connect all · x: disconnect)",
        true,
    ))
    .row_highlight_style(st.selection_style());

    let mut state = TableState::default().with_selected(if app.snapshot.agents.is_empty() {
        None
    } else {
        Some(app.agent_idx)
    });
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_doctor(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(4)])
        .split(area);

    let items: Vec<ListItem<'_>> = app
        .snapshot
        .doctor_checks
        .iter()
        .map(|c| {
            let pill = match c.status {
                CheckStatus::Ok => st.pill(PillKind::Ok, "ok"),
                CheckStatus::Warn => st.pill(PillKind::Warn, "warn"),
                CheckStatus::Err => st.pill(PillKind::Bad, "err"),
                CheckStatus::Info => st.pill(PillKind::Info, "info"),
            };
            ListItem::new(Line::from(vec![
                pill,
                Span::raw(" "),
                Span::styled(
                    format!("{:<15} ", c.label),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(c.detail.clone()),
            ]))
        })
        .collect();

    let list = List::new(items)
        .block(st.pane_block("Doctor Checks (r: live probe)", true))
        .highlight_style(st.selection_style())
        .highlight_symbol("› ");
    let mut state = ListState::default().with_selected(if app.snapshot.doctor_checks.is_empty() {
        None
    } else {
        Some(app.doctor_idx)
    });
    frame.render_stateful_widget(list, rows[0], &mut state);

    let fix_line = app
        .snapshot
        .doctor_checks
        .get(app.doctor_idx)
        .and_then(|c| c.fix.as_deref())
        .map(|cmd| {
            Line::from(vec![
                Span::styled(" Next: run ", Style::default().fg(st.muted())),
                Span::styled(
                    format!("`{cmd}`"),
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        })
        .unwrap_or_else(|| {
            Line::from(Span::styled(
                " ✓ No action needed for this check.",
                Style::default().fg(st.ok()),
            ))
        });
    let fix_box = Paragraph::new(fix_line).block(st.pane_block("Suggested Fix", false));
    frame.render_widget(fix_box, rows[1]);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    let mut lines = Vec::new();
    let ch = if st.profile == ColorProfile::Plain {
        "-"
    } else {
        "─"
    };
    lines.push(Line::from(Span::styled(
        ch.repeat(area.width as usize),
        Style::default().fg(st.border()),
    )));

    if let Some((kind, ref msg)) = app.banner {
        let pill = match kind {
            BannerKind::Ok => st.pill(PillKind::Ok, "ok"),
            BannerKind::Info => st.pill(PillKind::Info, "info"),
            BannerKind::Err => st.pill(PillKind::Bad, "err"),
        };
        lines.push(Line::from(vec![pill, Span::raw(format!(" {msg}"))]));
    }

    let hint_pairs: &[(&str, &str)] = if app.show_welcome {
        &[
            ("l", "sign in"),
            ("c", "clone"),
            ("i", "init"),
            ("a", "agents"),
            ("d", "doctor"),
            ("ctrl+k", "commands"),
            ("t", "theme"),
            ("q", "quit"),
        ]
    } else {
        match app.tab {
            Tab::Overview => {
                if app.snapshot.local_originals_only {
                    &[
                        ("a", "stage"),
                        ("l", "link copy"),
                        ("c", "commit"),
                        ("s", "sync"),
                        ("ctrl+k", "commands"),
                        ("t", "theme"),
                        ("?", "help"),
                        ("q", "quit"),
                    ]
                } else {
                    &[
                        ("a", "stage"),
                        ("u", "unstage"),
                        ("c", "commit"),
                        ("s", "sync"),
                        ("L", "link copy"),
                        ("ctrl+k", "commands"),
                        ("?", "help"),
                        ("q", "quit"),
                    ]
                }
            }
            Tab::History => &[
                ("↑↓", "select"),
                ("d/enter", "diff"),
                ("a", "approve"),
                ("r", "refresh"),
                ("ctrl+k", "commands"),
                ("?", "help"),
                ("q", "quit"),
            ],
            Tab::Diff => &[
                ("↑↓", "scroll"),
                ("s", "split/unified"),
                ("a", "approve"),
                ("f", "next file"),
                ("esc", "back"),
                ("q", "quit"),
            ],
            Tab::Projects => &[
                ("C", "clone"),
                ("f", "server files"),
                ("s", "sync"),
                ("l", "login"),
                ("ctrl+k", "commands"),
                ("q", "quit"),
            ],
            Tab::Agents => &[
                ("↑↓", "select"),
                ("enter", "connect RO"),
                ("A", "connect all"),
                ("x", "disconnect"),
                ("ctrl+k", "commands"),
                ("q", "quit"),
            ],
            Tab::Doctor => &[
                ("↑↓", "inspect"),
                ("r", "live probe"),
                ("ctrl+k", "commands"),
                ("t", "theme"),
                ("?", "help"),
                ("q", "quit"),
            ],
        }
    };

    let mut spans = Vec::new();
    for (idx, (k, desc)) in hint_pairs.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(" · ", Style::default().fg(st.border())));
        }
        spans.push(Span::styled(
            (*k).to_owned(),
            Style::default()
                .fg(st.accent())
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {desc}"),
            Style::default().fg(st.muted()),
        ));
    }
    lines.push(Line::from(spans));
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_prompt_modal(frame: &mut Frame<'_>, area: Rect, app: &App, st: &TuiStyle) {
    match &app.prompt {
        Prompt::StageFile { input, selected } | Prompt::LinkFile { input, selected } => {
            let is_link = matches!(app.prompt, Prompt::LinkFile { .. });
            let candidates = app.filtered_workspace_files(input);
            let popup = centered_rect(72, 16, area);
            frame.render_widget(Clear, popup);

            let block = st.modal_block(if is_link {
                "Link Your Local Copy (kept on this computer only)"
            } else {
                "Stage File (filter or type path)"
            });
            let inner = block.inner(popup);
            frame.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(2),
                    Constraint::Min(4),
                    Constraint::Length(1),
                ])
                .split(inner);

            let input_line = Line::from(vec![
                Span::styled(" Path / filter: ", Style::default().fg(st.muted())),
                Span::styled(
                    format!("{input}_"),
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                ),
            ]);
            frame.render_widget(Paragraph::new(input_line), chunks[0]);

            if candidates.is_empty() {
                let msg = if input.trim().is_empty() {
                    " No supported documents found in this folder — type a relative path."
                } else {
                    " No matching file in scan — press Enter to stage typed path directly."
                };
                frame.render_widget(
                    Paragraph::new(Line::from(Span::styled(
                        msg,
                        Style::default().fg(st.muted()),
                    ))),
                    chunks[1],
                );
            } else {
                let items: Vec<ListItem<'_>> = candidates
                    .iter()
                    .map(|f| {
                        let mut spans = vec![
                            st.doc_chip(&f.rel_path),
                            Span::raw(format!(" {} ", f.rel_path)),
                            Span::styled(
                                format_bytes(f.size_bytes),
                                Style::default().fg(st.muted()),
                            ),
                        ];
                        if f.staged {
                            spans.push(Span::raw(" "));
                            spans.push(st.pill(PillKind::Ok, "staged"));
                        }
                        ListItem::new(Line::from(spans))
                    })
                    .collect();
                let list = List::new(items)
                    .highlight_style(st.selection_style())
                    .highlight_symbol("› ");
                let mut state = ListState::default().with_selected(Some(*selected));
                frame.render_stateful_widget(list, chunks[1], &mut state);
            }

            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    " ↑↓ select · Enter stage · Esc cancel",
                    Style::default().fg(st.muted()),
                ))),
                chunks[2],
            );
        }
        Prompt::CommandPalette { query, selected } => {
            let matches = App::filtered_palette_commands(query);
            let popup = centered_rect(82, 17, area);
            frame.render_widget(Clear, popup);

            let block = st.modal_block("Command Palette");
            let inner = block.inner(popup);
            frame.render_widget(block, popup);

            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(2),
                    Constraint::Min(4),
                    Constraint::Length(1),
                ])
                .split(inner);

            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(
                        " › ",
                        Style::default()
                            .fg(st.accent())
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("{query}_"),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                ])),
                chunks[0],
            );

            let items: Vec<ListItem<'_>> = matches
                .iter()
                .map(|c| {
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!(" {:<31} ", c.label),
                            Style::default().add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("[{}] ", c.shortcut),
                            Style::default().fg(st.accent()),
                        ),
                        Span::styled(c.hint, Style::default().fg(st.muted())),
                    ]))
                })
                .collect();
            let list = List::new(items)
                .highlight_style(st.selection_style())
                .highlight_symbol("▸");
            let mut state = ListState::default().with_selected(if matches.is_empty() {
                None
            } else {
                Some(*selected)
            });
            frame.render_stateful_widget(list, chunks[1], &mut state);

            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    " ↑↓ navigate · Enter run · Esc close",
                    Style::default().fg(st.muted()),
                ))),
                chunks[2],
            );
        }
        Prompt::Help => {
            let popup = centered_rect(68, 17, area);
            frame.render_widget(Clear, popup);
            let rows = [
                (
                    "1 - 6 / Tab",
                    "Switch between Overview, History, Diff, Projects, AI Agents, Doctor",
                ),
                ("Ctrl+K or :", "Open floating Command Palette"),
                ("j / k / ↑ / ↓", "Move selection or scroll diff"),
                (
                    "a / u / c / s",
                    "Stage file picker, unstage all, commit, sync (Overview)",
                ),
                (
                    "d / Enter",
                    "Open block-level Diff from History; toggle split/unified with s",
                ),
                (
                    "f / C",
                    "Fetch live server files & activity / Clone project (Projects)",
                ),
                (
                    "Enter / A / x",
                    "Connect agent RO / Connect all detected / Disconnect (AI Agents)",
                ),
                (
                    "r / t",
                    "Refresh (live probe on Doctor) / Cycle theme (auto/dark/light)",
                ),
                (
                    "l / ? / q",
                    "Browser sign-in / Help / Quit (Esc returns from Diff)",
                ),
            ];
            let mut lines = vec![Line::from("")];
            for (k, desc) in rows {
                lines.push(Line::from(vec![
                    Span::styled(
                        format!("  {k:<15} "),
                        Style::default()
                            .fg(st.accent())
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(desc),
                ]));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "  Press Esc or ? to close.",
                Style::default().fg(st.muted()),
            )));
            frame.render_widget(
                Paragraph::new(lines)
                    .block(st.modal_block("Keyboard Shortcuts"))
                    .wrap(Wrap { trim: false }),
                popup,
            );
        }
        Prompt::CommitMessage { input } => {
            let popup = centered_rect(64, 7, area);
            frame.render_widget(Clear, popup);
            let body = vec![
                Line::from(" Commit message:"),
                Line::from(Span::styled(
                    format!(" › {input}_"),
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    " Enter: sign & commit · Esc: cancel",
                    Style::default().fg(st.muted()),
                )),
            ];
            frame.render_widget(
                Paragraph::new(body)
                    .block(st.modal_block("Commit Staged Files"))
                    .wrap(Wrap { trim: false }),
                popup,
            );
        }
        Prompt::LoginUrl { input } => {
            let popup = centered_rect(64, 7, area);
            frame.render_widget(Clear, popup);
            let body = vec![
                Line::from(" Dynodoc server URL:"),
                Line::from(Span::styled(
                    format!(" › {input}_"),
                    Style::default()
                        .fg(st.accent())
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    " Enter: start browser login · Esc: cancel",
                    Style::default().fg(st.muted()),
                )),
            ];
            frame.render_widget(
                Paragraph::new(body)
                    .block(st.modal_block("Sign In With Browser"))
                    .wrap(Wrap { trim: false }),
                popup,
            );
        }
        Prompt::CloneProject {
            url,
            project,
            dir,
            field,
        } => {
            let popup = centered_rect(66, 10, area);
            frame.render_widget(Clear, popup);
            let marker = |idx: usize, val: &str| {
                if *field == idx {
                    Span::styled(
                        format!("› {val}_"),
                        Style::default()
                            .fg(st.accent())
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    Span::raw(format!("  {val}"))
                }
            };
            let body = vec![
                Line::from(vec![Span::raw(" Server URL:   "), marker(0, url)]),
                Line::from(vec![Span::raw(" Project UUID: "), marker(1, project)]),
                Line::from(vec![Span::raw(" Folder (opt): "), marker(2, dir)]),
                Line::from(""),
                Line::from(Span::styled(
                    " Tab: next field · Enter: clone · Esc: cancel",
                    Style::default().fg(st.muted()),
                )),
            ];
            frame.render_widget(
                Paragraph::new(body)
                    .block(st.modal_block("Clone Project"))
                    .wrap(Wrap { trim: false }),
                popup,
            );
        }
        Prompt::None => {}
    }
}

fn kv_line(key: &str, value: String, st: &TuiStyle) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{key:<13} "), Style::default().fg(st.muted())),
        Span::raw(value),
    ])
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let width = ((area.width as u32 * percent_x as u32) / 100)
        .clamp(40.min(area.width as u32), area.width as u32) as u16;
    let h = height.min(area.height);
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, width, h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn sample_snapshot(with_setup: bool) -> WorkspaceSnapshot {
        WorkspaceSnapshot {
            cwd: PathBuf::from("/workspace"),
            server_url: with_setup.then(|| "https://app.dynodoc.online/".into()),
            signed_in: with_setup,
            key_path: with_setup.then(|| PathBuf::from("/keys/device.key")),
            key_protection: with_setup.then(|| "keystore:windows-dpapi".into()),
            key_fingerprint: with_setup.then(|| "1111-2222-3333-4444".into()),
            agent_key_path: None,
            agent_key_protection: None,
            repo_path: with_setup.then(|| PathBuf::from("/workspace/.dynodoc/repo.sqlite")),
            project: with_setup
                .then(|| Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap()),
            branch: "main".into(),
            head_commit: with_setup.then(|| "a".repeat(64)),
            branches: if with_setup {
                vec![("main".into(), "a".repeat(64))]
            } else {
                vec![]
            },
            staged: vec![],
            workspace_files: if with_setup {
                vec![
                    WorkspaceFile {
                        rel_path: "contract.docx".into(),
                        size_bytes: 24_576,
                        staged: false,
                    },
                    WorkspaceFile {
                        rel_path: "budget.xlsx".into(),
                        size_bytes: 12_288,
                        staged: false,
                    },
                ]
            } else {
                vec![]
            },
            commits: if with_setup {
                vec![
                    CommitSummary {
                        address: "a".repeat(64),
                        parents: vec!["b".repeat(64)],
                        author_key: "c".repeat(64),
                        date: "2026-12-17 12:00 UTC".into(),
                        message: "Second draft".into(),
                        files: vec!["report.docx".into()],
                    },
                    CommitSummary {
                        address: "b".repeat(64),
                        parents: vec![],
                        author_key: "c".repeat(64),
                        date: "2026-12-16 10:00 UTC".into(),
                        message: "Initial draft".into(),
                        files: vec!["notes.md".into()],
                    },
                ]
            } else {
                vec![]
            },
            agents: vec![
                AgentStatus {
                    client: "cursor",
                    name: "Cursor",
                    installed: true,
                    connected: false,
                    write_enabled: false,
                    config_path: Some(PathBuf::from("/home/user/.cursor/mcp.json")),
                },
                AgentStatus {
                    client: "codex",
                    name: "OpenAI Codex",
                    installed: true,
                    connected: true,
                    write_enabled: false,
                    config_path: Some(PathBuf::from("/home/user/.codex/config.toml")),
                },
            ],
            doctor_checks: vec![
                Check {
                    id: "cli_version",
                    label: "CLI",
                    status: CheckStatus::Ok,
                    detail: "dynodoc v0.3.0".into(),
                    fix: None,
                },
                Check {
                    id: "remote",
                    label: "Remote",
                    status: CheckStatus::Warn,
                    detail: "no remote server configured".into(),
                    fix: Some("dynodoc login".into()),
                },
            ],
            server_files: vec![],
            team_activity: vec![],
            server_loaded: false,
            local_originals_only: false,
            linked_bases: 0,
        }
    }

    #[test]
    fn welcome_screen_renders_zero_setup_actions_when_unconfigured() {
        let app = App::new(sample_snapshot(false));
        assert!(app.show_welcome);

        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();
        terminal.draw(|f| draw(f, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Dynodoc"), "{text}");
        assert!(text.contains("╭"), "expected rounded borders: {text}");
        assert!(text.contains("Sign in with browser"), "{text}");
        assert!(text.contains("Clone project"), "{text}");
        assert!(text.contains("Run doctor"), "{text}");
        assert!(text.contains("Connect AI agent"), "{text}");
    }

    #[test]
    fn tabs_navigation_history_diff_projects_agents_and_doctor_render_headlessly() {
        let mut app = App::new(sample_snapshot(true));
        app.color_profile = ColorProfile::TrueColor;
        assert!(!app.show_welcome);
        assert_eq!(app.tab, Tab::Overview);

        let mut terminal = Terminal::new(TestBackend::new(115, 32)).unwrap();

        // 1. Overview (with detected workspace docs + document chips)
        terminal.draw(|f| draw(f, &app)).unwrap();
        let overview = buffer_text(&terminal);
        assert!(overview.contains("signed in"), "{overview}");
        assert!(overview.contains("Workspace"), "{overview}");
        assert!(overview.contains("contract.docx"), "{overview}");
        assert!(overview.contains(" W "), "{overview}");

        // 2. History + arrow navigation + diff jump
        app.handle_key(key(KeyCode::Char('2')));
        assert_eq!(app.tab, Tab::History);
        terminal.draw(|f| draw(f, &app)).unwrap();
        let hist1 = buffer_text(&terminal);
        assert!(hist1.contains("Second draft"), "{hist1}");
        assert!(hist1.contains("report.docx"), "{hist1}");
        assert_eq!(
            app.handle_key(key(KeyCode::Char('d'))),
            PendingAction::LoadCommitDiff(0)
        );

        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.history_idx, 1);
        terminal.draw(|f| draw(f, &app)).unwrap();
        let hist2 = buffer_text(&terminal);
        assert!(hist2.contains("Initial draft"), "{hist2}");
        assert!(hist2.contains("notes.md"), "{hist2}");

        // 3. Diff tab (split + unified toggle)
        app.diff = Some(CommitDiffState {
            commit_short: "aaaaaaaaaa".into(),
            commit_message: "Second draft".into(),
            files: vec![FileDiffView {
                path: "report.docx".into(),
                from_short: "bbbbbbbbbb".into(),
                to_short: "aaaaaaaaaa".into(),
                is_identical: false,
                summary: "1 block changed".into(),
                unified_lines: vec![
                    "@@ -1 +1 @@".into(),
                    "-Invoices payable in 30 days.".into(),
                    "+Invoices payable in 45 days.".into(),
                ],
            }],
            file_idx: 0,
            scroll: 0,
            mode: DiffMode::Split,
        });
        app.handle_key(key(KeyCode::Char('3')));
        assert_eq!(app.tab, Tab::Diff);
        terminal.draw(|f| draw(f, &app)).unwrap();
        let split_text = buffer_text(&terminal);
        assert!(split_text.contains("30 days"), "{split_text}");
        assert!(split_text.contains("45 days"), "{split_text}");
        assert!(split_text.contains("split"), "{split_text}");
        app.handle_key(key(KeyCode::Char('s')));
        terminal.draw(|f| draw(f, &app)).unwrap();
        assert!(buffer_text(&terminal).contains("unified"));

        // 4. Projects
        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.tab, Tab::Projects);
        terminal.draw(|f| draw(f, &app)).unwrap();
        let proj = buffer_text(&terminal);
        assert!(proj.contains("Local Branches"), "{proj}");
        assert_eq!(
            app.handle_key(key(KeyCode::Char('f'))),
            PendingAction::FetchServerOverview
        );

        // 5. AI Agents connect, connect-all & disconnect actions
        app.handle_key(key(KeyCode::Right));
        assert_eq!(app.tab, Tab::Agents);
        terminal.draw(|f| draw(f, &app)).unwrap();
        let agents = buffer_text(&terminal);
        assert!(agents.contains("Cursor"), "{agents}");
        assert!(agents.contains("connected (read-only)"), "{agents}");
        assert_eq!(
            app.handle_key(key(KeyCode::Enter)),
            PendingAction::ConnectAgent("cursor".into())
        );
        assert_eq!(
            app.handle_key(key(KeyCode::Char('A'))),
            PendingAction::ConnectAllAgents
        );
        app.handle_key(key(KeyCode::Down));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('x'))),
            PendingAction::DisconnectAgent("codex".into())
        );

        // 6. Doctor tab renders checks and fix command
        assert_eq!(
            app.handle_key(key(KeyCode::Char('6'))),
            PendingAction::RefreshDoctorLive
        );
        assert_eq!(app.tab, Tab::Doctor);
        app.handle_key(key(KeyCode::Down));
        terminal.draw(|f| draw(f, &app)).unwrap();
        let doc = buffer_text(&terminal);
        assert!(doc.contains("Doctor Checks"), "{doc}");
        assert!(doc.contains("dynodoc login"), "{doc}");
    }

    #[test]
    fn interactive_file_picker_command_palette_help_and_narrow_layout_work() {
        let mut app = App::new(sample_snapshot(true));
        app.color_profile = ColorProfile::TrueColor;
        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();

        // Pick second discovered file via Down + Enter
        app.handle_key(key(KeyCode::Char('a')));
        app.handle_key(key(KeyCode::Down));
        terminal.draw(|f| draw(f, &app)).unwrap();
        let picker = buffer_text(&terminal);
        assert!(picker.contains("Stage File"), "{picker}");
        assert!(picker.contains("budget.xlsx"), "{picker}");
        assert_eq!(
            app.handle_key(key(KeyCode::Enter)),
            PendingAction::StageFile("budget.xlsx".into())
        );

        // Typing a custom path not in discovered files stages that literal path
        app.handle_key(key(KeyCode::Char('a')));
        for ch in "notes.md".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        assert_eq!(
            app.handle_key(key(KeyCode::Enter)),
            PendingAction::StageFile("notes.md".into())
        );

        // Command palette via Ctrl+K filters and executes commands
        app.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL));
        for ch in "sync".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        terminal.draw(|f| draw(f, &app)).unwrap();
        assert!(buffer_text(&terminal).contains("Command Palette"));
        assert_eq!(app.handle_key(key(KeyCode::Enter)), PendingAction::Sync);

        // Help modal opens on `?` and closes on Esc without quitting
        app.handle_key(key(KeyCode::Char('?')));
        terminal.draw(|f| draw(f, &app)).unwrap();
        assert!(buffer_text(&terminal).contains("Keyboard Shortcuts"));
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.prompt, Prompt::None);
        assert!(!app.should_quit);

        // Theme toggle cycles Auto -> Dark -> Light -> Auto
        let initial_mode = app.theme_mode;
        app.handle_key(key(KeyCode::Char('t')));
        assert_ne!(app.theme_mode, initial_mode);

        // Narrow 60x24 terminal renders cleanly without panicking
        let mut narrow = Terminal::new(TestBackend::new(60, 24)).unwrap();
        for tab in Tab::ALL {
            app.tab = tab;
            narrow.draw(|f| draw(f, &app)).unwrap();
        }

        // Ctrl+C quits immediately
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit);
    }

    #[test]
    fn privacy_status_pills_and_approve_and_link_shortcuts_render_plain_english() {
        // 1. Unlinked local-originals-only workspace shows "Link local file" pill and `l link copy`.
        let mut snap = sample_snapshot(true);
        snap.local_originals_only = true;
        snap.linked_bases = 0;
        let mut app = App::new(snap);
        app.color_profile = ColorProfile::TrueColor;
        let mut terminal = Terminal::new(TestBackend::new(130, 30)).unwrap();
        terminal.draw(|f| draw(f, &app)).unwrap();
        let unlinked = buffer_text(&terminal);
        assert!(unlinked.contains("Link local file"), "{unlinked}");
        assert!(unlinked.contains("link copy"), "{unlinked}");

        // Pressing `l` on Overview opens the Link Your Local Copy picker.
        app.handle_key(key(KeyCode::Char('l')));
        terminal.draw(|f| draw(f, &app)).unwrap();
        let modal = buffer_text(&terminal);
        assert!(modal.contains("Link Your Local Copy"), "{modal}");
        assert_eq!(
            app.handle_key(key(KeyCode::Enter)),
            PendingAction::LinkFile("contract.docx".into())
        );

        // 2. Linked local-originals-only workspace shows "Protected · Local Originals Only" and "Verified".
        app.snapshot.linked_bases = 1;
        terminal.draw(|f| draw(f, &app)).unwrap();
        let linked = buffer_text(&terminal);
        assert!(
            linked.contains("Protected · Local Originals Only"),
            "{linked}"
        );
        assert!(linked.contains("Verified"), "{linked}");

        // 3. History tab exposes `a approve` and triggers ApproveCommit.
        app.handle_key(key(KeyCode::Char('2')));
        terminal.draw(|f| draw(f, &app)).unwrap();
        let hist = buffer_text(&terminal);
        assert!(hist.contains("approve"), "{hist}");
        assert_eq!(
            app.handle_key(key(KeyCode::Char('a'))),
            PendingAction::ApproveCommit(0)
        );
    }
}
