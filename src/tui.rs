//! Built-in full-screen interactive terminal UI (`dynodoc tui`, or bare `dynodoc` on a TTY).
//!
//! Uses `ratatui` + `crossterm` with a strict terminal drop guard + panic hook so raw mode and
//! the alternate screen are always restored cleanly on exit, error, or panic.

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
use engine_core::repository::local::LocalRepository;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState,
        Tabs, Wrap,
    },
    Frame, Terminal,
};
use uuid::Uuid;

use crate::agent::AgentStatus;
use crate::doctor::{Check, CheckStatus};
use crate::stage::StagedFile;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Overview = 0,
    History = 1,
    Projects = 2,
    Agents = 3,
    Doctor = 4,
}

impl Tab {
    const ALL: [Tab; 5] = [
        Tab::Overview,
        Tab::History,
        Tab::Projects,
        Tab::Agents,
        Tab::Doctor,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::Overview => "1 Overview",
            Self::History => "2 History",
            Self::Projects => "3 Projects",
            Self::Agents => "4 AI Agents",
            Self::Doctor => "5 Doctor",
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitSummary {
    pub address: String,
    pub parents: Vec<String>,
    pub author_key: String,
    pub date: String,
    pub message: String,
    pub files: Vec<String>,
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
    pub commits: Vec<CommitSummary>,
    pub agents: Vec<AgentStatus>,
    pub doctor_checks: Vec<Check>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    None,
    StageFile {
        input: String,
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingAction {
    None,
    InitRepo,
    StageFile(String),
    Commit(String),
    Sync,
    LoginBrowser(String),
    Clone {
        url: String,
        project: String,
        dir: String,
    },
    ConnectAgent(String),
    DisconnectAgent(String),
    RefreshDoctorLive,
    RefreshAll,
}

pub struct App {
    pub snapshot: WorkspaceSnapshot,
    pub show_welcome: bool,
    pub tab: Tab,
    pub staged_idx: usize,
    pub history_idx: usize,
    pub agent_idx: usize,
    pub doctor_idx: usize,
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
            staged_idx: 0,
            history_idx: 0,
            agent_idx: 0,
            doctor_idx: 0,
            prompt: Prompt::None,
            banner: None,
            should_quit: false,
        }
    }

    pub fn set_banner(&mut self, kind: BannerKind, msg: impl Into<String>) {
        self.banner = Some((kind, msg.into()));
    }

    pub fn update_snapshot(&mut self, snapshot: WorkspaceSnapshot) {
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

    /// Handle one keyboard event and return any side-effect action to execute.
    pub fn handle_key(&mut self, key: KeyEvent) -> PendingAction {
        if key.kind != KeyEventKind::Press {
            return PendingAction::None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return PendingAction::None;
        }

        if self.prompt != Prompt::None {
            return self.handle_prompt_key(key);
        }

        if self.show_welcome {
            return self.handle_welcome_key(key);
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.should_quit = true;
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
                self.tab = Tab::Projects;
                PendingAction::None
            }
            KeyCode::Char('4') => {
                self.tab = Tab::Agents;
                PendingAction::None
            }
            KeyCode::Char('5') => {
                self.tab = Tab::Doctor;
                PendingAction::RefreshDoctorLive
            }
            KeyCode::Tab | KeyCode::Right => {
                self.tab = self.tab.next();
                if self.tab == Tab::Doctor {
                    PendingAction::RefreshDoctorLive
                } else {
                    PendingAction::None
                }
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.tab = self.tab.prev();
                if self.tab == Tab::Doctor {
                    PendingAction::RefreshDoctorLive
                } else {
                    PendingAction::None
                }
            }
            KeyCode::Char('r') => {
                if self.tab == Tab::Doctor {
                    PendingAction::RefreshDoctorLive
                } else {
                    PendingAction::RefreshAll
                }
            }
            KeyCode::Char('l') => {
                self.open_login_prompt();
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
            _ => self.handle_tab_key(key.code),
        }
    }

    fn handle_welcome_key(&mut self, key: KeyEvent) -> PendingAction {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.should_quit = true;
                PendingAction::None
            }
            KeyCode::Char('l') => {
                self.open_login_prompt();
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
                self.tab = Tab::Projects;
                PendingAction::None
            }
            KeyCode::Char('4') => {
                self.show_welcome = false;
                self.tab = Tab::Agents;
                PendingAction::None
            }
            KeyCode::Char('5') => {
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
                    };
                    PendingAction::None
                }
                KeyCode::Char('c') => {
                    self.prompt = Prompt::CommitMessage {
                        input: String::new(),
                    };
                    PendingAction::None
                }
                KeyCode::Char('s') => PendingAction::Sync,
                _ => PendingAction::None,
            },
            Tab::History => PendingAction::None,
            Tab::Projects => match code {
                KeyCode::Char('c') => {
                    self.open_clone_prompt();
                    PendingAction::None
                }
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

    fn handle_prompt_key(&mut self, key: KeyEvent) -> PendingAction {
        match key.code {
            KeyCode::Esc => {
                self.prompt = Prompt::None;
                return PendingAction::None;
            }
            KeyCode::Enter => {
                let current = std::mem::replace(&mut self.prompt, Prompt::None);
                return match current {
                    Prompt::StageFile { input } => {
                        let trimmed = input.trim().to_owned();
                        if trimmed.is_empty() {
                            self.set_banner(BannerKind::Info, "Stage cancelled (empty path).");
                            PendingAction::None
                        } else {
                            PendingAction::StageFile(trimmed)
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
                            // Advance to next field if project UUID hasn't been filled yet.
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
                    Prompt::None => PendingAction::None,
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
                Prompt::StageFile { input }
                | Prompt::CommitMessage { input }
                | Prompt::LoginUrl { input } => {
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
                Prompt::None => {}
            },
            KeyCode::Char(ch) => match &mut self.prompt {
                Prompt::StageFile { input }
                | Prompt::CommitMessage { input }
                | Prompt::LoginUrl { input } => input.push(ch),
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
                Prompt::None => {}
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
                    // Suspend raw mode / alternate screen so pairing code & browser login output are clear.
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

    if let Some(ref path) = repo_path {
        if project.is_none() {
            project = crate::repository::inspect_project(path).await.ok();
        }
        if let Some(pid) = project {
            if let Ok(repo) = LocalRepository::open(path, pid).await {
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
        commits,
        agents,
        doctor_checks,
    })
}

/// Render the full TUI frame (pure function of `&App`, tested headlessly with `TestBackend`).
pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),                                        // Header bar
            Constraint::Length(if app.show_welcome { 0 } else { 3 }),     // Tabs
            Constraint::Min(8),                                           // Main content
            Constraint::Length(if app.banner.is_some() { 3 } else { 2 }), // Banner + footer
        ])
        .split(area);

    render_header(frame, chunks[0], app);

    if app.show_welcome {
        render_welcome(frame, chunks[2], app);
    } else {
        render_tabs(frame, chunks[1], app);
        match app.tab {
            Tab::Overview => render_overview(frame, chunks[2], app),
            Tab::History => render_history(frame, chunks[2], app),
            Tab::Projects => render_projects(frame, chunks[2], app),
            Tab::Agents => render_agents(frame, chunks[2], app),
            Tab::Doctor => render_doctor(frame, chunks[2], app),
        }
    }

    render_footer(frame, chunks[3], app);

    if app.prompt != Prompt::None {
        render_prompt_modal(frame, area, &app.prompt);
    }
}

fn render_header(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let snap = &app.snapshot;
    let server = snap
        .server_url
        .as_deref()
        .unwrap_or("local (not signed in)");
    let auth_span = if snap.signed_in {
        Span::styled(
            " [signed in] ",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " [not signed in] ",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    };
    let proj_short = snap
        .project
        .map(|u| {
            let s = u.to_string();
            s[..8].to_owned()
        })
        .unwrap_or_else(|| "none".into());
    let staged_n = snap.staged.len();

    let line = Line::from(vec![
        Span::styled(
            " Dynodoc ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("v{} ", env!("CARGO_PKG_VERSION")),
            Style::default().fg(Color::DarkGray),
        ),
        Span::raw(" | "),
        Span::raw(server),
        auth_span,
        Span::raw("| "),
        Span::styled("project ", Style::default().fg(Color::DarkGray)),
        Span::raw(proj_short),
        Span::raw("  "),
        Span::styled("branch ", Style::default().fg(Color::DarkGray)),
        Span::styled(&snap.branch, Style::default().fg(Color::Cyan)),
        Span::raw("  "),
        Span::styled(
            format!("{staged_n} staged"),
            if staged_n > 0 {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        ),
    ]);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    frame.render_widget(Paragraph::new(line).block(block), area);
}

fn render_tabs(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let titles: Vec<Line<'_>> = Tab::ALL.iter().map(|t| Line::from(t.title())).collect();
    let tabs = Tabs::new(titles)
        .select(app.tab as usize)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .divider(Span::styled("  |  ", Style::default().fg(Color::DarkGray)));
    frame.render_widget(tabs, area);
}

fn render_welcome(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            "  Welcome to Dynodoc",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "  Signed document version control & read-only AI agent MCP workspace.",
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  [l] ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Sign in with browser"),
            Span::styled(
                "   (enrol device key & pin remote server)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                "  [c] ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Clone project"),
            Span::styled(
                "          (connect a remote project UUID into a folder)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                "  [i] ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Initialize local repo"),
            Span::styled(
                format!(
                    "  (create .dynodoc/repo.sqlite in {})",
                    app.snapshot.cwd.display()
                ),
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                "  [a] ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Connect AI agent"),
            Span::styled(
                "       (Claude Code, Cursor, Codex, VS Code, Windsurf, Antigravity)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                "  [d] ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Run doctor"),
            Span::styled(
                "             (check keystore, keys, remote & detected AI agents)",
                Style::default().fg(Color::DarkGray),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "  Press Enter or 1-5 to open workspace tabs directly.",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .title(" Zero-Setup Start ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(panel, area);
}

fn render_overview(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(area);

    let snap = &app.snapshot;
    let repo_str = snap
        .repo_path
        .as_deref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "not initialized (press [i])".into());
    let proj_str = snap
        .project
        .map(|u| u.to_string())
        .unwrap_or_else(|| "-".into());
    let head_str = snap
        .head_commit
        .as_deref()
        .map(|c| c[..c.len().min(12)].to_owned())
        .unwrap_or_else(|| "no commits".into());
    let remote_str = snap
        .server_url
        .clone()
        .unwrap_or_else(|| "not connected (press [l])".into());
    let key_str = match (&snap.key_path, &snap.key_protection) {
        (Some(p), Some(prot)) => {
            let fp = snap
                .key_fingerprint
                .as_deref()
                .map(|f| format!(" [{f}]"))
                .unwrap_or_default();
            format!("{} ({prot}){fp}", p.display())
        }
        _ => "none (press [l])".into(),
    };
    let agent_key_str = match (&snap.agent_key_path, &snap.agent_key_protection) {
        (Some(p), Some(prot)) => format!("{} ({prot})", p.display()),
        _ => "not enrolled (`dynodoc login --agent`)".into(),
    };

    let info_lines = vec![
        kv_line("Repository", repo_str),
        kv_line("Project", proj_str),
        kv_line("Branch", format!("{} @ {head_str}", snap.branch)),
        kv_line("Branches", snap.branches.len().to_string()),
        kv_line("Remote", remote_str),
        kv_line("Signing key", key_str),
        kv_line("Agent key", agent_key_str),
        Line::from(""),
        Line::from(vec![
            Span::styled("Quick actions: ", Style::default().fg(Color::DarkGray)),
            Span::styled("[a]", Style::default().fg(Color::Cyan)),
            Span::raw(" stage  "),
            Span::styled("[c]", Style::default().fg(Color::Cyan)),
            Span::raw(" commit  "),
            Span::styled("[s]", Style::default().fg(Color::Cyan)),
            Span::raw(" sync  "),
            Span::styled("[l]", Style::default().fg(Color::Cyan)),
            Span::raw(" login"),
        ]),
    ];
    let left = Paragraph::new(info_lines)
        .block(
            Block::default()
                .title(" Workspace ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(left, cols[0]);

    // Right: Staged files table
    if snap.staged.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No files staged.",
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(""),
            Line::from(vec![
                Span::raw("  Press "),
                Span::styled(
                    "[a]",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw(" to stage a document (.docx, .md, .odt, .xlsx, .pptx, .rtf, .html, .csv, .tsv)."),
            ]),
        ])
        .block(
            Block::default()
                .title(" Staged Files (0) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .wrap(Wrap { trim: false });
        frame.render_widget(empty, cols[1]);
    } else {
        let rows: Vec<Row<'_>> = snap
            .staged
            .iter()
            .map(|(path, entry)| {
                let s = entry.state.as_str();
                Row::new(vec![
                    Cell::from(path.clone()),
                    Cell::from(entry.kind.clone()),
                    Cell::from(entry.blocks.to_string()),
                    Cell::from(s[..s.len().min(12)].to_owned()),
                ])
            })
            .collect();
        let table = Table::new(
            rows,
            [
                Constraint::Percentage(46),
                Constraint::Percentage(20),
                Constraint::Percentage(12),
                Constraint::Percentage(22),
            ],
        )
        .header(
            Row::new(["Path", "Kind", "Blocks", "State"]).style(
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .title(format!(" Staged Files ({}) ", snap.staged.len()))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
        let mut state = TableState::default().with_selected(Some(app.staged_idx));
        frame.render_stateful_widget(table, cols[1], &mut state);
    }
}

fn render_history(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let snap = &app.snapshot;
    if snap.commits.is_empty() {
        let empty = Paragraph::new(vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No commits on this branch yet.",
                Style::default().fg(Color::DarkGray),
            )),
            Line::from(""),
            Line::from("  Stage files on Overview ([a]) and commit ([c]) to build signed history."),
        ])
        .block(
            Block::default()
                .title(format!(" History ({}) ", snap.branch))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        frame.render_widget(empty, area);
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);

    let items: Vec<ListItem<'_>> = snap
        .commits
        .iter()
        .map(|c| {
            let short = &c.address[..c.address.len().min(10)];
            let first = c.message.lines().next().unwrap_or("");
            ListItem::new(Line::from(vec![
                Span::styled(format!("{short} "), Style::default().fg(Color::Yellow)),
                Span::raw(first.to_owned()),
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .title(format!(" Commits ({}) ", snap.commits.len()))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
        )
        .highlight_symbol("> ");
    let mut list_state = ListState::default().with_selected(Some(app.history_idx));
    frame.render_stateful_widget(list, cols[0], &mut list_state);

    // Right: Commit detail preview
    let detail_lines = if let Some(c) = snap.commits.get(app.history_idx) {
        let mut lines = vec![
            kv_line("Commit", c.address.clone()),
            kv_line("Date", c.date.clone()),
            kv_line("Author", c.author_key.clone()),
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
            ),
            Line::from(""),
            Line::from(Span::styled(
                "Message:",
                Style::default().add_modifier(Modifier::BOLD),
            )),
        ];
        for msg_line in c.message.lines() {
            lines.push(Line::from(format!("  {msg_line}")));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Files ({}):", c.files.len()),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        for f in &c.files {
            lines.push(Line::from(format!("  - {f}")));
        }
        lines
    } else {
        vec![Line::from("Select a commit to preview.")]
    };

    let preview = Paragraph::new(detail_lines)
        .block(
            Block::default()
                .title(" Commit Preview ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(preview, cols[1]);
}

fn render_projects(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    let snap = &app.snapshot;
    let left_lines = vec![
        kv_line(
            "Server",
            snap.server_url
                .clone()
                .unwrap_or_else(|| "not configured (press [l])".into()),
        ),
        kv_line("Current folder", snap.cwd.display().to_string()),
        kv_line(
            "Project UUID",
            snap.project
                .map(|u| u.to_string())
                .unwrap_or_else(|| "none".into()),
        ),
        kv_line("Active branch", snap.branch.clone()),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "[C] ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Clone a remote project by UUID"),
        ]),
        Line::from(vec![
            Span::styled(
                "[s] ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Sync current branch with remote"),
        ]),
        Line::from(vec![
            Span::styled(
                "[l] ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("Sign in / switch server"),
        ]),
    ];
    frame.render_widget(
        Paragraph::new(left_lines)
            .block(
                Block::default()
                    .title(" Project & Remote ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            )
            .wrap(Wrap { trim: false }),
        cols[0],
    );

    let rows: Vec<Row<'_>> = snap
        .branches
        .iter()
        .map(|(name, commit)| {
            let marker = if name == &snap.branch { "*" } else { " " };
            Row::new(vec![
                Cell::from(format!("{marker} {name}")),
                Cell::from(commit[..commit.len().min(12)].to_owned()),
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
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .title(format!(" Local Branches ({}) ", snap.branches.len()))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(table, cols[1]);
}

fn render_agents(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let rows: Vec<Row<'_>> = app
        .snapshot
        .agents
        .iter()
        .map(|a| {
            let (status_text, style) = if a.connected {
                if a.write_enabled {
                    ("connected (write)", Style::default().fg(Color::Yellow))
                } else {
                    ("connected (read-only)", Style::default().fg(Color::Green))
                }
            } else if a.installed {
                ("detected", Style::default().fg(Color::Cyan))
            } else {
                ("not found", Style::default().fg(Color::DarkGray))
            };
            let cfg = a
                .config_path
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".into());
            Row::new(vec![
                Cell::from(a.client),
                Cell::from(a.name),
                Cell::from(status_text).style(style),
                Cell::from(cfg),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(16),
            Constraint::Length(23),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(["Client", "Name", "Status", "Config"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .title(" AI Agent Connectors (Enter/Space: connect read-only, x: disconnect) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    )
    .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));

    let mut state = TableState::default().with_selected(if app.snapshot.agents.is_empty() {
        None
    } else {
        Some(app.agent_idx)
    });
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_doctor(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(4)])
        .split(area);

    let items: Vec<ListItem<'_>> = app
        .snapshot
        .doctor_checks
        .iter()
        .map(|c| {
            let (badge, color) = match c.status {
                CheckStatus::Ok => ("[ok]  ", Color::Green),
                CheckStatus::Warn => ("[warn]", Color::Yellow),
                CheckStatus::Err => ("[err] ", Color::Red),
                CheckStatus::Info => ("[info]", Color::Cyan),
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{badge} "),
                    Style::default().fg(color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{:<15} ", c.label),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(c.detail.clone()),
            ]))
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .title(" Doctor Checks (r: run live checks) ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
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
                Span::styled("Next: run ", Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("`{cmd}`"),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
            ])
        })
        .unwrap_or_else(|| {
            Line::from(Span::styled(
                "No action needed for this check.",
                Style::default().fg(Color::Green),
            ))
        });
    let fix_box = Paragraph::new(fix_line).block(
        Block::default()
            .title(" Suggested Fix ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(fix_box, rows[1]);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let mut lines = Vec::new();
    if let Some((kind, ref msg)) = app.banner {
        let color = match kind {
            BannerKind::Ok => Color::Green,
            BannerKind::Info => Color::Cyan,
            BannerKind::Err => Color::Red,
        };
        let prefix = match kind {
            BannerKind::Ok => "[ok] ",
            BannerKind::Info => "[info] ",
            BannerKind::Err => "[err] ",
        };
        lines.push(Line::from(vec![
            Span::styled(
                prefix,
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::raw(msg.clone()),
        ]));
    }

    let keys = if app.show_welcome {
        " l Sign in  |  c Clone  |  i Init repo  |  a AI agents  |  d Doctor  |  Enter Tabs  |  q Quit"
    } else {
        match app.tab {
            Tab::Overview => {
                " a Stage  |  c Commit  |  s Sync  |  i Init  |  l Login  |  1-5 Tabs  |  r Refresh  |  q Quit"
            }
            Tab::History => " Up/Down Navigate  |  1-5 Tabs  |  r Refresh  |  q Quit",
            Tab::Projects => {
                " C Clone  |  s Sync  |  l Login  |  1-5 Tabs  |  r Refresh  |  q Quit"
            }
            Tab::Agents => {
                " Up/Down Select  |  Enter/Space Connect (read-only)  |  x Disconnect  |  1-5 Tabs  |  q Quit"
            }
            Tab::Doctor => " Up/Down Inspect  |  r Live probe  |  1-5 Tabs  |  q Quit",
        }
    };
    lines.push(Line::from(Span::styled(
        keys,
        Style::default().fg(Color::DarkGray),
    )));
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_prompt_modal(frame: &mut Frame<'_>, area: Rect, prompt: &Prompt) {
    let height = match prompt {
        Prompt::CloneProject { .. } => 10,
        _ => 6,
    };
    let popup = centered_rect(64, height, area);
    frame.render_widget(Clear, popup);

    let (title, body) = match prompt {
        Prompt::StageFile { input } => (
            " Stage File ",
            vec![
                Line::from("File path relative to working directory:"),
                Line::from(Span::styled(
                    format!("> {input}_"),
                    Style::default().fg(Color::Cyan),
                )),
                Line::from(Span::styled(
                    "Enter: stage   Esc: cancel",
                    Style::default().fg(Color::DarkGray),
                )),
            ],
        ),
        Prompt::CommitMessage { input } => (
            " Commit Staged Files ",
            vec![
                Line::from("Commit message:"),
                Line::from(Span::styled(
                    format!("> {input}_"),
                    Style::default().fg(Color::Cyan),
                )),
                Line::from(Span::styled(
                    "Enter: sign & commit   Esc: cancel",
                    Style::default().fg(Color::DarkGray),
                )),
            ],
        ),
        Prompt::LoginUrl { input } => (
            " Sign In With Browser ",
            vec![
                Line::from("Dynodoc server URL:"),
                Line::from(Span::styled(
                    format!("> {input}_"),
                    Style::default().fg(Color::Cyan),
                )),
                Line::from(Span::styled(
                    "Enter: start browser login   Esc: cancel",
                    Style::default().fg(Color::DarkGray),
                )),
            ],
        ),
        Prompt::CloneProject {
            url,
            project,
            dir,
            field,
        } => {
            let marker = |idx: usize, val: &str| {
                if *field == idx {
                    Span::styled(format!("> {val}_"), Style::default().fg(Color::Cyan))
                } else {
                    Span::raw(format!("  {val}"))
                }
            };
            (
                " Clone Project ",
                vec![
                    Line::from(vec![Span::raw("Server URL:   "), marker(0, url)]),
                    Line::from(vec![Span::raw("Project UUID: "), marker(1, project)]),
                    Line::from(vec![Span::raw("Folder (opt): "), marker(2, dir)]),
                    Line::from(""),
                    Line::from(Span::styled(
                        "Tab: next field   Enter: clone   Esc: cancel",
                        Style::default().fg(Color::DarkGray),
                    )),
                ],
            )
        }
        Prompt::None => return,
    };

    let widget = Paragraph::new(body)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(widget, popup);
}

fn kv_line(key: &str, value: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{key:<13} "), Style::default().fg(Color::DarkGray)),
        Span::raw(value),
    ])
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let width = ((area.width as u32 * percent_x as u32) / 100)
        .clamp(36.min(area.width as u32), area.width as u32) as u16;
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
        assert!(text.contains("Sign in with browser"), "{text}");
        assert!(text.contains("Clone project"), "{text}");
        assert!(text.contains("Run doctor"), "{text}");
        assert!(text.contains("Connect AI agent"), "{text}");
    }

    #[test]
    fn tabs_navigation_history_preview_agents_and_doctor_render_headlessly() {
        let mut app = App::new(sample_snapshot(true));
        assert!(!app.show_welcome);
        assert_eq!(app.tab, Tab::Overview);

        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();

        // 1. Overview
        terminal.draw(|f| draw(f, &app)).unwrap();
        let overview = buffer_text(&terminal);
        assert!(overview.contains("signed in"), "{overview}");
        assert!(overview.contains("Workspace"), "{overview}");

        // 2. History + arrow navigation
        app.handle_key(key(KeyCode::Char('2')));
        assert_eq!(app.tab, Tab::History);
        terminal.draw(|f| draw(f, &app)).unwrap();
        let hist1 = buffer_text(&terminal);
        assert!(hist1.contains("Second draft"), "{hist1}");
        assert!(hist1.contains("report.docx"), "{hist1}");

        app.handle_key(key(KeyCode::Down));
        assert_eq!(app.history_idx, 1);
        terminal.draw(|f| draw(f, &app)).unwrap();
        let hist2 = buffer_text(&terminal);
        assert!(hist2.contains("Initial draft"), "{hist2}");
        assert!(hist2.contains("notes.md"), "{hist2}");

        // 3. Projects
        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.tab, Tab::Projects);
        terminal.draw(|f| draw(f, &app)).unwrap();
        let proj = buffer_text(&terminal);
        assert!(proj.contains("Local Branches"), "{proj}");

        // 4. AI Agents connect & disconnect actions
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
        app.handle_key(key(KeyCode::Down));
        assert_eq!(
            app.handle_key(key(KeyCode::Char('x'))),
            PendingAction::DisconnectAgent("codex".into())
        );

        // 5. Doctor tab renders checks and fix command
        assert_eq!(
            app.handle_key(key(KeyCode::Char('5'))),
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
    fn inline_prompts_cancel_on_esc_and_quit_works_cleanly() {
        let mut app = App::new(sample_snapshot(true));
        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();

        // Stage prompt
        app.handle_key(key(KeyCode::Char('a')));
        for ch in "notes.md".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        terminal.draw(|f| draw(f, &app)).unwrap();
        assert!(buffer_text(&terminal).contains("Stage File"));
        assert_eq!(
            app.handle_key(key(KeyCode::Enter)),
            PendingAction::StageFile("notes.md".into())
        );

        // Commit prompt cancelled by Esc without quitting
        app.handle_key(key(KeyCode::Char('c')));
        app.handle_key(key(KeyCode::Char('H')));
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.prompt, Prompt::None);
        assert!(!app.should_quit);

        // Ctrl+C quits immediately
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app.should_quit);
    }
}
