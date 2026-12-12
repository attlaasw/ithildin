//! Application state and input handling. Rendering lives in `ui`.

use crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use std::time::{Duration, Instant};

use ratatui::buffer::Buffer;
use ratatui::layout::{Position, Rect};
use tokio::sync::mpsc::UnboundedSender;

use crate::select::Selection;
use crate::signals::Signal;
use crate::theme::Theme;
use crate::tools::map::Plot;
use crate::tools::{Outbox, TabKind, Tool, ToolMsg};
use crate::ui::privacy::{PanelResult, PrivacyPanel};
use crate::ui::sudo::{SudoKey, SudoPrompt};

/// Stable identity of a tab, so results from a tool's task find their tab
/// even after other tabs close — and are dropped if theirs has closed.
pub type TabId = u64;

/// Messages delivered to the event loop over the app channel.
#[derive(Debug)]
pub enum AppMsg {
    /// A termination signal arrived; shut down gracefully.
    Quit(Signal),
    /// An update from a tool's background task.
    Tool { tab: TabId, msg: ToolMsg },
    /// Points for the map (see `Outbox::plot`).
    Plot {
        from: TabId,
        plot: Plot,
        focus: bool,
    },
    /// A short message for the status line.
    Toast(String),
    /// A tab needs root; ask for the sudo password unless it's cached.
    SudoRequest { tab: TabId, reason: String },
    /// sudo needs a password: show the prompt.
    SudoPrompt { tab: TabId, reason: String },
    /// The outcome of a sudo request, for the tab that asked (from the
    /// prompt when `from_prompt`).
    SudoResult {
        tab: TabId,
        result: Result<(), String>,
        from_prompt: bool,
    },
}

/// Clicks this close together count as a double/triple click.
const MULTI_CLICK: Duration = Duration::from_millis(400);
/// How long a status-line message stays up.
const TOAST_FOR: Duration = Duration::from_millis(4000);

pub struct Tab {
    pub id: TabId,
    pub tool: Box<dyn Tool>,
}

/// Something clickable, recorded during rendering with its screen area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hit {
    Tab(usize),
    Close(usize),
    NewTab,
    /// The privacy label in the status line.
    Privacy,
    /// The picker's frame: absorbs clicks so they don't close it.
    Picker,
    PickerItem(usize),
}

pub struct Picker {
    pub selected: usize,
}

pub struct App {
    pub tabs: Vec<Tab>,
    pub active: usize,
    /// The privacy panel (ctrl+p), when open.
    pub privacy_panel: Option<PrivacyPanel>,
    /// The sudo password prompt, when a tab asked for root.
    pub sudo_prompt: Option<SudoPrompt>,
    pub picker: Option<Picker>,
    pub theme: Theme,
    /// Last known mouse position, for hover highlights.
    pub hover: Option<Position>,
    /// Clickable regions from the last frame; later entries sit on top.
    pub hits: Vec<(Rect, Hit)>,
    /// Where the active tool was drawn in the last frame.
    pub body: Rect,
    /// Tab bar area in the last frame (scrolling over it switches tabs).
    pub tab_bar: Rect,
    /// A mouse button went down inside the body and hasn't come up yet.
    body_drag: bool,
    quit: bool,
    /// The signal that stopped us, if one did.
    quit_signal: Option<Signal>,
    /// Sender handed to tools for their tasks' updates.
    tx: UnboundedSender<AppMsg>,
    next_id: TabId,
    /// The map tab most recently looked at: where plots go.
    last_map: Option<TabId>,
    /// Each tab's latest plot, handed to maps opened afterwards.
    plots: Vec<(TabId, Plot)>,
    /// Selected text in the active tab's body (tab, selection).
    pub selection: Option<(TabId, Selection)>,
    /// Where a possible drag selection started, and whether it moved.
    select_from: Option<Position>,
    dragged: bool,
    /// Last left click: where, when, and how many in a row.
    last_click: Option<(Position, Instant, u8)>,
    /// The last frame as drawn, before the selection highlight: what
    /// selections copy from.
    pub screen: Buffer,
    toast: Option<(String, Instant)>,
}

impl App {
    pub fn new(theme: Theme, tx: UnboundedSender<AppMsg>) -> Self {
        let mut app = Self {
            tabs: Vec::new(),
            active: 0,
            privacy_panel: None,
            sudo_prompt: None,
            picker: None,
            theme,
            hover: None,
            hits: Vec::new(),
            body: Rect::default(),
            tab_bar: Rect::default(),
            body_drag: false,
            quit: false,
            quit_signal: None,
            tx,
            next_id: 0,
            last_map: None,
            plots: Vec::new(),
            selection: None,
            select_from: None,
            dragged: false,
            last_click: None,
            screen: Buffer::empty(Rect::default()),
            toast: None,
        };
        app.open(TabKind::Welcome);
        app
    }

    pub fn should_quit(&self) -> bool {
        self.quit
    }

    pub fn quit_signal(&self) -> Option<Signal> {
        self.quit_signal
    }

    pub fn active_tool(&self) -> Option<&dyn Tool> {
        self.tabs.get(self.active).map(|t| t.tool.as_ref())
    }

    pub fn handle_msg(&mut self, msg: AppMsg) {
        match msg {
            AppMsg::Quit(signal) => {
                self.quit = true;
                self.quit_signal = Some(signal);
            }
            AppMsg::Tool { tab, msg } => {
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab) {
                    t.tool.on_msg(msg);
                }
            }
            AppMsg::Plot { from, plot, focus } => self.plot(from, plot, focus),
            AppMsg::Toast(text) => self.toast(text),
            AppMsg::SudoRequest { tab, reason } => {
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    let msg = if !crate::privilege::sudo_available() {
                        AppMsg::SudoResult {
                            tab,
                            result: Err("sudo isn't installed".into()),
                            from_prompt: false,
                        }
                    } else if crate::privilege::cached().await {
                        AppMsg::SudoResult {
                            tab,
                            result: Ok(()),
                            from_prompt: false,
                        }
                    } else {
                        AppMsg::SudoPrompt { tab, reason }
                    };
                    let _ = tx.send(msg);
                });
            }
            AppMsg::SudoPrompt { tab, reason } => {
                self.picker = None;
                self.privacy_panel = None;
                self.sudo_prompt = Some(SudoPrompt::new(tab, reason));
            }
            AppMsg::SudoResult {
                tab,
                result,
                from_prompt,
            } => {
                // A wrong password keeps the prompt open to try again.
                if from_prompt
                    && let (Some(prompt), Err(e)) = (&mut self.sudo_prompt, &result)
                    && e.contains("password")
                {
                    prompt.busy = false;
                    prompt.error = Some(e.clone());
                    return;
                }
                if from_prompt {
                    self.sudo_prompt = None;
                }
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab) {
                    t.tool.sudo_result(result);
                }
            }
        }
    }

    pub fn toast(&mut self, text: impl Into<String>) {
        self.toast = Some((text.into(), Instant::now()));
    }

    /// The status-line message, while it's fresh.
    pub fn current_toast(&self) -> Option<&str> {
        self.toast
            .as_ref()
            .filter(|(_, at)| at.elapsed() < TOAST_FOR)
            .map(|(t, _)| t.as_str())
    }

    /// The selection, if it belongs to the active tab.
    pub fn active_selection(&self) -> Option<Selection> {
        let tab = self.tabs.get(self.active)?;
        self.selection
            .filter(|(id, _)| *id == tab.id)
            .map(|(_, s)| s)
    }

    fn copy_selection(&mut self) {
        let Some(sel) = self.active_selection() else {
            return;
        };
        let text = sel.text(&self.screen, self.body);
        if text.is_empty() {
            return;
        }
        let how = crate::clipboard::copy(&text);
        let shown: String = text.replace('\n', " ").chars().take(40).collect();
        let more = if text.chars().count() > 40 { "…" } else { "" };
        self.toast(format!("copied “{shown}{more}” to the {how}"));
    }

    /// Drag, double- and triple-click selection in tabs that don't use the
    /// mouse for themselves (everything but the map). Returns true if the
    /// event was a selection drag the tool shouldn't see.
    fn handle_selection(&mut self, mouse: MouseEvent, pos: Position) -> bool {
        let Some(tab) = self.tabs.get(self.active) else {
            return false;
        };
        if tab.tool.kind() == TabKind::Map {
            return false;
        }
        let tab_id = tab.id;
        match mouse.kind {
            MouseEventKind::Down(MouseButton::Left) if self.body.contains(pos) => {
                let count = match self.last_click {
                    Some((p, at, n)) if p == pos && at.elapsed() < MULTI_CLICK => n + 1,
                    _ => 1,
                };
                self.last_click = Some((pos, Instant::now(), count));
                self.select_from = Some(pos);
                self.dragged = false;
                self.selection = match count {
                    1 => None,
                    2 => Selection::word_at(&self.screen, self.body, pos).map(|s| (tab_id, s)),
                    _ => Selection::line_at(&self.screen, self.body, pos).map(|s| (tab_id, s)),
                };
                if count > 1 {
                    self.copy_selection();
                }
                false
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                let Some(anchor) = self.select_from else {
                    return false;
                };
                let b = self.body;
                let head = Position::new(
                    pos.x.clamp(b.x, b.right().saturating_sub(1)),
                    pos.y.clamp(b.y, b.bottom().saturating_sub(1)),
                );
                self.dragged = self.dragged || head != anchor;
                if self.dragged {
                    self.selection = Some((tab_id, Selection { anchor, head }));
                }
                true
            }
            MouseEventKind::Up(MouseButton::Left) => {
                let was_drag = self.select_from.take().is_some() && self.dragged;
                if was_drag {
                    self.copy_selection();
                }
                was_drag
            }
            _ => false,
        }
    }

    /// Routes a plot to the most recently used map tab (or any map tab).
    /// Without a map, a plain update is dropped; `focus` opens one.
    fn plot(&mut self, from: TabId, plot: Plot, focus: bool) {
        // Remember the latest plot of each tab for maps opened later.
        match self.plots.iter_mut().find(|(id, _)| *id == from) {
            Some((_, p)) => *p = plot.clone(),
            None => self.plots.push((from, plot.clone())),
        }
        let is_map = |t: &Tab| t.tool.kind() == TabKind::Map;
        let target = self
            .last_map
            .and_then(|id| self.tabs.iter().position(|t| t.id == id && is_map(t)))
            .or_else(|| self.tabs.iter().position(is_map));
        let index = match target {
            Some(i) => i,
            None if focus => {
                self.open(TabKind::Map);
                self.tabs.len() - 1
            }
            None => return,
        };
        self.tabs[index].tool.accept_plot(from, plot, focus);
        if focus {
            self.active = index;
            self.note_focus();
        }
    }

    /// Remembers the active tab if it's a map, so plots go where the user
    /// last looked.
    pub fn note_focus(&mut self) {
        if let Some(tab) = self.tabs.get(self.active)
            && tab.tool.kind() == TabKind::Map
        {
            self.last_map = Some(tab.id);
        }
    }

    pub fn handle_event(&mut self, event: Event) {
        match event {
            Event::Key(key) if key.kind != KeyEventKind::Release => self.handle_key(key),
            Event::Mouse(mouse) => self.handle_mouse(mouse),
            // Never paste into whatever is behind the password prompt.
            Event::Paste(_) if self.sudo_prompt.is_some() => {}
            Event::Paste(text) if self.privacy_panel.is_some() => {
                if let Some(panel) = &mut self.privacy_panel {
                    panel.handle_paste(&text);
                }
            }
            Event::Paste(text) if self.picker.is_none() => {
                if let Some(tab) = self.tabs.get_mut(self.active) {
                    tab.tool.handle_paste(&text);
                }
            }
            _ => {}
        }
        self.note_focus();
    }

    // ---- tab management -------------------------------------------------

    pub fn open(&mut self, kind: TabKind) {
        let id = self.next_id;
        self.next_id += 1;
        let outbox = Outbox::new(id, self.tx.clone());
        let mut tool = kind.create(outbox);
        // A new map shows what other tabs have already plotted.
        for (from, plot) in &self.plots {
            tool.accept_plot(*from, plot.clone(), false);
        }
        self.tabs.push(Tab { id, tool });
        self.active = self.tabs.len() - 1;
    }

    pub fn close(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        let mut tab = self.tabs.remove(index);
        tab.tool.shutdown();
        // Maps already showing its points keep them; new maps won't.
        self.plots.retain(|(id, _)| *id != tab.id);
        if self.active > index || self.active >= self.tabs.len() {
            self.active = self.active.saturating_sub(1);
        }
    }

    fn focus(&mut self, index: usize) {
        if index < self.tabs.len() {
            self.active = index;
        }
    }

    fn cycle(&mut self, forward: bool) {
        let n = self.tabs.len();
        if n > 0 {
            self.active = if forward {
                (self.active + 1) % n
            } else {
                (self.active + n - 1) % n
            };
        }
    }

    fn open_picker(&mut self) {
        self.picker = Some(Picker { selected: 0 });
    }

    fn pick(&mut self, index: usize) {
        if let Some(&kind) = TabKind::all().get(index) {
            self.picker = None;
            self.open(kind);
        }
    }

    // ---- keyboard -------------------------------------------------------

    fn handle_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);

        if ctrl && matches!(key.code, KeyCode::Char('q') | KeyCode::Char('c')) {
            self.quit = true;
            return;
        }

        if let Some(prompt) = &mut self.sudo_prompt {
            match prompt.handle_key(key) {
                SudoKey::Keep => {}
                SudoKey::Cancel => {
                    let tab = prompt.tab;
                    self.sudo_prompt = None;
                    if let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab) {
                        t.tool.sudo_result(Err("cancelled".into()));
                    }
                }
                SudoKey::Submit(password) => {
                    let (tab, tx) = (prompt.tab, self.tx.clone());
                    tokio::spawn(async move {
                        let result = crate::privilege::authenticate(password).await;
                        let _ = tx.send(AppMsg::SudoResult {
                            tab,
                            result,
                            from_prompt: true,
                        });
                    });
                }
            }
            return;
        }
        if let Some(panel) = &mut self.privacy_panel {
            if panel.handle_key(key) == PanelResult::Close {
                self.privacy_panel = None;
            }
            return;
        }
        if ctrl && key.code == KeyCode::Char('p') {
            self.picker = None;
            self.privacy_panel = Some(PrivacyPanel::open());
            return;
        }

        if let Some(picker) = &mut self.picker {
            let n = TabKind::all().len();
            match key.code {
                KeyCode::Esc => self.picker = None,
                KeyCode::Char('t') if ctrl => self.picker = None,
                KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => {
                    picker.selected = (picker.selected + n - 1) % n;
                }
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                    picker.selected = (picker.selected + 1) % n;
                }
                KeyCode::Home => picker.selected = 0,
                KeyCode::End => picker.selected = n - 1,
                KeyCode::Enter => {
                    let selected = picker.selected;
                    self.pick(selected);
                }
                KeyCode::Char(c @ '1'..='9') => {
                    let index = c as usize - '1' as usize;
                    self.pick(index);
                }
                _ => {}
            }
            return;
        }

        // Global chords: never ambiguous with text input.
        match key.code {
            KeyCode::Char('t') if ctrl => return self.open_picker(),
            KeyCode::Char('w') if ctrl => return self.close(self.active),
            KeyCode::PageDown if ctrl => return self.cycle(true),
            KeyCode::PageUp if ctrl => return self.cycle(false),
            KeyCode::Char(c @ '1'..='9') if alt => {
                return self.focus(c as usize - '1' as usize);
            }
            _ => {}
        }

        // The tool sees the key next; a tool with a text field consumes the
        // printable keys (including `+`) itself.
        if let Some(tab) = self.tabs.get_mut(self.active)
            && tab.tool.handle_key(key)
        {
            return;
        }

        // Fallbacks for keys the tool left alone.
        match key.code {
            KeyCode::Char('+') => self.open_picker(),
            KeyCode::Tab => self.cycle(true),
            KeyCode::BackTab => self.cycle(false),
            KeyCode::Right if ctrl => self.cycle(true),
            KeyCode::Left if ctrl => self.cycle(false),
            _ => {}
        }
    }

    // ---- mouse ----------------------------------------------------------

    fn hit_at(&self, pos: Position) -> Option<Hit> {
        self.hits
            .iter()
            .rev()
            .find(|(rect, _)| rect.contains(pos))
            .map(|&(_, hit)| hit)
    }

    fn handle_mouse(&mut self, mouse: MouseEvent) {
        let pos = Position::new(mouse.column, mouse.row);
        self.hover = Some(pos);
        let hit = self.hit_at(pos);

        if self.sudo_prompt.is_some() {
            return;
        }
        if let Some(panel) = &mut self.privacy_panel {
            if panel.handle_mouse(mouse) == PanelResult::Close {
                self.privacy_panel = None;
            }
            return;
        }

        if let Some(picker) = &mut self.picker {
            let n = TabKind::all().len();
            match mouse.kind {
                MouseEventKind::Down(MouseButton::Left) => match hit {
                    Some(Hit::PickerItem(i)) => self.pick(i),
                    Some(Hit::Picker) => {}
                    _ => self.picker = None,
                },
                MouseEventKind::Moved => {
                    if let Some(Hit::PickerItem(i)) = hit {
                        picker.selected = i;
                    }
                }
                MouseEventKind::ScrollUp => picker.selected = (picker.selected + n - 1) % n,
                MouseEventKind::ScrollDown => picker.selected = (picker.selected + 1) % n,
                _ => {}
            }
            return;
        }

        match (mouse.kind, hit) {
            (MouseEventKind::Down(MouseButton::Left), Some(Hit::Tab(i))) => self.focus(i),
            (MouseEventKind::Down(MouseButton::Left), Some(Hit::Close(i))) => self.close(i),
            (MouseEventKind::Down(MouseButton::Middle), Some(Hit::Tab(i) | Hit::Close(i))) => {
                self.close(i)
            }
            (MouseEventKind::Down(MouseButton::Left), Some(Hit::NewTab)) => self.open_picker(),
            (MouseEventKind::Down(MouseButton::Left), Some(Hit::Privacy)) => {
                self.privacy_panel = Some(PrivacyPanel::open());
            }
            (MouseEventKind::ScrollDown, _) if self.tab_bar.contains(pos) => self.cycle(true),
            (MouseEventKind::ScrollUp, _) if self.tab_bar.contains(pos) => self.cycle(false),
            _ => {
                if self.handle_selection(mouse, pos) {
                    return;
                }
                // Body events, and drags that began in the body (so a map
                // pan keeps going when the pointer leaves it), go to the tool.
                let in_body = self.body.contains(pos);
                let continuing = self.body_drag
                    && matches!(mouse.kind, MouseEventKind::Drag(_) | MouseEventKind::Up(_));
                if matches!(mouse.kind, MouseEventKind::Down(_)) {
                    self.body_drag = in_body;
                }
                if (in_body || continuing)
                    && let Some(tab) = self.tabs.get_mut(self.active)
                {
                    tab.tool.handle_mouse(mouse, self.body);
                }
                if matches!(mouse.kind, MouseEventKind::Up(_)) {
                    self.body_drag = false;
                }
            }
        }
    }
}
