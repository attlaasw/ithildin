//! The privacy panel (ctrl+p): choose Tor, a custom proxy or direct, see
//! whether Tor is running, start a private Tor, and verify the exit.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Position, Rect},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};

use super::form::Buttons;
use super::input::TextInput;
use super::text;
use crate::privacy::{self, Mode, TorStatus, Verify};
use crate::theme::Theme;

const START_TOR: usize = 1;
const VERIFY: usize = 2;
/// Mode rows, in order.
const ROWS: [(&str, &str); 3] = [
    (
        "tor",
        "Tor's SOCKS port; host names are resolved by Tor too",
    ),
    ("custom proxy", ""),
    ("direct", "your own connection, no proxy"),
];
const NAME_WIDTH: usize = 14;

/// What the app should do with the panel after an event.
#[derive(Debug, PartialEq, Eq)]
pub enum PanelResult {
    Keep,
    Close,
}

pub struct PrivacyPanel {
    selected: usize,
    proxy: TextInput,
    message: Option<(String, bool)>,
    area: Rect,
    rows: [Rect; 3],
    proxy_field: Rect,
    tor_buttons: Buttons,
    verify_buttons: Buttons,
    hover: Option<Position>,
}

fn mode_index(mode: &Mode) -> usize {
    match mode {
        Mode::Tor => 0,
        Mode::Proxy(_) => 1,
        Mode::Direct => 2,
    }
}

impl PrivacyPanel {
    pub fn open() -> Self {
        privacy::check_tor();
        let mode = privacy::mode();
        let mut proxy = TextInput::default();
        if let Mode::Proxy(url) = &mode {
            proxy.insert_str(url);
        }
        Self {
            selected: mode_index(&mode),
            proxy,
            message: None,
            area: Rect::default(),
            rows: [Rect::default(); 3],
            proxy_field: Rect::default(),
            tor_buttons: Buttons::default(),
            verify_buttons: Buttons::default(),
            hover: None,
        }
    }

    fn apply(&mut self) {
        let mode = match self.selected {
            0 => Mode::Tor,
            1 => match privacy::check_proxy_url(self.proxy.value()) {
                Ok(warning) => {
                    let url = self.proxy.value().trim().to_string();
                    privacy::set_mode(Mode::Proxy(url));
                    self.message = Some(match warning {
                        Some(w) => (format!("using the proxy, but {w}"), true),
                        None => ("using the proxy for ithildin's own requests".into(), false),
                    });
                    return;
                }
                Err(e) => {
                    self.message = Some((e, true));
                    return;
                }
            },
            _ => Mode::Direct,
        };
        let note = match mode {
            Mode::Tor => "requests go through Tor, and fail rather than go direct while it's down",
            _ => "requests go directly from your connection",
        };
        privacy::set_mode(mode);
        self.message = Some((note.into(), false));
    }

    fn start_tor(&mut self) {
        if privacy::tor_binary().is_some() {
            privacy::start_tor();
        } else {
            self.message = Some((
                format!("tor isn't installed: {}", privacy::install_hint()),
                true,
            ));
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> PanelResult {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Esc => return PanelResult::Close,
            KeyCode::Char('p') if ctrl => return PanelResult::Close,
            KeyCode::Up | KeyCode::BackTab => self.selected = (self.selected + 2) % 3,
            KeyCode::Down | KeyCode::Tab => self.selected = (self.selected + 1) % 3,
            KeyCode::Enter => self.apply(),
            KeyCode::Char('s') if alt => self.start_tor(),
            KeyCode::Char('v') if alt => privacy::verify(),
            _ if self.selected == 1 => {
                self.proxy.handle_key(key);
            }
            _ => {}
        }
        PanelResult::Keep
    }

    pub fn handle_paste(&mut self, text: &str) {
        self.selected = 1;
        self.proxy.insert_str(text);
    }

    pub fn handle_mouse(&mut self, event: MouseEvent) -> PanelResult {
        let pos = Position::new(event.column, event.row);
        self.hover = Some(pos);
        if event.kind != MouseEventKind::Down(MouseButton::Left) {
            return PanelResult::Keep;
        }
        if !self.area.contains(pos) {
            return PanelResult::Close;
        }
        if let Some(i) = self.rows.iter().position(|r| r.contains(pos)) {
            self.selected = i;
            if i == 1 {
                if self.proxy_field.contains(pos) {
                    self.proxy.click(pos.x - self.proxy_field.x);
                }
            } else {
                self.apply();
            }
        } else if self.tor_buttons.click(pos) == Some(START_TOR) {
            self.start_tor();
        } else if self.verify_buttons.click(pos) == Some(VERIFY) {
            privacy::verify();
        }
        PanelResult::Keep
    }

    pub fn render(&mut self, frame: &mut Frame, screen: Rect, theme: &Theme) {
        let width = 84.min(screen.width.saturating_sub(4));
        let height = 21.min(screen.height.saturating_sub(2));
        let area = Rect {
            x: screen.x + (screen.width - width) / 2,
            y: screen.y + (screen.height - height) / 2,
            width,
            height,
        };
        self.area = area;
        frame.render_widget(Clear, area);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(theme.accent())
            .title(Span::styled(" privacy ", theme.heading()))
            .title_bottom(
                Line::styled(
                    " ↑↓ choose · enter apply · alt+s start tor · alt+v verify · esc close ",
                    theme.muted(),
                )
                .centered(),
            );
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.height < 12 {
            return;
        }
        let row = |i: u16| Rect::new(inner.x + 1, inner.y + i, inner.width.saturating_sub(2), 1);

        // Mode rows.
        let current = mode_index(&privacy::mode());
        for (i, (name, desc)) in ROWS.iter().enumerate() {
            let r = row(1 + i as u16);
            self.rows[i] = r;
            let selected = i == self.selected;
            let style = if selected {
                theme.selected()
            } else {
                theme.body()
            };
            let marker = if i == current { "●" } else { "○" };
            let head = format!(" {marker} {name:<NAME_WIDTH$}");
            if selected {
                frame.render_widget(Paragraph::new(" ".repeat(r.width as usize)).style(style), r);
            }
            frame.buffer_mut().set_string(
                r.x,
                r.y,
                &head,
                if selected { style } else { theme.heading() },
            );
            let rest = Rect::new(
                r.x + head.chars().count() as u16,
                r.y,
                r.width.saturating_sub(head.chars().count() as u16 + 1),
                1,
            );
            if i == 1 {
                self.proxy_field = rest;
                let placeholder = Span::styled(
                    "socks5h://127.0.0.1:1080",
                    if selected { style } else { theme.muted() },
                );
                self.proxy.render(frame, rest, style, placeholder, selected);
            } else {
                frame.buffer_mut().set_string(
                    rest.x,
                    rest.y,
                    *desc,
                    if selected { style } else { theme.muted() },
                );
            }
        }

        // Tor status, with start/verify buttons.
        let installed = privacy::tor_binary();
        let (tor_line, tor_style, can_start) = match privacy::tor_status() {
            TorStatus::Checking => (
                format!("{} checking", super::spinner()),
                theme.muted(),
                false,
            ),
            TorStatus::Running { addr, own } => (
                format!(
                    "✓ running at {addr} ({})",
                    if own {
                        "started by ithildin"
                    } else {
                        "system service"
                    }
                ),
                theme.body(),
                false,
            ),
            TorStatus::NotRunning => ("✗ not running".into(), theme.warn(), installed.is_some()),
            TorStatus::Starting { percent } => (
                format!(
                    "{} starting {percent}% (connecting to the Tor network)",
                    super::spinner()
                ),
                theme.body(),
                false,
            ),
            TorStatus::Failed(e) => (format!("✗ {e}"), theme.warn(), installed.is_some()),
        };
        let r = row(5);
        let buf = frame.buffer_mut();
        buf.set_string(r.x, r.y, " tor    ", theme.heading());
        buf.set_string(r.x + 8, r.y, &tor_line, tor_style);
        let x = r.x + 8 + tor_line.chars().count() as u16 + 2;
        let buttons: &[(usize, &str, bool)] = if can_start {
            &[(START_TOR, "start tor for ithildin  alt+s", true)]
        } else {
            &[]
        };
        self.tor_buttons
            .render(frame, r, x, buttons, theme, self.hover);
        let r = row(6);
        let detail = match &installed {
            Some(path) => format!("installed at {}", path.display()),
            None => format!("not installed: {}", privacy::install_hint()),
        };
        frame
            .buffer_mut()
            .set_string(r.x + 8, r.y, detail, theme.muted());

        // Exit check.
        let r = row(7);
        let (check, check_style) = match privacy::verify_status() {
            None => ("not checked yet".to_string(), theme.muted()),
            Some(Verify::Checking) => (
                format!("{} asking check.torproject.org", super::spinner()),
                theme.muted(),
            ),
            Some(Verify::Tor { ip }) => (
                format!("✓ Tor is working: sites see the exit {ip}"),
                theme.body(),
            ),
            Some(Verify::NotTor { ip }) => (
                format!("✗ not going through Tor: sites see {ip}"),
                theme.warn(),
            ),
            Some(Verify::Failed(e)) => (format!("✗ {e}"), theme.warn()),
        };
        let check: String = check
            .chars()
            .take(r.width.saturating_sub(30) as usize)
            .collect();
        let buf = frame.buffer_mut();
        buf.set_string(r.x, r.y, " check  ", theme.heading());
        buf.set_string(r.x + 8, r.y, &check, check_style);
        let x = r.x + 8 + check.chars().count() as u16 + 2;
        self.verify_buttons.render(
            frame,
            r,
            x,
            &[(VERIFY, "verify  alt+v", true)],
            theme,
            self.hover,
        );

        // What the setting covers, honestly.
        let notes = [
            "Through the proxy: whois/RDAP, the HTTP fingerprint and the geolocation download.",
            "Not through it: the DNS tab, ping, traceroute, port scan and IP lookup's name lookups \
             (ICMP and raw DNS can't use a proxy). With a proxy on, they ask before connecting directly.",
            "Tor hides your IP address from the services you query. It isn't Tor Browser–grade anonymity.",
        ];
        let mut y = 9;
        let width = r.width.saturating_sub(2) as usize;
        for note in notes {
            for l in text::wrap_words(note, width) {
                if y + 2 >= inner.height {
                    break;
                }
                let r = row(y);
                frame
                    .buffer_mut()
                    .set_string(r.x + 1, r.y, l, theme.muted());
                y += 1;
            }
        }
        if let Some((msg, warn)) = &self.message {
            let r = row(inner.height - 1);
            let style = if *warn { theme.warn() } else { theme.accent() };
            let msg: String = msg.chars().take(r.width as usize - 1).collect();
            frame.buffer_mut().set_string(r.x + 1, r.y, msg, style);
        }
    }
}
