//! Lockdown tab: start and stop system-wide Tor (see `crate::lockdown`).

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
};

use super::{Outbox, TabKind, Tool};
use crate::lockdown::{self, Check, State};
use crate::theme::Theme;
use crate::ui::form::{Buttons, ScrollView};
use crate::ui::{spinner, text};

const START: usize = 1;
const STOP: usize = 2;
const VERIFY: usize = 3;
const RULES: usize = 4;
const CLEANUP: usize = 5;
const KEY_WIDTH: usize = 14;

/// What a sudo prompt was for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    Start,
    Cleanup,
}

pub struct Lockdown {
    outbox: Outbox,
    buttons: Buttons,
    scroll: ScrollView,
    hover: Option<Position>,
    show_rules: bool,
    pending: Option<Pending>,
}

impl Lockdown {
    pub fn new(outbox: Outbox) -> Self {
        Self {
            outbox,
            buttons: Buttons::default(),
            scroll: ScrollView::default(),
            hover: None,
            show_rules: false,
            pending: None,
        }
    }

    fn ready(&self) -> bool {
        lockdown::requirements().iter().all(|(_, r)| r.is_ok())
    }

    fn start(&mut self) {
        if !self.ready() || lockdown::active() {
            return;
        }
        if matches!(lockdown::state(), State::Starting { .. } | State::Stopping) {
            return;
        }
        self.pending = Some(Pending::Start);
        self.outbox.request_sudo(
            "System lockdown changes the firewall and runs Tor as Tor's own account, which needs root. \
             Your password goes to sudo once; everything after runs in ithildin's root helper.",
        );
    }

    fn cleanup(&mut self) {
        self.pending = Some(Pending::Cleanup);
        self.outbox
            .request_sudo("Removing rules and Tor left over from an earlier lockdown needs root.");
    }

    fn toggle(&mut self) {
        if lockdown::active() {
            lockdown::stop();
        } else {
            self.start();
        }
    }

    fn lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        let field = |lines: &mut Vec<Line<'static>>, k: &str, v: &str, style| {
            lines.extend(text::field(k, v, width, KEY_WIDTH, theme.muted(), style));
        };

        // State.
        let (status, style) = match lockdown::state() {
            State::Inactive => ("off: traffic leaves normally".to_string(), theme.body()),
            State::Starting { percent: None } => (format!("{} starting", spinner()), theme.body()),
            State::Starting { percent: Some(p) } => (
                format!("{} connecting to the Tor network {p}%", spinner()),
                theme.body(),
            ),
            State::Active {
                since, tor_user, ..
            } => (
                format!(
                    "ON for {} min: all TCP and DNS go through Tor (running as {tor_user}); everything else is blocked",
                    since.elapsed().as_secs() / 60
                ),
                theme.heading(),
            ),
            State::TorLost(why) => (
                format!(
                    "Tor stopped ({why}). The firewall is still locked, so nothing leaks; stop lockdown to get back online"
                ),
                theme.warn(),
            ),
            State::Stopping => (
                format!("{} restoring the firewall", spinner()),
                theme.body(),
            ),
            State::Failed(e) => (e, theme.warn()),
        };
        lines.push(Line::default());
        field(&mut lines, "status", &status, style);
        if let Some(check) = lockdown::check() {
            let (text, style) = match check {
                Check::Checking => (
                    format!("{} asking check.torproject.org", spinner()),
                    theme.muted(),
                ),
                Check::Tor { ip } => (
                    format!("✓ ordinary traffic exits through Tor ({ip})"),
                    theme.body(),
                ),
                Check::NotTor { ip } => (
                    format!("✗ traffic is NOT going through Tor: sites see {ip}"),
                    theme.warn(),
                ),
                Check::Failed(e) => (format!("couldn't check: {e}"), theme.warn()),
            };
            field(&mut lines, "check", &text, style);
        }

        // Requirements.
        lines.push(Line::default());
        lines.push(Line::styled("requirements", theme.accent()));
        for (what, result) in lockdown::requirements() {
            match result {
                Ok(detail) => field(&mut lines, &format!("✓ {what}"), &detail, theme.body()),
                Err(fix) => field(&mut lines, &format!("✗ {what}"), &fix, theme.warn()),
            }
        }

        // What it does, honestly.
        lines.push(Line::default());
        lines.push(Line::styled("what it does", theme.accent()));
        for note in [
            "Saves your firewall ruleset, starts Tor as Tor's own account, and once Tor is connected adds one nftables table: all TCP goes to Tor's TransPort, DNS to its DNSPort (even DNS meant for your router), and everything else leaving the machine is blocked. Your local network and DHCP stay reachable.",
            "Blocked: UDP, ICMP (so ping and traceroute are off), IPv6 beyond your local network, traffic from VMs and containers, and connections that were open before lockdown.",
            "Stopping removes that table, which restores your ruleset exactly, then stops Tor. This also happens when ithildin quits, crashes or is killed. If Tor dies while lockdown is on, traffic stays blocked rather than leaking.",
            "This hides your IP from the sites you reach, but it is not Tor Browser–grade anonymity: programs can still identify you in other ways. For a private traceroute, use a VPN instead.",
        ] {
            for l in text::wrap_words(note, width.saturating_sub(1)) {
                lines.push(Line::styled(format!(" {l}"), theme.muted()));
            }
            lines.push(Line::default());
        }

        // Log.
        let log = lockdown::log_lines();
        if !log.is_empty() {
            lines.push(Line::styled("log", theme.accent()));
            let first = log[0].0;
            for (at, entry) in log {
                let secs = at.duration_since(first).as_secs();
                let style = if entry.starts_with("error") {
                    theme.warn()
                } else {
                    theme.body()
                };
                for (i, l) in text::wrap_words(&entry, width.saturating_sub(10))
                    .into_iter()
                    .enumerate()
                {
                    let stamp = if i == 0 {
                        format!(" +{secs:>4}s  ")
                    } else {
                        " ".repeat(9)
                    };
                    lines.push(Line::from(vec![
                        Span::styled(stamp, theme.muted()),
                        Span::styled(l, style),
                    ]));
                }
            }
            lines.push(Line::default());
        }

        if self.show_rules {
            lines.push(Line::styled(
                "the rules (uid and ports are filled in when it starts)",
                theme.accent(),
            ));
            let example = lockdown::rules::ruleset(
                0,
                lockdown::rules::Ports {
                    trans: 9040,
                    dns: 9053,
                    socks: 9052,
                },
            );
            for l in example.lines() {
                lines.push(Line::styled(format!(" {l}"), theme.body()));
            }
        }
        lines
    }
}

impl Tool for Lockdown {
    fn kind(&self) -> TabKind {
        TabKind::Lockdown
    }

    fn status(&self) -> String {
        match lockdown::state() {
            State::Inactive => "off".into(),
            State::Starting { percent } => format!("starting {}%", percent.unwrap_or(0)),
            State::Active { .. } => "on".into(),
            State::TorLost(_) => "blocked (Tor stopped)".into(),
            State::Stopping => "stopping".into(),
            State::Failed(_) => "failed".into(),
        }
    }

    fn hints(&self) -> &'static str {
        "s start/stop  v verify  r rules"
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return false;
        }
        match key.code {
            KeyCode::Char('s') | KeyCode::Enter => self.toggle(),
            KeyCode::Char('v') if lockdown::active() => lockdown::verify(),
            KeyCode::Char('r') => self.show_rules = !self.show_rules,
            _ => return self.scroll.handle_key(key),
        }
        true
    }

    fn handle_mouse(&mut self, event: MouseEvent, _area: Rect) -> bool {
        let pos = Position::new(event.column, event.row);
        self.hover = Some(pos);
        if let MouseEventKind::Down(MouseButton::Left) = event.kind {
            match self.buttons.click(pos) {
                Some(START) => self.start(),
                Some(STOP) => lockdown::stop(),
                Some(VERIFY) => lockdown::verify(),
                Some(RULES) => self.show_rules = !self.show_rules,
                Some(CLEANUP) => self.cleanup(),
                _ => return false,
            }
            return true;
        }
        self.scroll.handle_mouse(event)
    }

    fn sudo_result(&mut self, result: Result<(), String>) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        match (result, pending) {
            (Ok(()), Pending::Start) => lockdown::launch("start"),
            (Ok(()), Pending::Cleanup) => lockdown::launch("cleanup"),
            (Err(e), _) => self.outbox.toast(format!("lockdown not started: {e}")),
        }
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let [head, buttons, results] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        frame.render_widget(
            Line::from(vec![
                Span::styled(" system lockdown", theme.heading()),
                Span::styled(
                    "   transparent Tor for the whole machine · Linux, nftables, sudo",
                    theme.muted(),
                ),
            ]),
            head,
        );

        let state = lockdown::state();
        let busy = matches!(state, State::Starting { .. } | State::Stopping);
        let mut list: Vec<(usize, &str, bool)> = Vec::new();
        if lockdown::active() {
            list.push((STOP, "stop lockdown  s", !busy));
            list.push((VERIFY, "verify  v", matches!(state, State::Active { .. })));
        } else {
            list.push((START, "start lockdown  s", self.ready() && !busy));
        }
        list.push((
            RULES,
            if self.show_rules {
                "hide rules  r"
            } else {
                "show rules  r"
            },
            true,
        ));
        if !lockdown::active() && !busy && lockdown::leftover() {
            list.push((CLEANUP, "clean up a previous lockdown", true));
        }
        self.buttons
            .render(frame, buttons, buttons.x + 1, &list, theme, self.hover);

        let lines = self.lines(results.width as usize, theme);
        self.scroll.render(frame, results, lines, theme);
    }
}
