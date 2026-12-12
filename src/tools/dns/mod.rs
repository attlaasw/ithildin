//! DNS tab: A, AAAA, CNAME, MX, NS, TXT, SOA for a name; PTR for an IP.
//!
//! Lookups run on a spawned task (`query::spawn`) and stream back one answer
//! per record type; the tab only ever reacts to messages, so the UI never
//! waits on the network. Each run carries a number, and answers from an
//! older (stopped or replaced) run are ignored.

mod query;

use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
    widgets::{Block, BorderType, Paragraph},
};
use tokio::task::JoinHandle;

use self::query::{Answer, QType, Query, Row, TypeFilter};
use super::{Outbox, TabKind, Tool, ToolMsg};
use crate::theme::Theme;
use crate::ui::text::{ms, wrap};
use crate::ui::{input::TextInput, spinner};

pub use self::query::DnsMsg;

const BUTTON_WIDTH: u16 = 10;
/// Width of the record-type column in results.
const TYPE_COL: usize = 6;
/// Indent of record values under a group header: two spaces, TTL, two spaces.
const VALUE_INDENT: usize = 2 + 7 + 2;

enum GroupState {
    Pending,
    Answered { elapsed: Duration, answer: Answer },
    Stopped,
}

struct Group {
    qtype: QType,
    state: GroupState,
}

/// One run of a query and what has come back so far.
struct Session {
    query: Query,
    started: Instant,
    /// Set when the run ends, by finishing, failing or being stopped.
    finished: Option<Duration>,
    stopped: bool,
    setup_error: Option<String>,
    groups: Vec<Group>,
}

impl Session {
    fn answered(&self) -> usize {
        self.groups
            .iter()
            .filter(|g| matches!(g.state, GroupState::Answered { .. }))
            .count()
    }
}

/// Clickable areas from the last frame.
#[derive(Default)]
struct Areas {
    input: Rect,
    button: Rect,
    chips: Vec<Rect>,
    results: Rect,
}

pub struct Dns {
    outbox: Outbox,
    input: TextInput,
    /// Index into `TypeFilter::CHIPS`.
    filter: usize,
    run: u64,
    task: Option<JoinHandle<()>>,
    session: Option<Session>,
    /// Problem with the input itself, shown until the next edit.
    input_error: Option<String>,
    scroll: usize,
    /// Rows of results visible in the last frame, for paging.
    page: usize,
    hover: Option<Position>,
    areas: Areas,
    direct: super::common::DirectGuard,
}

impl Dns {
    pub fn new(outbox: Outbox) -> Self {
        Self {
            outbox,
            input: TextInput::default(),
            filter: 0,
            run: 0,
            task: None,
            session: None,
            input_error: None,
            scroll: 0,
            page: 10,
            hover: None,
            areas: Areas::default(),
            direct: super::common::DirectGuard::default(),
        }
    }

    fn running(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.finished.is_none())
    }

    fn start(&mut self) {
        let filter = TypeFilter::CHIPS[self.filter];
        let query = match query::parse(self.input.value(), filter) {
            Ok(q) => q,
            Err(e) => {
                self.input_error = Some(e);
                return;
            }
        };
        if !self.direct.allow(&self.outbox, "DNS queries") {
            return;
        }
        self.cancel_task();
        self.input_error = None;
        self.run += 1;
        self.scroll = 0;
        self.task = Some(query::spawn(self.outbox.clone(), self.run, &query));
        self.session = Some(Session {
            groups: query
                .types
                .iter()
                .map(|&qtype| Group {
                    qtype,
                    state: GroupState::Pending,
                })
                .collect(),
            query,
            started: Instant::now(),
            finished: None,
            stopped: false,
            setup_error: None,
        });
    }

    fn stop(&mut self) {
        self.cancel_task();
        if let Some(s) = &mut self.session
            && s.finished.is_none()
        {
            s.finished = Some(s.started.elapsed());
            s.stopped = true;
            for g in &mut s.groups {
                if matches!(g.state, GroupState::Pending) {
                    g.state = GroupState::Stopped;
                }
            }
        }
    }

    fn cancel_task(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    fn select_filter(&mut self, index: usize) {
        self.filter = index % TypeFilter::CHIPS.len();
    }

    fn scroll_by(&mut self, delta: isize) {
        self.scroll = self.scroll.saturating_add_signed(delta);
        // Clamped against the content length at render time.
    }

    fn hovered(&self, r: Rect) -> bool {
        self.hover.is_some_and(|p| r.contains(p))
    }

    // ---- rendering ------------------------------------------------------

    fn render_query_bar(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let [field, _, button] = Layout::horizontal([
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Length(BUTTON_WIDTH),
        ])
        .areas(area);

        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(theme.accent())
            .title(Span::styled(" name or ip ", theme.heading()));
        let inner = block.inner(field).inner(ratatui::layout::Margin::new(1, 0));
        frame.render_widget(block, field);
        let placeholder = Span::styled(
            "example.com   ·   example.com mx   ·   1.1.1.1",
            theme.muted(),
        );
        self.input
            .render(frame, inner, theme.body(), placeholder, true);
        self.areas.input = inner;

        let (label, base) = if self.running() {
            ("stop", theme.warn())
        } else {
            ("run", theme.accent())
        };
        let style = if self.hovered(button) {
            theme.hover()
        } else {
            base
        };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(style);
        let text = Paragraph::new(Line::styled(label, style)).centered();
        frame.render_widget(text.block(block), button);
        self.areas.button = button;
    }

    fn render_chips(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let buf = frame.buffer_mut();
        let mut x = area.x + 1;
        buf.set_string(x, area.y, "type", theme.muted());
        x += 6;
        self.areas.chips.clear();
        for (i, chip) in TypeFilter::CHIPS.iter().enumerate() {
            let text = format!(" {} ", chip.label());
            let w = text.chars().count() as u16;
            if x + w > area.x + area.width {
                break;
            }
            let rect = Rect::new(x, area.y, w, 1);
            let style = if i == self.filter {
                theme.selected()
            } else if self.hovered(rect) {
                theme.hover()
            } else {
                theme.body()
            };
            buf.set_string(x, area.y, text, style);
            self.areas.chips.push(rect);
            x += w + 1;
        }
    }

    fn result_lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let Some(s) = &self.session else {
            return vec![
                Line::styled(
                    "Type a domain name or an IP address and press enter.",
                    theme.body(),
                ),
                Line::styled(
                    "Add a record type after the name to override the chips (example.com mx).",
                    theme.muted(),
                ),
                Line::styled("An IP address runs a reverse (PTR) lookup.", theme.muted()),
            ];
        };

        let summary = if let Some(e) = &s.setup_error {
            Span::styled(format!("resolver unavailable: {e}"), theme.warn())
        } else if s.stopped {
            Span::styled(
                format!("stopped after {}", ms(s.finished.unwrap_or_default())),
                theme.warn(),
            )
        } else if let Some(t) = s.finished {
            let n = s.groups.len();
            let noun = if n == 1 { "query" } else { "queries" };
            Span::styled(format!("{n} {noun} in {}", ms(t)), theme.muted())
        } else {
            Span::styled(
                format!(
                    "{} resolving {}/{}",
                    spinner(),
                    s.answered(),
                    s.groups.len()
                ),
                theme.muted(),
            )
        };
        let mut lines = vec![
            Line::from(vec![
                Span::styled(s.query.display.clone(), theme.heading()),
                Span::raw("   "),
                summary,
            ]),
            Line::default(),
        ];

        for g in &s.groups {
            let label = Span::styled(format!("{:<TYPE_COL$}", g.qtype.label()), theme.heading());
            match &g.state {
                GroupState::Pending => lines.push(Line::from(vec![
                    label,
                    Span::styled(format!(" {} resolving", spinner()), theme.muted()),
                ])),
                GroupState::Stopped => lines.push(Line::from(vec![
                    label,
                    Span::styled(" stopped", theme.muted()),
                ])),
                GroupState::Answered { elapsed, answer } => {
                    let took = Span::styled(format!(" · {}", ms(*elapsed)), theme.muted());
                    match answer {
                        Answer::Records(rows) => {
                            let n = rows.len();
                            let noun = if n == 1 { "record" } else { "records" };
                            lines.push(Line::from(vec![
                                label,
                                Span::styled(format!(" {n} {noun}"), theme.body()),
                                took,
                            ]));
                            for row in rows {
                                push_row(&mut lines, row, g.qtype, width, theme);
                            }
                        }
                        Answer::Empty { nxdomain: true } => lines.push(Line::from(vec![
                            label,
                            Span::styled(" NXDOMAIN: the name does not exist", theme.warn()),
                            took,
                        ])),
                        Answer::Empty { nxdomain: false } => lines.push(Line::from(vec![
                            label,
                            Span::styled(" no records", theme.muted()),
                            took,
                        ])),
                        Answer::Failed(e) => {
                            lines.push(Line::from(vec![
                                label,
                                Span::styled(" failed", theme.warn()),
                                took,
                            ]));
                            for chunk in wrap(e, width.saturating_sub(VALUE_INDENT)) {
                                lines.push(Line::from(vec![
                                    Span::raw(" ".repeat(VALUE_INDENT)),
                                    Span::styled(chunk, theme.warn()),
                                ]));
                            }
                        }
                    }
                }
            }
            lines.push(Line::default());
        }
        lines
    }

    fn render_results(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        self.areas.results = area;
        let lines = self.result_lines(area.width as usize, theme);
        let height = area.height as usize;
        let overflow = lines.len() > height;
        // Keep the bottom row for a position indicator when scrolling.
        let view = if overflow {
            height.saturating_sub(1)
        } else {
            height
        };
        self.page = view.max(1);
        let max_scroll = lines.len().saturating_sub(view);
        self.scroll = self.scroll.min(max_scroll);

        let visible: Vec<Line> = lines.iter().skip(self.scroll).take(view).cloned().collect();
        frame.render_widget(Paragraph::new(visible), area);

        if overflow && area.height > 0 {
            let last = (self.scroll + view).min(lines.len());
            let more = if last < lines.len() { "  ↓ more" } else { "" };
            let text = format!(
                "lines {}–{last} of {}{more}  ↑↓ scroll",
                self.scroll + 1,
                lines.len()
            );
            let row = Rect::new(area.x, area.y + area.height - 1, area.width, 1);
            frame.render_widget(
                Paragraph::new(Line::styled(text, theme.muted()).right_aligned()),
                row,
            );
        }
    }
}

/// One record: TTL and value, wrapped under the value column.
fn push_row(lines: &mut Vec<Line<'static>>, row: &Row, group: QType, width: usize, theme: &Theme) {
    let mut value = row.value.clone();
    // Shouldn't happen (answers are filtered by type) but say so if it does.
    if row.rtype != group.label() {
        value = format!("{} {value}", row.rtype);
    }
    let value_width = width.saturating_sub(VALUE_INDENT).max(8);
    let chunks = wrap(&value, value_width);
    for (i, chunk) in chunks.into_iter().enumerate() {
        let lead = if i == 0 {
            Span::styled(format!("  {:>7}  ", ttl(row.ttl)), theme.muted())
        } else {
            Span::raw(" ".repeat(VALUE_INDENT))
        };
        lines.push(Line::from(vec![lead, Span::styled(chunk, theme.body())]));
    }
    if let Some(owner) = &row.owner {
        lines.push(Line::from(vec![
            Span::raw(" ".repeat(VALUE_INDENT)),
            Span::styled(format!("↳ owner {owner}"), theme.muted()),
        ]));
    }
}

/// TTL in the largest whole unit: 300 → 5m, 86400 → 1d.
fn ttl(secs: u32) -> String {
    match secs {
        s if s >= 86_400 && s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s >= 3_600 && s % 3_600 == 0 => format!("{}h", s / 3_600),
        s if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

impl Tool for Dns {
    fn kind(&self) -> TabKind {
        TabKind::Dns
    }

    fn title(&self) -> String {
        match &self.session {
            Some(s) => format!("dns {}", s.query.display),
            None => "dns".into(),
        }
    }

    fn status(&self) -> String {
        match &self.session {
            None => "idle".into(),
            Some(s) if s.setup_error.is_some() => "resolver error".into(),
            Some(s) if s.stopped => "stopped".into(),
            Some(s) => match s.finished {
                Some(t) => format!("done in {}", ms(t)),
                None => format!("resolving {}/{}", s.answered(), s.groups.len()),
            },
        }
    }

    fn hints(&self) -> &'static str {
        "enter run  esc stop  alt+←→ type"
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.start(),
            KeyCode::Esc if self.running() => self.stop(),
            KeyCode::Left if alt => self.select_filter(self.filter + TypeFilter::CHIPS.len() - 1),
            KeyCode::Right if alt => self.select_filter(self.filter + 1),
            KeyCode::Up => self.scroll_by(-1),
            KeyCode::Down => self.scroll_by(1),
            KeyCode::PageUp => self.scroll_by(-(self.page as isize)),
            KeyCode::PageDown => self.scroll_by(self.page as isize),
            _ => {
                let edited = self.input.handle_key(key);
                if edited {
                    self.direct.reset();
                    self.input_error = None;
                }
                return edited;
            }
        }
        true
    }

    fn handle_mouse(&mut self, event: MouseEvent, _area: Rect) -> bool {
        let pos = Position::new(event.column, event.row);
        self.hover = Some(pos);
        match event.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                if self.areas.button.contains(pos) {
                    if self.running() {
                        self.stop();
                    } else {
                        self.start();
                    }
                } else if let Some(i) = self.areas.chips.iter().position(|r| r.contains(pos)) {
                    self.select_filter(i);
                } else if self.areas.input.contains(pos) {
                    self.input.click(pos.x - self.areas.input.x);
                } else {
                    return false;
                }
            }
            MouseEventKind::ScrollUp if self.areas.results.contains(pos) => self.scroll_by(-3),
            MouseEventKind::ScrollDown if self.areas.results.contains(pos) => self.scroll_by(3),
            _ => return false,
        }
        true
    }

    fn handle_paste(&mut self, text: &str) {
        self.direct.reset();
        self.input.insert_str(text);
        self.input_error = None;
    }

    fn on_msg(&mut self, msg: ToolMsg) {
        let ToolMsg::Dns(msg) = msg else {
            return;
        };
        let Some(s) = &mut self.session else {
            return;
        };
        match msg {
            DnsMsg::Answer {
                run,
                qtype,
                elapsed,
                answer,
            } if run == self.run => {
                if let Some(g) = s.groups.iter_mut().find(|g| g.qtype == qtype) {
                    g.state = GroupState::Answered { elapsed, answer };
                }
            }
            DnsMsg::SetupFailed { run, error } if run == self.run => {
                s.setup_error = Some(error);
                s.finished = Some(s.started.elapsed());
                for g in &mut s.groups {
                    g.state = GroupState::Stopped;
                }
                self.task = None;
            }
            DnsMsg::Finished { run } if run == self.run => {
                s.finished = Some(s.started.elapsed());
                self.task = None;
            }
            // From a run that was stopped or replaced.
            _ => {}
        }
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let [bar, chips, note, _, results] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);

        self.render_query_bar(frame, bar, theme);
        self.render_chips(frame, chips, theme);

        let note_line = match &self.input_error {
            Some(e) => Line::styled(format!(" {e}"), theme.warn()),
            None if crate::lockdown::active() => Line::styled(
                " System lockdown: queries go to Tor's DNS, which only answers A, AAAA and PTR.",
                theme.muted(),
            ),
            None => Line::styled(
                " Queries go to your system resolver. They are not routed through Tor.",
                theme.muted(),
            ),
        };
        frame.render_widget(Paragraph::new(note_line), note);
        self.render_results(frame, results, theme);
    }

    fn shutdown(&mut self) {
        self.cancel_task();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_units() {
        assert_eq!(ttl(300), "5m");
        assert_eq!(ttl(86_400), "1d");
        assert_eq!(ttl(7_200), "2h");
        assert_eq!(ttl(299), "299s");
        assert_eq!(ttl(0), "0s");
    }
}
