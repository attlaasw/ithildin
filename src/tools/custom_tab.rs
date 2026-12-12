//! The tab around a custom tool (src/custom/): a query bar, run/stop, and
//! a scrolling view of the lines the tool's `run` writes. The tool itself
//! is just an async function; see ADD-A-TAB.md.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
};

use super::job::Job;
use super::map::Pin;
use super::{Outbox, TabKind, Tool, ToolMsg};
use crate::custom::prelude::{OutLine, Output};
use crate::custom::{self, CustomTool};
use crate::theme::Theme;
use crate::ui::form::{BarClick, Buttons, QueryBar, ScrollView};
use crate::ui::{spinner, text};

const SHOW_ON_MAP: usize = 1;
const KEY_WIDTH: usize = 16;

#[derive(Debug)]
pub enum CustomMsg {
    Line {
        run: u64,
        line: OutLine,
    },
    Progress {
        run: u64,
        text: String,
    },
    Pin {
        run: u64,
        pin: Pin,
    },
    Done {
        run: u64,
        result: Result<(), String>,
    },
}

impl From<CustomMsg> for ToolMsg {
    fn from(msg: CustomMsg) -> Self {
        ToolMsg::Custom(msg)
    }
}

pub struct CustomTab {
    index: usize,
    tool: &'static CustomTool,
    outbox: Outbox,
    job: Job,
    bar: QueryBar,
    actions: Buttons,
    scroll: ScrollView,
    hover: Option<Position>,
    /// The last input run, for the title.
    query: Option<String>,
    lines: Vec<OutLine>,
    pins: Vec<Pin>,
    progress: Option<String>,
    result: Option<Result<(), String>>,
}

impl CustomTab {
    pub fn new(index: usize, outbox: Outbox) -> Option<Self> {
        let tool = custom::tools().get(index)?;
        Some(Self {
            index,
            tool,
            outbox,
            job: Job::default(),
            bar: QueryBar::new("input", tool.placeholder),
            actions: Buttons::default(),
            scroll: ScrollView::default(),
            hover: None,
            query: None,
            lines: Vec::new(),
            pins: Vec::new(),
            progress: None,
            result: None,
        })
    }

    fn start(&mut self) {
        let input = self.bar.value().trim().to_string();
        self.query = Some(input.clone());
        self.lines.clear();
        self.pins.clear();
        self.progress = None;
        self.result = None;
        self.scroll.reset();
        let (outbox, run_fn) = (self.outbox.clone(), self.tool.run);
        self.job.start(|run, _| {
            tokio::spawn(async move {
                let out = Output::new(outbox.clone(), run);
                let result = run_fn(input, out).await;
                outbox.send(CustomMsg::Done { run, result });
            })
        });
    }

    fn show_on_map(&self, focus: bool) {
        if !self.pins.is_empty() {
            custom::prelude::plot(&self.outbox, self.tool.name, self.pins.clone(), focus);
        }
    }

    fn render_lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        if self.query.is_none() {
            lines.push(Line::styled(
                self.tool.description.to_string(),
                theme.body(),
            ));
            lines.push(Line::styled(
                "A custom tab (src/custom/). Type an input and press enter.",
                theme.muted(),
            ));
            return lines;
        }
        for l in &self.lines {
            match l {
                OutLine::Text(t) => lines.extend(
                    text::wrap(t, width)
                        .into_iter()
                        .map(|w| Line::styled(w, theme.body())),
                ),
                OutLine::Heading(t) => lines.push(Line::styled(t.clone(), theme.heading())),
                OutLine::Field(k, v) => {
                    lines.extend(text::field(
                        k,
                        v,
                        width,
                        KEY_WIDTH,
                        theme.muted(),
                        theme.body(),
                    ));
                }
                OutLine::Warn(t) => lines.extend(
                    text::wrap_words(t, width)
                        .into_iter()
                        .map(|w| Line::styled(w, theme.warn())),
                ),
                OutLine::Blank => lines.push(Line::default()),
            }
        }
        match &self.result {
            None => lines.push(Line::styled(
                format!(
                    "{} {}",
                    spinner(),
                    self.progress.as_deref().unwrap_or("running")
                ),
                theme.muted(),
            )),
            Some(Err(e)) => {
                lines.push(Line::default());
                lines.extend(
                    text::wrap_words(e, width)
                        .into_iter()
                        .map(|w| Line::styled(w, theme.warn())),
                );
            }
            Some(Ok(())) => {}
        }
        lines
    }
}

impl Tool for CustomTab {
    fn kind(&self) -> TabKind {
        TabKind::Custom(self.index)
    }

    fn title(&self) -> String {
        match &self.query {
            Some(q) if !q.is_empty() => format!("{} {q}", self.tool.name),
            _ => self.tool.name.to_string(),
        }
    }

    fn status(&self) -> String {
        match &self.result {
            _ if self.job.running() => self.progress.clone().unwrap_or_else(|| "running".into()),
            None if self.query.is_none() => "idle".into(),
            None => "stopped".into(),
            Some(Ok(())) => "done".into(),
            Some(Err(_)) => "failed".into(),
        }
    }

    fn hints(&self) -> &'static str {
        // The map action only exists once the tab has placed pins.
        if self.pins.is_empty() {
            "enter run  esc stop"
        } else {
            "enter run  esc stop  alt+m map"
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.start(),
            KeyCode::Esc if self.job.running() => self.job.stop(),
            KeyCode::Char('m') if alt && !self.pins.is_empty() => self.show_on_map(true),
            _ => return self.scroll.handle_key(key) || self.bar.input.handle_key(key),
        }
        true
    }

    fn handle_mouse(&mut self, event: MouseEvent, _area: Rect) -> bool {
        let pos = Position::new(event.column, event.row);
        self.hover = Some(pos);
        if let MouseEventKind::Down(MouseButton::Left) = event.kind {
            match self.bar.click(pos) {
                Some(BarClick::Button) if self.job.running() => self.job.stop(),
                Some(BarClick::Button) => self.start(),
                Some(BarClick::Field) => {}
                None if self.actions.click(pos) == Some(SHOW_ON_MAP) => self.show_on_map(true),
                None => return false,
            }
            return true;
        }
        self.scroll.handle_mouse(event)
    }

    fn handle_paste(&mut self, text: &str) {
        self.bar.input.insert_str(text);
    }

    fn on_msg(&mut self, msg: ToolMsg) {
        let ToolMsg::Custom(msg) = msg else {
            return;
        };
        match msg {
            CustomMsg::Line { run, line } if self.job.is_current(run) => self.lines.push(line),
            CustomMsg::Progress { run, text } if self.job.is_current(run) => {
                self.progress = Some(text);
            }
            CustomMsg::Pin { run, pin } if self.job.is_current(run) => {
                self.pins.push(pin);
                self.show_on_map(false);
            }
            CustomMsg::Done { run, result } if self.job.is_current(run) => {
                self.result = Some(result);
                self.job.finish(run);
            }
            _ => {}
        }
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let [bar, actions, _, results] = Layout::vertical([
            Constraint::Length(QueryBar::HEIGHT),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        self.bar
            .render(frame, bar, theme, self.job.running(), self.hover);
        // "show on map" only for tabs that have put pins on the map;
        // otherwise the row just says where requests go.
        let buttons: &[(usize, &str, bool)] = if self.pins.is_empty() {
            &[]
        } else {
            &[(SHOW_ON_MAP, "show on map  alt+m", true)]
        };
        let x = self
            .actions
            .render(frame, actions, actions.x, buttons, theme, self.hover);
        frame.render_widget(
            Span::styled(format!(" {}", crate::privacy::route_note()), theme.muted()),
            Rect::new(x, actions.y, actions.right().saturating_sub(x), 1),
        );
        let lines = self.render_lines(results.width as usize, theme);
        self.scroll.render(frame, results, lines, theme);
    }

    fn shutdown(&mut self) {
        self.job.stop();
    }
}
