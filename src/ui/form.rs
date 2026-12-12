//! Building blocks shared by the tool tabs: the query bar (text field plus
//! run/stop button), option chips, and a scrolling results view.

use crossterm::event::{KeyCode, KeyEvent, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Margin, Position, Rect},
    text::{Line, Span},
    widgets::{Block, BorderType, Paragraph},
};

use super::input::TextInput;
use crate::theme::Theme;

const BUTTON_WIDTH: u16 = 10;

/// What a click on the query bar hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarClick {
    /// The run/stop button.
    Button,
    /// The text field (the cursor has been moved).
    Field,
}

/// A bordered text field with a run/stop button beside it. Three rows tall.
pub struct QueryBar {
    pub input: TextInput,
    title: &'static str,
    placeholder: &'static str,
    field: Rect,
    button: Rect,
}

impl QueryBar {
    pub const HEIGHT: u16 = 3;

    pub fn new(title: &'static str, placeholder: &'static str) -> Self {
        Self {
            input: TextInput::default(),
            title,
            placeholder,
            field: Rect::default(),
            button: Rect::default(),
        }
    }

    pub fn value(&self) -> &str {
        self.input.value()
    }

    pub fn render(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        theme: &Theme,
        running: bool,
        hover: Option<Position>,
    ) {
        let [field, _, button] = Layout::horizontal([
            Constraint::Fill(1),
            Constraint::Length(1),
            Constraint::Length(BUTTON_WIDTH),
        ])
        .areas(area);

        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(theme.accent())
            .title(Span::styled(format!(" {} ", self.title), theme.heading()));
        let inner = block.inner(field).inner(Margin::new(1, 0));
        frame.render_widget(block, field);
        let placeholder = Span::styled(self.placeholder, theme.muted());
        self.input
            .render(frame, inner, theme.body(), placeholder, true);
        self.field = inner;

        let (label, base) = if running {
            ("stop", theme.warn())
        } else {
            ("run", theme.accent())
        };
        let style = if hover.is_some_and(|p| button.contains(p)) {
            theme.hover()
        } else {
            base
        };
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(style);
        let text = Paragraph::new(Line::styled(label, style)).centered();
        frame.render_widget(text.block(block), button);
        self.button = button;
    }

    pub fn click(&mut self, pos: Position) -> Option<BarClick> {
        if self.button.contains(pos) {
            Some(BarClick::Button)
        } else if self.field.contains(pos) {
            self.input.click(pos.x - self.field.x);
            Some(BarClick::Field)
        } else {
            None
        }
    }
}

/// A row of selectable options, e.g. record types or a ping count.
pub struct Chips {
    label: &'static str,
    options: Vec<String>,
    pub selected: usize,
    /// Options that can't be chosen right now (drawn muted, not clickable).
    disabled: Vec<bool>,
    rects: Vec<Rect>,
}

impl Chips {
    pub fn new(label: &'static str, options: &[&str], selected: usize) -> Self {
        Self {
            label,
            options: options.iter().map(|s| s.to_string()).collect(),
            selected,
            disabled: vec![false; options.len()],
            rects: Vec::new(),
        }
    }

    pub fn set_disabled(&mut self, index: usize, disabled: bool) {
        if let Some(d) = self.disabled.get_mut(index) {
            *d = disabled;
        }
    }

    /// Moves the selection by `delta`, skipping disabled options.
    pub fn step(&mut self, delta: isize) {
        let n = self.options.len() as isize;
        let mut i = self.selected as isize;
        for _ in 0..n {
            i = (i + delta).rem_euclid(n);
            if !self.disabled[i as usize] {
                self.selected = i as usize;
                return;
            }
        }
    }

    /// Selects the clicked option, if any; returns whether one was hit.
    pub fn click(&mut self, pos: Position) -> bool {
        match self.rects.iter().position(|r| r.contains(pos)) {
            Some(i) if !self.disabled[i] => {
                self.selected = i;
                true
            }
            Some(_) => true,
            None => false,
        }
    }

    pub fn render(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        theme: &Theme,
        hover: Option<Position>,
    ) {
        let buf = frame.buffer_mut();
        let mut x = area.x + 1;
        let right = area.x + area.width;
        buf.set_string(x, area.y, self.label, theme.muted());
        x += self.label.chars().count() as u16 + 2;
        self.rects.clear();
        for (i, option) in self.options.iter().enumerate() {
            let text = format!(" {option} ");
            let w = text.chars().count() as u16;
            if x + w > right {
                break;
            }
            let rect = Rect::new(x, area.y, w, 1);
            let style = if self.disabled[i] {
                theme.muted()
            } else if i == self.selected {
                theme.selected()
            } else if hover.is_some_and(|p| rect.contains(p)) {
                theme.hover()
            } else {
                theme.body()
            };
            buf.set_string(x, area.y, text, style);
            self.rects.push(rect);
            x += w + 1;
        }
    }
}

/// A vertically scrolling list of lines with a position indicator.
#[derive(Default)]
pub struct ScrollView {
    offset: usize,
    /// Rows visible in the last frame.
    page: usize,
    area: Rect,
    /// Keep the newest line in view as lines arrive (logs, ping replies),
    /// until the user scrolls up.
    follow: bool,
    at_bottom: bool,
}

impl ScrollView {
    pub fn following() -> Self {
        Self {
            follow: true,
            ..Self::default()
        }
    }

    pub fn reset(&mut self) {
        self.offset = 0;
        self.at_bottom = true;
    }

    fn scroll_by(&mut self, delta: isize) {
        self.offset = self.offset.saturating_add_signed(delta);
        // Scrolling up leaves follow mode; reaching the end re-enters it.
        if delta < 0 {
            self.at_bottom = false;
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let page = self.page.max(1) as isize;
        match key.code {
            KeyCode::Up => self.scroll_by(-1),
            KeyCode::Down => self.scroll_by(1),
            KeyCode::PageUp => self.scroll_by(-page),
            KeyCode::PageDown => self.scroll_by(page),
            _ => return false,
        }
        true
    }

    pub fn handle_mouse(&mut self, event: MouseEvent) -> bool {
        let pos = Position::new(event.column, event.row);
        if !self.area.contains(pos) {
            return false;
        }
        match event.kind {
            MouseEventKind::ScrollUp => self.scroll_by(-3),
            MouseEventKind::ScrollDown => self.scroll_by(3),
            _ => return false,
        }
        true
    }

    pub fn render(&mut self, frame: &mut Frame, area: Rect, lines: Vec<Line<'_>>, theme: &Theme) {
        self.area = area;
        let height = area.height as usize;
        let total = lines.len();
        let overflow = total > height;
        // The bottom row holds the position indicator when scrolling.
        let view = if overflow {
            height.saturating_sub(1)
        } else {
            height
        };
        self.page = view.max(1);
        let max = total.saturating_sub(view);
        if self.follow && self.at_bottom {
            self.offset = max;
        }
        self.offset = self.offset.min(max);
        self.at_bottom = self.offset == max;

        let visible: Vec<Line> = lines.into_iter().skip(self.offset).take(view).collect();
        frame.render_widget(Paragraph::new(visible), area);

        if overflow && area.height > 0 {
            let last = (self.offset + view).min(total);
            let more = if last < total { "  ↓ more" } else { "" };
            let text = format!(
                "lines {}–{last} of {total}{more}  ↑↓ scroll",
                self.offset + 1
            );
            let row = Rect::new(area.x, area.y + area.height - 1, area.width, 1);
            frame.render_widget(
                Paragraph::new(Line::styled(text, theme.muted()).right_aligned()),
                row,
            );
        }
    }
}

/// Inline buttons like `[ show on map ]`, drawn left to right on one row.
#[derive(Default)]
pub struct Buttons {
    rects: Vec<(Rect, usize)>,
}

impl Buttons {
    /// Draws `buttons` (id, label, enabled) starting at `x`; returns the
    /// column after the last one.
    pub fn render(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        x: u16,
        buttons: &[(usize, &str, bool)],
        theme: &Theme,
        hover: Option<Position>,
    ) -> u16 {
        self.rects.clear();
        let buf = frame.buffer_mut();
        let right = area.x + area.width;
        let mut x = x;
        for &(id, label, enabled) in buttons {
            let text = format!("[ {label} ]");
            let w = text.chars().count() as u16;
            if x + w > right {
                break;
            }
            let rect = Rect::new(x, area.y, w, 1);
            let style = if !enabled {
                theme.muted()
            } else if hover.is_some_and(|p| rect.contains(p)) {
                theme.hover()
            } else {
                theme.accent()
            };
            buf.set_string(x, area.y, text, style);
            if enabled {
                self.rects.push((rect, id));
            }
            x += w + 2;
        }
        x
    }

    /// The id of the button at `pos`, if any.
    pub fn click(&self, pos: Position) -> Option<usize> {
        self.rects
            .iter()
            .find(|(r, _)| r.contains(pos))
            .map(|&(_, id)| id)
    }
}
