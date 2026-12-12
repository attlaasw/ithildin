//! The sudo password dialog. The password goes to `sudo -v` once and is
//! wiped (see `privilege`); ithildin doesn't keep it.

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};

use super::input::TextInput;
use super::text;
use crate::app::TabId;
use crate::theme::Theme;

pub struct SudoPrompt {
    /// The tab that asked.
    pub tab: TabId,
    reason: String,
    input: TextInput,
    pub error: Option<String>,
    /// A password is being checked.
    pub busy: bool,
}

/// What the app should do after a key.
pub enum SudoKey {
    Keep,
    Submit(String),
    Cancel,
}

impl SudoPrompt {
    pub fn new(tab: TabId, reason: String) -> Self {
        Self {
            tab,
            reason,
            input: TextInput::masked(),
            error: None,
            busy: false,
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> SudoKey {
        if self.busy {
            return SudoKey::Keep;
        }
        match key.code {
            KeyCode::Esc => SudoKey::Cancel,
            KeyCode::Enter if !self.input.value().is_empty() => {
                self.busy = true;
                self.error = None;
                SudoKey::Submit(self.input.take())
            }
            _ => {
                self.input.handle_key(key);
                SudoKey::Keep
            }
        }
    }

    pub fn render(&mut self, frame: &mut Frame, screen: Rect, theme: &Theme) {
        let width = 64.min(screen.width.saturating_sub(4));
        let inner_w = width.saturating_sub(4) as usize;
        let reason = text::wrap_words(&self.reason, inner_w);
        let height = (reason.len() as u16 + 8).min(screen.height.saturating_sub(2));
        let area = Rect {
            x: screen.x + (screen.width - width) / 2,
            y: screen.y + (screen.height - height) / 2,
            width,
            height,
        };
        frame.render_widget(Clear, area);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(theme.accent())
            .title(Span::styled(" sudo ", theme.heading()))
            .title_bottom(Line::styled(" enter confirm · esc cancel ", theme.muted()).centered());
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let mut lines: Vec<Line> = vec![Line::default()];
        lines.extend(
            reason
                .into_iter()
                .map(|l| Line::styled(format!(" {l}"), theme.body())),
        );
        lines.push(Line::default());
        frame.render_widget(Paragraph::new(lines.clone()), inner);

        let y = inner.y + lines.len() as u16;
        frame
            .buffer_mut()
            .set_string(inner.x + 1, y, "password ", theme.heading());
        let field = Rect::new(inner.x + 10, y, inner.width.saturating_sub(12), 1);
        let placeholder = Span::styled("your login password", theme.muted());
        self.input
            .render(frame, field, theme.body(), placeholder, !self.busy);

        let status = if self.busy {
            Span::styled(format!(" {} checking", super::spinner()), theme.muted())
        } else if let Some(e) = &self.error {
            Span::styled(format!(" {e}"), theme.warn())
        } else {
            Span::styled(
                " Sent once to `sudo -v`, then wiped. Not stored.",
                theme.muted(),
            )
        };
        let r = Rect::new(inner.x, y + 2, inner.width, 1);
        frame.render_widget(Paragraph::new(Line::from(status)), r);
    }
}
