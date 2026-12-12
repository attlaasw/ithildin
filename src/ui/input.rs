//! A single-line text field shared by the tools.
//!
//! Positions are counted in `char`s and drawn one column per char, which
//! holds for host names, IPs and URLs (IDN labels are single-width too).

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::{Position, Rect},
    style::Style,
    text::Span,
};

#[derive(Debug, Default)]
pub struct TextInput {
    value: String,
    /// Cursor position in chars, `0..=len`.
    cursor: usize,
    /// First visible char when the value is wider than the field.
    offset: usize,
    /// Draw `•` instead of the text (passwords).
    masked: bool,
}

impl TextInput {
    /// A field that hides what's typed.
    pub fn masked() -> Self {
        Self {
            masked: true,
            ..Self::default()
        }
    }

    /// Takes the value out, leaving the field empty.
    pub fn take(&mut self) -> String {
        self.cursor = 0;
        self.offset = 0;
        std::mem::take(&mut self.value)
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    fn len(&self) -> usize {
        self.value.chars().count()
    }

    fn byte_at(&self, char_index: usize) -> usize {
        self.value
            .char_indices()
            .nth(char_index)
            .map_or(self.value.len(), |(i, _)| i)
    }

    pub fn insert_str(&mut self, text: &str) {
        // Pasted newlines and tabs would only confuse a one-line field.
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        let at = self.byte_at(self.cursor);
        self.value.insert_str(at, &clean);
        self.cursor += clean.chars().count();
    }

    /// Edits the value for an editing key; returns whether it was one.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char('a') if ctrl => self.cursor = 0,
            KeyCode::Char('e') if ctrl => self.cursor = self.len(),
            KeyCode::Char('u') if ctrl => {
                let at = self.byte_at(self.cursor);
                self.value.replace_range(..at, "");
                self.cursor = 0;
            }
            KeyCode::Char('k') if ctrl => {
                let at = self.byte_at(self.cursor);
                self.value.truncate(at);
            }
            KeyCode::Char(c) if !ctrl && !alt => {
                let at = self.byte_at(self.cursor);
                self.value.insert(at, c);
                self.cursor += 1;
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                let at = self.byte_at(self.cursor);
                self.value.remove(at);
            }
            KeyCode::Delete if self.cursor < self.len() => {
                let at = self.byte_at(self.cursor);
                self.value.remove(at);
            }
            // Ctrl/Alt+arrows are left for app and tool bindings.
            KeyCode::Left if !ctrl && !alt => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right if !ctrl && !alt => self.cursor = (self.cursor + 1).min(self.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.len(),
            // Editing keys with nothing to do are still ours.
            KeyCode::Backspace | KeyCode::Delete => {}
            _ => return false,
        }
        true
    }

    /// Moves the cursor to a click at `column` within the field.
    pub fn click(&mut self, column: u16) {
        self.cursor = (self.offset + column as usize).min(self.len());
    }

    /// Draws the value (or a placeholder when empty) and, if `focused`,
    /// places the terminal cursor.
    pub fn render(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        style: Style,
        placeholder: Span,
        focused: bool,
    ) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let width = area.width as usize;
        // Keep the cursor inside the window, with room for it at the end.
        if self.cursor < self.offset {
            self.offset = self.cursor;
        } else if self.cursor >= self.offset + width {
            self.offset = self.cursor + 1 - width;
        }

        if self.value.is_empty() {
            frame.render_widget(placeholder, area);
        } else {
            let visible: String = if self.masked {
                "•".repeat(self.len().saturating_sub(self.offset).min(width))
            } else {
                self.value.chars().skip(self.offset).take(width).collect()
            };
            frame.render_widget(Span::styled(visible, style), area);
        }
        if focused {
            let x = area.x + (self.cursor - self.offset) as u16;
            frame.set_cursor_position(Position::new(x, area.y));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn typed(s: &str) -> TextInput {
        let mut input = TextInput::default();
        for c in s.chars() {
            input.handle_key(key(KeyCode::Char(c)));
        }
        input
    }

    #[test]
    fn typing_and_editing() {
        let mut input = typed("exmple.com");
        for _ in 0..8 {
            input.handle_key(key(KeyCode::Left));
        }
        input.handle_key(key(KeyCode::Char('a')));
        assert_eq!(input.value(), "example.com");
        input.handle_key(key(KeyCode::End));
        input.handle_key(key(KeyCode::Backspace));
        assert_eq!(input.value(), "example.co");
        input.handle_key(key(KeyCode::Home));
        input.handle_key(key(KeyCode::Delete));
        assert_eq!(input.value(), "xample.co");
    }

    #[test]
    fn multibyte_chars() {
        let mut input = typed("münchen.de");
        input.handle_key(key(KeyCode::Home));
        input.handle_key(key(KeyCode::Right));
        input.handle_key(key(KeyCode::Right));
        input.handle_key(key(KeyCode::Backspace));
        assert_eq!(input.value(), "mnchen.de");
    }

    #[test]
    fn ctrl_u_and_k() {
        let mut input = typed("abc def");
        for _ in 0..3 {
            input.handle_key(key(KeyCode::Left));
        }
        input.handle_key(KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL));
        assert_eq!(input.value(), "abc ");
        input.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(input.value(), "");
    }

    #[test]
    fn paste_strips_control_chars() {
        let mut input = typed("a");
        input.insert_str("b\nc\t");
        assert_eq!(input.value(), "abc");
    }

    #[test]
    fn unrelated_keys_pass_through() {
        let mut input = TextInput::default();
        assert!(!input.handle_key(key(KeyCode::Tab)));
        assert!(!input.handle_key(key(KeyCode::Enter)));
        assert!(!input.handle_key(KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL)));
    }
}
