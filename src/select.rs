//! Text selection over what's on screen, like a terminal's: drag to select,
//! double-click a word, triple-click a line. Mouse capture turns the
//! terminal's own selection off, so the app provides it, reading the text
//! back from the last rendered frame.

use ratatui::{
    buffer::Buffer,
    layout::{Position, Rect},
};

/// A stream selection (like a terminal's) between two cells, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub anchor: Position,
    pub head: Position,
}

/// Characters that end a double-click word: spaces and the UI's own frame.
fn is_word_char(symbol: &str) -> bool {
    !symbol
        .chars()
        .all(|c| c.is_whitespace() || "│─╭╮╰╯┬┴[]()".contains(c))
}

impl Selection {
    fn ordered(&self) -> (Position, Position) {
        let key = |p: &Position| (p.y, p.x);
        if key(&self.anchor) <= key(&self.head) {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }

    /// Whether `p` is selected, within `area`'s columns.
    pub fn contains(&self, p: Position, area: Rect) -> bool {
        let (start, end) = self.ordered();
        if !area.contains(p) || p.y < start.y || p.y > end.y {
            return false;
        }
        let from = if p.y == start.y { start.x } else { area.x };
        let to = if p.y == end.y {
            end.x
        } else {
            area.right() - 1
        };
        p.x >= from && p.x <= to
    }

    /// The selected text: trailing spaces trimmed per line.
    pub fn text(&self, buf: &Buffer, area: Rect) -> String {
        let (start, end) = self.ordered();
        let mut lines = Vec::new();
        for y in start.y..=end.y {
            let mut line = String::new();
            for x in area.x..area.right() {
                let p = Position::new(x, y);
                if self.contains(p, area)
                    && let Some(cell) = buf.cell(p)
                {
                    line.push_str(cell.symbol());
                }
            }
            lines.push(line.trim_end().to_string());
        }
        lines.join("\n").trim().to_string()
    }

    /// The word under `pos`, without trailing punctuation ("43.65," → "43.65").
    pub fn word_at(buf: &Buffer, area: Rect, pos: Position) -> Option<Self> {
        let symbol = |x: u16| {
            buf.cell(Position::new(x, pos.y))
                .map(|c| c.symbol().to_string())
        };
        if !area.contains(pos) || !is_word_char(&symbol(pos.x)?) {
            return None;
        }
        let mut from = pos.x;
        while from > area.x && symbol(from - 1).is_some_and(|s| is_word_char(&s)) {
            from -= 1;
        }
        let mut to = pos.x;
        while to + 1 < area.right() && symbol(to + 1).is_some_and(|s| is_word_char(&s)) {
            to += 1;
        }
        while to > from && symbol(to).is_some_and(|s| matches!(s.as_str(), "," | ";" | ":" | ".")) {
            to -= 1;
        }
        Some(Self {
            anchor: Position::new(from, pos.y),
            head: Position::new(to, pos.y),
        })
    }

    /// The whole row under `pos`, without leading/trailing blanks.
    pub fn line_at(buf: &Buffer, area: Rect, pos: Position) -> Option<Self> {
        if !area.contains(pos) {
            return None;
        }
        let blank = |x: u16| {
            buf.cell(Position::new(x, pos.y))
                .is_none_or(|c| c.symbol().trim().is_empty())
        };
        let from = (area.x..area.right()).find(|&x| !blank(x))?;
        let to = (area.x..area.right()).rev().find(|&x| !blank(x))?;
        Some(Self {
            anchor: Position::new(from, pos.y),
            head: Position::new(to, pos.y),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::text::Line;

    fn screen(lines: &[&str]) -> (Buffer, Rect) {
        let area = Rect::new(0, 0, 40, lines.len() as u16);
        let mut buf = Buffer::empty(area);
        for (y, l) in lines.iter().enumerate() {
            buf.set_line(0, y as u16, &Line::raw(*l), 40);
        }
        (buf, area)
    }

    #[test]
    fn drag_selection_spans_lines() {
        let (buf, area) = screen(&["  location  Paris", "  coords    48.85, 2.35"]);
        let sel = Selection {
            anchor: Position::new(12, 0),
            head: Position::new(13, 1),
        };
        assert_eq!(sel.text(&buf, area), "Paris\n  coords    48");
        // Dragging backwards selects the same text.
        let back = Selection {
            anchor: sel.head,
            head: sel.anchor,
        };
        assert_eq!(back.text(&buf, area), sel.text(&buf, area));
    }

    #[test]
    fn double_click_takes_a_word_without_trailing_comma() {
        let (buf, area) = screen(&["  coordinates  43.6532, -79.3832  (approx)"]);
        let lat = Selection::word_at(&buf, area, Position::new(17, 0)).unwrap();
        assert_eq!(lat.text(&buf, area), "43.6532");
        let lon = Selection::word_at(&buf, area, Position::new(26, 0)).unwrap();
        assert_eq!(lon.text(&buf, area), "-79.3832");
        assert!(Selection::word_at(&buf, area, Position::new(0, 0)).is_none());
    }

    #[test]
    fn triple_click_takes_the_line() {
        let (buf, area) = screen(&["   2a06:98c1:3120::   private  "]);
        let line = Selection::line_at(&buf, area, Position::new(5, 0)).unwrap();
        assert_eq!(line.text(&buf, area), "2a06:98c1:3120::   private");
    }
}
