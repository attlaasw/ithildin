//! The "ithildin" wordmark.

use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Text},
    widgets::Paragraph,
};

use crate::theme::Theme;

const WORDMARK: &str = include_str!("../../assets/wordmark.txt");

/// Rows the logo area takes: one blank row above the five-row wordmark.
pub const HEIGHT: u16 = 6;

pub fn render(frame: &mut Frame, area: Rect, theme: &Theme) {
    if area.height == 0 {
        return;
    }
    let lines: Vec<&str> = WORDMARK
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .collect();
    let width = lines.iter().map(|l| l.chars().count()).max().unwrap_or(0) as u16;

    // The art must be drawn as one left-aligned block (centring each line
    // separately would shear it), so centre the block's rectangle instead.
    let rows = (lines.len() as u16).min(area.height.saturating_sub(1));
    if width > area.width {
        let fallback = Paragraph::new(Line::styled("ithildin", theme.heading())).centered();
        frame.render_widget(
            fallback,
            Rect {
                y: area.y + 1,
                height: 1,
                ..area
            },
        );
        return;
    }
    let block = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + 1,
        width,
        height: rows,
    };
    let text = Text::from(
        lines
            .into_iter()
            .map(|l| Line::styled(l, theme.accent()))
            .collect::<Vec<_>>(),
    );
    frame.render_widget(Paragraph::new(text), block);
}
