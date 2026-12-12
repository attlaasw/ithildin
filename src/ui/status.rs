//! Bottom status line: privacy mode, the active tool's state, key hints.

use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Span},
    widgets::Paragraph,
};

use crate::app::App;

/// Draws the status line; returns the privacy label's area (clickable).
pub fn render(frame: &mut Frame, area: Rect, app: &App) -> Rect {
    let theme = app.theme;

    let label = crate::privacy::label();
    let label_style = if label.contains('✗') {
        theme.warn()
    } else {
        theme.heading()
    };
    let label_rect = Rect::new(area.x, area.y, 9 + label.chars().count() as u16, 1);
    let mut left = vec![
        Span::styled(" privacy ", theme.muted()),
        Span::styled(label, label_style),
    ];
    if let Some(tool) = app.active_tool() {
        left.push(Span::styled("  │  ", theme.muted()));
        left.push(Span::styled(tool.title(), theme.accent()));
        left.push(Span::styled(" · ", theme.muted()));
        left.push(Span::styled(tool.status(), theme.body()));
    }
    let left = Line::from(left);

    // Tool hints first, then the global ones; whatever doesn't fit is dropped.
    let candidates: Vec<&str> = if app.picker.is_some() {
        vec!["↑↓ select  enter open  esc cancel"]
    } else {
        let tool = app.active_tool().map(|t| t.hints()).unwrap_or("");
        vec![
            tool,
            "ctrl+t new  ctrl+w close  ctrl+p privacy  ctrl+q quit",
        ]
    };
    let used = left.width() as u16;
    let mut hints = String::new();
    for c in candidates.into_iter().filter(|c| !c.is_empty()) {
        let next = if hints.is_empty() {
            format!("{c} ")
        } else {
            format!("{} · {c} ", hints.trim_end())
        };
        if used + 2 + next.chars().count() as u16 <= area.width {
            hints = next;
        }
    }

    // A fresh message (e.g. "copied …") takes the hints' place for a moment.
    if let Some(toast) = app.current_toast() {
        hints = format!("{toast} ");
    }

    frame.render_widget(Paragraph::new(left), area);
    let hint_width = hints.chars().count() as u16;
    if hint_width > 0 {
        let right = Rect {
            x: area.x + area.width - hint_width,
            width: hint_width,
            ..area
        };
        let style = if app.current_toast().is_some() {
            theme.accent()
        } else {
            theme.muted()
        };
        frame.render_widget(Paragraph::new(Span::styled(hints, style)), right);
    }
    label_rect
}
