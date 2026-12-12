//! The modal tool picker opened by `+`.

use ratatui::{
    Frame,
    layout::Rect,
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};

use crate::app::{App, Hit};
use crate::tools::TabKind;

const LABEL_WIDTH: usize = 12;

pub fn render(frame: &mut Frame, screen: Rect, app: &mut App) {
    let Some(picker) = &app.picker else {
        return;
    };
    let theme = app.theme;
    let kinds = TabKind::all();
    let n = kinds.len() as u16;

    let width = 64.min(screen.width.saturating_sub(4));
    let height = (n + 4).min(screen.height.saturating_sub(2));
    let area = Rect {
        x: screen.x + (screen.width - width) / 2,
        y: screen.y + (screen.height - height) / 2,
        width,
        height,
    };

    // `Clear` resets cells to the terminal default, so no background is
    // painted behind the modal.
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(theme.accent())
        .title(Span::styled(" new tab ", theme.heading()))
        .title_bottom(
            Line::from(Span::styled(
                " ↑↓ select · enter open · esc cancel ",
                theme.muted(),
            ))
            .centered(),
        );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    app.hits.push((area, Hit::Picker));

    // One blank row of padding at the top of the list.
    let list_top = inner.y + 1;
    let rows = inner.height.saturating_sub(1) as usize;
    let row_width = inner.width as usize;
    // Scroll the list when it's taller than the window.
    let first = (picker.selected + 1).saturating_sub(rows);
    for (i, kind) in kinds.iter().enumerate().skip(first).take(rows) {
        let y = list_top + (i - first) as u16;
        let selected = i == picker.selected;
        let label = format!(" {:<LABEL_WIDTH$}", kind.label());
        let desc = match kind {
            TabKind::Custom(_) => format!("{} (custom)", kind.description()),
            _ => kind.description().to_string(),
        };
        let line = if selected {
            let text = format!("{label}{desc}");
            let pad = row_width.saturating_sub(text.chars().count());
            Line::from(Span::styled(
                format!("{text}{}", " ".repeat(pad)),
                theme.selected(),
            ))
        } else {
            Line::from(vec![
                Span::styled(label, theme.heading()),
                Span::styled(desc, theme.body()),
            ])
        };
        let row = Rect::new(inner.x, y, inner.width, 1);
        frame.render_widget(Paragraph::new(line), row);
        app.hits.push((row, Hit::PickerItem(i)));
    }
}
