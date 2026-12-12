//! Drawing. `draw` lays out the screen and records clickable regions in
//! `App::hits` as it goes, so mouse hit-testing always matches what is shown.

pub mod form;
pub mod input;
mod logo;
mod picker;
pub mod privacy;
mod status;
pub mod sudo;
mod tabbar;
pub mod text;

use std::sync::OnceLock;
use std::time::Instant;

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::Line,
    widgets::Paragraph,
};

use crate::app::App;

/// The current frame of the shared busy spinner (advanced by the tick).
pub fn spinner() -> &'static str {
    const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed();
    FRAMES[(elapsed.as_millis() / 80) as usize % FRAMES.len()]
}

/// Below this height the wordmark is dropped to give tools the room.
const LOGO_MIN_HEIGHT: u16 = 22;
const MIN_WIDTH: u16 = 30;
const MIN_HEIGHT: u16 = 8;

pub fn draw(frame: &mut Frame, app: &mut App) {
    app.hits.clear();
    let area = frame.area();
    let theme = app.theme;

    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let msg = Paragraph::new(Line::styled("terminal too small", theme.accent())).centered();
        frame.render_widget(msg, area);
        app.body = Rect::default();
        app.tab_bar = Rect::default();
        return;
    }

    let logo_height = if area.height >= LOGO_MIN_HEIGHT {
        logo::HEIGHT
    } else {
        0
    };
    let [logo_area, tabs_area, body_area, status_area] = Layout::vertical([
        Constraint::Length(logo_height),
        Constraint::Length(tabbar::HEIGHT),
        Constraint::Fill(1),
        Constraint::Length(1),
    ])
    .areas(area);

    logo::render(frame, logo_area, &theme);
    tabbar::render(frame, tabs_area, app);

    // One column of breathing room on each side of the tool, one row below
    // the tab rule.
    let body = Rect {
        x: body_area.x + 1,
        y: body_area.y + 1,
        width: body_area.width.saturating_sub(2),
        height: body_area.height.saturating_sub(1),
    };
    app.body = body;
    app.tab_bar = tabs_area;
    if let Some(tab) = app.tabs.get_mut(app.active) {
        tab.tool.render(frame, body, &theme);
    } else {
        let empty = Paragraph::new(vec![
            Line::styled("no tabs open", theme.body()),
            Line::styled("press + to pick a tool", theme.muted()),
        ])
        .centered();
        let [_, mid, _] = Layout::vertical([
            Constraint::Fill(1),
            Constraint::Length(2),
            Constraint::Fill(1),
        ])
        .areas(body);
        frame.render_widget(empty, mid);
    }

    let privacy_label = status::render(frame, status_area, app);
    app.hits.push((privacy_label, crate::app::Hit::Privacy));

    // Keep the frame as drawn for copying, then highlight the selection.
    app.screen = frame.buffer_mut().clone();
    if let Some(sel) = app.active_selection() {
        let style = theme.selected();
        let buf = frame.buffer_mut();
        for y in app.body.y..app.body.bottom() {
            for x in app.body.x..app.body.right() {
                let p = Position::new(x, y);
                if sel.contains(p, app.body)
                    && let Some(cell) = buf.cell_mut(p)
                {
                    cell.set_style(style);
                }
            }
        }
    }

    if app.picker.is_some() {
        picker::render(frame, area, app);
    }
    if let Some(panel) = &mut app.privacy_panel {
        panel.render(frame, area, &theme);
    }
    if let Some(prompt) = &mut app.sudo_prompt {
        prompt.render(frame, area, &theme);
    }
}
