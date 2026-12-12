//! Notebook-style tab bar. The active tab opens into the body below it;
//! inactive tabs sit on the rule. `+` follows the last tab.
//!
//! ```text
//!  ╭─────────────┬─────────┬───╮
//!  │ welcome  ×  │ dns  ×  │ + │
//! ─╯             ╰─────────┴───┴────────
//! ```

use ratatui::{Frame, buffer::Buffer, layout::Rect, style::Style};

use crate::app::{App, Hit};

pub const HEIGHT: u16 = 3;

const MAX_TITLE: usize = 20;
/// Border, space, title, two spaces, ×, space, border.
const CHROME: u16 = 7;
const PLUS_WIDTH: u16 = 5;
/// `›` marker with a gap either side, plus the `+` box, always reserved.
const RIGHT_RESERVE: u16 = 3 + PLUS_WIDTH;

fn truncate(title: &str, max: usize) -> String {
    if title.chars().count() <= max {
        title.to_string()
    } else {
        let mut s: String = title.chars().take(max.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

/// One box in a run of adjacent boxes.
struct Slot {
    x: u16,
    w: u16,
    /// The active tab: its bottom opens into the body.
    open: bool,
    /// Which side's colour wins on a shared border.
    rank: u8,
    border: Style,
}

/// Draws the borders of adjacent boxes, joining shared edges.
fn draw_run(buf: &mut Buffer, slots: &[Slot], top: u16, mid: u16, bot: u16, rule: Style) {
    for (k, slot) in slots.iter().enumerate() {
        let inner = slot.w as usize - 2;
        buf.set_string(slot.x + 1, top, "─".repeat(inner), slot.border);
        if slot.open {
            buf.set_string(slot.x + 1, bot, " ".repeat(inner), Style::new());
        }

        // Left edge of this slot (shared with the previous one, if any).
        let left = k.checked_sub(1).map(|j| &slots[j]);
        draw_edge(buf, slot.x, left, Some(slot), top, mid, bot, rule);
        // Trailing edge of the run.
        if k + 1 == slots.len() {
            draw_edge(
                buf,
                slot.x + slot.w - 1,
                Some(slot),
                None,
                top,
                mid,
                bot,
                rule,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_edge(
    buf: &mut Buffer,
    x: u16,
    left: Option<&Slot>,
    right: Option<&Slot>,
    top: u16,
    mid: u16,
    bot: u16,
    rule: Style,
) {
    let style = [left, right]
        .into_iter()
        .flatten()
        .max_by_key(|s| s.rank)
        .map_or(rule, |s| s.border);
    let top_ch = match (left.is_some(), right.is_some()) {
        (true, true) => "┬",
        (false, _) => "╭",
        (true, false) => "╮",
    };
    let bot_ch = match (left.is_some_and(|s| s.open), right.is_some_and(|s| s.open)) {
        (true, _) => "╰",
        (_, true) => "╯",
        _ => "┴",
    };
    buf.set_string(x, top, top_ch, style);
    buf.set_string(x, mid, "│", style);
    buf.set_string(x, bot, bot_ch, rule);
}

pub fn render(frame: &mut Frame, area: Rect, app: &mut App) {
    if area.height < HEIGHT {
        return;
    }
    let theme = app.theme;
    let (top, mid, bot) = (area.y, area.y + 1, area.y + 2);
    let right_edge = area.x + area.width;

    // Room for tabs between the left marker column and the right reserve.
    let avail = area.width.saturating_sub(1 + RIGHT_RESERVE);
    let max_title = MAX_TITLE
        .min(avail.saturating_sub(CHROME + 1) as usize)
        .max(1);

    let titles: Vec<String> = app
        .tabs
        .iter()
        .map(|t| truncate(&t.tool.title(), max_title))
        .collect();
    let widths: Vec<u16> = titles
        .iter()
        .map(|t| t.chars().count() as u16 + CHROME)
        .collect();

    // Scroll so the active tab is visible.
    let active = app.active.min(titles.len().saturating_sub(1));
    let mut start = 0;
    let run = |r: &[u16]| r.iter().sum::<u16>() - (r.len() as u16).saturating_sub(1);
    while start < active && run(&widths[start..=active]) > avail {
        start += 1;
    }

    // Hover is tested against this frame's geometry; the picker, when open,
    // covers the bar so nothing under it lights up.
    let hover = if app.picker.is_none() {
        app.hover
    } else {
        None
    };
    let hovered = |r: Rect| hover.is_some_and(|p| r.contains(p));

    let buf = frame.buffer_mut();
    let rule = theme.accent();
    buf.set_string(area.x, bot, "─".repeat(area.width as usize), rule);

    // Tabs (and `+`) share borders with their neighbours, so a run of n
    // boxes of widths w₁..wₙ takes Σw − (n − 1) columns.
    let mut slots: Vec<Slot> = Vec::new();
    let mut x = area.x + 1;
    let mut end = start;
    let mut hits = Vec::new();
    for i in start..titles.len() {
        let w = widths[i];
        if x + w > area.x + 1 + avail {
            break;
        }
        end = i + 1;
        let is_active = i == app.active;
        let title = &titles[i];
        let tw = title.chars().count() as u16;
        let tab_rect = Rect::new(x, top, w, 3);
        let close_rect = Rect::new(x + 3 + tw, mid, 3, 1);
        let title_style = if is_active {
            theme.heading()
        } else if hovered(tab_rect) && !hovered(close_rect) {
            theme.hover()
        } else {
            theme.body()
        };
        let close_style = if hovered(close_rect) {
            theme.hover()
        } else {
            theme.muted()
        };

        buf.set_string(x + 1, mid, " ", Style::new());
        buf.set_string(x + 2, mid, title, title_style);
        buf.set_string(x + 2 + tw, mid, "  ", Style::new());
        buf.set_string(x + 4 + tw, mid, "×", close_style);
        buf.set_string(x + 5 + tw, mid, " ", Style::new());
        slots.push(if is_active {
            Slot {
                x,
                w,
                open: true,
                rank: 2,
                border: theme.accent(),
            }
        } else {
            Slot {
                x,
                w,
                open: false,
                rank: 0,
                border: theme.muted(),
            }
        });

        hits.push((tab_rect, Hit::Tab(i)));
        hits.push((close_rect, Hit::Close(i)));
        x += w - 1;
    }

    if start > 0 {
        buf.set_string(area.x, mid, "‹", theme.muted());
    }
    // With tabs hidden on the right, `›` sits between the run and `+`.
    if end < titles.len() {
        draw_run(buf, &slots, top, mid, bot, rule);
        slots.clear();
        let marker_x = if end > start { x + 2 } else { x };
        buf.set_string(marker_x, mid, "›", theme.muted());
        x = marker_x + 2;
    }

    // The `+` button.
    if x + PLUS_WIDTH <= right_edge {
        let plus_rect = Rect::new(x, top, PLUS_WIDTH, 3);
        let style = if hovered(plus_rect) {
            theme.hover()
        } else {
            theme.accent()
        };
        buf.set_string(x + 1, mid, " + ", style);
        slots.push(Slot {
            x,
            w: PLUS_WIDTH,
            open: false,
            rank: 1,
            border: style,
        });
        hits.push((plus_rect, Hit::NewTab));
    }
    draw_run(buf, &slots, top, mid, bot, rule);

    app.hits.extend(hits);
}
