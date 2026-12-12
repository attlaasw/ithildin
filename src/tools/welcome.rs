//! The start page.

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    text::{Line, Span},
    widgets::{Paragraph, Wrap},
};

use super::{TabKind, Tool};
use crate::theme::Theme;

pub struct Welcome;

/// Key hints listed under the welcome text: (keys, action).
const KEYS: [(&str, &str); 8] = [
    ("+  ctrl+t", "new tab"),
    ("ctrl+w", "close tab"),
    ("tab  shift+tab", "next / previous tab"),
    ("alt+1..9", "jump to tab"),
    ("ctrl+p", "privacy (tor)"),
    ("drag  2× click", "select and copy"),
    ("esc", "close picker"),
    ("ctrl+q", "quit"),
];

impl Tool for Welcome {
    fn kind(&self) -> TabKind {
        TabKind::Welcome
    }

    fn status(&self) -> String {
        "ready".to_string()
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let mut text = vec![
            Line::from(Span::styled("welcome to ithildin", theme.heading())),
            Line::default(),
            Line::from(Span::styled(
                "for educational or professional use only.",
                theme.body(),
            )),
            Line::from(vec![
                Span::styled("Press ", theme.body()),
                Span::styled("+", theme.heading()),
                Span::styled(" to open a new tab and pick a tool.", theme.body()),
            ]),
            Line::default(),
        ];

        // Key column padded to a fixed width so the hints line up under the
        // centred text instead of each line centring on its own.
        let key_width = KEYS.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
        let act_width = KEYS.iter().map(|(_, a)| a.len()).max().unwrap_or(0);
        for (keys, action) in KEYS {
            text.push(Line::from(vec![
                Span::styled(format!("{keys:>key_width$}"), theme.accent()),
                Span::styled("   ", theme.muted()),
                Span::styled(format!("{action:<act_width$}"), theme.muted()),
            ]));
        }

        // Placeholders: no licence or support details yet.
        text.push(Line::default());
        text.push(Line::from(Span::styled(
            "unlicensed pre-release",
            theme.muted(),
        )));

        let height = text.len() as u16;
        let [_, middle, _] = Layout::vertical([
            Constraint::Fill(1),
            Constraint::Length(height),
            Constraint::Fill(1),
        ])
        .areas(area);
        frame.render_widget(
            Paragraph::new(text).centered().wrap(Wrap { trim: false }),
            middle,
        );
    }
}
