//! Pieces shared by several tools.

use ratatui::{
    Frame,
    layout::{Position, Rect},
    text::{Line, Span},
    widgets::Paragraph,
};

use crate::geo;
use crate::theme::Theme;
use crate::ui::form::Buttons;

/// Button id for "download"/"retry" in [`geo_row`].
pub const GEO_DOWNLOAD: usize = 900;

/// One row describing the offline geolocation databases, with a download
/// (or retry) button when they're missing. Clicks resolve via `buttons`.
pub fn geo_row(
    frame: &mut Frame,
    area: Rect,
    theme: &Theme,
    hover: Option<Position>,
    buttons: &mut Buttons,
) {
    let (spans, button): (Vec<Span>, Option<&str>) = match geo::status() {
        geo::Status::Ready { release } => (
            vec![Span::styled(
                format!(
                    " offline geolocation: DB-IP Lite {release} · {}",
                    geo::ATTRIBUTION
                ),
                theme.muted(),
            )],
            None,
        ),
        geo::Status::Missing => (
            vec![Span::styled(
                " offline geolocation needs the DB-IP Lite databases (≈65 MB download, ≈135 MB on disk)",
                theme.body(),
            )],
            Some("download  alt+d"),
        ),
        geo::Status::Downloading { file, done, total } => {
            let mb = |b: u64| b as f64 / 1_000_000.0;
            let progress = match total {
                Some(t) if t > 0 => {
                    let frac = (done as f64 / t as f64).clamp(0.0, 1.0);
                    let width = 20;
                    let filled = (frac * width as f64).round() as usize;
                    format!(
                        " {:.1}/{:.1} MB  {}{}  {:.0}%",
                        mb(done),
                        mb(t),
                        "━".repeat(filled),
                        "─".repeat(width - filled),
                        frac * 100.0
                    )
                }
                _ => format!(" {:.1} MB", mb(done)),
            };
            (
                vec![
                    Span::styled(
                        format!(" {} downloading {file}", crate::ui::spinner()),
                        theme.body(),
                    ),
                    Span::styled(progress, theme.accent()),
                ],
                None,
            )
        }
        geo::Status::Failed(e) => (
            vec![Span::styled(
                format!(" geolocation unavailable: {e}"),
                theme.warn(),
            )],
            Some("retry  alt+d"),
        ),
    };
    let width: u16 = spans.iter().map(|s| s.width() as u16).sum();
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
    let x = area.x + width + 2;
    match button {
        Some(label) => {
            buttons.render(frame, area, x, &[(GEO_DOWNLOAD, label, true)], theme, hover);
        }
        None => {
            buttons.render(frame, area, x, &[], theme, hover);
        }
    }
}

/// Whether the geolocation databases can be (re)downloaded now.
pub fn geo_needs_download() -> bool {
    matches!(geo::status(), geo::Status::Missing | geo::Status::Failed(_))
}

/// Keeps tools that can't use the proxy (ICMP, raw DNS, TCP scans) from
/// connecting directly by surprise: with a proxy on, the first run only
/// warns; running again within the same request goes ahead.
#[derive(Default)]
pub struct DirectGuard {
    armed: bool,
}

impl DirectGuard {
    /// True if the tool may connect directly now.
    pub fn allow(&mut self, outbox: &super::Outbox, what: &str) -> bool {
        if !crate::privacy::proxied() || self.armed {
            self.armed = false;
            return true;
        }
        self.armed = true;
        outbox.toast(format!(
            "{what} can't go through the proxy: press enter again to connect directly"
        ));
        false
    }

    /// Forget a pending confirmation (the query changed).
    pub fn reset(&mut self) {
        self.armed = false;
    }
}
