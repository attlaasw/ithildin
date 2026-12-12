//! Colours and styles. Purple is for accents and structure only; nothing here
//! sets a background, so the terminal's own background (and transparency)
//! shows through everywhere except the picker's selection bar.

use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    /// Rebecca purple `#663399`: borders, active tab, headings, logo.
    pub accent: Color,
    /// A brighter purple for hover and emphasis.
    pub accent_bright: Color,
    /// Dim purple body text.
    pub body: Color,
    /// Low-emphasis purple-grey: inactive tabs, hints, rules.
    pub muted: Color,
    /// Text drawn on top of the accent colour (picker selection).
    pub on_accent: Color,
    /// Greyscale map outlines.
    pub outline: Color,
    /// Errors and warnings: a muted rose that sits with the purples.
    pub warn: Color,
}

impl Theme {
    /// Picks truecolor when the terminal advertises it, otherwise the nearest
    /// xterm-256 colours.
    pub fn detect() -> Self {
        let truecolor = std::env::var("COLORTERM")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "truecolor" | "24bit"))
            .unwrap_or(false);
        if truecolor {
            Self {
                accent: Color::Rgb(0x66, 0x33, 0x99),
                accent_bright: Color::Rgb(0x94, 0x5c, 0xd6),
                body: Color::Rgb(0x9a, 0x86, 0xbd),
                muted: Color::Rgb(0x6c, 0x5f, 0x82),
                on_accent: Color::Rgb(0xf2, 0xec, 0xfa),
                warn: Color::Rgb(0xd4, 0x6a, 0x8c),
                outline: Color::Rgb(0x74, 0x74, 0x74),
            }
        } else {
            Self {
                accent: Color::Indexed(97),
                accent_bright: Color::Indexed(135),
                body: Color::Indexed(146),
                muted: Color::Indexed(60),
                on_accent: Color::Indexed(255),
                warn: Color::Indexed(168),
                outline: Color::Indexed(243),
            }
        }
    }

    pub fn accent(&self) -> Style {
        Style::new().fg(self.accent)
    }

    pub fn heading(&self) -> Style {
        Style::new().fg(self.accent).add_modifier(Modifier::BOLD)
    }

    pub fn hover(&self) -> Style {
        Style::new()
            .fg(self.accent_bright)
            .add_modifier(Modifier::BOLD)
    }

    pub fn body(&self) -> Style {
        Style::new().fg(self.body)
    }

    pub fn muted(&self) -> Style {
        Style::new().fg(self.muted)
    }

    pub fn warn(&self) -> Style {
        Style::new().fg(self.warn)
    }

    pub fn selected(&self) -> Style {
        Style::new()
            .fg(self.on_accent)
            .bg(self.accent)
            .add_modifier(Modifier::BOLD)
    }
}
