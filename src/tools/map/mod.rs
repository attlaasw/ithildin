//! Map tab: greyscale country outlines on a braille canvas, equirectangular,
//! with purple pins joined by great-circle arcs.
//!
//! Pins come from the pin prompt here and from other tabs (IP lookup,
//! traceroute), which send a [`Plot`]; each tab's plot is its own layer and
//! is replaced when that tab sends an update.
//!
//! Hovering a pin shows its details; hovering a route shows where it goes.

mod geo;
mod world;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    symbols::Marker,
    text::{Line, Span},
    widgets::{
        Block, BorderType, Clear, Paragraph,
        canvas::{Canvas, Line as CanvasLine},
    },
};

use self::geo::{LonLat, View, great_circle};
use super::{TabKind, Tool};
use crate::app::TabId;
use crate::theme::Theme;
use crate::ui::input::TextInput;

const WHEEL_ZOOM: f64 = 1.25;
const KEY_ZOOM: f64 = 1.5;
/// Arrow keys pan by this fraction of the canvas.
const KEY_PAN: f64 = 0.1;

#[derive(Debug, Clone)]
pub struct Pin {
    pub at: LonLat,
    /// Shown next to the marker.
    pub label: String,
    /// Shown in the tooltip when the pin is hovered.
    pub info: Vec<String>,
}

impl Pin {
    pub fn new(lat: f64, lon: f64, label: impl Into<String>) -> Self {
        Self {
            at: LonLat::new(lon, lat),
            label: label.into(),
            info: Vec::new(),
        }
    }

    pub fn with_info(mut self, info: Vec<String>) -> Self {
        self.info = info;
        self
    }
}

/// Points another tab puts on the map.
#[derive(Debug, Clone)]
pub struct Plot {
    /// What these points are, e.g. "traceroute → example.com".
    pub label: String,
    pub pins: Vec<Pin>,
    /// Join the pins in order with arcs (a route, e.g. traceroute hops).
    pub path: bool,
}

/// Something under the mouse that has a tooltip, from the last frame.
struct HoverTarget {
    /// Cells that count as hovering it.
    cells: Vec<Rect>,
    lines: Vec<String>,
}

/// Label used for the prompt pins' route.
const OWN_PINS: &str = "your pins";
/// Where a drag started: the cell and the view at that moment.
#[derive(Clone, Copy)]
struct Drag {
    col: u16,
    row: u16,
    view: View,
}

pub struct Map {
    view: View,
    /// Pins added here with the prompt, joined in order.
    pins: Vec<Pin>,
    /// One layer per tab that sent a plot.
    plots: Vec<(TabId, Plot)>,
    /// Draw arcs between consecutive pins (of the prompt pins, and of plots
    /// that are routes).
    arcs: bool,
    /// The pin prompt, when open.
    prompt: Option<TextInput>,
    prompt_error: Option<String>,
    drag: Option<Drag>,
    hover: Option<Position>,
    /// The canvas rectangle in the last frame.
    canvas: Rect,
    /// Points to frame on the next draw.
    pending_fit: Option<Vec<LonLat>>,
    /// Pins (first) and routes with tooltips, from the last frame.
    pin_targets: Vec<HoverTarget>,
    route_targets: Vec<HoverTarget>,
}

impl Default for Map {
    fn default() -> Self {
        Self {
            view: View::default(),
            pins: Vec::new(),
            plots: Vec::new(),
            arcs: true,
            prompt: None,
            prompt_error: None,
            drag: None,
            hover: None,
            canvas: Rect::default(),
            pending_fit: None,
            pin_targets: Vec::new(),
            route_targets: Vec::new(),
        }
    }
}

impl Map {
    fn all_pins(&self) -> impl Iterator<Item = &Pin> {
        self.pins
            .iter()
            .chain(self.plots.iter().flat_map(|(_, p)| &p.pins))
    }

    fn pin_count(&self) -> usize {
        self.all_pins().count()
    }

    fn size(&self) -> (u16, u16) {
        (self.canvas.width.max(1), self.canvas.height.max(1))
    }

    /// The point under the mouse, in view space (longitude unwrapped, which
    /// is what zooming around it needs).
    fn geo_at(&self, pos: Position) -> Option<LonLat> {
        if !self.canvas.contains(pos) {
            return None;
        }
        let (w, h) = self.size();
        Some(
            self.view
                .geo_at(w, h, pos.x - self.canvas.x, pos.y - self.canvas.y),
        )
    }

    fn zoom(&mut self, factor: f64) {
        let (w, h) = self.size();
        let center = self.view.center;
        self.view.zoom_at(w, h, factor, center);
    }

    fn pan(&mut self, fx: f64, fy: f64) {
        let (w, h) = self.size();
        self.view
            .pan_cells(w, h, fx * f64::from(w), fy * f64::from(h));
    }

    fn fit(&mut self) {
        let (w, h) = self.size();
        let points: Vec<LonLat> = self.all_pins().map(|p| p.at).collect();
        if points.is_empty() {
            self.view = View::default();
        } else {
            self.view.fit(w, h, &points);
        }
    }

    fn submit_prompt(&mut self) {
        let Some(input) = &self.prompt else {
            return;
        };
        match parse_pin(input.value(), self.pins.len() + 1) {
            Ok(pin) => {
                self.pins.push(pin);
                self.prompt = None;
                self.prompt_error = None;
            }
            Err(e) => self.prompt_error = Some(e),
        }
    }

    fn handle_prompt_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Enter => self.submit_prompt(),
            KeyCode::Esc => {
                self.prompt = None;
                self.prompt_error = None;
            }
            _ => {
                let Some(input) = &mut self.prompt else {
                    return false;
                };
                if !input.handle_key(key) {
                    return false;
                }
                self.prompt_error = None;
            }
        }
        true
    }

    fn render_canvas(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        self.canvas = area;
        let (w, h) = self.size();
        // The canvas may have been resized since the view last moved.
        if let Some(points) = self.pending_fit.take() {
            self.view.fit(w, h, &points);
        }
        self.view.constrain(w, h);
        let (x_bounds, y_bounds) = self.view.bounds(w, h);
        let label_offset = self.view.deg_per_dot(h) * 4.0; // two cells
        // Every copy of the world on screen. Arcs can run up to 180° past
        // their copy's edge, so they're drawn from one copy further out too.
        let copies: Vec<f64> = self.view.copies(w, h).collect();
        let arc_copies: Vec<f64> = match (copies.first(), copies.last()) {
            (Some(&a), Some(&b)) => {
                let (a, b) = ((a / 360.0) as i64 - 1, (b / 360.0) as i64 + 1);
                (a..=b).map(|k| k as f64 * 360.0).collect()
            }
            _ => Vec::new(),
        };

        self.collect_targets(area, x_bounds, y_bounds, &copies, &arc_copies);

        // Routes to draw arcs along, then every pin.
        let routes: Vec<&[Pin]> = if self.arcs {
            std::iter::once(self.pins.as_slice())
                .chain(
                    self.plots
                        .iter()
                        .filter(|(_, p)| p.path)
                        .map(|(_, p)| p.pins.as_slice()),
                )
                .collect()
        } else {
            Vec::new()
        };
        let pins: Vec<&Pin> = self.all_pins().collect();
        let (outline, accent) = (theme.outline, theme.accent);
        let pin_style = theme.heading();
        let label_style = theme.body();

        let canvas = Canvas::default()
            .marker(Marker::Braille)
            .x_bounds(x_bounds)
            .y_bounds(y_bounds)
            .paint(move |ctx| {
                ctx.draw(&world::Outlines {
                    color: outline,
                    offsets: &copies,
                });
                ctx.layer();
                if !routes.is_empty() {
                    for pair in routes.iter().flat_map(|r| r.windows(2)) {
                        let arc = great_circle(pair[0].at, pair[1].at);
                        for &o in &arc_copies {
                            for seg in arc.windows(2) {
                                ctx.draw(&CanvasLine::new(
                                    seg[0].lon + o,
                                    seg[0].lat,
                                    seg[1].lon + o,
                                    seg[1].lat,
                                    accent,
                                ));
                            }
                        }
                    }
                    ctx.layer();
                }
                for pin in &pins {
                    for &o in &copies {
                        let lon = pin.at.lon + o;
                        ctx.print(lon, pin.at.lat, Span::styled("●", pin_style));
                        if !pin.label.is_empty() {
                            ctx.print(
                                lon + label_offset,
                                pin.at.lat,
                                Span::styled(pin.label.clone(), label_style),
                            );
                        }
                    }
                }
            });
        frame.render_widget(canvas, area);
        self.render_tooltip(frame, area, theme);
    }

    /// Records where pins and routes landed on screen, for hover tooltips.
    /// Uses the canvas' own placement maths so targets match the drawing.
    fn collect_targets(
        &mut self,
        area: Rect,
        [left, right]: [f64; 2],
        [bottom, top]: [f64; 2],
        copies: &[f64],
        arc_copies: &[f64],
    ) {
        let cell = |lon: f64, lat: f64| -> Option<(u16, u16)> {
            if lon < left
                || lon > right
                || lat < bottom
                || lat > top
                || area.width < 2
                || area.height < 2
            {
                return None;
            }
            let x = ((lon - left) * f64::from(area.width - 1) / (right - left)) as u16;
            let y = ((top - lat) * f64::from(area.height - 1) / (top - bottom)) as u16;
            Some((area.x + x, area.y + y))
        };
        // Lines are drawn in braille dots (2×4 per cell), placed by the
        // painter's own rounding; convert dot → cell the same way.
        let dot_cell = |lon: f64, lat: f64| -> Option<(u16, u16)> {
            if lon < left || lon > right || lat < bottom || lat > top {
                return None;
            }
            let (dw, dh) = (f64::from(area.width) * 2.0, f64::from(area.height) * 4.0);
            let x = ((lon - left) * (dw - 1.0) / (right - left)).round() as u16 / 2;
            let y = ((top - lat) * (dh - 1.0) / (top - bottom)).round() as u16 / 4;
            Some((area.x + x, area.y + y))
        };

        let layers: Vec<(&str, &[Pin], bool)> =
            std::iter::once((OWN_PINS, self.pins.as_slice(), true))
                .chain(
                    self.plots
                        .iter()
                        .map(|(_, p)| (p.label.as_str(), p.pins.as_slice(), p.path)),
                )
                .collect();

        let mut pin_targets = Vec::new();
        let mut route_targets = Vec::new();
        for (source, pins, path) in layers {
            for pin in pins {
                let mut lines = vec![source.to_string()];
                if pin.info.is_empty() {
                    lines.push(pin.label.clone());
                } else {
                    lines.extend(pin.info.iter().cloned());
                }
                lines.push(format_lonlat(pin.at.normalized()));
                let cells: Vec<Rect> = copies
                    .iter()
                    .filter_map(|o| cell(pin.at.lon + o, pin.at.lat))
                    .map(|(x, y)| {
                        // The marker, the gap and the label.
                        let w = 2 + pin.label.chars().count() as u16;
                        Rect::new(x, y, w.min(area.right().saturating_sub(x)), 1)
                    })
                    .collect();
                if !cells.is_empty() {
                    pin_targets.push(HoverTarget { cells, lines });
                }
            }
            if !(self.arcs && path) || pins.len() < 2 {
                continue;
            }
            let mut cells = Vec::new();
            for pair in pins.windows(2) {
                let arc = great_circle(pair[0].at, pair[1].at);
                for &o in arc_copies {
                    for seg in arc.windows(2) {
                        let (Some(a), Some(b)) = (
                            dot_cell(seg[0].lon + o, seg[0].lat),
                            dot_cell(seg[1].lon + o, seg[1].lat),
                        ) else {
                            continue;
                        };
                        // Every cell between the two ends (they're close).
                        let steps = a.0.abs_diff(b.0).max(a.1.abs_diff(b.1)).max(1);
                        for i in 0..=steps {
                            let t = f64::from(i) / f64::from(steps);
                            let x = f64::from(a.0) + t * (f64::from(b.0) - f64::from(a.0));
                            let y = f64::from(a.1) + t * (f64::from(b.1) - f64::from(a.1));
                            cells.push(Rect::new(x.round() as u16, y.round() as u16, 1, 1));
                        }
                    }
                }
            }
            let (first, last) = (&pins[0], &pins[pins.len() - 1]);
            route_targets.push(HoverTarget {
                cells,
                lines: vec![
                    source.to_string(),
                    format!("from {} to {}", first.label, last.label),
                    format!("{} stops", pins.len()),
                ],
            });
        }
        self.pin_targets = pin_targets;
        self.route_targets = route_targets;
    }

    /// The tooltip for whatever is under the mouse: pins win over routes,
    /// and a route also counts when the mouse is one cell to either side.
    fn render_tooltip(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let Some(pos) = self.hover.filter(|p| area.contains(*p)) else {
            return;
        };
        if self.drag.is_some() {
            return;
        }
        let near = |r: &Rect| pos.y == r.y && pos.x + 1 >= r.x && pos.x <= r.x + r.width;
        let target = self
            .pin_targets
            .iter()
            .find(|t| t.cells.iter().any(|r| r.contains(pos)))
            .or_else(|| self.route_targets.iter().find(|t| t.cells.iter().any(near)));
        let Some(target) = target else {
            return;
        };

        let width = target
            .lines
            .iter()
            .map(|l| l.chars().count() as u16)
            .max()
            .unwrap_or(0)
            + 4;
        let height = target.lines.len() as u16 + 2;
        if width > area.width || height > area.height {
            return;
        }
        // Below-right of the pointer, flipped to stay inside the canvas.
        let x = if pos.x + 2 + width <= area.right() {
            pos.x + 2
        } else {
            pos.x.saturating_sub(width + 1).max(area.x)
        };
        let y = if pos.y + 1 + height <= area.bottom() {
            pos.y + 1
        } else {
            pos.y.saturating_sub(height).max(area.y)
        };
        let rect = Rect::new(x, y, width, height);
        let lines: Vec<Line> = target
            .lines
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let style = if i == 0 {
                    theme.heading()
                } else {
                    theme.body()
                };
                Line::styled(format!(" {l}"), style)
            })
            .collect();
        frame.render_widget(Clear, rect);
        frame.render_widget(
            Paragraph::new(lines).block(
                Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(theme.accent()),
            ),
            rect,
        );
    }

    fn render_footer(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        if let Some(input) = &mut self.prompt {
            let error = self.prompt_error.as_deref().unwrap_or("");
            let error_width = if error.is_empty() {
                0
            } else {
                error.chars().count() as u16 + 2
            };
            let [label, field, error_area] = Layout::horizontal([
                Constraint::Length(6),
                Constraint::Fill(1),
                Constraint::Length(error_width),
            ])
            .areas(area);
            frame.render_widget(Span::styled(error, theme.warn()), error_area);
            frame.render_widget(Span::styled(" pin ", theme.heading()), label);
            let placeholder =
                Span::styled("lat, lon  label    e.g. 48.86, 2.35 paris", theme.muted());
            input.render(frame, field, theme.body(), placeholder, true);
            return;
        }

        let mut spans = Vec::new();
        if let Some(e) = &self.prompt_error {
            spans.push(Span::styled(format!(" {e}"), theme.warn()));
        } else {
            let at = self
                .hover
                .and_then(|p| self.geo_at(p))
                .map(LonLat::normalized);
            let pos = at.map_or_else(|| "        ".to_string(), format_lonlat);
            spans.push(Span::styled(format!(" {pos}"), theme.body()));
            spans.push(Span::styled(
                format!("   zoom {:.1}×   {} pins", self.view.zoom, self.pin_count()),
                theme.muted(),
            ));
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), area);
    }
}

/// "48.85°N 2.35°E"
fn format_lonlat(p: LonLat) -> String {
    let ns = if p.lat >= 0.0 { 'N' } else { 'S' };
    let ew = if p.lon >= 0.0 { 'E' } else { 'W' };
    format!("{:.2}°{ns} {:.2}°{ew}", p.lat.abs(), p.lon.abs())
}

/// Parses a pin: the first two numbers are latitude and longitude, the
/// words after them the label. That accepts "48.86, 2.35 paris" as typed,
/// and also whole copied lines such as
/// "coordinates  43.6532, -79.3832  (approximate, city level at best)",
/// where text in parentheses is left out of the label.
fn parse_pin(text: &str, n: usize) -> Result<Pin, String> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut numbers = Vec::new();
    let mut rest = 0;
    for (i, w) in words.iter().enumerate() {
        for part in w.split(',').filter(|p| !p.is_empty()) {
            if numbers.len() < 2
                && let Ok(v) = part.trim_end_matches(['°', ';']).parse::<f64>()
            {
                numbers.push(v);
                rest = i + 1;
            }
        }
        if numbers.len() == 2 {
            break;
        }
    }
    let [lat, lon] = numbers[..] else {
        return Err("enter a latitude and longitude, e.g. 48.86, 2.35".into());
    };
    if !(-90.0..=90.0).contains(&lat) {
        return Err("latitude must be between -90 and 90".into());
    }
    if !(-180.0..=180.0).contains(&lon) {
        return Err("longitude must be between -180 and 180".into());
    }
    let mut label_words = Vec::new();
    let mut depth = 0i32;
    for w in &words[rest..] {
        if w.starts_with('(') {
            depth += 1;
        }
        if depth == 0 {
            label_words.push(*w);
        }
        if w.ends_with(')') {
            depth -= 1;
        }
    }
    let label = label_words.join(" ");
    Ok(Pin {
        info: Vec::new(),
        at: LonLat::new(lon, lat),
        label: if label.is_empty() {
            format!("pin {n}")
        } else {
            label
        },
    })
}

impl Tool for Map {
    fn kind(&self) -> TabKind {
        TabKind::Map
    }

    fn status(&self) -> String {
        let n = self.pin_count();
        format!("{n} pin{}", if n == 1 { "" } else { "s" })
    }

    fn hints(&self) -> &'static str {
        if self.prompt.is_some() {
            "enter add  esc cancel"
        } else {
            "drag pan  wheel zoom  p pin  f fit  c clear"
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        if self.prompt.is_some() {
            return self.handle_prompt_key(key);
        }
        if key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        {
            return false;
        }
        match key.code {
            KeyCode::Left | KeyCode::Char('h') => self.pan(-KEY_PAN, 0.0),
            KeyCode::Right | KeyCode::Char('l') => self.pan(KEY_PAN, 0.0),
            KeyCode::Up | KeyCode::Char('k') => self.pan(0.0, KEY_PAN),
            KeyCode::Down | KeyCode::Char('j') => self.pan(0.0, -KEY_PAN),
            KeyCode::Char('+') | KeyCode::Char('=') => self.zoom(KEY_ZOOM),
            KeyCode::Char('-') | KeyCode::Char('_') => self.zoom(1.0 / KEY_ZOOM),
            KeyCode::Char('0') => self.view = View::default(),
            KeyCode::Char('f') => self.fit(),
            KeyCode::Char('a') => self.arcs = !self.arcs,
            KeyCode::Char('c') => {
                self.pins.clear();
                self.plots.clear();
            }
            KeyCode::Char('p') | KeyCode::Char('/') => {
                self.prompt = Some(TextInput::default());
                self.prompt_error = None;
            }
            _ => return false,
        }
        true
    }

    fn handle_mouse(&mut self, event: MouseEvent, _area: Rect) -> bool {
        let pos = Position::new(event.column, event.row);
        self.hover = Some(pos);
        match event.kind {
            MouseEventKind::Down(MouseButton::Left) if self.canvas.contains(pos) => {
                self.drag = Some(Drag {
                    col: pos.x,
                    row: pos.y,
                    view: self.view,
                });
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                let Some(start) = self.drag else {
                    return false;
                };
                let (w, h) = self.size();
                let mut view = start.view;
                // Grabbing the map: content follows the pointer.
                let dx = f64::from(start.col) - f64::from(pos.x);
                let dy = f64::from(pos.y) - f64::from(start.row);
                view.pan_cells(w, h, dx, dy);
                self.view = view;
            }
            MouseEventKind::Up(_) => self.drag = None,
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let Some(anchor) = self
                    .geo_at(pos)
                    .or_else(|| self.canvas.contains(pos).then_some(self.view.center))
                else {
                    return false;
                };
                let factor = if event.kind == MouseEventKind::ScrollUp {
                    WHEEL_ZOOM
                } else {
                    1.0 / WHEEL_ZOOM
                };
                let (w, h) = self.size();
                self.view.zoom_at(w, h, factor, anchor);
            }
            _ => return false,
        }
        true
    }

    fn accept_plot(&mut self, from: TabId, plot: Plot, fit: bool) -> bool {
        match self.plots.iter_mut().find(|(id, _)| *id == from) {
            Some((_, existing)) => *existing = plot,
            None => self.plots.push((from, plot)),
        }
        if fit && let Some((_, plot)) = self.plots.iter().find(|(id, _)| *id == from) {
            // Framed on the next draw: a map opened just now doesn't know
            // its size yet.
            self.pending_fit = Some(plot.pins.iter().map(|p| p.at).collect());
        }
        true
    }

    fn handle_paste(&mut self, text: &str) {
        let input = self.prompt.get_or_insert_with(TextInput::default);
        input.insert_str(text);
        self.prompt_error = None;
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let [canvas, footer] =
            Layout::vertical([Constraint::Fill(1), Constraint::Length(1)]).areas(area);
        self.render_canvas(frame, canvas, theme);
        self.render_footer(frame, footer, theme);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_parse() {
        let p = parse_pin("48.8566, 2.3522 Paris, France", 1).unwrap();
        assert_eq!(p.label, "Paris, France");
        assert!((p.at.lat - 48.8566).abs() < 1e-9 && (p.at.lon - 2.3522).abs() < 1e-9);
        let p = parse_pin("-33.87 151.21", 4).unwrap();
        assert_eq!(p.label, "pin 4");
        assert!(parse_pin("91, 0", 1).is_err());
        assert!(parse_pin("0, 181", 1).is_err());
        assert!(parse_pin("paris", 1).is_err());
        assert!(parse_pin("", 1).is_err());
        // Whole lines copied from the IP lookup tab.
        let p = parse_pin(
            "coordinates  43.6532, -79.3832  (approximate, city level at best)",
            2,
        )
        .unwrap();
        assert!((p.at.lat - 43.6532).abs() < 1e-9 && (p.at.lon + 79.3832).abs() < 1e-9);
        assert_eq!(p.label, "pin 2");
        let p = parse_pin("43.6532, -79.3832 2a06:98c1:3120::", 1).unwrap();
        assert_eq!(p.label, "2a06:98c1:3120::");
    }

    #[test]
    fn lonlat_format() {
        assert_eq!(
            format_lonlat(LonLat::new(-74.006, 40.7128)),
            "40.71°N 74.01°W"
        );
    }
}
