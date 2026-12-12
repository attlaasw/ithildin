//! IP lookup: offline geolocation and ASN (DB-IP Lite), reverse DNS, and
//! notes on private/special ranges, for an address or for every address a
//! host name resolves to. Locations are plotted on the map.

use std::net::IpAddr;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use futures::stream::{FuturesUnordered, StreamExt};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
};

use super::common::{GEO_DOWNLOAD, geo_needs_download, geo_row};
use super::job::Job;
use super::map::{Pin, Plot};
use super::{Outbox, TabKind, Tool, ToolMsg};
use crate::geo::{self, GeoInfo};
use crate::net;
use crate::theme::Theme;
use crate::ui::form::{BarClick, Buttons, QueryBar, ScrollView};
use crate::ui::{spinner, text};

const SHOW_ON_MAP: usize = 1;
const COPY_COORDS: usize = 2;
const KEY_WIDTH: usize = 11;

#[derive(Debug)]
pub enum Msg {
    Resolved {
        run: u64,
        ips: Result<Vec<IpAddr>, String>,
    },
    Rdns {
        run: u64,
        ip: IpAddr,
        name: Option<String>,
    },
    Done {
        run: u64,
    },
}

impl From<Msg> for ToolMsg {
    fn from(msg: Msg) -> Self {
        ToolMsg::IpLookup(msg)
    }
}

struct Entry {
    ip: IpAddr,
    /// `None` while the PTR lookup is pending.
    rdns: Option<Option<String>>,
    geo: Option<GeoInfo>,
}

struct Session {
    target: String,
    /// `None` while resolving.
    resolved: Option<Result<(), String>>,
    entries: Vec<Entry>,
}

pub struct IpLookup {
    outbox: Outbox,
    job: Job,
    bar: QueryBar,
    actions: Buttons,
    geo_buttons: Buttons,
    scroll: ScrollView,
    hover: Option<Position>,
    session: Option<Session>,
    input_error: Option<String>,
    direct: super::common::DirectGuard,
}

impl IpLookup {
    pub fn new(outbox: Outbox) -> Self {
        Self {
            outbox,
            job: Job::default(),
            bar: QueryBar::new(
                "ip or host",
                "1.1.1.1   ·   2606:4700::1111   ·   example.com",
            ),
            actions: Buttons::default(),
            geo_buttons: Buttons::default(),
            scroll: ScrollView::default(),
            hover: None,
            session: None,
            input_error: None,
            direct: super::common::DirectGuard::default(),
        }
    }

    fn start(&mut self) {
        let target = self.bar.value().trim().to_string();
        if target.is_empty() {
            self.input_error = Some("enter an IP address or a host name".into());
            return;
        }
        self.input_error = None;
        self.scroll.reset();
        if !self
            .direct
            .allow(&self.outbox, "Name and reverse DNS lookups")
        {
            return;
        }
        self.session = Some(Session {
            target: target.clone(),
            resolved: None,
            entries: Vec::new(),
        });
        let outbox = self.outbox.clone();
        self.job.start(|run, _| {
            tokio::spawn(async move {
                let ips = net::resolve_host(&target).await;
                let list = ips.clone().unwrap_or_default();
                outbox.send(Msg::Resolved { run, ips });
                if let Ok(resolver) = net::resolver() {
                    let mut lookups: FuturesUnordered<_> = list
                        .into_iter()
                        .map(|ip| {
                            let resolver = &resolver;
                            async move { (ip, net::reverse(resolver, ip).await) }
                        })
                        .collect();
                    while let Some((ip, name)) = lookups.next().await {
                        outbox.send(Msg::Rdns { run, ip, name });
                    }
                }
                outbox.send(Msg::Done { run });
            })
        });
    }

    /// Fills in locations the database can now answer (it may have finished
    /// downloading since the lookup ran) and re-plots if anything changed.
    fn refresh_geo(&mut self) {
        let Some(s) = &mut self.session else {
            return;
        };
        let mut changed = false;
        for e in &mut s.entries {
            if e.geo.is_none()
                && let Some(info) = geo::lookup(e.ip)
            {
                e.geo = Some(info);
                changed = true;
            }
        }
        if changed {
            self.plot(false);
        }
    }

    fn plot(&self, focus: bool) {
        let Some(s) = &self.session else {
            return;
        };
        let pins: Vec<Pin> = s
            .entries
            .iter()
            .filter_map(|e| {
                let g = e.geo.as_ref()?;
                let (lat, lon) = g.coords()?;
                let mut info = vec![e.ip.to_string()];
                if let Some(Some(name)) = &e.rdns {
                    info.push(name.clone());
                }
                info.extend(g.place());
                if let (Some(asn), Some(org)) = (g.asn, &g.as_org) {
                    info.push(format!("AS{asn} {org}"));
                }
                Some(Pin::new(lat, lon, e.ip.to_string()).with_info(info))
            })
            .collect();
        if !pins.is_empty() {
            let label = format!("ip lookup {}", s.target);
            self.outbox.plot(
                Plot {
                    label,
                    pins,
                    path: false,
                },
                focus,
            );
        }
    }

    /// Copies "lat, lon ip" of the first located address: the form the
    /// map's pin prompt accepts, so it can be pasted straight in.
    fn copy_coords(&self) {
        let Some(s) = &self.session else {
            return;
        };
        let Some((e, (lat, lon))) = s
            .entries
            .iter()
            .find_map(|e| Some((e, e.geo.as_ref()?.coords()?)))
        else {
            return;
        };
        let text = format!("{lat:.4}, {lon:.4} {}", e.ip);
        let how = crate::clipboard::copy(&text);
        self.outbox.toast(format!("copied “{text}” to the {how}"));
    }

    fn result_lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let Some(s) = &self.session else {
            return vec![
                Line::styled(
                    "Look up where an address is and who runs its network.",
                    theme.body(),
                ),
                Line::styled(
                    "A host name looks up every address it resolves to. Lookups are offline;",
                    theme.muted(),
                ),
                Line::styled(
                    "only the name resolution and reverse DNS go out (to your system resolver).",
                    theme.muted(),
                ),
            ];
        };
        let mut lines = Vec::new();
        let summary = match &s.resolved {
            None => Span::styled(format!("{} resolving", spinner()), theme.muted()),
            Some(Err(e)) => Span::styled(e.clone(), theme.warn()),
            Some(Ok(())) => Span::styled(
                format!(
                    "→ {}",
                    text::plural(s.entries.len(), "address", "addresses")
                ),
                theme.muted(),
            ),
        };
        lines.push(Line::from(vec![
            Span::styled(s.target.clone(), theme.heading()),
            Span::raw("   "),
            summary,
        ]));

        let field = |lines: &mut Vec<Line<'static>>, k: &str, v: &str, muted: bool| {
            let style = if muted { theme.muted() } else { theme.body() };
            lines.extend(text::field(k, v, width, KEY_WIDTH, theme.muted(), style));
        };
        for e in &s.entries {
            lines.push(Line::default());
            let mut head = vec![Span::styled(e.ip.to_string(), theme.heading())];
            if let Some(note) = net::special_range(e.ip) {
                head.push(Span::styled(format!("   {note}"), theme.warn()));
            }
            lines.push(Line::from(head));
            match &e.rdns {
                None => field(
                    &mut lines,
                    "reverse dns",
                    &format!("{} looking up", spinner()),
                    true,
                ),
                Some(None) => field(&mut lines, "reverse dns", "none (no PTR record)", true),
                Some(Some(name)) => field(&mut lines, "reverse dns", name, false),
            }
            match &e.geo {
                None => field(
                    &mut lines,
                    "location",
                    "unknown: the geolocation database isn't loaded",
                    true,
                ),
                Some(g) => {
                    match g.place() {
                        Some(place) => field(&mut lines, "location", &place, false),
                        None => field(&mut lines, "location", "not in the database", true),
                    }
                    if let Some((lat, lon)) = g.coords() {
                        field(
                            &mut lines,
                            "coordinates",
                            &format!("{lat:.4}, {lon:.4}  (approximate, city level at best)"),
                            false,
                        );
                    }
                    match (g.asn, &g.as_org) {
                        (Some(asn), Some(org)) => {
                            field(&mut lines, "network", &format!("AS{asn}  {org}"), false)
                        }
                        (Some(asn), None) => {
                            field(&mut lines, "network", &format!("AS{asn}"), false)
                        }
                        _ => field(&mut lines, "network", "unknown", true),
                    }
                }
            }
        }
        lines
    }
}

impl Tool for IpLookup {
    fn kind(&self) -> TabKind {
        TabKind::IpLookup
    }

    fn title(&self) -> String {
        match &self.session {
            Some(s) => format!("ip {}", s.target),
            None => "ip lookup".into(),
        }
    }

    fn status(&self) -> String {
        match &self.session {
            None => "idle".into(),
            Some(s) => match &s.resolved {
                None => "resolving".into(),
                Some(Err(_)) => "failed".into(),
                Some(Ok(())) if self.job.running() => "looking up names".into(),
                Some(Ok(())) => text::plural(s.entries.len(), "address", "addresses"),
            },
        }
    }

    fn hints(&self) -> &'static str {
        "enter run  alt+m map  alt+c copy coords"
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.start(),
            KeyCode::Esc if self.job.running() => self.job.stop(),
            KeyCode::Char('m') if alt => self.plot(true),
            KeyCode::Char('c') if alt => self.copy_coords(),
            KeyCode::Char('d') if alt && geo_needs_download() => geo::start_download(),
            _ => {
                if self.scroll.handle_key(key) {
                    return true;
                }
                let edited = self.bar.input.handle_key(key);
                if edited {
                    self.direct.reset();
                    self.input_error = None;
                }
                return edited;
            }
        }
        true
    }

    fn handle_mouse(&mut self, event: MouseEvent, _area: Rect) -> bool {
        let pos = Position::new(event.column, event.row);
        self.hover = Some(pos);
        if let MouseEventKind::Down(MouseButton::Left) = event.kind {
            match self.bar.click(pos) {
                Some(BarClick::Button) if self.job.running() => self.job.stop(),
                Some(BarClick::Button) => self.start(),
                Some(BarClick::Field) => {}
                None => {
                    let action = self.actions.click(pos);
                    if action == Some(SHOW_ON_MAP) {
                        self.plot(true);
                    } else if action == Some(COPY_COORDS) {
                        self.copy_coords();
                    } else if self.geo_buttons.click(pos) == Some(GEO_DOWNLOAD) {
                        geo::start_download();
                    } else {
                        return false;
                    }
                }
            }
            return true;
        }
        self.scroll.handle_mouse(event)
    }

    fn handle_paste(&mut self, text: &str) {
        self.direct.reset();
        self.bar.input.insert_str(text);
    }

    fn on_msg(&mut self, msg: ToolMsg) {
        let ToolMsg::IpLookup(msg) = msg else {
            return;
        };
        match msg {
            Msg::Resolved { run, ips } if self.job.is_current(run) => {
                if let Some(s) = &mut self.session {
                    match ips {
                        Ok(ips) => {
                            s.entries = ips
                                .into_iter()
                                .map(|ip| Entry {
                                    ip,
                                    rdns: None,
                                    geo: geo::lookup(ip),
                                })
                                .collect();
                            s.resolved = Some(Ok(()));
                        }
                        Err(e) => s.resolved = Some(Err(e)),
                    }
                }
                self.plot(false);
            }
            Msg::Rdns { run, ip, name } if self.job.is_current(run) => {
                if let Some(s) = &mut self.session
                    && let Some(e) = s.entries.iter_mut().find(|e| e.ip == ip)
                {
                    e.rdns = Some(name);
                }
            }
            Msg::Done { run } => self.job.finish(run),
            _ => {}
        }
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        self.refresh_geo();
        let [bar, actions, geo_area, _, results] = Layout::vertical([
            Constraint::Length(QueryBar::HEIGHT),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        self.bar
            .render(frame, bar, theme, self.job.running(), self.hover);

        let can_plot = self.session.as_ref().is_some_and(|s| {
            s.entries
                .iter()
                .any(|e| e.geo.as_ref().and_then(GeoInfo::coords).is_some())
        });
        let x = self.actions.render(
            frame,
            actions,
            actions.x + 1,
            &[
                (SHOW_ON_MAP, "show on map  alt+m", can_plot),
                (COPY_COORDS, "copy coordinates  alt+c", can_plot),
            ],
            theme,
            self.hover,
        );
        if let Some(e) = &self.input_error {
            frame.buffer_mut().set_string(x, actions.y, e, theme.warn());
        }
        geo_row(frame, geo_area, theme, self.hover, &mut self.geo_buttons);

        let lines = self.result_lines(results.width as usize, theme);
        self.scroll.render(frame, results, lines, theme);
    }

    fn shutdown(&mut self) {
        self.job.stop();
    }
}
