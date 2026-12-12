//! Traceroute: ICMP echo with increasing TTL over an unprivileged ping
//! socket, hop by hop and paced: one probe in flight at a time with a pause
//! between probes, because bursts get dropped by rate limiters and VPNs.
//! Each hop is geolocated offline and the path is drawn on the map.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
};

use super::common::{GEO_DOWNLOAD, geo_needs_download, geo_row};
use super::job::{Cancel, Job};
use super::map::{Pin, Plot};
use super::ping::unreachable_reason;
use super::{Outbox, TabKind, Tool, ToolMsg};
use crate::geo::{self, GeoInfo};
use crate::icmp::{self, Outcome, Prober};
use crate::net;
use crate::theme::Theme;
use crate::ui::form::{BarClick, Buttons, QueryBar, ScrollView};
use crate::ui::{spinner, text};

const MAX_HOPS: u8 = 30;
const PROBES: usize = 3;
const TIMEOUT: Duration = Duration::from_secs(2);
/// Pause between probes.
const PACE: Duration = Duration::from_millis(150);
/// Give up after this many hops in a row with no answer at all.
const MAX_SILENT: u8 = 8;
const SHOW_ON_MAP: usize = 1;

#[derive(Debug)]
pub enum Msg {
    Resolved {
        run: u64,
        ip: Result<IpAddr, String>,
    },
    Probe {
        run: u64,
        ttl: u8,
        reply: Option<icmp::Reply>,
    },
    HopName {
        run: u64,
        ip: IpAddr,
        name: Option<String>,
    },
    Done {
        run: u64,
        end: End,
    },
}

impl From<Msg> for ToolMsg {
    fn from(msg: Msg) -> Self {
        ToolMsg::Trace(msg)
    }
}

/// How a trace ended.
#[derive(Debug, Clone)]
pub enum End {
    Reached,
    Unreachable(u8),
    Silent,
    MaxHops,
    Stopped,
    Failed(String),
}

struct Hop {
    ttl: u8,
    probes: Vec<Option<icmp::Reply>>,
}

impl Hop {
    /// Distinct addresses that answered, in order of first answer.
    fn responders(&self) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::new();
        for r in self.probes.iter().flatten() {
            if !out.contains(&r.from) {
                out.push(r.from);
            }
        }
        out
    }
}

struct Session {
    target: String,
    ip: Option<IpAddr>,
    hops: Vec<Hop>,
    names: HashMap<IpAddr, Option<String>>,
    geo: HashMap<IpAddr, GeoInfo>,
    end: Option<End>,
    started: Instant,
    took: Option<Duration>,
    /// Pins sent to the map last time, to avoid resending unchanged plots.
    plotted: u64,
}

pub struct Trace {
    outbox: Outbox,
    job: Job,
    bar: QueryBar,
    actions: Buttons,
    geo_buttons: Buttons,
    scroll: ScrollView,
    hover: Option<Position>,
    session: Option<Session>,
    direct: super::common::DirectGuard,
}

impl Trace {
    pub fn new(outbox: Outbox) -> Self {
        Self {
            outbox,
            job: Job::default(),
            bar: QueryBar::new("host", "example.com   ·   1.1.1.1"),
            actions: Buttons::default(),
            geo_buttons: Buttons::default(),
            scroll: ScrollView::default(),
            hover: None,
            session: None,
            direct: super::common::DirectGuard::default(),
        }
    }

    fn start(&mut self) {
        let target = self.bar.value().trim().to_string();
        if target.is_empty() {
            return;
        }
        if crate::lockdown::active() {
            self.outbox.toast(
                "Traceroute is off under system lockdown: ICMP can't travel over Tor (for a private traceroute, use a VPN)",
            );
            return;
        }
        if !self.direct.allow(&self.outbox, "Traceroute (ICMP)") {
            return;
        }
        self.scroll.reset();
        self.session = Some(Session {
            target: target.clone(),
            ip: None,
            hops: Vec::new(),
            names: HashMap::new(),
            geo: HashMap::new(),
            end: None,
            started: Instant::now(),
            took: None,
            plotted: 0,
        });
        let outbox = self.outbox.clone();
        self.job
            .start(|run, cancel| tokio::spawn(run_trace(outbox, run, cancel, target)));
    }

    fn stop(&mut self) {
        self.job.stop();
        if let Some(s) = &mut self.session
            && s.end.is_none()
        {
            s.end = Some(End::Stopped);
            s.took = Some(s.started.elapsed());
        }
    }

    /// The route for the map: the first located responder of each hop,
    /// with consecutive hops in the same city merged into one stop
    /// ("2–9 Amsterdam"). Each stop's tooltip names its router and network;
    /// the destination's names the target.
    fn pins(&self) -> Vec<Pin> {
        let Some(s) = &self.session else {
            return Vec::new();
        };
        struct Stop<'a> {
            first: u8,
            last: u8,
            city: String,
            ip: IpAddr,
            geo: &'a GeoInfo,
            rtt: Option<f64>,
        }
        let mut stops: Vec<Stop> = Vec::new();
        for hop in &s.hops {
            let Some((ip, geo)) = hop
                .responders()
                .into_iter()
                .find_map(|ip| Some((ip, s.geo.get(&ip).filter(|g| g.coords().is_some())?)))
            else {
                continue;
            };
            let city = geo
                .city
                .as_deref()
                .map_or_else(|| ip.to_string(), short_city);
            let rtts: Vec<f64> = hop
                .probes
                .iter()
                .flatten()
                .map(|r| r.rtt.as_secs_f64() * 1000.0)
                .collect();
            let rtt = (!rtts.is_empty()).then(|| rtts.iter().sum::<f64>() / rtts.len() as f64);
            match stops.last_mut() {
                // Same city (districts differ by a few km): one stop.
                Some(last) if last.city == city => {
                    last.last = hop.ttl;
                    (last.ip, last.geo, last.rtt) = (ip, geo, rtt);
                }
                _ => stops.push(Stop {
                    first: hop.ttl,
                    last: hop.ttl,
                    city,
                    ip,
                    geo,
                    rtt,
                }),
            }
        }
        stops
            .into_iter()
            .filter_map(|stop| {
                let (lat, lon) = stop.geo.coords()?;
                let hops = if stop.first == stop.last {
                    format!("hop {}", stop.first)
                } else {
                    format!("hops {}–{}", stop.first, stop.last)
                };
                let mut info = vec![format!(
                    "{hops} · {}",
                    stop.geo.place().unwrap_or_else(|| stop.city.clone())
                )];
                if Some(stop.ip) == s.ip {
                    info.push(format!("destination {} ({})", s.target, stop.ip));
                } else {
                    let name = match s.names.get(&stop.ip) {
                        Some(Some(n)) => format!("  {n}"),
                        _ => String::new(),
                    };
                    info.push(format!("{}{name}", stop.ip));
                }
                if let Some(asn) = stop.geo.asn {
                    let org = stop.geo.as_org.as_deref().unwrap_or("");
                    info.push(format!("AS{asn} {org}").trim_end().to_string());
                }
                if let Some(rtt) = stop.rtt {
                    info.push(format!("{rtt:.0} ms average"));
                }
                let label = format!(
                    "{} {}",
                    hops.trim_start_matches("hops ").trim_start_matches("hop "),
                    stop.city
                );
                Some(Pin::new(lat, lon, label).with_info(info))
            })
            .collect()
    }

    /// Geolocates new responders and updates the map when the route grows.
    fn refresh(&mut self, focus: bool) {
        let Some(s) = &mut self.session else {
            return;
        };
        for hop in &s.hops {
            for ip in hop.responders() {
                if !s.geo.contains_key(&ip)
                    && let Some(info) = geo::lookup(ip)
                {
                    s.geo.insert(ip, info);
                }
            }
        }
        let pins = self.pins();
        let changed = self
            .session
            .as_ref()
            .is_some_and(|s| s.plotted != fingerprint(&pins));
        if (changed || focus) && !pins.is_empty() {
            if let Some(s) = &mut self.session {
                s.plotted = fingerprint(&pins);
            }
            let label = format!(
                "traceroute → {}",
                self.session.as_ref().map_or("", |s| s.target.as_str())
            );
            self.outbox.plot(
                Plot {
                    label,
                    pins,
                    path: true,
                },
                focus,
            );
        }
    }

    fn lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let Some(s) = &self.session else {
            return vec![
                Line::styled(
                    "Trace the route packets take to a host, hop by hop.",
                    theme.body(),
                ),
                Line::styled(
                    format!(
                        "{PROBES} probes per hop, sent one at a time {} ms apart, so rate limiters don't drop them.",
                        PACE.as_millis()
                    ),
                    theme.muted(),
                ),
                Line::styled(
                    "Hops are geolocated offline and drawn on the map as a route.",
                    theme.muted(),
                ),
            ];
        };
        let v6 = s.ip.is_some_and(|ip| ip.is_ipv6());
        let mut head = vec![Span::styled(s.target.clone(), theme.heading())];
        if let Some(ip) = s.ip
            && ip.to_string() != s.target
        {
            head.push(Span::styled(format!("  ({ip})"), theme.muted()));
        }
        let summary = match &s.end {
            None => Span::styled(
                format!("   {} hop {}", spinner(), s.hops.len().max(1)),
                theme.muted(),
            ),
            Some(End::Reached) => Span::styled(
                format!(
                    "   reached in {} hops, {}",
                    s.hops.len(),
                    text::ms(s.took.unwrap_or_default())
                ),
                theme.body(),
            ),
            Some(End::Unreachable(code)) => Span::styled(
                format!("   stopped: {}", unreachable_reason(v6, *code)),
                theme.warn(),
            ),
            Some(End::Silent) => Span::styled(
                format!("   gave up after {MAX_SILENT} silent hops"),
                theme.warn(),
            ),
            Some(End::MaxHops) => Span::styled(
                format!("   not reached within {MAX_HOPS} hops"),
                theme.warn(),
            ),
            Some(End::Stopped) => Span::styled("   stopped", theme.warn()),
            Some(End::Failed(e)) => Span::styled(format!("   {e}"), theme.warn()),
        };
        head.push(summary);
        let mut lines = vec![Line::from(head), Line::default()];

        // Columns: hop, host, three RTTs, location.
        let rtt_w = 8 * PROBES;
        let host_w = (width.saturating_sub(4 + rtt_w + 2) * 55 / 100).clamp(16, 48);
        let loc_w = width.saturating_sub(4 + host_w + rtt_w + 3);
        lines.push(Line::styled(
            format!(
                "{:>4}  {:<host_w$}{:<rtt_w$} {}",
                "hop", "address", "rtt (ms)", "location"
            ),
            theme.muted(),
        ));
        for hop in &s.hops {
            let responders = hop.responders();
            let rtts: String = hop
                .probes
                .iter()
                .map(|p| match p {
                    Some(r) => format!("{:>7.1} ", r.rtt.as_secs_f64() * 1000.0),
                    None => format!("{:>7} ", "*"),
                })
                .collect();
            let num = Span::styled(format!("{:>4}  ", hop.ttl), theme.accent());
            if responders.is_empty() {
                lines.push(Line::from(vec![
                    num,
                    Span::styled(format!("{:<host_w$}", "*"), theme.muted()),
                    Span::styled(format!("{rtts:<rtt_w$}"), theme.muted()),
                    Span::styled(" no reply", theme.muted()),
                ]));
                continue;
            }
            for (i, ip) in responders.iter().enumerate() {
                let host = match s.names.get(ip) {
                    Some(Some(name)) => format!("{ip}  {name}"),
                    _ => ip.to_string(),
                };
                let location = match net::special_range(*ip) {
                    Some(note) => note.to_string(),
                    None => match s.geo.get(ip) {
                        Some(g) => {
                            let place = g.short_place().unwrap_or_default();
                            match g.asn {
                                Some(asn) => format!("{place}  AS{asn}").trim().to_string(),
                                None => place,
                            }
                        }
                        None => String::new(),
                    },
                };
                lines.push(Line::from(vec![
                    if i == 0 {
                        num.clone()
                    } else {
                        Span::raw("      ")
                    },
                    Span::styled(truncate(&host, host_w.saturating_sub(1)), theme.body()),
                    Span::styled(
                        format!("{:<rtt_w$}", if i == 0 { rtts.as_str() } else { "" }),
                        theme.body(),
                    ),
                    Span::styled(format!(" {}", truncate(&location, loc_w)), theme.muted()),
                ]));
            }
        }
        lines
    }
}

/// Changes whenever a pin's label or tooltip would, e.g. when a reverse
/// DNS name arrives after the hop was plotted.
fn fingerprint(pins: &[Pin]) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    for p in pins {
        p.label.hash(&mut h);
        p.info.hash(&mut h);
    }
    h.finish()
}

/// "Amsterdam (Amsterdam-Zuidoost)" → "Amsterdam", for map labels.
fn short_city(city: &str) -> String {
    city.split(" (").next().unwrap_or(city).to_string()
}

/// Pads or cuts `s` to exactly `width` chars.
fn truncate(s: &str, width: usize) -> String {
    let n = s.chars().count();
    if n <= width {
        format!("{s:<width$}")
    } else {
        let mut cut: String = s.chars().take(width.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}

async fn run_trace(outbox: Outbox, run: u64, cancel: Cancel, target: String) {
    let ip = match net::resolve_host(&target).await {
        Ok(ips) => ips[0],
        Err(e) => {
            outbox.send(Msg::Resolved { run, ip: Err(e) });
            return;
        }
    };
    outbox.send(Msg::Resolved { run, ip: Ok(ip) });

    // The prober runs on a blocking thread; reverse DNS for each new hop
    // runs here, concurrently, as hops come in.
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let work = tokio::task::spawn_blocking(move || probe_path(ip, &cancel, &tx));
    let resolver = net::resolver().ok();
    let mut seen: Vec<IpAddr> = Vec::new();
    while let Some((ttl, reply)) = rx.recv().await {
        let reply: Option<icmp::Reply> = reply;
        if let (Some(r), Some(resolver)) = (reply, &resolver)
            && !seen.contains(&r.from)
        {
            seen.push(r.from);
            let (outbox, resolver, from) = (outbox.clone(), resolver.clone(), r.from);
            tokio::spawn(async move {
                let name = net::reverse(&resolver, from).await;
                outbox.send(Msg::HopName {
                    run,
                    ip: from,
                    name,
                });
            });
        }
        outbox.send(Msg::Probe { run, ttl, reply });
    }
    let end = work
        .await
        .unwrap_or_else(|e| End::Failed(format!("traceroute stopped unexpectedly: {e}")));
    outbox.send(Msg::Done { run, end });
}

/// Probes hop by hop until the destination answers. Runs on a blocking
/// thread; sends (ttl, reply) for every probe.
fn probe_path(
    dest: IpAddr,
    cancel: &Cancel,
    tx: &tokio::sync::mpsc::UnboundedSender<(u8, Option<icmp::Reply>)>,
) -> End {
    let mut prober = match Prober::new(dest.is_ipv6()) {
        Ok(p) => p,
        Err(e) => return End::Failed(e.to_string()),
    };
    let mut silent = 0;
    for ttl in 1..=MAX_HOPS {
        let mut reached = false;
        let mut unreachable = None;
        let mut answered = false;
        for _ in 0..PROBES {
            if cancel.is_set() {
                return End::Stopped;
            }
            let reply = match prober.probe(dest, Some(ttl), TIMEOUT, &|| cancel.is_set()) {
                Ok(r) => r,
                Err(e) => return End::Failed(e.to_string()),
            };
            if cancel.is_set() {
                return End::Stopped;
            }
            if let Some(r) = reply {
                answered = true;
                match r.outcome {
                    Outcome::Echo => reached = true,
                    Outcome::Unreachable(code) => unreachable = Some(code),
                    Outcome::TimeExceeded => {}
                }
            }
            if tx.send((ttl, reply)).is_err() {
                return End::Stopped;
            }
            let pause = Instant::now();
            while pause.elapsed() < PACE && !cancel.is_set() {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        if reached {
            return End::Reached;
        }
        if let Some(code) = unreachable {
            return End::Unreachable(code);
        }
        silent = if answered { 0 } else { silent + 1 };
        if silent >= MAX_SILENT {
            return End::Silent;
        }
    }
    End::MaxHops
}

impl Tool for Trace {
    fn kind(&self) -> TabKind {
        TabKind::Traceroute
    }

    fn title(&self) -> String {
        match &self.session {
            Some(s) => format!("trace {}", s.target),
            None => "traceroute".into(),
        }
    }

    fn status(&self) -> String {
        match &self.session {
            None => "idle".into(),
            Some(s) => match &s.end {
                None => format!("hop {}", s.hops.len().max(1)),
                Some(End::Reached) => format!("reached in {} hops", s.hops.len()),
                Some(End::Failed(_)) => "failed".into(),
                Some(End::Stopped) => "stopped".into(),
                Some(_) => "not reached".into(),
            },
        }
    }

    fn hints(&self) -> &'static str {
        "enter run  esc stop  alt+m map"
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.start(),
            KeyCode::Esc if self.job.running() => self.stop(),
            KeyCode::Char('m') if alt => self.refresh(true),
            KeyCode::Char('d') if alt && geo_needs_download() => geo::start_download(),
            _ => {
                if self.scroll.handle_key(key) {
                    return true;
                }
                let edited = self.bar.input.handle_key(key);
                if edited {
                    self.direct.reset();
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
                Some(BarClick::Button) if self.job.running() => self.stop(),
                Some(BarClick::Button) => self.start(),
                Some(BarClick::Field) => {}
                None => {
                    if self.actions.click(pos) == Some(SHOW_ON_MAP) {
                        self.refresh(true);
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
        let ToolMsg::Trace(msg) = msg else {
            return;
        };
        let Some(s) = &mut self.session else {
            return;
        };
        match msg {
            Msg::Resolved { run, ip } if self.job.is_current(run) => match ip {
                Ok(ip) => s.ip = Some(ip),
                Err(e) => {
                    s.end = Some(End::Failed(e));
                    self.job.finish(run);
                }
            },
            Msg::Probe { run, ttl, reply } if self.job.is_current(run) => {
                match s.hops.last_mut() {
                    Some(hop) if hop.ttl == ttl => hop.probes.push(reply),
                    _ => s.hops.push(Hop {
                        ttl,
                        probes: vec![reply],
                    }),
                }
                self.refresh(false);
            }
            Msg::HopName { run, ip, name }
                if self.job.is_current(run) || run_matches_last(s, ip) =>
            {
                s.names.insert(ip, name);
            }
            Msg::Done { run, end } if self.job.is_current(run) => {
                s.end = Some(end);
                s.took = Some(s.started.elapsed());
                self.job.finish(run);
            }
            _ => {}
        }
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        self.refresh(false);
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
        let can_plot = !self.pins().is_empty();
        self.actions.render(
            frame,
            actions,
            actions.x + 1,
            &[(SHOW_ON_MAP, "show route on map  alt+m", can_plot)],
            theme,
            self.hover,
        );
        geo_row(frame, geo_area, theme, self.hover, &mut self.geo_buttons);
        let lines = self.lines(results.width as usize, theme);
        self.scroll.render(frame, results, lines, theme);
    }

    fn shutdown(&mut self) {
        self.job.stop();
    }
}

/// Reverse lookups can finish after the trace itself; keep names for hops
/// already shown.
fn run_matches_last(s: &Session, ip: IpAddr) -> bool {
    s.hops.iter().any(|h| h.responders().contains(&ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responders_are_distinct_and_ordered() {
        let r = |ip: &str| {
            Some(icmp::Reply {
                from: ip.parse().unwrap(),
                outcome: Outcome::TimeExceeded,
                rtt: Duration::from_millis(5),
                ttl: None,
            })
        };
        let hop = Hop {
            ttl: 3,
            probes: vec![r("10.0.0.2"), None, r("10.0.0.1"), r("10.0.0.2")],
        };
        let got: Vec<String> = hop.responders().iter().map(|ip| ip.to_string()).collect();
        assert_eq!(got, ["10.0.0.2", "10.0.0.1"]);
    }

    #[test]
    fn short_city_names() {
        assert_eq!(short_city("Amsterdam (Amsterdam-Zuidoost)"), "Amsterdam");
        assert_eq!(short_city("Toronto"), "Toronto");
    }

    #[test]
    fn truncate_pads_and_cuts() {
        assert_eq!(truncate("abc", 5), "abc  ");
        assert_eq!(truncate("abcdef", 4), "abc…");
    }
}
