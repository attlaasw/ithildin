//! Tools: one module per tab kind, all behind the [`Tool`] trait.

mod common;
pub mod custom_tab;
mod dns;
mod http;
mod iplookup;
mod job;
mod lockdown;
pub mod map;
mod ping;
mod portscan;
mod trace;
mod welcome;
mod whois;

use crossterm::event::{KeyEvent, MouseEvent};
use ratatui::{Frame, layout::Rect};
use tokio::sync::mpsc::UnboundedSender;

use crate::app::{AppMsg, TabId};
use crate::theme::Theme;

/// Updates from tools' background tasks, one variant per tool that has them.
#[derive(Debug)]
pub enum ToolMsg {
    Dns(dns::DnsMsg),
    IpLookup(iplookup::Msg),
    Ping(ping::Msg),
    Trace(trace::Msg),
    Whois(whois::Msg),
    PortScan(portscan::Msg),
    Http(http::Msg),
    Custom(custom_tab::CustomMsg),
}

/// A tool's handle for sending updates back to its own tab. Cheap to clone
/// into spawned tasks.
#[derive(Debug, Clone)]
pub struct Outbox {
    tab: TabId,
    tx: UnboundedSender<AppMsg>,
}

impl Outbox {
    pub fn new(tab: TabId, tx: UnboundedSender<AppMsg>) -> Self {
        Self { tab, tx }
    }

    /// Returns false once the app has shut down; tasks may stop then.
    pub fn send(&self, msg: impl Into<ToolMsg>) -> bool {
        self.tx
            .send(AppMsg::Tool {
                tab: self.tab,
                msg: msg.into(),
            })
            .is_ok()
    }

    /// Asks the user for root (sudo). The answer arrives in
    /// [`Tool::sudo_result`].
    pub fn request_sudo(&self, reason: impl Into<String>) {
        let _ = self.tx.send(AppMsg::SudoRequest {
            tab: self.tab,
            reason: reason.into(),
        });
    }

    /// Shows a short message in the status line.
    pub fn toast(&self, text: impl Into<String>) {
        let _ = self.tx.send(AppMsg::Toast(text.into()));
    }

    /// Puts `plot` on the most recently used map tab (replacing this tab's
    /// earlier plot). With `focus`, switches to the map, opening one if
    /// needed, and frames the plot.
    pub fn plot(&self, plot: map::Plot, focus: bool) {
        let _ = self.tx.send(AppMsg::Plot {
            from: self.tab,
            plot,
            focus,
        });
    }
}

/// Every kind of tab the picker can open, in picker order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabKind {
    Map,
    Traceroute,
    Ping,
    Dns,
    Whois,
    IpLookup,
    PortScan,
    HttpFingerprint,
    Lockdown,
    Welcome,
    /// A tab from src/custom/ (index into `custom::tools()`).
    Custom(usize),
}

impl TabKind {
    const BUILT_IN: [TabKind; 10] = [
        TabKind::Map,
        TabKind::Traceroute,
        TabKind::Ping,
        TabKind::Dns,
        TabKind::Whois,
        TabKind::IpLookup,
        TabKind::PortScan,
        TabKind::HttpFingerprint,
        TabKind::Lockdown,
        TabKind::Welcome,
    ];

    /// What the picker lists: the built-in tools, then custom tabs.
    pub fn all() -> Vec<TabKind> {
        let custom = (0..crate::custom::tools().len()).map(TabKind::Custom);
        Self::BUILT_IN.into_iter().chain(custom).collect()
    }

    /// Short name, used as the tab title.
    pub fn label(self) -> &'static str {
        match self {
            TabKind::Map => "map",
            TabKind::Traceroute => "traceroute",
            TabKind::Ping => "ping",
            TabKind::Dns => "dns",
            TabKind::Whois => "whois",
            TabKind::IpLookup => "ip lookup",
            TabKind::PortScan => "port scan",
            TabKind::HttpFingerprint => "http",
            TabKind::Lockdown => "lockdown",
            TabKind::Welcome => "welcome",
            TabKind::Custom(i) => crate::custom::tools().get(i).map_or("custom", |t| t.name),
        }
    }

    /// One-line description shown in the picker.
    pub fn description(self) -> &'static str {
        match self {
            TabKind::Map => "world map, plot hops and lookups",
            TabKind::Traceroute => "ICMP path to a host, hop by hop",
            TabKind::Ping => "ICMP latency and loss",
            TabKind::Dns => "A, AAAA, CNAME, MX, NS, TXT, SOA, PTR",
            TabKind::Whois => "RDAP registration data",
            TabKind::IpLookup => "offline geolocation and ASN",
            TabKind::PortScan => "open ports, versions, OS detection (nmap)",
            TabKind::HttpFingerprint => "status, title, server, security headers",
            TabKind::Lockdown => "system-wide Tor (Linux, sudo)",
            TabKind::Welcome => "the start page",
            TabKind::Custom(i) => crate::custom::tools().get(i).map_or("", |t| t.description),
        }
    }

    pub fn create(self, outbox: Outbox) -> Box<dyn Tool> {
        match self {
            TabKind::Welcome => Box::new(welcome::Welcome),
            TabKind::Dns => Box::new(dns::Dns::new(outbox)),
            TabKind::Map => Box::new(map::Map::default()),
            TabKind::IpLookup => Box::new(iplookup::IpLookup::new(outbox)),
            TabKind::Ping => Box::new(ping::Ping::new(outbox)),
            TabKind::Traceroute => Box::new(trace::Trace::new(outbox)),
            TabKind::Whois => Box::new(whois::Whois::new(outbox)),
            TabKind::PortScan => Box::new(portscan::PortScan::new(outbox)),
            TabKind::HttpFingerprint => Box::new(http::Http::new(outbox)),
            TabKind::Custom(i) => match custom_tab::CustomTab::new(i, outbox) {
                Some(tab) => Box::new(tab),
                None => Box::new(welcome::Welcome),
            },
            TabKind::Lockdown => Box::new(lockdown::Lockdown::new(outbox)),
        }
    }
}

/// The interface every tab implements. Keys and mouse events reach the tool
/// before the app's fallback bindings (`+`, Tab, ...); returning `true`
/// consumes them. A tool with a text field should consume printable keys.
pub trait Tool {
    fn kind(&self) -> TabKind;

    fn title(&self) -> String {
        self.kind().label().to_string()
    }

    /// Short state for the status line ("idle", "running 3/30", ...).
    fn status(&self) -> String;

    /// Key hints for the status line, e.g. "enter run · esc stop".
    fn hints(&self) -> &'static str {
        ""
    }

    fn handle_key(&mut self, _key: KeyEvent) -> bool {
        false
    }

    /// Mouse events inside the tool's body area.
    fn handle_mouse(&mut self, _event: MouseEvent, _area: Rect) -> bool {
        false
    }

    /// Text pasted into the terminal while this tab is active.
    fn handle_paste(&mut self, _text: &str) {}

    /// An update from this tab's background task.
    fn on_msg(&mut self, _msg: ToolMsg) {}

    /// The answer to [`Outbox::request_sudo`]: `Ok` once sudo will run
    /// commands with `-n`.
    fn sudo_result(&mut self, _result: Result<(), String>) {}

    /// Points from another tab; only the map accepts them. `fit` frames
    /// them. Returns whether they were taken.
    fn accept_plot(&mut self, _from: TabId, _plot: map::Plot, _fit: bool) -> bool {
        false
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme);

    /// Called when the tab closes: abort any running task.
    fn shutdown(&mut self) {}
}
