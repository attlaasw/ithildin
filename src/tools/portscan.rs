//! Port scan: a built-in async TCP connect scan, or the system's nmap for
//! service versions (`-sV`), OS detection (`-O`, needs root) and the full
//! `-A` (OS, versions, default scripts, traceroute; needs root).
//!
//! Port sets: nmap's top 100, common databases, or nmap's top 1000.
//! Built-in scans also give a rough OS hint from the TTL of one ICMP reply.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use futures::stream::{self, StreamExt};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

use super::job::Job;
use super::{Outbox, TabKind, Tool, ToolMsg};
use crate::icmp::{Outcome, Prober};
use crate::net;
use crate::theme::Theme;
use crate::ui::form::{BarClick, Chips, QueryBar, ScrollView};
use crate::ui::{spinner, text};

const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const CONCURRENCY: usize = 64;

/// Scan types, in chip order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    Builtin,
    NmapVersions,
    NmapOs,
    NmapAll,
}

const SCANS: [(Scan, &str); 4] = [
    (Scan::Builtin, "built-in connect"),
    (Scan::NmapVersions, "nmap -sV"),
    (Scan::NmapOs, "nmap -O · sudo"),
    (Scan::NmapAll, "nmap -A · sudo"),
];

impl Scan {
    fn needs_root(self) -> bool {
        matches!(self, Scan::NmapOs | Scan::NmapAll)
    }

    fn nmap_args(self) -> &'static [&'static str] {
        match self {
            Scan::Builtin => &[],
            // Unprivileged: a connect scan with version detection.
            Scan::NmapVersions => &["-Pn", "-sT", "-sV", "-T4", "--open"],
            // As root: SYN scan plus OS fingerprinting; --osscan-guess
            // lists near matches when there's no exact one.
            Scan::NmapOs => &["-Pn", "-O", "--osscan-guess", "-T4"],
            // -A = -O -sV -sC --traceroute.
            Scan::NmapAll => &["-Pn", "-A", "--osscan-guess", "-T4"],
        }
    }
}

/// Port sets, in chip order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ports {
    Top100,
    Databases,
    Top1000,
}

const PORT_SETS: [(Ports, &str); 3] = [
    (Ports::Top100, "top 100"),
    (Ports::Databases, "databases"),
    (Ports::Top1000, "top 1000 (nmap)"),
];

/// nmap's 100 most common TCP ports (`nmap --top-ports 100`).
const TOP_PORTS: [u16; 100] = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143,
    144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646,
    873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000,
    2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190,
    5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
    8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
];

/// Default ports of common database servers.
const DB_PORTS: [u16; 24] = [
    1433, 1434, 1521, 2483, 2484, 3306, 5432, 5984, 6379, 7000, 7474, 7687, 8086, 8091, 8529, 9042,
    9160, 9200, 9300, 11211, 27017, 27018, 27019, 28015,
];

impl Ports {
    fn list(self) -> Option<&'static [u16]> {
        match self {
            Ports::Top100 => Some(&TOP_PORTS),
            Ports::Databases => Some(&DB_PORTS),
            Ports::Top1000 => None,
        }
    }

    fn nmap_args(self) -> Vec<String> {
        match self {
            Ports::Top100 => vec!["--top-ports".into(), "100".into()],
            Ports::Top1000 => vec!["--top-ports".into(), "1000".into()],
            Ports::Databases => {
                let list: Vec<String> = DB_PORTS.iter().map(u16::to_string).collect();
                vec!["-p".into(), list.join(",")]
            }
        }
    }
}

fn service(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 26 => "smtp",
        53 => "dns",
        80 | 81 | 8000 | 8008 | 8080 | 8081 | 8888 => "http",
        88 => "kerberos",
        110 => "pop3",
        111 => "rpcbind",
        119 => "nntp",
        135 => "msrpc",
        139 => "netbios",
        143 => "imap",
        179 => "bgp",
        389 => "ldap",
        443 | 8443 => "https",
        445 => "smb",
        465 | 587 => "smtp (submission)",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp (printing)",
        873 => "rsync",
        990 => "ftps",
        993 => "imaps",
        995 => "pop3s",
        1433 | 1434 => "mssql",
        1521 | 2483 | 2484 => "oracle",
        1723 => "pptp",
        1900 => "upnp",
        2049 => "nfs",
        3000 => "dev http",
        3128 => "squid proxy",
        3306 => "mysql / mariadb",
        3389 => "rdp",
        5060 => "sip",
        5432 => "postgresql",
        5900 => "vnc",
        5984 => "couchdb",
        6000 | 6001 => "x11",
        6379 => "redis",
        7000 => "cassandra",
        7474 | 7687 => "neo4j",
        8009 => "ajp",
        8086 => "influxdb",
        8091 => "couchbase",
        8529 => "arangodb",
        9042 | 9160 => "cassandra",
        9100 => "jetdirect",
        9200 | 9300 => "elasticsearch",
        11211 => "memcached",
        27017..=27019 => "mongodb",
        28015 => "rethinkdb",
        _ => "",
    }
}

/// A rough OS family from the TTL an echo reply arrived with: systems start
/// at 64 (Linux, macOS, BSD), 128 (Windows) or 255 (network gear), and each
/// router on the way subtracts one.
fn ttl_hint(ttl: u8) -> (u8, &'static str) {
    match ttl {
        0..=64 => (64, "Linux, macOS, BSD or another Unix-like system"),
        65..=128 => (128, "Windows"),
        _ => (255, "a router, switch or firewall (or Solaris/AIX)"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Open,
    /// Refused: the host is there, nothing listens.
    Closed,
    /// No answer in time (a firewall dropping packets) or unreachable.
    Filtered,
}

#[derive(Debug)]
pub enum Msg {
    Resolved {
        run: u64,
        ip: Result<IpAddr, String>,
    },
    Port {
        run: u64,
        port: u16,
        state: PortState,
        rtt: Duration,
    },
    /// TTL of an echo reply, or why there wasn't one.
    Ttl {
        run: u64,
        ttl: Result<u8, String>,
    },
    NmapLine {
        run: u64,
        line: String,
    },
    Done {
        run: u64,
        error: Option<String>,
    },
}

impl From<Msg> for ToolMsg {
    fn from(msg: Msg) -> Self {
        ToolMsg::PortScan(msg)
    }
}

/// The nmap executable on `$PATH`, if there is one.
fn find_nmap() -> Option<PathBuf> {
    let name = if cfg!(windows) { "nmap.exe" } else { "nmap" };
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

struct Session {
    target: String,
    ip: Option<IpAddr>,
    scan: Scan,
    ports: Ports,
    results: Vec<(u16, PortState, Duration)>,
    ttl: Option<Result<u8, String>>,
    nmap_lines: Vec<String>,
    error: Option<String>,
    started: Instant,
    took: Option<Duration>,
}

impl Session {
    fn total_ports(&self) -> usize {
        self.ports.list().map_or(0, <[u16]>::len)
    }
}

pub struct PortScan {
    outbox: Outbox,
    job: Job,
    bar: QueryBar,
    scan: Chips,
    ports: Chips,
    nmap: Option<PathBuf>,
    scroll: ScrollView,
    hover: Option<Position>,
    session: Option<Session>,
    /// A root scan waiting for the sudo prompt: (target, scan, ports).
    awaiting_sudo: Option<(String, Scan, Ports)>,
    direct: super::common::DirectGuard,
}

impl PortScan {
    pub fn new(outbox: Outbox) -> Self {
        let nmap = find_nmap();
        let labels: Vec<&str> = SCANS.iter().map(|(_, l)| *l).collect();
        let mut scan = Chips::new("scan ", &labels, 0);
        for i in 1..SCANS.len() {
            scan.set_disabled(i, nmap.is_none());
        }
        let labels: Vec<&str> = PORT_SETS.iter().map(|(_, l)| *l).collect();
        let mut ports = Chips::new("ports", &labels, 0);
        ports.set_disabled(2, true);
        Self {
            outbox,
            job: Job::default(),
            bar: QueryBar::new("host", "scan only hosts you own or are authorized to test"),
            scan,
            ports,
            nmap,
            scroll: ScrollView::default(),
            hover: None,
            session: None,
            awaiting_sudo: None,
            direct: super::common::DirectGuard::default(),
        }
    }

    fn selected(&self) -> (Scan, Ports) {
        (
            SCANS[self.scan.selected].0,
            PORT_SETS[self.ports.selected].0,
        )
    }

    /// Top 1000 has no built-in list; only nmap scans can use it.
    fn sync_port_chips(&mut self) {
        let builtin = self.selected().0 == Scan::Builtin;
        self.ports.set_disabled(2, builtin);
        if builtin && self.ports.selected == 2 {
            self.ports.selected = 0;
        }
    }

    fn start(&mut self) {
        let target = self.bar.value().trim().to_string();
        if target.is_empty() {
            return;
        }
        if !self.direct.allow(&self.outbox, "A port scan") {
            return;
        }
        self.sync_port_chips();
        let (scan, ports) = self.selected();
        if scan.needs_root() {
            // Runs once sudo is ready (see `sudo_result`).
            self.awaiting_sudo = Some((target, scan, ports));
            self.outbox.request_sudo(
                "nmap needs root for OS detection: it sends hand-crafted packets \
                 through a raw socket. Your password goes to sudo once and isn't stored.",
            );
            return;
        }
        self.launch(target, scan, ports);
    }

    fn launch(&mut self, target: String, scan: Scan, ports: Ports) {
        let nmap = (scan != Scan::Builtin).then(|| self.nmap.clone()).flatten();
        self.scroll = if nmap.is_some() {
            ScrollView::following()
        } else {
            ScrollView::default()
        };
        self.session = Some(Session {
            target: target.clone(),
            ip: None,
            scan,
            ports,
            results: Vec::new(),
            ttl: None,
            nmap_lines: Vec::new(),
            error: None,
            started: Instant::now(),
            took: None,
        });
        let outbox = self.outbox.clone();
        self.job.start(|run, _| {
            tokio::spawn(async move {
                let ip = match net::resolve_host(&target).await {
                    Ok(ips) => ips[0],
                    Err(e) => {
                        outbox.send(Msg::Resolved { run, ip: Err(e) });
                        outbox.send(Msg::Done { run, error: None });
                        return;
                    }
                };
                outbox.send(Msg::Resolved { run, ip: Ok(ip) });
                let error = match (nmap, ports.list()) {
                    (Some(path), _) => run_nmap(&outbox, run, &path, scan, ports, ip).await.err(),
                    (None, Some(list)) => {
                        scan_ports(&outbox, run, ip, list).await;
                        let ttl = echo_ttl(ip).await;
                        outbox.send(Msg::Ttl { run, ttl });
                        None
                    }
                    (None, None) => Some("this port set needs nmap".into()),
                };
                outbox.send(Msg::Done { run, error });
            })
        });
    }

    fn stop(&mut self) {
        self.job.stop();
        if let Some(s) = &mut self.session
            && s.took.is_none()
        {
            s.took = Some(s.started.elapsed());
            s.error.get_or_insert_with(|| "stopped".into());
        }
    }

    fn lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let Some(s) = &self.session else {
            let mut lines = vec![
                Line::styled(
                    "Find open TCP ports, service versions and the operating system.",
                    theme.body(),
                ),
                Line::styled(
                    format!(
                        "built-in: a connect scan, {CONCURRENCY} ports at a time, plus an OS hint from the reply TTL."
                    ),
                    theme.muted(),
                ),
                Line::styled(
                    "nmap -sV: service versions.  nmap -O: OS fingerprinting.  nmap -A: OS, versions, scripts, traceroute.",
                    theme.muted(),
                ),
                Line::styled(
                    "-O and -A need root: ithildin asks for your sudo password when you start one.",
                    theme.muted(),
                ),
            ];
            if self.nmap.is_none() {
                lines.push(Line::default());
                lines.push(Line::styled(
                    "nmap isn't installed, so only the built-in scan is available. To install it:",
                    theme.body(),
                ));
                lines.push(Line::styled(
                    "  sudo dnf install nmap   ·   sudo apt install nmap   ·   brew install nmap",
                    theme.accent(),
                ));
            }
            return lines;
        };

        let mut head = vec![Span::styled(s.target.clone(), theme.heading())];
        if let Some(ip) = s.ip
            && ip.to_string() != s.target
        {
            head.push(Span::styled(format!("  ({ip})"), theme.muted()));
        }
        let nmap = s.scan != Scan::Builtin;
        let open = s.results.iter().filter(|r| r.1 == PortState::Open).count();
        let progress = match (&s.took, &s.error, nmap) {
            (None, _, true) => format!("   {} nmap running", spinner()),
            (None, _, false) => format!(
                "   {} scanned {}/{}, {} open",
                spinner(),
                s.results.len(),
                s.total_ports(),
                open
            ),
            (Some(t), None, false) => format!(
                "   {} open of {} scanned in {}",
                open,
                s.results.len(),
                text::ms(*t)
            ),
            (Some(t), None, true) => format!("   finished in {}", text::ms(*t)),
            (Some(_), Some(_), _) => String::new(),
        };
        head.push(Span::styled(progress, theme.muted()));
        let mut lines = vec![Line::from(head)];
        if let Some(e) = &s.error {
            lines.extend(
                text::wrap_words(e, width)
                    .into_iter()
                    .map(|l| Line::styled(l, theme.warn())),
            );
        }
        lines.push(Line::default());

        if nmap {
            // The OS findings are what -O/-A are for: make them stand out.
            const KEY_LINES: [&str; 6] = [
                "OS details",
                "Aggressive OS guesses",
                "Running",
                "OS CPE",
                "Network Distance",
                "Service Info",
            ];
            for l in &s.nmap_lines {
                let style = if KEY_LINES.iter().any(|k| l.starts_with(k)) {
                    theme.heading()
                } else {
                    theme.body()
                };
                lines.extend(
                    text::wrap(l, width)
                        .into_iter()
                        .map(|w| Line::styled(w, style)),
                );
            }
            return lines;
        }

        let mut open_ports: Vec<&(u16, PortState, Duration)> = s
            .results
            .iter()
            .filter(|r| r.1 == PortState::Open)
            .collect();
        open_ports.sort_by_key(|r| r.0);
        for (port, _, rtt) in open_ports {
            lines.push(Line::from(vec![
                Span::styled(format!("{:>9}", format!("{port}/tcp")), theme.accent()),
                Span::styled("  open   ", theme.body()),
                Span::styled(format!("{:<20}", service(*port)), theme.body()),
                Span::styled(text::ms(*rtt), theme.muted()),
            ]));
        }
        if suspiciously_open(&s.results) {
            lines.push(Line::default());
            for l in text::wrap_words(
                "An unusually large share of ports accepted connections. Something between you and \
                 the target (often a VPN or proxy that completes TCP handshakes itself) is probably \
                 answering, so these results describe it rather than the host.",
                width,
            ) {
                lines.push(Line::styled(l, theme.warn()));
            }
        }
        if s.took.is_some() {
            let closed = s
                .results
                .iter()
                .filter(|r| r.1 == PortState::Closed)
                .count();
            let filtered = s
                .results
                .iter()
                .filter(|r| r.1 == PortState::Filtered)
                .count();
            lines.push(Line::default());
            lines.push(Line::styled(
                format!("{closed} closed (refused), {filtered} filtered (no answer)"),
                theme.muted(),
            ));
        }
        match &s.ttl {
            Some(Ok(ttl)) => {
                let (start, family) = ttl_hint(*ttl);
                let hops = start - ttl;
                lines.push(Line::default());
                lines.extend(text::field(
                    "os hint",
                    &format!(
                        "{family}: the reply arrived with TTL {ttl}, likely starting at {start} ({hops} hops). \
                         A rough guess from one value; use nmap -O for a fingerprint."
                    ),
                    width,
                    8,
                    theme.heading(),
                    theme.body(),
                ));
            }
            Some(Err(e)) => {
                lines.push(Line::default());
                lines.extend(text::field(
                    "os hint",
                    e,
                    width,
                    8,
                    theme.heading(),
                    theme.muted(),
                ));
            }
            None => {}
        }
        lines
    }
}

/// True when so many ports are "open" that something in the path is
/// probably accepting connections for the target. Real hosts rarely have
/// more than a handful of the top 100 ports open.
fn suspiciously_open(results: &[(u16, PortState, Duration)]) -> bool {
    let open = results.iter().filter(|r| r.1 == PortState::Open).count();
    results.len() >= 20 && open * 100 > results.len() * 15
}

async fn scan_ports(outbox: &Outbox, run: u64, ip: IpAddr, ports: &'static [u16]) {
    let probes = stream::iter(ports.iter().copied()).map(|port| async move {
        let started = Instant::now();
        let connect = TcpStream::connect(SocketAddr::new(ip, port));
        let state = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
            Ok(Ok(_)) => PortState::Open,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => PortState::Closed,
            Ok(Err(_)) | Err(_) => PortState::Filtered,
        };
        (port, state, started.elapsed())
    });
    let mut results = probes.buffer_unordered(CONCURRENCY);
    while let Some((port, state, rtt)) = results.next().await {
        if !outbox.send(Msg::Port {
            run,
            port,
            state,
            rtt,
        }) {
            return;
        }
    }
}

/// One ICMP echo, for the TTL its reply arrives with.
async fn echo_ttl(ip: IpAddr) -> Result<u8, String> {
    tokio::task::spawn_blocking(move || {
        let mut prober = Prober::new(ip.is_ipv6()).map_err(|e| format!("no ICMP: {e}"))?;
        for _ in 0..2 {
            match prober.probe(ip, None, Duration::from_secs(2), &|| false) {
                Ok(Some(r)) if r.outcome == Outcome::Echo => {
                    return r.ttl.ok_or_else(|| "the reply carried no TTL".to_string());
                }
                Ok(_) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("the host doesn't answer ping, so there's no TTL to go on".into())
    })
    .await
    .unwrap_or_else(|e| Err(format!("ping failed: {e}")))
}

/// Sends SIGTERM to a process when dropped. sudo forwards SIGTERM to the
/// root nmap it started; a SIGKILL would only kill sudo and leave nmap
/// running (we may not signal a root process directly).
struct TerminateOnDrop(Option<u32>);

impl Drop for TerminateOnDrop {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.0.and_then(|p| i32::try_from(p).ok()) {
            // SAFETY: kill(2) on a pid we spawned; at worst it fails with
            // ESRCH because the process already exited.
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
    }
}

/// Runs nmap (through `sudo -n` when it needs root) and streams its output.
/// Stopping the scan or closing the tab ends it.
async fn run_nmap(
    outbox: &Outbox,
    run: u64,
    nmap: &PathBuf,
    scan: Scan,
    ports: Ports,
    ip: IpAddr,
) -> Result<(), String> {
    let mut args: Vec<String> = scan.nmap_args().iter().map(|a| a.to_string()).collect();
    args.extend(ports.nmap_args());
    if ip.is_ipv6() {
        args.push("-6".into());
    }
    args.push(ip.to_string());

    let mut command = if scan.needs_root() {
        let mut c = tokio::process::Command::new("sudo");
        c.arg("-n").arg(nmap).args(&args);
        c
    } else {
        let mut c = tokio::process::Command::new(nmap);
        c.args(&args);
        c
    };
    let shown = format!(
        "$ {}nmap {}",
        if scan.needs_root() { "sudo " } else { "" },
        args.join(" ")
    );
    outbox.send(Msg::NmapLine { run, line: shown });

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not start nmap: {e}"))?;
    let _terminate = TerminateOnDrop(child.id());
    if let Some(out) = child.stdout.take() {
        let mut lines = BufReader::new(out).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            outbox.send(Msg::NmapLine { run, line });
        }
    }
    let mut stderr = String::new();
    if let Some(err) = child.stderr.take() {
        let mut lines = BufReader::new(err).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            stderr.push_str(&line);
            stderr.push(' ');
        }
    }
    let status = child
        .wait()
        .await
        .map_err(|e| format!("nmap failed: {e}"))?;
    if status.success() {
        Ok(())
    } else if stderr.contains("a password is required") {
        Err("sudo's login expired; run the scan again to re-enter your password".into())
    } else {
        Err(format!("nmap exited with {status}: {}", stderr.trim()))
    }
}

impl Tool for PortScan {
    fn kind(&self) -> TabKind {
        TabKind::PortScan
    }

    fn title(&self) -> String {
        match &self.session {
            Some(s) => format!("scan {}", s.target),
            None => "port scan".into(),
        }
    }

    fn status(&self) -> String {
        if self.awaiting_sudo.is_some() {
            return "waiting for sudo".into();
        }
        match &self.session {
            None => "idle".into(),
            Some(s) if self.job.running() && s.scan != Scan::Builtin => "nmap running".into(),
            Some(s) if self.job.running() => {
                format!("scanning {}/{}", s.results.len(), s.total_ports())
            }
            Some(s) if s.error.is_some() => "stopped".into(),
            Some(s) if s.scan != Scan::Builtin => "done".into(),
            Some(s) => {
                let open = s.results.iter().filter(|r| r.1 == PortState::Open).count();
                format!("{open} open")
            }
        }
    }

    fn hints(&self) -> &'static str {
        "enter run  esc stop  alt+←→ scan  alt+↑↓ ports"
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.start(),
            KeyCode::Esc if self.job.running() => self.stop(),
            KeyCode::Left if alt => self.scan.step(-1),
            KeyCode::Right if alt => self.scan.step(1),
            KeyCode::Up if alt => self.ports.step(-1),
            KeyCode::Down if alt => self.ports.step(1),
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
        self.sync_port_chips();
        true
    }

    fn handle_mouse(&mut self, event: MouseEvent, _area: Rect) -> bool {
        let pos = Position::new(event.column, event.row);
        self.hover = Some(pos);
        if let MouseEventKind::Down(MouseButton::Left) = event.kind {
            let hit = match self.bar.click(pos) {
                Some(BarClick::Button) if self.job.running() => {
                    self.stop();
                    true
                }
                Some(BarClick::Button) => {
                    self.start();
                    true
                }
                Some(BarClick::Field) => true,
                None => self.scan.click(pos) || self.ports.click(pos),
            };
            self.sync_port_chips();
            return hit;
        }
        self.scroll.handle_mouse(event)
    }

    fn handle_paste(&mut self, text: &str) {
        self.direct.reset();
        self.bar.input.insert_str(text);
    }

    fn sudo_result(&mut self, result: Result<(), String>) {
        let Some((target, scan, ports)) = self.awaiting_sudo.take() else {
            return;
        };
        match result {
            Ok(()) => self.launch(target, scan, ports),
            Err(e) => self.outbox.toast(format!("nmap scan not started: {e}")),
        }
    }

    fn on_msg(&mut self, msg: ToolMsg) {
        let ToolMsg::PortScan(msg) = msg else {
            return;
        };
        let Some(s) = &mut self.session else {
            return;
        };
        match msg {
            Msg::Resolved { run, ip } if self.job.is_current(run) => match ip {
                Ok(ip) => s.ip = Some(ip),
                Err(e) => s.error = Some(e),
            },
            Msg::Port {
                run,
                port,
                state,
                rtt,
            } if self.job.is_current(run) => s.results.push((port, state, rtt)),
            Msg::Ttl { run, ttl } if self.job.is_current(run) => s.ttl = Some(ttl),
            Msg::NmapLine { run, line } if self.job.is_current(run) => s.nmap_lines.push(line),
            Msg::Done { run, error } if self.job.is_current(run) => {
                if error.is_some() {
                    s.error = error;
                }
                s.took = Some(s.started.elapsed());
                self.job.finish(run);
            }
            _ => {}
        }
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let [bar, scan, ports, note, _, results] = Layout::vertical([
            Constraint::Length(QueryBar::HEIGHT),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        self.bar
            .render(frame, bar, theme, self.job.running(), self.hover);
        self.scan.render(frame, scan, theme, self.hover);
        self.ports.render(frame, ports, theme, self.hover);
        let note_text = if crate::lockdown::active() {
            "Only scan hosts you're authorized to test. Under lockdown, scans go out through Tor exits (slow; many block ports)."
        } else {
            "Only scan hosts you own or are authorized to test. Scans come from your own IP address."
        };
        frame
            .buffer_mut()
            .set_string(note.x + 1, note.y, note_text, theme.warn());
        let lines = self.lines(results.width as usize, theme);
        self.scroll.render(frame, results, lines, theme);
    }

    fn shutdown(&mut self) {
        self.job.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_lists_are_unique_and_sorted() {
        assert!(TOP_PORTS.windows(2).all(|w| w[0] < w[1]));
        assert!(DB_PORTS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn many_open_ports_are_flagged() {
        let r = |n_open: usize| -> Vec<(u16, PortState, Duration)> {
            (0..100u16)
                .map(|p| {
                    let state = if usize::from(p) < n_open {
                        PortState::Open
                    } else {
                        PortState::Closed
                    };
                    (p, state, Duration::ZERO)
                })
                .collect()
        };
        assert!(!suspiciously_open(&r(3)));
        assert!(!suspiciously_open(&r(15)));
        assert!(suspiciously_open(&r(25)));
        assert!(!suspiciously_open(&r(0)[..5]));
    }

    #[test]
    fn ttl_hints() {
        assert_eq!(
            ttl_hint(55),
            (64, "Linux, macOS, BSD or another Unix-like system")
        );
        assert_eq!(ttl_hint(64).0, 64);
        assert_eq!(ttl_hint(117), (128, "Windows"));
        assert_eq!(ttl_hint(247).0, 255);
    }

    #[test]
    fn nmap_arguments() {
        assert_eq!(Ports::Databases.nmap_args()[0], "-p");
        assert!(Ports::Databases.nmap_args()[1].starts_with("1433,1434,1521"));
        assert!(Scan::NmapAll.needs_root() && !Scan::NmapVersions.needs_root());
        assert!(Scan::NmapOs.nmap_args().contains(&"-O"));
    }

    #[test]
    fn services_named() {
        assert_eq!(service(443), "https");
        assert_eq!(service(27018), "mongodb");
        assert_eq!(service(1), "");
    }
}
