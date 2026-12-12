//! Ping: ICMP echo over an unprivileged ping socket, one probe a second,
//! with loss and latency statistics.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
    widgets::Paragraph,
};

use super::job::{Cancel, Job};
use super::{Outbox, TabKind, Tool, ToolMsg};
use crate::icmp::{self, Outcome, Prober};
use crate::net;
use crate::theme::Theme;
use crate::ui::form::{BarClick, Chips, QueryBar, ScrollView};
use crate::ui::{spinner, text};

const COUNTS: [Option<u32>; 4] = [Some(4), Some(10), Some(50), None];
const INTERVAL: Duration = Duration::from_secs(1);
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub enum Msg {
    Resolved {
        run: u64,
        ip: Result<IpAddr, String>,
    },
    Reply {
        run: u64,
        seq: u32,
        reply: Option<icmp::Reply>,
    },
    Done {
        run: u64,
        error: Option<String>,
    },
}

impl From<Msg> for ToolMsg {
    fn from(msg: Msg) -> Self {
        ToolMsg::Ping(msg)
    }
}

struct Session {
    target: String,
    ip: Option<IpAddr>,
    replies: Vec<(u32, Option<icmp::Reply>)>,
    error: Option<String>,
    started: Instant,
    finished: Option<Duration>,
}

/// Loss and round-trip statistics over the replies so far.
#[derive(Debug, PartialEq)]
struct Stats {
    sent: usize,
    received: usize,
    loss_pct: f64,
    /// min, avg, max, mean deviation (ms), if anything came back.
    rtt: Option<(f64, f64, f64, f64)>,
}

fn stats(replies: &[(u32, Option<icmp::Reply>)]) -> Stats {
    let sent = replies.len();
    let rtts: Vec<f64> = replies
        .iter()
        .filter_map(|(_, r)| r.filter(|r| r.outcome == Outcome::Echo))
        .map(|r| r.rtt.as_secs_f64() * 1000.0)
        .collect();
    let received = rtts.len();
    let loss_pct = if sent == 0 {
        0.0
    } else {
        100.0 * (sent - received) as f64 / sent as f64
    };
    let rtt = (!rtts.is_empty()).then(|| {
        let min = rtts.iter().copied().fold(f64::MAX, f64::min);
        let max = rtts.iter().copied().fold(f64::MIN, f64::max);
        let avg = rtts.iter().sum::<f64>() / received as f64;
        let mdev = rtts.iter().map(|r| (r - avg).abs()).sum::<f64>() / received as f64;
        (min, avg, max, mdev)
    });
    Stats {
        sent,
        received,
        loss_pct,
        rtt,
    }
}

/// Explains an ICMP "destination unreachable" code.
pub fn unreachable_reason(v6: bool, code: u8) -> &'static str {
    match (v6, code) {
        (false, 0) | (true, 0) => "network unreachable",
        (false, 1) | (true, 3) => "host unreachable",
        (false, 3) | (true, 4) => "port unreachable",
        (false, 9 | 10 | 13) | (true, 1) => "administratively prohibited",
        _ => "unreachable",
    }
}

pub struct Ping {
    outbox: Outbox,
    job: Job,
    bar: QueryBar,
    count: Chips,
    log: ScrollView,
    hover: Option<Position>,
    session: Option<Session>,
    direct: super::common::DirectGuard,
}

impl Ping {
    pub fn new(outbox: Outbox) -> Self {
        Self {
            outbox,
            job: Job::default(),
            bar: QueryBar::new("host", "1.1.1.1   ·   example.com"),
            count: Chips::new("count", &["4", "10", "50", "until stopped"], 1),
            log: ScrollView::following(),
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
                "Ping is off under system lockdown: ICMP can't travel over Tor (for a private ping, use a VPN)",
            );
            return;
        }
        if !self.direct.allow(&self.outbox, "Ping (ICMP)") {
            return;
        }
        let count = COUNTS[self.count.selected];
        self.log.reset();
        self.session = Some(Session {
            target: target.clone(),
            ip: None,
            replies: Vec::new(),
            error: None,
            started: Instant::now(),
            finished: None,
        });
        let outbox = self.outbox.clone();
        self.job
            .start(|run, cancel| tokio::spawn(run_ping(outbox, run, cancel, target, count)));
    }

    fn stop(&mut self) {
        self.job.stop();
        if let Some(s) = &mut self.session
            && s.finished.is_none()
        {
            s.finished = Some(s.started.elapsed());
        }
    }

    fn header_lines(&self, theme: &Theme, width: usize) -> Vec<Line<'static>> {
        let Some(s) = &self.session else {
            return vec![
                Line::styled(
                    "Measure latency and packet loss with ICMP echo.",
                    theme.body(),
                ),
                Line::styled(
                    "One probe a second over an unprivileged ping socket (no root needed).",
                    theme.muted(),
                ),
            ];
        };
        let mut head = vec![Span::styled(s.target.clone(), theme.heading())];
        if let Some(ip) = s.ip
            && ip.to_string() != s.target
        {
            head.push(Span::styled(format!("  ({ip})"), theme.muted()));
        }
        if self.job.running() {
            head.push(Span::styled(
                format!("   {} pinging", spinner()),
                theme.muted(),
            ));
        }
        let mut lines = vec![Line::from(head)];

        if let Some(e) = &s.error {
            lines.extend(
                text::wrap_words(e, width)
                    .into_iter()
                    .map(|l| Line::styled(l, theme.warn())),
            );
            return lines;
        }
        let st = stats(&s.replies);
        let mut stat_line = vec![Span::styled(
            format!(
                "{} sent, {} received, {:.0}% loss",
                st.sent, st.received, st.loss_pct
            ),
            if st.loss_pct > 0.0 {
                theme.warn()
            } else {
                theme.body()
            },
        )];
        if let Some((min, avg, max, mdev)) = st.rtt {
            stat_line.push(Span::styled(
                format!("   rtt min/avg/max/mdev {min:.1}/{avg:.1}/{max:.1}/{mdev:.1} ms"),
                theme.muted(),
            ));
        }
        lines.push(Line::from(stat_line));
        lines.push(sparkline(&s.replies, width, theme));
        lines
    }

    fn log_lines(&self, theme: &Theme) -> Vec<Line<'static>> {
        let Some(s) = &self.session else {
            return Vec::new();
        };
        let v6 = s.ip.is_some_and(|ip| ip.is_ipv6());
        s.replies
            .iter()
            .map(|(seq, reply)| {
                let seq = Span::styled(format!(" seq {seq:<5}"), theme.muted());
                match reply {
                    Some(r) if r.outcome == Outcome::Echo => Line::from(vec![
                        seq,
                        Span::styled(format!("{:>9}", text::ms(r.rtt)), theme.body()),
                        Span::styled(format!("   from {}", r.from), theme.muted()),
                    ]),
                    Some(r) => {
                        let what = match r.outcome {
                            Outcome::Unreachable(code) => unreachable_reason(v6, code),
                            _ => "time exceeded in transit",
                        };
                        Line::from(vec![
                            seq,
                            Span::styled(format!("{what} (reported by {})", r.from), theme.warn()),
                        ])
                    }
                    None => Line::from(vec![seq, Span::styled("no reply", theme.warn())]),
                }
            })
            .collect()
    }
}

/// One block glyph per probe, scaled to the slowest reply; `·` for loss.
fn sparkline(replies: &[(u32, Option<icmp::Reply>)], width: usize, theme: &Theme) -> Line<'static> {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let shown = &replies[replies.len().saturating_sub(width.saturating_sub(1))..];
    let max = shown
        .iter()
        .filter_map(|(_, r)| r.map(|r| r.rtt.as_secs_f64()))
        .fold(0.0, f64::max);
    let spans: Vec<Span> = shown
        .iter()
        .map(|(_, r)| match r {
            Some(r) if r.outcome == Outcome::Echo && max > 0.0 => {
                let i = ((r.rtt.as_secs_f64() / max) * 7.0).round() as usize;
                Span::styled(BARS[i.min(7)].to_string(), theme.accent())
            }
            _ => Span::styled("·", theme.warn()),
        })
        .collect();
    Line::from(spans)
}

async fn run_ping(outbox: Outbox, run: u64, cancel: Cancel, target: String, count: Option<u32>) {
    let ip = match net::resolve_host(&target).await {
        Ok(ips) => ips[0],
        Err(e) => {
            outbox.send(Msg::Resolved { run, ip: Err(e) });
            outbox.send(Msg::Done { run, error: None });
            return;
        }
    };
    outbox.send(Msg::Resolved { run, ip: Ok(ip) });

    let sender = outbox.clone();
    let work = tokio::task::spawn_blocking(move || -> Option<String> {
        let mut prober = match Prober::new(ip.is_ipv6()) {
            Ok(p) => p,
            Err(e) => return Some(e.to_string()),
        };
        let mut seq = 0u32;
        while count.is_none_or(|c| seq < c) && !cancel.is_set() {
            seq += 1;
            let started = Instant::now();
            let reply = match prober.probe(ip, None, TIMEOUT, &|| cancel.is_set()) {
                Ok(r) => r,
                Err(e) => return Some(e.to_string()),
            };
            if cancel.is_set() {
                break;
            }
            sender.send(Msg::Reply { run, seq, reply });
            // Pace to one probe per interval, checking for a stop request.
            while started.elapsed() < INTERVAL && !cancel.is_set() && count.is_none_or(|c| seq < c)
            {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        None
    });
    let error = work
        .await
        .unwrap_or_else(|e| Some(format!("ping stopped unexpectedly: {e}")));
    outbox.send(Msg::Done { run, error });
}

impl Tool for Ping {
    fn kind(&self) -> TabKind {
        TabKind::Ping
    }

    fn title(&self) -> String {
        match &self.session {
            Some(s) => format!("ping {}", s.target),
            None => "ping".into(),
        }
    }

    fn status(&self) -> String {
        match &self.session {
            None => "idle".into(),
            Some(s) if s.error.is_some() => "failed".into(),
            Some(s) => {
                let st = stats(&s.replies);
                let state = if self.job.running() {
                    "pinging"
                } else {
                    "done"
                };
                format!("{state} · {:.0}% loss", st.loss_pct)
            }
        }
    }

    fn hints(&self) -> &'static str {
        "enter run  esc stop  alt+←→ count"
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.start(),
            KeyCode::Esc if self.job.running() => self.stop(),
            KeyCode::Left if alt => self.count.step(-1),
            KeyCode::Right if alt => self.count.step(1),
            _ => {
                if self.log.handle_key(key) {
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
            return match self.bar.click(pos) {
                Some(BarClick::Button) if self.job.running() => {
                    self.stop();
                    true
                }
                Some(BarClick::Button) => {
                    self.start();
                    true
                }
                Some(BarClick::Field) => true,
                None => self.count.click(pos),
            };
        }
        self.log.handle_mouse(event)
    }

    fn handle_paste(&mut self, text: &str) {
        self.direct.reset();
        self.bar.input.insert_str(text);
    }

    fn on_msg(&mut self, msg: ToolMsg) {
        let ToolMsg::Ping(msg) = msg else {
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
            Msg::Reply { run, seq, reply } if self.job.is_current(run) => {
                s.replies.push((seq, reply));
            }
            Msg::Done { run, error } if self.job.is_current(run) => {
                if error.is_some() {
                    s.error = error;
                }
                s.finished = Some(s.started.elapsed());
                self.job.finish(run);
            }
            _ => {}
        }
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let header = self.header_lines(theme, area.width as usize);
        let [bar, chips, _, head, _, log] = Layout::vertical([
            Constraint::Length(QueryBar::HEIGHT),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(header.len() as u16),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        self.bar
            .render(frame, bar, theme, self.job.running(), self.hover);
        self.count.render(frame, chips, theme, self.hover);
        frame.render_widget(Paragraph::new(header), head);
        let lines = self.log_lines(theme);
        self.log.render(frame, log, lines, theme);
    }

    fn shutdown(&mut self) {
        self.job.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo(ms: u64) -> Option<icmp::Reply> {
        Some(icmp::Reply {
            from: "1.1.1.1".parse().unwrap(),
            outcome: Outcome::Echo,
            rtt: Duration::from_millis(ms),
            ttl: None,
        })
    }

    #[test]
    fn stats_with_loss() {
        let replies = vec![(1, echo(10)), (2, None), (3, echo(30)), (4, echo(20))];
        let st = stats(&replies);
        assert_eq!((st.sent, st.received), (4, 3));
        assert!((st.loss_pct - 25.0).abs() < 1e-9);
        let (min, avg, max, mdev) = st.rtt.unwrap();
        assert!((min - 10.0).abs() < 1e-9 && (max - 30.0).abs() < 1e-9);
        assert!((avg - 20.0).abs() < 1e-9);
        assert!((mdev - 20.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn stats_empty() {
        let st = stats(&[]);
        assert_eq!(st.sent, 0);
        assert_eq!(st.rtt, None);
    }
}
