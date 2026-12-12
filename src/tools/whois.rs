//! Whois via RDAP: registration data for a domain, an IP address or an AS
//! number, from rdap.org (which redirects to the authoritative registry).
//! Shown as a summary, with the raw JSON a keypress away.

use std::net::IpAddr;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
};
use serde_json::Value;

use super::job::Job;
use super::{Outbox, TabKind, Tool, ToolMsg};
use crate::net;
use crate::theme::Theme;
use crate::ui::form::{BarClick, Buttons, QueryBar, ScrollView};
use crate::ui::{spinner, text};

const RDAP_BASE: &str = "https://rdap.org";
const TOGGLE_RAW: usize = 1;
const KEY_WIDTH: usize = 14;

#[derive(Debug)]
pub enum Msg {
    Done {
        run: u64,
        result: Result<Response, String>,
    },
}

impl From<Msg> for ToolMsg {
    fn from(msg: Msg) -> Self {
        ToolMsg::Whois(msg)
    }
}

#[derive(Debug)]
pub struct Response {
    /// Where the data finally came from (after redirects).
    source: String,
    json: Value,
}

/// What kind of object the query names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Query {
    Ip(IpAddr),
    Autnum(u32),
    Domain(String),
}

impl Query {
    fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.is_empty() {
            return Err("enter a domain, an IP address or an AS number".into());
        }
        if let Some(ip) = net::parse_ip(s) {
            return Ok(Query::Ip(ip));
        }
        let digits = s
            .strip_prefix("AS")
            .or_else(|| s.strip_prefix("as"))
            .unwrap_or(s);
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            return digits
                .parse()
                .map(Query::Autnum)
                .map_err(|_| "AS number out of range".into());
        }
        if s.contains(char::is_whitespace) || !s.contains('.') {
            return Err(format!("\"{s}\" is not a domain, IP address or AS number"));
        }
        Ok(Query::Domain(s.trim_end_matches('.').to_lowercase()))
    }

    fn url(&self) -> String {
        match self {
            Query::Ip(ip) => format!("{RDAP_BASE}/ip/{ip}"),
            Query::Autnum(n) => format!("{RDAP_BASE}/autnum/{n}"),
            Query::Domain(d) => format!("{RDAP_BASE}/domain/{d}"),
        }
    }

    fn label(&self) -> String {
        match self {
            Query::Ip(ip) => ip.to_string(),
            Query::Autnum(n) => format!("AS{n}"),
            Query::Domain(d) => d.clone(),
        }
    }
}

struct Session {
    query: Query,
    result: Option<Result<Response, String>>,
}

pub struct Whois {
    outbox: Outbox,
    job: Job,
    bar: QueryBar,
    actions: Buttons,
    scroll: ScrollView,
    hover: Option<Position>,
    session: Option<Session>,
    input_error: Option<String>,
    raw: bool,
}

impl Whois {
    pub fn new(outbox: Outbox) -> Self {
        Self {
            outbox,
            job: Job::default(),
            bar: QueryBar::new(
                "domain, ip or asn",
                "example.com   ·   1.1.1.1   ·   AS13335",
            ),
            actions: Buttons::default(),
            scroll: ScrollView::default(),
            hover: None,
            session: None,
            input_error: None,
            raw: false,
        }
    }

    fn start(&mut self) {
        let query = match Query::parse(self.bar.value()) {
            Ok(q) => q,
            Err(e) => {
                self.input_error = Some(e);
                return;
            }
        };
        self.input_error = None;
        self.scroll.reset();
        let url = query.url();
        self.session = Some(Session {
            query,
            result: None,
        });
        let outbox = self.outbox.clone();
        self.job.start(|run, _| {
            tokio::spawn(async move {
                let result = fetch(&url).await;
                outbox.send(Msg::Done { run, result });
            })
        });
    }

    fn lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let Some(s) = &self.session else {
            return vec![
                Line::styled(
                    "Registration data for a domain, IP address or AS number, over RDAP.",
                    theme.body(),
                ),
                Line::styled(
                    "Asks rdap.org, which redirects to the registry responsible for it.",
                    theme.muted(),
                ),
            ];
        };
        let mut lines = vec![Line::from(vec![
            Span::styled(s.query.label(), theme.heading()),
            Span::raw("   "),
            match &s.result {
                None => Span::styled(format!("{} querying RDAP", spinner()), theme.muted()),
                Some(Ok(r)) => Span::styled(format!("from {}", r.source), theme.muted()),
                Some(Err(_)) => Span::styled("failed", theme.warn()),
            },
        ])];
        match &s.result {
            None => {}
            Some(Err(e)) => {
                lines.push(Line::default());
                lines.extend(
                    text::wrap_words(e, width)
                        .into_iter()
                        .map(|l| Line::styled(l, theme.warn())),
                );
            }
            Some(Ok(r)) if self.raw => {
                lines.push(Line::default());
                let pretty = serde_json::to_string_pretty(&r.json).unwrap_or_default();
                for l in pretty.lines() {
                    lines.extend(
                        text::wrap(l, width)
                            .into_iter()
                            .map(|w| Line::styled(w, theme.body())),
                    );
                }
            }
            Some(Ok(r)) => {
                for (section, fields) in summarize(&r.json) {
                    lines.push(Line::default());
                    lines.push(Line::styled(section.to_string(), theme.accent()));
                    for (k, v) in fields {
                        lines.extend(text::field(
                            &k,
                            &v,
                            width,
                            KEY_WIDTH,
                            theme.muted(),
                            theme.body(),
                        ));
                    }
                }
            }
        }
        lines
    }
}

async fn fetch(url: &str) -> Result<Response, String> {
    let client = net::http_client(reqwest::redirect::Policy::limited(5))?;
    let response = client
        .get(url)
        .header("Accept", "application/rdap+json, application/json")
        .send()
        .await
        .map_err(|e| net::request_error("RDAP request", &e))?;
    let status = response.status();
    let source = response.url().host_str().unwrap_or("unknown").to_string();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(
            "not found: no RDAP record (some country-code domains have no RDAP service yet)".into(),
        );
    }
    if !status.is_success() {
        let mut msg = format!("RDAP server {source} answered {status}");
        if crate::privacy::proxied() && matches!(status.as_u16(), 403 | 429 | 503) {
            msg.push_str(
                ". Some registries refuse requests from Tor exits or proxies. \
                 Running it again may use another exit; otherwise switch privacy to direct (ctrl+p).",
            );
        }
        return Err(msg);
    }
    let json: Value = response
        .json()
        .await
        .map_err(|e| format!("RDAP answer from {source} isn't valid JSON: {e}"))?;
    Ok(Response { source, json })
}

/// The interesting parts of an RDAP object, grouped into sections.
fn summarize(j: &Value) -> Vec<(&'static str, Vec<(String, String)>)> {
    let s = |v: &Value| v.as_str().map(str::to_string);
    let mut sections = Vec::new();

    let mut overview = Vec::new();
    let mut add = |k: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            overview.push((k.to_string(), v));
        }
    };
    add("object", s(&j["objectClassName"]));
    add("name", s(&j["ldhName"]).or_else(|| s(&j["name"])));
    if let Some(unicode) = s(&j["unicodeName"]).filter(|u| Some(u) != s(&j["ldhName"]).as_ref()) {
        add("unicode name", Some(unicode));
    }
    add("handle", s(&j["handle"]));
    add("type", s(&j["type"]));
    if let (Some(a), Some(b)) = (s(&j["startAddress"]), s(&j["endAddress"])) {
        add("range", Some(format!("{a} – {b}")));
    }
    if let Some(cidrs) = j["cidr0_cidrs"].as_array() {
        let list: Vec<String> = cidrs
            .iter()
            .filter_map(|c| {
                let prefix = s(&c["v4prefix"]).or_else(|| s(&c["v6prefix"]))?;
                Some(format!("{prefix}/{}", c["length"].as_u64()?))
            })
            .collect();
        add("cidr", (!list.is_empty()).then(|| list.join(", ")));
    }
    if let (Some(a), Some(b)) = (j["startAutnum"].as_u64(), j["endAutnum"].as_u64()) {
        add(
            "as range",
            Some(if a == b {
                format!("AS{a}")
            } else {
                format!("AS{a} – AS{b}")
            }),
        );
    }
    add("country", s(&j["country"]));
    add("parent", s(&j["parentHandle"]));
    if let Some(status) = j["status"].as_array() {
        let list: Vec<&str> = status.iter().filter_map(Value::as_str).collect();
        add("status", (!list.is_empty()).then(|| list.join(", ")));
    }
    if let Some(signed) = j["secureDNS"]["delegationSigned"].as_bool() {
        add(
            "dnssec",
            Some(if signed { "signed" } else { "unsigned" }.into()),
        );
    }
    add("port 43 whois", s(&j["port43"]));
    sections.push(("overview", overview));

    if let Some(events) = j["events"].as_array() {
        let dates: Vec<(String, String)> = events
            .iter()
            .filter_map(|e| {
                let action = s(&e["eventAction"])?;
                let action = match action.as_str() {
                    "last update of RDAP database" => "rdap updated".to_string(),
                    _ => action,
                };
                let date = s(&e["eventDate"])?;
                Some((
                    action,
                    date.replace('T', " ").trim_end_matches('Z').to_string(),
                ))
            })
            .collect();
        if !dates.is_empty() {
            sections.push(("dates", dates));
        }
    }

    let mut contacts = Vec::new();
    collect_entities(&j["entities"], &mut contacts, 0);
    if !contacts.is_empty() {
        sections.push(("contacts", contacts));
    }

    if let Some(ns) = j["nameservers"].as_array() {
        let list: Vec<(String, String)> = ns
            .iter()
            .filter_map(|n| s(&n["ldhName"]))
            .map(|n| ("nameserver".to_string(), n.to_lowercase()))
            .collect();
        if !list.is_empty() {
            sections.push(("nameservers", list));
        }
    }

    if let Some(remarks) = j["remarks"].as_array() {
        let list: Vec<(String, String)> = remarks
            .iter()
            .take(4)
            .filter_map(|r| {
                let title = s(&r["title"]).unwrap_or_else(|| "remark".into());
                let body: Vec<&str> = r["description"]
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                Some((title, body.join(" ")))
            })
            .collect();
        if !list.is_empty() {
            sections.push(("remarks", list));
        }
    }
    sections
}

/// Entities (registrar, registrant, abuse contact, ...) with the useful
/// parts of their vCards. Nested entities (e.g. a registrar's abuse
/// contact) are followed one level down.
fn collect_entities(entities: &Value, out: &mut Vec<(String, String)>, depth: usize) {
    let Some(list) = entities.as_array() else {
        return;
    };
    for e in list {
        let roles: Vec<&str> = e["roles"]
            .as_array()
            .map(|r| r.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let role = if roles.is_empty() {
            "entity".to_string()
        } else {
            roles.join(", ")
        };
        let card = vcard(&e["vcardArray"]);
        let mut parts: Vec<String> = Vec::new();
        for key in ["fn", "org", "email", "tel"] {
            if let Some(v) = card.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
                && !parts.contains(&v)
            {
                parts.push(v);
            }
        }
        if parts.is_empty()
            && let Some(handle) = e["handle"].as_str()
        {
            parts.push(handle.to_string());
        }
        if !parts.is_empty() {
            out.push((role, parts.join(" · ")));
        }
        if depth == 0 {
            collect_entities(&e["entities"], out, depth + 1);
        }
    }
}

/// jCard (`["vcard", [[name, params, type, value], ...]]`) → (name, value).
fn vcard(v: &Value) -> Vec<(String, String)> {
    let Some(props) = v.get(1).and_then(Value::as_array) else {
        return Vec::new();
    };
    props
        .iter()
        .filter_map(|p| {
            let name = p.get(0)?.as_str()?.to_string();
            let value = match p.get(3)? {
                Value::String(s) => s.clone(),
                Value::Array(parts) => parts
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => return None,
            };
            (!value.is_empty()).then_some((name, value.trim_start_matches("tel:").to_string()))
        })
        .collect()
}

impl Tool for Whois {
    fn kind(&self) -> TabKind {
        TabKind::Whois
    }

    fn title(&self) -> String {
        match &self.session {
            Some(s) => format!("whois {}", s.query.label()),
            None => "whois".into(),
        }
    }

    fn status(&self) -> String {
        match &self.session {
            None => "idle".into(),
            Some(Session { result: None, .. }) => "querying".into(),
            Some(Session {
                result: Some(Ok(_)),
                ..
            }) => "done".into(),
            Some(Session {
                result: Some(Err(_)),
                ..
            }) => "failed".into(),
        }
    }

    fn hints(&self) -> &'static str {
        "enter run  alt+r raw json"
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.start(),
            KeyCode::Esc if self.job.running() => self.job.stop(),
            KeyCode::Char('r') if alt => {
                self.raw = !self.raw;
                self.scroll.reset();
            }
            _ => {
                if self.scroll.handle_key(key) {
                    return true;
                }
                let edited = self.bar.input.handle_key(key);
                if edited {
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
                None if self.actions.click(pos) == Some(TOGGLE_RAW) => {
                    self.raw = !self.raw;
                    self.scroll.reset();
                }
                None => return false,
            }
            return true;
        }
        self.scroll.handle_mouse(event)
    }

    fn handle_paste(&mut self, text: &str) {
        self.bar.input.insert_str(text);
    }

    fn on_msg(&mut self, msg: ToolMsg) {
        let ToolMsg::Whois(Msg::Done { run, result }) = msg else {
            return;
        };
        if self.job.is_current(run) {
            if let Some(s) = &mut self.session {
                s.result = Some(result);
            }
            self.job.finish(run);
        }
    }

    fn render(&mut self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let [bar, actions, note, _, results] = Layout::vertical([
            Constraint::Length(QueryBar::HEIGHT),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Fill(1),
        ])
        .areas(area);
        self.bar
            .render(frame, bar, theme, self.job.running(), self.hover);
        let label = if self.raw {
            "summary  alt+r"
        } else {
            "raw json  alt+r"
        };
        let has_result = matches!(
            &self.session,
            Some(Session {
                result: Some(Ok(_)),
                ..
            })
        );
        let x = self.actions.render(
            frame,
            actions,
            actions.x + 1,
            &[(TOGGLE_RAW, label, has_result)],
            theme,
            self.hover,
        );
        if let Some(e) = &self.input_error {
            frame.buffer_mut().set_string(x, actions.y, e, theme.warn());
        }
        frame.buffer_mut().set_string(
            note.x + 1,
            note.y,
            format!("Asks rdap.org over HTTPS. {}", crate::privacy::route_note()),
            theme.muted(),
        );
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
    use serde_json::json;

    #[test]
    fn queries_parse() {
        assert_eq!(
            Query::parse("1.1.1.1"),
            Ok(Query::Ip("1.1.1.1".parse().unwrap()))
        );
        assert_eq!(Query::parse("AS13335"), Ok(Query::Autnum(13335)));
        assert_eq!(Query::parse("13335"), Ok(Query::Autnum(13335)));
        assert_eq!(
            Query::parse("Example.COM."),
            Ok(Query::Domain("example.com".into()))
        );
        assert!(Query::parse("not a domain").is_err());
        assert!(Query::parse("localhost").is_err());
        assert_eq!(
            Query::Domain("example.com".into()).url(),
            "https://rdap.org/domain/example.com"
        );
    }

    #[test]
    fn summary_of_a_domain() {
        let j = json!({
            "objectClassName": "domain",
            "ldhName": "EXAMPLE.ONL",
            "status": ["client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "2024-01-02T03:04:05Z"}],
            "entities": [{
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Some Registrar"]]],
                "entities": [{
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.net"], ["tel", {}, "uri", "tel:+1.555"]]]
                }]
            }],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.NET"}],
            "secureDNS": {"delegationSigned": false}
        });
        let sections = summarize(&j);
        let find = |sec: &str, key: &str| {
            sections
                .iter()
                .find(|(s, _)| *s == sec)
                .and_then(|(_, f)| f.iter().find(|(k, _)| k == key))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(find("overview", "name").as_deref(), Some("EXAMPLE.ONL"));
        assert_eq!(find("overview", "dnssec").as_deref(), Some("unsigned"));
        assert_eq!(
            find("dates", "registration").as_deref(),
            Some("2024-01-02 03:04:05")
        );
        assert_eq!(
            find("contacts", "registrar").as_deref(),
            Some("Some Registrar")
        );
        assert_eq!(
            find("contacts", "abuse").as_deref(),
            Some("abuse@example.net · +1.555")
        );
        assert_eq!(
            find("nameservers", "nameserver").as_deref(),
            Some("ns1.example.net")
        );
    }
}
