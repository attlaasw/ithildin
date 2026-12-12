//! HTTP fingerprint: one GET request, then what the response gives away:
//! redirects, final URL and status, page title, server and technology
//! signatures, which security headers are present, and cookie flags.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Position, Rect},
    text::{Line, Span},
};

use super::job::Job;
use super::{Outbox, TabKind, Tool, ToolMsg};
use crate::net;
use crate::theme::Theme;
use crate::ui::form::{BarClick, Buttons, QueryBar, ScrollView};
use crate::ui::{spinner, text};

/// Read at most this much of the body (enough for the head of any page).
const BODY_LIMIT: usize = 1024 * 1024;
const MAX_REDIRECTS: usize = 10;
const TOGGLE_HEADERS: usize = 1;
const KEY_WIDTH: usize = 26;

/// Security headers worth checking, with what each one does.
const SECURITY_HEADERS: [(&str, &str); 7] = [
    ("strict-transport-security", "forces HTTPS on later visits"),
    (
        "content-security-policy",
        "limits where scripts and content load from",
    ),
    ("x-content-type-options", "stops MIME-type sniffing"),
    ("x-frame-options", "blocks framing (clickjacking)"),
    ("referrer-policy", "limits what the Referer header leaks"),
    ("permissions-policy", "restricts browser features"),
    (
        "cross-origin-opener-policy",
        "isolates the window from cross-origin pages",
    ),
];

#[derive(Debug)]
pub enum Msg {
    Done {
        run: u64,
        /// Boxed: a report is large and messages share one channel.
        result: Result<Box<Report>, String>,
    },
}

impl From<Msg> for ToolMsg {
    fn from(msg: Msg) -> Self {
        ToolMsg::Http(msg)
    }
}

#[derive(Debug)]
pub struct Report {
    final_url: String,
    status: String,
    version: String,
    remote: Option<SocketAddr>,
    /// Whether the request went through a proxy (Tor or custom).
    proxied: bool,
    /// Time until the response headers arrived (after redirects).
    headers_after: Duration,
    total: Duration,
    redirects: Vec<String>,
    headers: Vec<(String, String)>,
    title: Option<String>,
    generator: Option<String>,
    body_bytes: usize,
    truncated: bool,
    tech: Vec<String>,
}

impl Report {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Adds `https://` when no scheme was given.
fn normalize_url(input: &str) -> Result<reqwest::Url, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("enter a URL or a host name".into());
    }
    let with_scheme = if s.contains("://") {
        s.to_string()
    } else {
        format!("https://{s}")
    };
    let url = reqwest::Url::parse(&with_scheme).map_err(|e| format!("not a valid URL: {e}"))?;
    match url.scheme() {
        "http" | "https" => Ok(url),
        other => Err(format!("only http and https are supported, not {other}")),
    }
}

async fn fetch(url: reqwest::Url) -> Result<Report, String> {
    let chain: Arc<Mutex<Vec<String>>> = Arc::default();
    let record = chain.clone();
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if let Ok(mut c) = record.lock() {
            c.push(attempt.url().to_string());
        }
        if attempt.previous().len() > MAX_REDIRECTS {
            attempt.error("too many redirects")
        } else {
            attempt.follow()
        }
    });
    let client = net::http_client(policy)?;
    let started = Instant::now();
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| net::request_error("request", &e))?;
    let headers_after = started.elapsed();

    let status = response.status();
    let status = format!(
        "{} {}",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    );
    let version = format!("{:?}", response.version());
    let remote = response.remote_addr();
    let final_url = response.url().to_string();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).to_string(),
            )
        })
        .collect();

    let mut body = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("reading the body failed: {e}"))?
    {
        body.extend_from_slice(&chunk);
        if body.len() >= BODY_LIMIT {
            body.truncate(BODY_LIMIT);
            truncated = true;
            break;
        }
    }
    let html = String::from_utf8_lossy(&body);
    let title = page_title(&html);
    let generator = meta_content(&html, "generator");
    let tech = detect(&headers, &html, generator.as_deref());
    let redirects = chain.lock().map(|c| c.clone()).unwrap_or_default();

    Ok(Report {
        final_url,
        status,
        version,
        remote,
        proxied: crate::privacy::proxied(),
        headers_after,
        total: started.elapsed(),
        redirects,
        headers,
        title,
        generator,
        body_bytes: body.len(),
        truncated,
        tech,
    })
}

/// The text of the first `<title>`, whitespace collapsed, entities decoded.
fn page_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let title = decode_entities(&html[start..end]);
    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
    (!title.is_empty()).then_some(title)
}

/// `content` of `<meta name="{name}" content="...">`.
fn meta_content(html: &str, name: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("<meta") {
        let start = from + i;
        let end = start + lower[start..].find('>').unwrap_or(lower.len() - start);
        let tag = &html[start..end];
        if attr(tag, "name").is_some_and(|n| n.eq_ignore_ascii_case(name)) {
            return attr(tag, "content").map(|c| decode_entities(&c));
        }
        from = end;
    }
    None
}

/// A quoted attribute value from one tag.
fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(name) {
        let at = from + i;
        let before_ok = at == 0 || lower.as_bytes()[at - 1].is_ascii_whitespace();
        let rest = lower[at + name.len()..].trim_start();
        if before_ok && rest.starts_with('=') {
            let value_start = tag.len() - rest.len() + 1;
            let value = tag[value_start..].trim_start();
            let quote = value.chars().next()?;
            if quote == '"' || quote == '\'' {
                let inner = &value[1..];
                return Some(inner[..inner.find(quote)?].to_string());
            }
            return Some(
                value
                    .split_whitespace()
                    .next()?
                    .trim_end_matches('/')
                    .to_string(),
            );
        }
        from = at + name.len();
    }
    None
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&nbsp;", " ")
}

/// Server, CDN, framework and CMS signatures from headers and markup.
fn detect(headers: &[(String, String)], html: &str, generator: Option<&str>) -> Vec<String> {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.to_ascii_lowercase())
    };
    let has = |name: &str| headers.iter().any(|(k, _)| k == name);
    let mut found: Vec<String> = Vec::new();
    let mut add = |s: &str| {
        if !found.iter().any(|f| f == s) {
            found.push(s.to_string());
        }
    };

    if let Some(server) = header("server") {
        for (needle, name) in [
            ("cloudflare", "Cloudflare"),
            ("nginx", "nginx"),
            ("openresty", "OpenResty"),
            ("apache", "Apache httpd"),
            ("microsoft-iis", "Microsoft IIS"),
            ("litespeed", "LiteSpeed"),
            ("caddy", "Caddy"),
            ("gws", "Google Web Server"),
            ("github.com", "GitHub Pages"),
            ("amazons3", "Amazon S3"),
            ("envoy", "Envoy"),
            ("vercel", "Vercel"),
            ("netlify", "Netlify"),
        ] {
            if server.contains(needle) {
                add(name);
            }
        }
    }
    for (name, tech) in [
        ("cf-ray", "Cloudflare"),
        ("x-vercel-id", "Vercel"),
        ("x-nf-request-id", "Netlify"),
        ("x-github-request-id", "GitHub Pages"),
        ("x-amz-cf-id", "Amazon CloudFront"),
        ("x-shopify-stage", "Shopify"),
        ("x-wix-request-id", "Wix"),
        ("x-drupal-cache", "Drupal"),
        ("x-varnish", "Varnish"),
        ("x-aspnet-version", "ASP.NET"),
        ("akamai-grn", "Akamai"),
    ] {
        if has(name) {
            add(tech);
        }
    }
    if header("x-served-by").is_some_and(|v| v.contains("cache-")) {
        add("Fastly");
    }
    if header("via").is_some_and(|v| v.contains("varnish")) {
        add("Varnish");
    }
    if let Some(powered) = header("x-powered-by") {
        for (needle, name) in [
            ("php", "PHP"),
            ("express", "Express (Node.js)"),
            ("asp.net", "ASP.NET"),
            ("next.js", "Next.js"),
            ("nuxt", "Nuxt"),
        ] {
            if powered.contains(needle) {
                add(name);
            }
        }
    }

    let lower = html.to_ascii_lowercase();
    for (needle, name) in [
        ("/wp-content/", "WordPress"),
        ("__next_data__", "Next.js"),
        ("/_next/static", "Next.js"),
        ("/_nuxt/", "Nuxt"),
        ("ng-version=", "Angular"),
        ("__sveltekit", "SvelteKit"),
        ("___gatsby", "Gatsby"),
        ("cdn.shopify.com", "Shopify"),
        ("static.wixstatic.com", "Wix"),
        ("squarespace.com", "Squarespace"),
        ("/_astro/", "Astro"),
        ("jquery", "jQuery"),
    ] {
        if lower.contains(needle) {
            add(name);
        }
    }
    if let Some(g) = generator {
        add(g);
    }
    found
}

struct Session {
    target: String,
    result: Option<Result<Box<Report>, String>>,
}

pub struct Http {
    outbox: Outbox,
    job: Job,
    bar: QueryBar,
    actions: Buttons,
    scroll: ScrollView,
    hover: Option<Position>,
    session: Option<Session>,
    input_error: Option<String>,
    all_headers: bool,
}

impl Http {
    pub fn new(outbox: Outbox) -> Self {
        Self {
            outbox,
            job: Job::default(),
            bar: QueryBar::new("url", "example.com   ·   https://example.org/path"),
            actions: Buttons::default(),
            scroll: ScrollView::default(),
            hover: None,
            session: None,
            input_error: None,
            all_headers: false,
        }
    }

    fn start(&mut self) {
        let url = match normalize_url(self.bar.value()) {
            Ok(u) => u,
            Err(e) => {
                self.input_error = Some(e);
                return;
            }
        };
        self.input_error = None;
        self.scroll.reset();
        self.session = Some(Session {
            target: url.to_string(),
            result: None,
        });
        let outbox = self.outbox.clone();
        self.job.start(|run, _| {
            tokio::spawn(async move {
                let result = fetch(url).await.map(Box::new);
                outbox.send(Msg::Done { run, result });
            })
        });
    }

    fn lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let Some(s) = &self.session else {
            return vec![
                Line::styled(
                    "See what a web server reveals: redirects, server, technology, security headers.",
                    theme.body(),
                ),
                Line::styled(
                    "Sends one ordinary GET request and reads up to 1 MiB of the page.",
                    theme.muted(),
                ),
            ];
        };
        let mut lines = vec![Line::from(vec![
            Span::styled(s.target.clone(), theme.heading()),
            Span::raw("   "),
            match &s.result {
                None => Span::styled(format!("{} requesting", spinner()), theme.muted()),
                Some(Ok(r)) => {
                    Span::styled(format!("done in {}", text::ms(r.total)), theme.muted())
                }
                Some(Err(_)) => Span::styled("failed", theme.warn()),
            },
        ])];
        let r = match &s.result {
            None => return lines,
            Some(Err(e)) => {
                lines.push(Line::default());
                lines.extend(
                    text::wrap_words(e, width)
                        .into_iter()
                        .map(|l| Line::styled(l, theme.warn())),
                );
                return lines;
            }
            Some(Ok(r)) => r,
        };

        let section =
            |lines: &mut Vec<Line<'static>>, name: &str, fields: Vec<(String, String, bool)>| {
                lines.push(Line::default());
                lines.push(Line::styled(name.to_string(), theme.accent()));
                for (k, v, warn) in fields {
                    let style = if warn { theme.warn() } else { theme.body() };
                    lines.extend(text::field(&k, &v, width, KEY_WIDTH, theme.muted(), style));
                }
            };
        let f = |k: &str, v: String| (k.to_string(), v, false);

        let mut response = vec![
            f("final url", r.final_url.clone()),
            (
                "status".into(),
                format!("{}  ({})", r.status, r.version),
                !r.status.starts_with('2'),
            ),
        ];
        match r.remote {
            // Through a proxy, the connection is to the proxy itself.
            Some(_) if r.proxied => response.push(f(
                "server address",
                "not visible: the connection went through the proxy".into(),
            )),
            Some(addr) => response.push(f("server address", addr.ip().to_string())),
            None => {}
        }
        response.push(f(
            "timing",
            format!(
                "headers after {}, body after {}",
                text::ms(r.headers_after),
                text::ms(r.total)
            ),
        ));
        for (i, hop) in r.redirects.iter().enumerate() {
            response.push(f(
                if i == 0 { "redirected to" } else { "then" },
                hop.clone(),
            ));
        }
        section(&mut lines, "response", response);

        let mut page = Vec::new();
        page.push(f(
            "title",
            r.title.clone().unwrap_or_else(|| "(none)".into()),
        ));
        if let Some(g) = &r.generator {
            page.push(f("generator", g.clone()));
        }
        page.push(f(
            "size read",
            format!(
                "{} bytes{}",
                r.body_bytes,
                if r.truncated {
                    " (stopped at 1 MiB)"
                } else {
                    ""
                }
            ),
        ));
        section(&mut lines, "page", page);

        let mut tech = Vec::new();
        for name in ["server", "x-powered-by", "via"] {
            if let Some(v) = r.header(name) {
                tech.push(f(name, v.to_string()));
            }
        }
        tech.push(f(
            "detected",
            if r.tech.is_empty() {
                "nothing recognisable".into()
            } else {
                r.tech.join(", ")
            },
        ));
        section(&mut lines, "technology", tech);

        let security = SECURITY_HEADERS
            .iter()
            .map(|(name, what)| match r.header(name) {
                Some(v) => (format!("✓ {name}"), v.to_string(), false),
                None => (format!("✗ {name}"), format!("missing: {what}"), true),
            })
            .collect();
        section(&mut lines, "security headers", security);

        let cookies: Vec<(String, String, bool)> = r
            .headers
            .iter()
            .filter(|(k, _)| k == "set-cookie")
            .map(|(_, v)| {
                let name = v.split('=').next().unwrap_or("").trim().to_string();
                let lower = v.to_ascii_lowercase();
                let flag = |f: &str| lower.split(';').any(|p| p.trim().starts_with(f));
                let missing: Vec<&str> = [
                    ("secure", "Secure"),
                    ("httponly", "HttpOnly"),
                    ("samesite", "SameSite"),
                ]
                .into_iter()
                .filter(|(f, _)| !flag(f))
                .map(|(_, n)| n)
                .collect();
                let desc = if missing.is_empty() {
                    "Secure, HttpOnly, SameSite".to_string()
                } else {
                    format!("without {}", missing.join(", "))
                };
                (name, desc, !missing.is_empty())
            })
            .collect();
        if !cookies.is_empty() {
            section(&mut lines, "cookies", cookies);
        }

        if self.all_headers {
            let all = r.headers.iter().map(|(k, v)| f(k, v.clone())).collect();
            section(&mut lines, "all response headers", all);
        }
        lines
    }
}

impl Tool for Http {
    fn kind(&self) -> TabKind {
        TabKind::HttpFingerprint
    }

    fn title(&self) -> String {
        match &self.session {
            Some(s) => {
                let host = reqwest::Url::parse(&s.target)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .unwrap_or_else(|| s.target.clone());
                format!("http {host}")
            }
            None => "http".into(),
        }
    }

    fn status(&self) -> String {
        match &self.session {
            None => "idle".into(),
            Some(Session { result: None, .. }) => "requesting".into(),
            Some(Session {
                result: Some(Ok(r)),
                ..
            }) => r.status.clone(),
            Some(Session {
                result: Some(Err(_)),
                ..
            }) => "failed".into(),
        }
    }

    fn hints(&self) -> &'static str {
        "enter run  alt+h all headers"
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Enter => self.start(),
            KeyCode::Esc if self.job.running() => self.job.stop(),
            KeyCode::Char('h') if alt => self.all_headers = !self.all_headers,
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
                None if self.actions.click(pos) == Some(TOGGLE_HEADERS) => {
                    self.all_headers = !self.all_headers;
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
        let ToolMsg::Http(Msg::Done { run, result }) = msg else {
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
        let label = if self.all_headers {
            "hide headers  alt+h"
        } else {
            "all headers  alt+h"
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
            &[(TOGGLE_HEADERS, label, has_result)],
            theme,
            self.hover,
        );
        if let Some(e) = &self.input_error {
            frame.buffer_mut().set_string(x, actions.y, e, theme.warn());
        }
        frame.buffer_mut().set_string(
            note.x + 1,
            note.y,
            format!("One GET request. {}", crate::privacy::route_note()),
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

    #[test]
    fn urls_normalize() {
        assert_eq!(
            normalize_url("example.com").unwrap().as_str(),
            "https://example.com/"
        );
        assert_eq!(
            normalize_url("http://x.org/a").unwrap().as_str(),
            "http://x.org/a"
        );
        assert!(normalize_url("ftp://x.org").is_err());
        assert!(normalize_url("  ").is_err());
    }

    #[test]
    fn title_and_generator() {
        let html = r#"<html><head><TITLE>
            Hello &amp; welcome</title>
            <meta charset="utf-8"><meta content="Hugo 0.120" name='generator'></head>"#;
        assert_eq!(page_title(html).as_deref(), Some("Hello & welcome"));
        assert_eq!(
            meta_content(html, "generator").as_deref(),
            Some("Hugo 0.120")
        );
        assert_eq!(page_title("<p>no title</p>"), None);
    }

    #[test]
    fn signatures() {
        let headers = vec![
            ("server".to_string(), "cloudflare".to_string()),
            ("cf-ray".to_string(), "abc".to_string()),
            ("x-powered-by".to_string(), "PHP/8.3".to_string()),
        ];
        let tech = detect(
            &headers,
            "<link href='/wp-content/x.css'>",
            Some("WordPress 6.7"),
        );
        assert_eq!(tech, ["Cloudflare", "PHP", "WordPress", "WordPress 6.7"]);
    }
}
