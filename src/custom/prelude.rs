//! Everything a custom tab needs, in one import:
//! `use crate::custom::prelude::*;`
//!
//! Kept small and stable on purpose: ADD-A-TAB.md documents exactly these
//! items for whoever (or whatever AI) writes a new tab. Not every item is
//! used by the bundled example tab, hence the allow.
#![allow(dead_code, unused_imports)]

use std::net::IpAddr;

pub use serde_json::Value as Json;
pub use std::time::Duration;

use crate::tools::Outbox;
use crate::tools::custom_tab::CustomMsg;
use crate::tools::map::{Pin, Plot};

/// What `run` returns: `Ok(())`, or `Err("message")` shown in the tab.
pub type RunResult = Result<(), String>;

/// Lines and map pins a custom tab shows, written as `run` goes.
#[derive(Clone)]
pub struct Output {
    outbox: Outbox,
    run: u64,
}

/// One kind of line in a custom tab's results.
#[derive(Debug, Clone)]
pub enum OutLine {
    Text(String),
    Heading(String),
    Field(String, String),
    Warn(String),
    Blank,
}

impl Output {
    pub(crate) fn new(outbox: Outbox, run: u64) -> Self {
        Self { outbox, run }
    }

    fn line(&self, line: OutLine) {
        self.outbox.send(CustomMsg::Line {
            run: self.run,
            line,
        });
    }

    /// A plain line of text.
    pub fn text(&self, text: impl Into<String>) {
        self.line(OutLine::Text(text.into()));
    }

    /// A highlighted heading line.
    pub fn heading(&self, text: impl Into<String>) {
        self.line(OutLine::Heading(text.into()));
    }

    /// An aligned `key   value` line.
    pub fn field(&self, key: impl Into<String>, value: impl Into<String>) {
        self.line(OutLine::Field(key.into(), value.into()));
    }

    /// A warning line (rose coloured).
    pub fn warn(&self, text: impl Into<String>) {
        self.line(OutLine::Warn(text.into()));
    }

    /// An empty line.
    pub fn blank(&self) {
        self.line(OutLine::Blank);
    }

    /// Short status shown in the status bar while running ("page 2 of 5").
    pub fn progress(&self, text: impl Into<String>) {
        self.outbox.send(CustomMsg::Progress {
            run: self.run,
            text: text.into(),
        });
    }

    /// A pin on the map tab (latitude, longitude in degrees).
    pub fn pin(&self, lat: f64, lon: f64, label: impl Into<String>) {
        self.outbox.send(CustomMsg::Pin {
            run: self.run,
            pin: Pin::new(lat, lon, label.into()),
        });
    }
}

/// GET a URL and return the body as text. Goes through Tor or the proxy
/// when one is set (Ctrl+P), like the rest of ithildin.
pub async fn http_get(url: &str) -> Result<String, String> {
    let client = crate::net::http_client(reqwest::redirect::Policy::limited(5))?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| crate::net::request_error("request", &e))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("{url} answered {status}"));
    }
    response
        .text()
        .await
        .map_err(|e| format!("reading {url} failed: {e}"))
}

/// GET a URL and parse the body as JSON. Read values with
/// `json["key"].as_str()`, `.as_u64()`, `.as_array()`, and so on.
pub async fn http_json(url: &str) -> Result<Json, String> {
    let text = http_get(url).await?;
    serde_json::from_str(&text).map_err(|e| format!("{url} didn't return valid JSON: {e}"))
}

/// IP addresses of a host name (an IP literal is returned as is). Uses the
/// system resolver, which can't go through Tor, so it refuses while a
/// proxy is on rather than leak the lookup.
pub async fn resolve(host: &str) -> Result<Vec<IpAddr>, String> {
    if crate::net::parse_ip(host).is_none() && crate::privacy::proxied() {
        return Err(
            "name lookups can't go through Tor or a proxy; switch privacy to direct (ctrl+p) \
             or enter an IP address"
                .into(),
        );
    }
    crate::net::resolve_host(host).await
}

/// Parses an IP address (IPv4 or IPv6), if `text` is one.
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    crate::net::parse_ip(text)
}

/// Offline location of an IP address from the DB-IP database, if it's
/// downloaded: (latitude, longitude, "City, Country").
pub fn locate(ip: IpAddr) -> Option<(f64, f64, String)> {
    let info = crate::geo::lookup(ip)?;
    let (lat, lon) = info.coords()?;
    Some((lat, lon, info.place().unwrap_or_default()))
}

/// Sends a pin to the map right away (used by `Output::pin`).
pub(crate) fn plot(outbox: &Outbox, label: &str, pins: Vec<Pin>, focus: bool) {
    outbox.plot(
        Plot {
            label: label.to_string(),
            pins,
            path: false,
        },
        focus,
    );
}
