//! Request flooder: fires a fixed number of GETs at one URL and reports
//! latency, throughput and error statistics, with an optional delay and
//! wall-clock budget between each hit.

use crate::custom::prelude::*;

const MAX_REQUESTS: u32 = 20_000;
const MAX_DELAY_MS: u64 = 60_000;
const MAX_BUDGET_S: u64 = 86_400;

fn clean_target(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("enter a URL, e.g. https://example.com".into());
    }
    let url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.contains("://") {
        return Err(format!("only http and https work, got \"{trimmed}\""));
    } else {
        format!("https://{trimmed}")
    };
    let allowed = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '.' | '-' | '_' | ':' | '/' | '?' | '&' | '=' | '%' | '#' | '+' | '~' | ',' | '@'
                    | '!' | '$' | '\'' | '(' | ')' | '*' | ';'
            )
    };
    if let Some(bad) = url.chars().find(|c| !allowed(*c)) {
        return Err(format!("unsupported character {bad:?} in the URL"));
    }
    if url.len() < 9 {
        return Err("that URL looks too short".into());
    }
    Ok(url)
}

fn host_of(url: &str) -> String {
    let after = url.splitn(2, "://").nth(1).unwrap_or(url);
    let host_port = after.split('/').next().unwrap_or(after);
    let no_user = host_port.rsplit('@').next().unwrap_or(host_port);
    if no_user.starts_with('[') {
        return no_user
            .split(']')
            .next()
            .unwrap_or(no_user)
            .trim_start_matches('[')
            .to_string();
    }
    no_user.split(':').next().unwrap_or(no_user).to_string()
}

fn parse_count(tok: Option<&str>) -> Result<u32, String> {
    let raw = tok.ok_or("usage: <url> <count> [delay_ms] [budget_secs]")?;
    let n: u32 = raw
        .parse()
        .map_err(|_| format!("count must be a whole number, got \"{raw}\""))?;
    if n == 0 {
        return Err("count must be at least 1".into());
    }
    if n > MAX_REQUESTS {
        return Err(format!("count is capped at {MAX_REQUESTS}"));
    }
    Ok(n)
}

fn parse_opt_u64(tok: Option<&str>, max: u64, name: &str) -> Result<u64, String> {
    match tok {
        None => Ok(0),
        Some(raw) => {
            let v: u64 = raw
                .parse()
                .map_err(|_| format!("{name} must be a whole number, got \"{raw}\""))?;
            if v > max {
                return Err(format!("{name} is capped at {max}"));
            }
            Ok(v)
        }
    }
}

fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = n as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    match UNITS.get(unit) {
        Some(label) => format!("{value:.1} {label}"),
        None => format!("{n} B"),
    }
}

pub async fn run(input: String, out: Output) -> RunResult {
    let mut toks = input.split_whitespace();
    let url = clean_target(toks.next().ok_or("usage: <url> <count> [delay_ms] [budget_secs]")?)?;
    let count = parse_count(toks.next())?;
    let delay_ms = parse_opt_u64(toks.next(), MAX_DELAY_MS, "delay")?;
    let budget_s = parse_opt_u64(toks.next(), MAX_BUDGET_S, "budget")?;
    if toks.next().is_some() {
        return Err("too many arguments: usage is <url> <count> [delay_ms] [budget_secs]".into());
    }

    let host = host_of(&url);

    out.heading("dos");
    out.field("target", url.clone());
    out.field("requests", count.to_string());
    out.field("delay", format!("{delay_ms} ms"));
    out.field(
        "time budget",
        if budget_s == 0 {
            "none".to_string()
        } else {
            format!("{budget_s} s")
        },
    );
    if !host.is_empty() {
        match resolve(&host).await {
            Ok(ips) if !ips.is_empty() => {
                let list: Vec<String> = ips.iter().take(4).map(|ip| ip.to_string()).collect();
                out.field("resolves to", list.join(", "));
            }
            _ => out.field("resolves to", "unresolved"),
        }
    }
    out.text("requests run one at a time; set a delay to throttle");
    out.blank();

    let started = std::time::Instant::now();
    let mut done: u32 = 0;
    let mut ok: u32 = 0;
    let mut failed: u32 = 0;
    let mut bytes: u64 = 0;
    let mut latencies: Vec<f64> = Vec::new();
    let mut first_error: Option<String> = None;
    let mut stopped_early = false;
    let sample_every = if count <= 25 { 1 } else { (count / 10).max(1) };

    for i in 1..=count {
        if budget_s > 0 && started.elapsed() >= Duration::from_secs(budget_s) {
            stopped_early = true;
            break;
        }

        out.progress(format!("request {i}/{count} ({ok} ok, {failed} failed)"));
        let t0 = std::time::Instant::now();
        let result = http_get(&url).await;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        latencies.push(ms);
        done += 1;

        let show = i % sample_every == 0 || i == count;
        match result {
            Ok(body) => {
                ok += 1;
                bytes += body.len() as u64;
                if show {
                    out.text(format!("#{i:<6} {ms:>9.1} ms  {} B  ok", body.len()));
                }
            }
            Err(e) => {
                failed += 1;
                if first_error.is_none() {
                    first_error = Some(e.clone());
                }
                if show {
                    out.text(format!("#{i:<6} {ms:>9.1} ms  failed: {e}"));
                }
            }
        }

        if delay_ms > 0 && i < count {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
    }

    out.blank();
    out.heading("result");
    if done == 0 {
        return Err("the time budget ran out before the first request".into());
    }

    let elapsed = started.elapsed().as_secs_f64();
    out.field("sent", done.to_string());
    out.field("ok", ok.to_string());
    out.field("failed", failed.to_string());
    out.field(
        "error rate",
        format!("{:.1}%", (failed as f64 / done as f64) * 100.0),
    );
    out.field("bytes received", human_bytes(bytes));
    out.field("wall clock", format!("{elapsed:.2} s"));
    out.field(
        "throughput",
        format!("{:.2} req/s", done as f64 / elapsed.max(0.001)),
    );

    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = latencies.len();
    if n > 0 {
        let sum: f64 = latencies.iter().sum();
        let min = latencies.first().copied().unwrap_or(0.0);
        let max = latencies.last().copied().unwrap_or(0.0);
        let avg = sum / n as f64;
        let pct = |q: f64| -> f64 {
            let idx = ((n as f64 - 1.0) * q).round() as usize;
            latencies.get(idx).copied().unwrap_or(max)
        };
        out.field("latency min/avg", format!("{min:.1} / {avg:.1} ms"));
        out.field(
            "latency p50/p95",
            format!("{:.1} / {:.1} ms", pct(0.50), pct(0.95)),
        );
        out.field("latency max", format!("{max:.1} ms"));
    }

    if stopped_early {
        out.warn("stopped early: time budget reached");
    }
    if failed == done {
        out.warn("every request failed: check the URL, or Tor/proxy reachability");
    }
    if let Some(e) = first_error {
        out.field("first error", e);
    }

    Ok(())
}