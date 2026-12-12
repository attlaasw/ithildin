//! Shared networking: the HTTP client every tool uses, and resolving what
//! the user typed into addresses.
//!
//! All HTTP goes through [`http_client`], so the privacy setting (Tor, a
//! custom proxy, or direct) is applied in exactly one place.

use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::TokioResolver;

/// Sent with every HTTP request. Deliberately generic: no version details,
/// OS or contact info.
pub const USER_AGENT: &str = "ithildin";

/// Builds the HTTP client for the current privacy setting. `redirects` sets
/// how redirects are followed.
pub fn http_client(redirects: reqwest::redirect::Policy) -> Result<reqwest::Client, String> {
    let builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        // Tor circuits are slow to build; allow for them.
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(60))
        .redirect(redirects);
    let builder = match crate::privacy::proxy_url() {
        Some(url) => builder
            .proxy(reqwest::Proxy::all(&url).map_err(|e| format!("invalid proxy {url}: {e}"))?),
        // Direct means direct: ignore proxy environment variables too.
        None => builder.no_proxy(),
    };
    builder
        .build()
        .map_err(|e| format!("could not set up HTTP: {e}"))
}

/// A request error, explained in terms of the privacy setting when the
/// proxy is the reason it failed.
pub fn request_error(what: &str, err: &reqwest::Error) -> String {
    crate::privacy::explain(err).unwrap_or_else(|| {
        let mut out = format!("{what} failed: {err}");
        let mut source = std::error::Error::source(err);
        while let Some(s) = source {
            let msg = s.to_string();
            if !out.contains(&msg) {
                out.push_str(": ");
                out.push_str(&msg);
            }
            source = s.source();
        }
        out
    })
}

/// A resolver using the system's DNS configuration.
pub fn resolver() -> Result<TokioResolver, String> {
    TokioResolver::builder_tokio()
        .and_then(|b| b.build())
        .map_err(|e| format!("could not set up DNS resolution: {e}"))
}

/// An IP literal (bracketed IPv6 allowed), or `None` for a host name.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

/// Turns a host name or IP literal into addresses. IPv4 first, since most
/// paths (and ICMP permissions) work for it everywhere.
pub async fn resolve_host(target: &str) -> Result<Vec<IpAddr>, String> {
    let target = target.trim();
    if target.is_empty() {
        return Err("enter a host name or IP address".into());
    }
    if let Some(ip) = parse_ip(target) {
        return Ok(vec![ip]);
    }
    let mut name = target.trim_end_matches('.').to_string();
    name.push('.');
    let lookup = resolver()?.lookup_ip(name.as_str()).await.map_err(|e| {
        if e.is_nx_domain() || e.is_no_records_found() {
            format!("{target} has no address records")
        } else {
            format!("could not resolve {target}: {e}")
        }
    })?;
    let mut ips: Vec<IpAddr> = lookup.iter().collect();
    ips.sort_by_key(|ip| ip.is_ipv6());
    ips.dedup();
    if ips.is_empty() {
        return Err(format!("{target} has no address records"));
    }
    Ok(ips)
}

/// Reverse DNS for one address; `None` when there is no PTR record or the
/// lookup fails.
pub async fn reverse(resolver: &TokioResolver, ip: IpAddr) -> Option<String> {
    let lookup = resolver.reverse_lookup(ip).await.ok()?;
    lookup
        .answers()
        .iter()
        .map(|r| r.data.to_string())
        .next()
        .map(|name| name.trim_end_matches('.').to_string())
}

/// Describes addresses that don't belong to the public internet, which is
/// also why they have no geolocation.
pub fn special_range(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback() {
                Some("loopback")
            } else if v4.is_private() {
                Some("private network")
            } else if v4.is_link_local() {
                Some("link-local")
            } else if o[0] == 100 && (64..128).contains(&o[1]) {
                Some("carrier-grade NAT (shared address space)")
            } else if v4.is_multicast() {
                Some("multicast")
            } else if v4.is_documentation() {
                Some("documentation range")
            } else if v4.is_unspecified() || v4.is_broadcast() {
                Some("not a host address")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if v6.is_loopback() {
                Some("loopback")
            } else if v6.is_unspecified() {
                Some("not a host address")
            } else if (s[0] & 0xfe00) == 0xfc00 {
                Some("unique local (private network)")
            } else if (s[0] & 0xffc0) == 0xfe80 {
                Some("link-local")
            } else if v6.is_multicast() {
                Some("multicast")
            } else if s[0] == 0x2001 && s[1] == 0x0db8 {
                Some("documentation range")
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_literals() {
        assert_eq!(parse_ip(" 1.1.1.1 "), Some("1.1.1.1".parse().unwrap()));
        assert_eq!(parse_ip("[::1]"), Some("::1".parse().unwrap()));
        assert_eq!(parse_ip("example.com"), None);
    }

    #[test]
    fn special_ranges() {
        let r = |s: &str| special_range(s.parse().unwrap());
        assert_eq!(r("192.168.1.1"), Some("private network"));
        assert_eq!(
            r("100.100.1.1"),
            Some("carrier-grade NAT (shared address space)")
        );
        assert_eq!(r("fe80::1"), Some("link-local"));
        assert_eq!(r("fd00::1"), Some("unique local (private network)"));
        assert_eq!(r("1.1.1.1"), None);
        assert_eq!(r("2606:4700::1111"), None);
    }
}
