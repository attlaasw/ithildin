//! Parsing what the user typed into a query, and running it on a tokio task
//! that streams one answer per record type back over the app channel.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use futures::stream::{FuturesUnordered, StreamExt};
use hickory_resolver::TokioResolver;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{Name, RecordType};
use tokio::task::JoinHandle;

use crate::tools::{Outbox, ToolMsg};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QType {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Txt,
    Soa,
    Ptr,
}

impl QType {
    /// What "all" means for a name. PTR is for addresses, so it's not here.
    pub const FORWARD: [QType; 7] = [
        QType::A,
        QType::Aaaa,
        QType::Cname,
        QType::Mx,
        QType::Ns,
        QType::Txt,
        QType::Soa,
    ];

    pub fn label(self) -> &'static str {
        match self {
            QType::A => "A",
            QType::Aaaa => "AAAA",
            QType::Cname => "CNAME",
            QType::Mx => "MX",
            QType::Ns => "NS",
            QType::Txt => "TXT",
            QType::Soa => "SOA",
            QType::Ptr => "PTR",
        }
    }

    fn record_type(self) -> RecordType {
        match self {
            QType::A => RecordType::A,
            QType::Aaaa => RecordType::AAAA,
            QType::Cname => RecordType::CNAME,
            QType::Mx => RecordType::MX,
            QType::Ns => RecordType::NS,
            QType::Txt => RecordType::TXT,
            QType::Soa => RecordType::SOA,
            QType::Ptr => RecordType::PTR,
        }
    }

    fn parse(s: &str) -> Option<Self> {
        let all = QType::FORWARD.into_iter().chain([QType::Ptr]);
        all.into_iter().find(|t| t.label().eq_ignore_ascii_case(s))
    }
}

/// The record-type chips: everything, or one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeFilter {
    All,
    Only(QType),
}

impl TypeFilter {
    pub const CHIPS: [TypeFilter; 9] = [
        TypeFilter::All,
        TypeFilter::Only(QType::A),
        TypeFilter::Only(QType::Aaaa),
        TypeFilter::Only(QType::Cname),
        TypeFilter::Only(QType::Mx),
        TypeFilter::Only(QType::Ns),
        TypeFilter::Only(QType::Txt),
        TypeFilter::Only(QType::Soa),
        TypeFilter::Only(QType::Ptr),
    ];

    pub fn label(self) -> &'static str {
        match self {
            TypeFilter::All => "all",
            TypeFilter::Only(t) => t.label(),
        }
    }
}

/// A validated query, ready to run.
#[derive(Debug, Clone)]
pub struct Query {
    /// Fully qualified name to ask about (an `in-addr.arpa`/`ip6.arpa` name
    /// for reverse lookups).
    name: Name,
    /// What to show as the subject: the name as typed, or the IP.
    pub display: String,
    pub types: Vec<QType>,
}

/// Turns the input line into a query. Accepts `name`, `name type` or an IP
/// address; an IP always means a reverse (PTR) lookup.
pub fn parse(text: &str, filter: TypeFilter) -> Result<Query, String> {
    let mut words = text.split_whitespace();
    let Some(target) = words.next() else {
        return Err("enter a domain name or an IP address".into());
    };
    let explicit = match words.next() {
        None => None,
        Some(word) if word.eq_ignore_ascii_case("all") || word.eq_ignore_ascii_case("any") => {
            Some(TypeFilter::All)
        }
        Some(word) => match QType::parse(word) {
            Some(t) => Some(TypeFilter::Only(t)),
            None => return Err(format!("unknown record type \"{word}\"")),
        },
    };
    if words.next().is_some() {
        return Err("expected a name, optionally followed by a record type".into());
    }

    // `[::1]` style brackets are common when copying IPv6 addresses.
    let bare = target.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(Query {
            name: Name::from(ip),
            display: ip.to_string(),
            types: vec![QType::Ptr],
        });
    }

    let mut name = Name::from_utf8(target)
        .or_else(|_| Name::from_ascii(target))
        .map_err(|e| format!("not a valid domain name: {e}"))?;
    // Always absolute: no search-domain suffixes appended behind our back.
    name.set_fqdn(true);
    let types = match explicit.unwrap_or(filter) {
        TypeFilter::All => QType::FORWARD.to_vec(),
        TypeFilter::Only(t) => vec![t],
    };
    Ok(Query {
        display: target.trim_end_matches('.').to_lowercase(),
        name,
        types,
    })
}

/// One answer record, formatted for display.
#[derive(Debug, Clone)]
pub struct Row {
    pub rtype: String,
    /// Owner name, set only when it differs from the queried name (e.g. the
    /// target of a CNAME).
    pub owner: Option<String>,
    pub ttl: u32,
    pub value: String,
}

#[derive(Debug)]
pub enum Answer {
    Records(Vec<Row>),
    /// The name exists but has no records of this type, or (`nxdomain`) the
    /// name does not exist at all.
    Empty {
        nxdomain: bool,
    },
    Failed(String),
}

#[derive(Debug)]
pub enum DnsMsg {
    Answer {
        run: u64,
        qtype: QType,
        elapsed: Duration,
        answer: Answer,
    },
    /// The resolver couldn't be set up (e.g. unreadable resolv.conf).
    SetupFailed {
        run: u64,
        error: String,
    },
    Finished {
        run: u64,
    },
}

impl From<DnsMsg> for ToolMsg {
    fn from(msg: DnsMsg) -> Self {
        ToolMsg::Dns(msg)
    }
}

/// Runs every record type of `query` concurrently, sending each answer as it
/// arrives. Abort the handle to cancel.
pub fn spawn(outbox: Outbox, run: u64, query: &Query) -> JoinHandle<()> {
    let name = query.name.clone();
    let types = query.types.clone();
    tokio::spawn(async move {
        // Built per run so changes to the system config are picked up.
        let resolver = match TokioResolver::builder_tokio().and_then(|b| b.build()) {
            Ok(resolver) => resolver,
            Err(e) => {
                outbox.send(DnsMsg::SetupFailed {
                    run,
                    error: e.to_string(),
                });
                return;
            }
        };

        let mut pending: FuturesUnordered<_> = types
            .into_iter()
            .map(|qtype| {
                let (resolver, name) = (resolver.clone(), name.clone());
                async move {
                    let start = Instant::now();
                    let result = resolver.lookup(name, qtype.record_type()).await;
                    (qtype, start.elapsed(), result)
                }
            })
            .collect();

        while let Some((qtype, elapsed, result)) = pending.next().await {
            let answer = to_answer(&name, result);
            let msg = DnsMsg::Answer {
                run,
                qtype,
                elapsed,
                answer,
            };
            if !outbox.send(msg) {
                return;
            }
        }
        outbox.send(DnsMsg::Finished { run });
    })
}

fn to_answer(queried: &Name, result: Result<Lookup, NetError>) -> Answer {
    match result {
        Ok(lookup) => {
            let rows: Vec<Row> = lookup
                .answers()
                .iter()
                .map(|r| Row {
                    rtype: r.record_type().to_string(),
                    owner: (r.name != *queried).then(|| r.name.to_utf8()),
                    ttl: r.ttl,
                    value: r.data.to_string(),
                })
                .collect();
            if rows.is_empty() {
                Answer::Empty { nxdomain: false }
            } else {
                Answer::Records(rows)
            }
        }
        Err(e) if e.is_nx_domain() => Answer::Empty { nxdomain: true },
        Err(e) if e.is_no_records_found() => Answer::Empty { nxdomain: false },
        Err(e) => Answer::Failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_uses_filter() {
        let q = parse("example.com", TypeFilter::All).unwrap();
        assert_eq!(q.types, QType::FORWARD.to_vec());
        assert!(q.name.is_fqdn());
        let q = parse("example.com", TypeFilter::Only(QType::Mx)).unwrap();
        assert_eq!(q.types, vec![QType::Mx]);
    }

    #[test]
    fn typed_record_type_wins() {
        let q = parse("  Example.COM.  txt ", TypeFilter::Only(QType::Mx)).unwrap();
        assert_eq!(q.types, vec![QType::Txt]);
        assert_eq!(q.display, "example.com");
        let q = parse("example.com any", TypeFilter::Only(QType::Mx)).unwrap();
        assert_eq!(q.types.len(), 7);
    }

    #[test]
    fn ip_means_ptr() {
        let q = parse("1.1.1.1", TypeFilter::All).unwrap();
        assert_eq!(q.types, vec![QType::Ptr]);
        assert_eq!(q.name.to_ascii(), "1.1.1.1.in-addr.arpa.");
        let q = parse("[2606:4700::1111]", TypeFilter::Only(QType::A)).unwrap();
        assert_eq!(q.types, vec![QType::Ptr]);
        assert!(q.name.to_ascii().ends_with("ip6.arpa."));
    }

    #[test]
    fn service_labels_and_idn() {
        assert!(parse("_dmarc.example.com txt", TypeFilter::All).is_ok());
        let q = parse("münchen.de", TypeFilter::All).unwrap();
        assert_eq!(q.name.to_ascii(), "xn--mnchen-3ya.de.");
    }

    #[test]
    fn errors() {
        assert!(parse("   ", TypeFilter::All).is_err());
        assert!(parse("example.com bogus", TypeFilter::All).is_err());
        assert!(parse("a b c", TypeFilter::All).is_err());
    }
}
