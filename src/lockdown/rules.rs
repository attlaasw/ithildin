//! The nftables rules for system lockdown, as text for `nft -f -`.
//!
//! Everything lives in one table, so applying is one atomic transaction
//! (all or nothing) and removing the table restores the previous ruleset
//! exactly: nothing else is touched.

/// Our table's family and name.
pub const TABLE: &str = "inet ithildin_lockdown";

/// Tor's address range for automapped `.onion` names. It sits inside
/// 10.0.0.0/8, so it must be sent to Tor before the LAN exception applies.
pub const VIRTUAL_NET: &str = "10.192.0.0/10";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    pub trans: u16,
    pub dns: u16,
    pub socks: u16,
}

/// The ruleset. `tor_uid` is the account Tor runs as; its traffic is the
/// only traffic that may leave the machine directly.
pub fn ruleset(tor_uid: u32, ports: Ports) -> String {
    let Ports { trans, dns, .. } = ports;
    format!(
        r#"table {TABLE} {{
    set lan4 {{
        type ipv4_addr
        flags interval
        elements = {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }}
    }}

    set lan6 {{
        type ipv6_addr
        flags interval
        elements = {{ fe80::/10, fc00::/7 }}
    }}

    # Where new outgoing connections go. Tor's own traffic and loopback are
    # left alone; DNS goes to Tor's DNSPort, even DNS meant for the router
    # (it would forward it to the ISP); .onion addresses and everything else
    # on TCP go to Tor's TransPort, except the local network.
    chain nat_output {{
        type nat hook output priority dstnat; policy accept;
        meta skuid {tor_uid} return
        ip daddr 127.0.0.0/8 return
        meta nfproto ipv4 meta l4proto {{ tcp, udp }} th dport 53 redirect to :{dns}
        ip daddr {VIRTUAL_NET} meta l4proto tcp redirect to :{trans}
        ip daddr @lan4 return
        meta nfproto ipv4 meta l4proto tcp redirect to :{trans}
    }}

    # What may leave. Policy drop: anything not listed is blocked, including
    # UDP and ICMP (Tor can't carry them), IPv6 beyond the local link, and
    # connections that were already open when lockdown started.
    chain filter_output {{
        type filter hook output priority filter; policy drop;
        # Loopback, including connections just redirected to Tor: NAT runs
        # first, but the interface is only re-routed after this chain, so
        # match the new destination rather than oif "lo".
        oif "lo" accept
        ip daddr 127.0.0.0/8 accept
        ip6 daddr ::1 accept
        meta skuid {tor_uid} accept
        meta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} counter drop
        ip daddr @lan4 accept
        ip6 daddr @lan6 accept
        udp dport 67 accept
        icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
        counter drop
    }}

    # Traffic routed through this machine (VMs, containers) can't be
    # torified here, so it's blocked rather than leaked.
    chain filter_forward {{
        type filter hook forward priority filter; policy drop;
    }}
}}
"#
    )
}

/// Rules as `nft list ruleset` prints them, compared loosely: blank lines
/// and indentation don't matter.
pub fn same_ruleset(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> Vec<String> {
        s.lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|l| !l.is_empty())
            .collect()
    };
    norm(a) == norm(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORTS: Ports = Ports {
        trans: 9040,
        dns: 9053,
        socks: 9052,
    };

    #[test]
    fn rules_fill_in_uid_and_ports() {
        let r = ruleset(968, PORTS);
        assert!(r.contains("meta skuid 968 return"));
        assert!(r.contains("meta skuid 968 accept"));
        assert!(r.contains("redirect to :9053"));
        assert!(r.contains("redirect to :9040"));
        assert!(r.contains("policy drop"));
    }

    #[test]
    fn dns_and_onion_are_handled_before_the_lan_exception() {
        let r = ruleset(968, PORTS);
        let nat = &r[r.find("chain nat_output").unwrap()..r.find("chain filter_output").unwrap()];
        let dns = nat.find("th dport 53").unwrap();
        let onion = nat.find(VIRTUAL_NET).unwrap();
        let lan = nat.find("@lan4 return").unwrap();
        assert!(dns < lan && onion < lan);
    }

    #[test]
    fn redirected_traffic_is_accepted_by_destination() {
        let r = ruleset(968, PORTS);
        let filter = &r[r.find("chain filter_output").unwrap()..];
        assert!(filter.find("ip daddr 127.0.0.0/8 accept") < filter.find("counter drop"));
    }

    #[test]
    fn existing_connections_are_not_accepted() {
        // test.sh accepted established connections, letting connections
        // made before lockdown keep going around Tor.
        assert!(!ruleset(968, PORTS).contains("established"));
    }

    #[test]
    fn ruleset_comparison_ignores_layout() {
        assert!(same_ruleset(
            "table x {\n\tchain y {\n\t}\n}\n",
            "table x {\n  chain y {\n  }\n}"
        ));
        assert!(!same_ruleset("table x {}", "table z {}"));
    }
}
