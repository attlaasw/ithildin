//! ICMP echo probing without root, for ping and traceroute.
//!
//! Linux: unprivileged "ping sockets" (`SOCK_DGRAM` + `IPPROTO_ICMP`),
//! allowed for groups in `net.ipv4.ping_group_range`. ICMP errors from
//! routers along the path (time exceeded, unreachable) arrive on the
//! socket's error queue (`IP_RECVERR`), which is what makes an unprivileged
//! traceroute possible.
//!
//! Other platforms get a stub for now; macOS's own `SOCK_DGRAM` ICMP can
//! slot in behind the same [`Prober`] interface.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;

#[cfg(not(target_os = "linux"))]
mod unsupported;
#[cfg(not(target_os = "linux"))]
use unsupported as platform;

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

/// What came back for a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Echo reply: the destination answered.
    Echo,
    /// A router on the way discarded the probe when its TTL ran out.
    TimeExceeded,
    /// A router or the destination says it can't be reached (ICMP code).
    Unreachable(u8),
}

#[derive(Debug, Clone, Copy)]
pub struct Reply {
    pub from: IpAddr,
    pub outcome: Outcome,
    pub rtt: Duration,
    /// TTL (hop limit) the reply arrived with, for echo replies.
    pub ttl: Option<u8>,
}

#[derive(Debug, Clone)]
pub enum IcmpError {
    /// The OS doesn't allow unprivileged ICMP for this user.
    NotPermitted,
    /// Built by the non-Linux stub.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    Unsupported(&'static str),
    Io(String),
}

impl fmt::Display for IcmpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IcmpError::NotPermitted => write!(
                f,
                "unprivileged ICMP isn't allowed for your user. Allow it with: {}",
                platform::PERMISSION_FIX
            ),
            IcmpError::Unsupported(what) => f.write_str(what),
            IcmpError::Io(e) => f.write_str(e),
        }
    }
}

/// Sends one echo request at a time and waits for what comes back.
pub struct Prober(platform::Prober);

impl Prober {
    pub fn new(v6: bool) -> Result<Self, IcmpError> {
        platform::Prober::new(v6).map(Self)
    }

    /// Sends one probe to `dest` (with `ttl` hops, if given) and waits up to
    /// `timeout`. `Ok(None)` means nothing came back in time, or
    /// `cancelled` returned true while waiting.
    pub fn probe(
        &mut self,
        dest: IpAddr,
        ttl: Option<u8>,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<Reply>, IcmpError> {
        self.0.probe(dest, ttl, timeout, cancelled)
    }
}

/// Internet checksum (RFC 1071) over `data`.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An echo request: type, code, checksum, identifier (the kernel replaces
/// it for ping sockets), sequence number, then a small payload.
fn echo_request(v6: bool, seq: u16) -> Vec<u8> {
    let mut packet = vec![if v6 { 128 } else { 8 }, 0, 0, 0, 0, 0];
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(b"ithildin probe..");
    if !v6 {
        // ICMPv6 checksums cover a pseudo-header and are filled in by the
        // kernel; for ICMPv4 it's just the message.
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// The sequence number of an ICMP echo message (request or reply).
fn echo_seq(packet: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_validates() {
        let packet = echo_request(false, 7);
        // A packet including its own checksum sums to zero.
        assert_eq!(checksum(&packet), 0);
        assert_eq!(echo_seq(&packet), Some(7));
    }

    #[test]
    fn rfc1071_example() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
    }
}
