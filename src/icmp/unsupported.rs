//! ICMP probing isn't implemented on this platform yet.

use std::net::IpAddr;
use std::time::Duration;

use super::{IcmpError, Reply};

pub const PERMISSION_FIX: &str = "(not applicable on this platform)";

pub struct Prober;

impl Prober {
    pub fn new(_v6: bool) -> Result<Self, IcmpError> {
        Err(IcmpError::Unsupported(
            "ping and traceroute are only implemented on Linux so far",
        ))
    }

    pub fn probe(
        &mut self,
        _dest: IpAddr,
        _ttl: Option<u8>,
        _timeout: Duration,
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<Reply>, IcmpError> {
        Err(IcmpError::Unsupported("not implemented on this platform"))
    }
}
