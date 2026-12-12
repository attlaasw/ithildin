//! Linux ping sockets with `IP_RECVERR`, driven by `poll(2)` so a waiting
//! probe can notice cancellation every 100 ms.

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::{IcmpError, Outcome, Reply, echo_request, echo_seq};

/// The one-line fix shown when ping sockets aren't allowed. It applies to
/// IPv6 too; add it to /etc/sysctl.d to keep it after a reboot.
pub const PERMISSION_FIX: &str = "sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"";

const POLL_SLICE: Duration = Duration::from_millis(100);

pub struct Prober {
    sock: Socket,
    v6: bool,
    seq: u16,
}

/// One datagram read from the socket or its error queue.
/// Who sent an echo reply, and the TTL it arrived with.
type EchoFrom = (Option<IpAddr>, Option<u8>);

struct Received {
    data: Vec<u8>,
    from: Option<IpAddr>,
    /// From the error queue: the ICMP error and the router that sent it.
    error: Option<(libc::sock_extended_err, Option<IpAddr>)>,
    /// TTL (hop limit) the packet arrived with.
    ttl: Option<u8>,
}

impl Prober {
    pub fn new(v6: bool) -> Result<Self, IcmpError> {
        let (domain, protocol) = if v6 {
            (Domain::IPV6, Protocol::ICMPV6)
        } else {
            (Domain::IPV4, Protocol::ICMPV4)
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(protocol)).map_err(|e| {
            match e.raw_os_error() {
                Some(libc::EACCES | libc::EPERM) => IcmpError::NotPermitted,
                Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT) if v6 => {
                    IcmpError::Io("IPv6 isn't available on this system".into())
                }
                _ => IcmpError::Io(format!("cannot open an ICMP socket: {e}")),
            }
        })?;
        let (level, option) = if v6 {
            (libc::SOL_IPV6, libc::IPV6_RECVERR)
        } else {
            (libc::SOL_IP, libc::IP_RECVERR)
        };
        set_int_option(&sock, level, option, 1)
            .map_err(|e| IcmpError::Io(format!("cannot enable ICMP error reports: {e}")))?;
        // Ask for each reply's arrival TTL (used for OS hints). Optional.
        let (level, option) = if v6 {
            (libc::SOL_IPV6, libc::IPV6_RECVHOPLIMIT)
        } else {
            (libc::SOL_IP, libc::IP_RECVTTL)
        };
        let _ = set_int_option(&sock, level, option, 1);

        // Start somewhere arbitrary so replies to an earlier run aren't
        // mistaken for this one's.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let seq = (nanos as u16) ^ (std::process::id() as u16);
        Ok(Self { sock, v6, seq })
    }

    pub fn probe(
        &mut self,
        dest: IpAddr,
        ttl: Option<u8>,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<Reply>, IcmpError> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        if let Some(ttl) = ttl {
            let set = if self.v6 {
                self.sock.set_unicast_hops_v6(u32::from(ttl))
            } else {
                self.sock.set_ttl_v4(u32::from(ttl))
            };
            set.map_err(|e| IcmpError::Io(format!("cannot set TTL: {e}")))?;
        }

        // An error reported for an earlier probe can surface once on the
        // next send; clear it first, and retry once if it still does.
        let _ = self.sock.take_error();
        let packet = echo_request(self.v6, seq);
        let addr = SockAddr::from(SocketAddr::new(dest, 0));
        let sent = Instant::now();
        if self.sock.send_to(&packet, &addr).is_err() {
            let _ = self.sock.take_error();
            self.sock
                .send_to(&packet, &addr)
                .map_err(|e| IcmpError::Io(format!("cannot send probe: {e}")))?;
        }

        let deadline = sent + timeout;
        loop {
            if cancelled() {
                return Ok(None);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let revents = self.poll((deadline - now).min(POLL_SLICE))?;
            if revents & libc::POLLERR != 0
                && let Some((from, outcome)) = self.read_errors(seq)?
            {
                return Ok(Some(Reply {
                    from: from.unwrap_or(dest),
                    outcome,
                    rtt: sent.elapsed(),
                    ttl: None,
                }));
            }
            if revents & libc::POLLIN != 0
                && let Some((from, ttl)) = self.read_replies(seq)?
            {
                return Ok(Some(Reply {
                    from: from.unwrap_or(dest),
                    outcome: Outcome::Echo,
                    rtt: sent.elapsed(),
                    ttl,
                }));
            }
        }
    }

    fn poll(&self, wait: Duration) -> Result<i16, IcmpError> {
        let mut pfd = libc::pollfd {
            fd: self.sock.as_raw_fd(),
            events: libc::POLLIN | libc::POLLERR,
            revents: 0,
        };
        let ms = wait.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: `pfd` is one valid pollfd that outlives the call.
        let r = unsafe { libc::poll(&mut pfd, 1, ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(0);
            }
            return Err(IcmpError::Io(format!("poll failed: {e}")));
        }
        Ok(pfd.revents)
    }

    /// Drains the error queue; returns the router and outcome for our probe.
    fn read_errors(&self, seq: u16) -> Result<Option<(Option<IpAddr>, Outcome)>, IcmpError> {
        while let Some(r) = self.recv(true)? {
            let Some((ee, offender)) = r.error else {
                continue;
            };
            if echo_seq(&r.data) != Some(seq) {
                continue; // a late error for an earlier probe
            }
            let outcome = match (ee.ee_origin, ee.ee_type) {
                (libc::SO_EE_ORIGIN_ICMP, 11) | (libc::SO_EE_ORIGIN_ICMP6, 3) => {
                    Outcome::TimeExceeded
                }
                (libc::SO_EE_ORIGIN_ICMP, 3) | (libc::SO_EE_ORIGIN_ICMP6, 1) => {
                    Outcome::Unreachable(ee.ee_code)
                }
                _ => continue,
            };
            return Ok(Some((offender, outcome)));
        }
        Ok(None)
    }

    /// Drains the receive queue; returns the sender of our echo reply and
    /// the TTL it arrived with.
    fn read_replies(&self, seq: u16) -> Result<Option<EchoFrom>, IcmpError> {
        let reply_type = if self.v6 { 129 } else { 0 };
        while let Some(r) = self.recv(false)? {
            if r.data.first() == Some(&reply_type) && echo_seq(&r.data) == Some(seq) {
                return Ok(Some((r.from, r.ttl)));
            }
        }
        Ok(None)
    }

    /// One non-blocking `recvmsg`, from the error queue if `errqueue`.
    fn recv(&self, errqueue: bool) -> Result<Option<Received>, IcmpError> {
        let mut buf = [0u8; 512];
        // u64 elements keep the control buffer aligned for cmsghdr.
        let mut control = [0u64; 64];
        // SAFETY: sockaddr_storage is plain data; all-zero is a valid value.
        let mut name: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: msghdr is plain data; the fields that matter are set below.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&raw mut name).cast();
        msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        // glibc and musl give msg_controllen different integer types.
        msg.msg_controllen = mem::size_of_val(&control) as _;

        let flags = libc::MSG_DONTWAIT | if errqueue { libc::MSG_ERRQUEUE } else { 0 };
        // SAFETY: every pointer in `msg` refers to a live local buffer of
        // the stated length.
        let n = unsafe { libc::recvmsg(self.sock.as_raw_fd(), &mut msg, flags) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(None),
                // A pending ICMP error reported through the normal queue;
                // its details are on the error queue.
                Some(
                    libc::EHOSTUNREACH
                    | libc::ENETUNREACH
                    | libc::ECONNREFUSED
                    | libc::EPROTO
                    | libc::EACCES,
                ) if !errqueue => Ok(None),
                _ => Err(IcmpError::Io(format!("receive failed: {e}"))),
            };
        }

        // SAFETY: the kernel filled `name` (or left it zeroed: AF_UNSPEC).
        let from = unsafe { sockaddr_ip((&raw const name).cast()) };
        let mut error = None;
        let mut ttl = None;
        // SAFETY: `msg` describes the control buffer the kernel just filled;
        // the CMSG_* macros only walk within msg_controllen, and each
        // payload is read as the type its (level, type) announces.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let hdr = cmsg.read_unaligned();
                match (hdr.cmsg_level, hdr.cmsg_type) {
                    (libc::SOL_IP, libc::IP_RECVERR) | (libc::SOL_IPV6, libc::IPV6_RECVERR) => {
                        let ee_ptr = libc::CMSG_DATA(cmsg) as *const libc::sock_extended_err;
                        let ee = ee_ptr.read_unaligned();
                        let offender = sockaddr_ip(libc::SO_EE_OFFENDER(ee_ptr));
                        error = Some((ee, offender));
                    }
                    (libc::SOL_IP, libc::IP_TTL) | (libc::SOL_IPV6, libc::IPV6_HOPLIMIT) => {
                        let v = (libc::CMSG_DATA(cmsg) as *const libc::c_int).read_unaligned();
                        ttl = u8::try_from(v).ok();
                    }
                    _ => {}
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        Ok(Some(Received {
            data: buf[..n as usize].to_vec(),
            from,
            error,
            ttl,
        }))
    }
}

fn set_int_option(
    sock: &Socket,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: passes a pointer to a live c_int and its exact size.
    let r = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            option,
            (&raw const value).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Reads an IPv4/IPv6 address from a sockaddr of either family.
///
/// # Safety
/// `addr` must point to a readable sockaddr whose storage is at least as
/// large as the structure its family field announces.
unsafe fn sockaddr_ip(addr: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: guaranteed by the caller; reads are unaligned-tolerant.
    unsafe {
        match i32::from(addr.read_unaligned().sa_family) {
            libc::AF_INET => {
                let sin = addr.cast::<libc::sockaddr_in>().read_unaligned();
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))))
            }
            libc::AF_INET6 => {
                let sin6 = addr.cast::<libc::sockaddr_in6>().read_unaligned();
                Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            }
            _ => None,
        }
    }
}
