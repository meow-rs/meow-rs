//! Per-query addressing for wildcard Linux DNS sockets.
//!
//! - For ordinary queries and iptables NAT `REDIRECT` packets (where the
//!   post-NAT destination is local and matches the listening port), replies use
//!   `sendmsg` with `IP_PKTINFO` / `IPV6_PKTINFO` so conntrack can restore the
//!   original resolver address and port.
//! - For `TPROXY` packets (e.g., UDP/53 steered via `ip6tables`/`iptables -t
//!   mangle -j TPROXY --on-port 1053`, or `--on-port 53` targeting a non-local
//!   resolver when `dns.listen` is `[::]:53`), when the process has
//!   `CAP_NET_ADMIN`/`CAP_NET_RAW`, we enable `IP_TRANSPARENT` /
//!   `IPV6_TRANSPARENT` + `*_RECVORIGDSTADDR` after `bind()` (falling back
//!   silently on unprivileged environments) and send each TPROXY reply from a
//!   short-lived transparent UDP socket bound to `orig_dst`, marked with the
//!   global `routing-mark` if set, and connected to `peer`, so both source IP
//!   and source port match the client's query without creating long-lived
//!   tunnel sessions. Same-port queries try `PKTINFO` first and fall back to
//!   the transparent path on `EINVAL` / `EADDRNOTAVAIL`.
use std::io;
use std::mem::{self, size_of, size_of_val};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use tokio::io::Interest;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, info};

#[derive(Debug, Clone, Copy)]
pub(super) struct RecvContext {
    local_port: u16,
    transparent: bool,
}

pub(super) enum Reply {
    PktInfo {
        peer: libc::sockaddr_storage,
        len: libc::socklen_t,
        local: Local,
        /// Populated in transparent mode when `orig_dst.port() == local_port`
        /// and `orig_dst` may be non-local (e.g. `TPROXY --on-port 53`).
        transparent_fallback: Option<(SocketAddr, SocketAddr)>,
    },
    Transparent {
        orig_dst: SocketAddr,
        peer: SocketAddr,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransparentRoute {
    Direct {
        orig_dst: SocketAddr,
        peer: SocketAddr,
    },
    Fallback {
        orig_dst: SocketAddr,
        peer: SocketAddr,
    },
}

pub(super) enum Local {
    V4(libc::in_pktinfo),
    V6(libc::in6_pktinfo),
}

fn set_sockopt_int(
    fd: RawFd,
    level: libc::c_int,
    option: libc::c_int,
    val: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `fd` is a valid live socket descriptor and `val` is a stack `c_int`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&val as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn with_sockaddr<R>(
    addr: SocketAddr,
    f: impl FnOnce(*const libc::sockaddr, libc::socklen_t) -> R,
) -> R {
    match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            f(
                std::ptr::from_ref(&sa).cast::<libc::sockaddr>(),
                size_of_val(&sa) as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo().to_be(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            f(
                std::ptr::from_ref(&sa).cast::<libc::sockaddr>(),
                size_of_val(&sa) as libc::socklen_t,
            )
        }
    }
}

/// Bind a DNS UDP listen socket on Linux with explicit `IPV6_V6ONLY = 0` for
/// `[::]` so dual-stack works even if `net.ipv6.bindv6only=1`.
/// `IP_TRANSPARENT` / `IPV6_TRANSPARENT` and `*_RECVORIGDSTADDR` are applied
/// once after `bind()` in [`enable`].
pub(super) async fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: standard socket creation; immediately wrapped in `OwnedFd`.
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `socket()` and has no other owner.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    if let SocketAddr::V6(v6) = addr {
        if v6.ip().is_unspecified() {
            if let Err(e) =
                set_sockopt_int(owned.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)
            {
                debug!("DNS UDP socket IPV6_V6ONLY=0 ignored on {addr}: {e}");
            }
        }
    }

    // SAFETY: `owned` is valid and `sa`/`len` point to a stack sockaddr.
    let rc = with_sockaddr(addr, |sa, len| unsafe {
        libc::bind(owned.as_raw_fd(), sa, len)
    });
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    let std_sock = std::net::UdpSocket::from(owned);
    UdpSocket::from_std(std_sock)
}

/// Bind a DNS TCP listen socket on Linux with explicit `IPV6_V6ONLY = 0` for
/// `[::]` so dual-stack TCP DNS works regardless of `net.ipv6.bindv6only`.
pub(super) async fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: standard socket creation; immediately wrapped in `OwnedFd`.
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `socket()` and has no other owner.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let _ = set_sockopt_int(owned.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    if let SocketAddr::V6(v6) = addr {
        if v6.ip().is_unspecified() {
            if let Err(e) =
                set_sockopt_int(owned.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)
            {
                debug!("DNS TCP socket IPV6_V6ONLY=0 ignored on {addr}: {e}");
            }
        }
    }

    // SAFETY: `owned` is valid and `sa`/`len` point to a stack sockaddr.
    let rc = with_sockaddr(addr, |sa, len| unsafe {
        libc::bind(owned.as_raw_fd(), sa, len)
    });
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `owned` is a bound SOCK_STREAM socket.
    if unsafe { libc::listen(owned.as_raw_fd(), 1024) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let std_listener = std::net::TcpListener::from(owned);
    TcpListener::from_std(std_listener)
}

pub(super) fn enable(socket: &UdpSocket) -> io::Result<RecvContext> {
    let fd = socket.as_raw_fd();
    let local_addr = socket.local_addr()?;
    // Dual-stack sockets can receive IPv4-mapped peers. Their replies use
    // the IPv4 output path and need IP_PKTINFO even on an AF_INET6 fd.
    set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
    if local_addr.is_ipv6() {
        set_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
    }

    // Best-effort TPROXY support on the DNS listen socket: requires
    // CAP_NET_ADMIN / CAP_NET_RAW; unprivileged environments silently stay on
    // the standard PKTINFO path. Only probe SOL_IP on IPv4 or dual-stack
    // wildcard sockets so e.g. `[::1]:1053` is never falsely marked transparent
    // solely because SOL_IP succeeded.
    let mut transparent = false;
    if local_addr.is_ipv4() || local_addr.ip().is_unspecified() {
        let v4_tproxy = set_sockopt_int(fd, libc::SOL_IP, libc::IP_TRANSPARENT, 1).is_ok()
            && set_sockopt_int(fd, libc::SOL_IP, libc::IP_RECVORIGDSTADDR, 1).is_ok();
        if v4_tproxy {
            transparent = true;
        }
    }
    if local_addr.is_ipv6() {
        let v6_tproxy = set_sockopt_int(fd, libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1).is_ok()
            && set_sockopt_int(fd, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR, 1).is_ok();
        if v6_tproxy {
            transparent = true;
        }
    }
    if transparent {
        info!("DNS server UDP transparent (TPROXY) mode enabled on {local_addr}");
    } else {
        debug!("DNS server UDP transparent mode disabled (standard PKTINFO path) on {local_addr}");
    }

    Ok(RecvContext {
        local_port: local_addr.port(),
        transparent,
    })
}

pub(super) async fn recv(
    socket: &UdpSocket,
    ctx: &RecvContext,
    buf: &mut [u8],
) -> io::Result<(usize, Reply)> {
    socket
        .async_io(Interest::READABLE, || receive(socket, ctx, buf))
        .await
}

// cmsghdr::cmsg_len is usize on glibc but u32 on musl.
fn control_len(len: impl TryInto<usize>) -> usize {
    len.try_into().unwrap_or_default()
}

fn sockaddr_storage_to_addr(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    let family = storage.ss_family as libc::c_int;
    match family {
        libc::AF_INET if (len as usize) >= size_of::<libc::sockaddr_in>() => {
            // SAFETY: length verified and family is AF_INET.
            let sa = unsafe {
                (storage as *const libc::sockaddr_storage)
                    .cast::<libc::sockaddr_in>()
                    .read_unaligned()
            };
            let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(sa.sin_port),
            )))
        }
        libc::AF_INET6 if (len as usize) >= size_of::<libc::sockaddr_in6>() => {
            // SAFETY: length verified and family is AF_INET6.
            let sa = unsafe {
                (storage as *const libc::sockaddr_storage)
                    .cast::<libc::sockaddr_in6>()
                    .read_unaligned()
            };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sa.sin6_port),
                u32::from_be(sa.sin6_flowinfo),
                sa.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Normalize IPv4-mapped IPv6 addresses to native IPv4 and attach an interface
/// scope ID to link-local IPv6 destinations when the kernel left `scope_id == 0`.
fn normalize_transparent_pair(
    orig_dst: SocketAddr,
    peer: SocketAddr,
    v6_ifindex: u32,
) -> Option<(SocketAddr, SocketAddr)> {
    let unmap = |addr: SocketAddr| match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => SocketAddr::V6(v6),
        },
        v4 @ SocketAddr::V4(_) => v4,
    };

    let mut orig = unmap(orig_dst);
    let peer = unmap(peer);

    if let SocketAddr::V6(ref mut o6) = orig {
        if o6.ip().is_unicast_link_local() && o6.scope_id() == 0 {
            let scope = match peer {
                SocketAddr::V6(p6) if p6.scope_id() != 0 => p6.scope_id(),
                _ => v6_ifindex,
            };
            if scope != 0 {
                o6.set_scope_id(scope);
            }
        }
    }

    if orig.is_ipv4() != peer.is_ipv4() {
        return None;
    }
    Some((orig, peer))
}

fn classify_transparent_reply(
    local_port: u16,
    orig_dst: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    v6_ifindex: u32,
) -> Option<TransparentRoute> {
    let (norm_dst, norm_peer) = normalize_transparent_pair(orig_dst?, peer?, v6_ifindex)?;
    if norm_dst.port() != local_port {
        Some(TransparentRoute::Direct {
            orig_dst: norm_dst,
            peer: norm_peer,
        })
    } else if !norm_dst.ip().is_loopback() && !norm_dst.ip().is_unspecified() {
        Some(TransparentRoute::Fallback {
            orig_dst: norm_dst,
            peer: norm_peer,
        })
    } else {
        None
    }
}

fn should_fallback_transparent(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EADDRNOTAVAIL))
}

fn receive(socket: &UdpSocket, ctx: &RecvContext, buf: &mut [u8]) -> io::Result<(usize, Reply)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // Aligned for cmsghdr, with ample room for PKTINFO + ORIGDSTADDR on dual-stack fds.
    let mut control = [0usize; 64];
    // SAFETY: zero is valid for the C message and address buffers. Their
    // backing storage and the exclusive payload slice live through recvmsg.
    unsafe {
        let mut peer: libc::sockaddr_storage = mem::zeroed();
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_name = (&mut peer as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control) as _;
        let n = libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
            || msg.msg_namelen as usize > size_of_val(&peer)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated DNS datagram or packet info",
            ));
        }

        // Scan all control messages: keep IPv4 IP_PKTINFO ahead of v4-mapped
        // IPV6_PKTINFO, and also capture ORIGDSTADDR for TPROXY detection.
        let mut local: Option<Local> = None;
        let mut orig_dst: Option<SocketAddr> = None;
        let mut v6_ifindex: u32 = 0;

        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            let len = control_len((*c).cmsg_len);
            match ((*c).cmsg_level, (*c).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
                    if len == libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as _) as usize =>
                {
                    let mut info = libc::CMSG_DATA(c)
                        .cast::<libc::in_pktinfo>()
                        .read_unaligned();
                    // Let routing choose the egress. An explicit IPv4 interface
                    // index can override the selected local source address.
                    info.ipi_ifindex = 0;
                    local = Some(Local::V4(info));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                    if len == libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as _) as usize =>
                {
                    let mut info = libc::CMSG_DATA(c)
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned();
                    if info.ipi6_ifindex > 0 {
                        v6_ifindex = info.ipi6_ifindex as u32;
                    }
                    // Preserve the zone of a link-local address. Elsewhere
                    // routing policy still chooses the egress interface.
                    if !Ipv6Addr::from(info.ipi6_addr.s6_addr).is_unicast_link_local() {
                        info.ipi6_ifindex = 0;
                    }
                    if !matches!(local, Some(Local::V4(_))) {
                        local = Some(Local::V6(info));
                    }
                }
                (libc::IPPROTO_IP, libc::IP_ORIGDSTADDR)
                    if len >= libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as _) as usize =>
                {
                    let sa = libc::CMSG_DATA(c)
                        .cast::<libc::sockaddr_in>()
                        .read_unaligned();
                    if sa.sin_family as libc::c_int == libc::AF_INET {
                        let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
                        orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(
                            ip,
                            u16::from_be(sa.sin_port),
                        )));
                    }
                }
                (libc::IPPROTO_IPV6, libc::IPV6_ORIGDSTADDR)
                    if len >= libc::CMSG_LEN(size_of::<libc::sockaddr_in6>() as _) as usize =>
                {
                    let sa = libc::CMSG_DATA(c)
                        .cast::<libc::sockaddr_in6>()
                        .read_unaligned();
                    if sa.sin6_family as libc::c_int == libc::AF_INET6 {
                        let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                        orig_dst = Some(SocketAddr::V6(SocketAddrV6::new(
                            ip,
                            u16::from_be(sa.sin6_port),
                            u32::from_be(sa.sin6_flowinfo),
                            sa.sin6_scope_id,
                        )));
                    }
                }
                _ => {}
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }

        // TPROXY packet detection:
        // - If destination port differs from our listen port, reply directly
        //   via a transparent socket bound to `orig_dst`.
        // - If destination port matches (e.g. `dns.listen: "[::]:53"` with
        //   `TPROXY --on-port 53`), stay on the fast PKTINFO path for local
        //   and NAT REDIRECT queries, but retain the pair so EINVAL /
        //   EADDRNOTAVAIL from a non-local `orig_dst` falls back cleanly.
        let transparent_fallback = if ctx.transparent {
            let peer_addr = sockaddr_storage_to_addr(&peer, msg.msg_namelen);
            match classify_transparent_reply(ctx.local_port, orig_dst, peer_addr, v6_ifindex) {
                Some(TransparentRoute::Direct { orig_dst, peer }) => {
                    return Ok((n as usize, Reply::Transparent { orig_dst, peer }));
                }
                Some(TransparentRoute::Fallback { orig_dst, peer }) => Some((orig_dst, peer)),
                None => None,
            }
        } else {
            None
        };

        let local = local
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing UDP packet info"))?;
        Ok((
            n as usize,
            Reply::PktInfo {
                peer,
                len: msg.msg_namelen,
                local,
                transparent_fallback,
            },
        ))
    }
}

fn create_transparent_reply_socket(
    orig_dst: SocketAddr,
    peer: SocketAddr,
) -> io::Result<std::net::UdpSocket> {
    let domain = match orig_dst {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: standard socket creation; immediately wrapped in `OwnedFd`.
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `socket()` and has no other owner.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    set_sockopt_int(owned.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    set_sockopt_int(owned.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    // Apply the global routing-mark so TPROXY replies share the same policy
    // routing exemptions as other marked sockets (OHOS sets target_os = "linux"
    // but omits SO_MARK).
    #[cfg(not(target_env = "ohos"))]
    {
        let mark = meow_common::routing_mark();
        if mark != 0 {
            meow_common::set_listener_socket_mark(owned.as_raw_fd(), mark).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("DNS transparent reply SO_MARK({mark}): {e}"),
                )
            })?;
        }
    }
    match orig_dst {
        SocketAddr::V4(_) => {
            set_sockopt_int(owned.as_raw_fd(), libc::SOL_IP, libc::IP_TRANSPARENT, 1)?;
        }
        SocketAddr::V6(_) => {
            set_sockopt_int(owned.as_raw_fd(), libc::SOL_IPV6, libc::IPV6_V6ONLY, 1)?;
            set_sockopt_int(owned.as_raw_fd(), libc::SOL_IPV6, libc::IPV6_TRANSPARENT, 1)?;
        }
    }

    // SAFETY: `owned` is valid and stack sockaddrs outlive the syscalls.
    let bind_rc = with_sockaddr(orig_dst, |sa, len| unsafe {
        libc::bind(owned.as_raw_fd(), sa, len)
    });
    if bind_rc != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("DNS transparent reply bind({orig_dst}): {e}"),
        ));
    }

    let conn_rc = with_sockaddr(peer, |sa, len| unsafe {
        libc::connect(owned.as_raw_fd(), sa, len)
    });
    if conn_rc != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("DNS transparent reply connect({orig_dst} -> {peer}): {e}"),
        ));
    }

    Ok(std::net::UdpSocket::from(owned))
}

fn try_send_transparent(orig_dst: SocketAddr, peer: SocketAddr, bytes: &[u8]) -> io::Result<usize> {
    let sock = create_transparent_reply_socket(orig_dst, peer)?;
    loop {
        match sock.send(bytes) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            res => return res,
        }
    }
}

async fn send_transparent_async(
    orig_dst: SocketAddr,
    peer: SocketAddr,
    bytes: &[u8],
) -> io::Result<usize> {
    let std_sock = create_transparent_reply_socket(orig_dst, peer)?;
    let sock = UdpSocket::from_std(std_sock)?;
    loop {
        match sock.try_send(bytes) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                sock.writable().await?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            res => return res,
        }
    }
}

impl Reply {
    pub(super) fn try_send(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Reply::PktInfo {
                transparent_fallback,
                ..
            } => {
                match socket.try_io(Interest::WRITABLE, || self.send_pktinfo_once(socket, bytes)) {
                    Err(e) if should_fallback_transparent(&e) => {
                        if let Some((orig_dst, peer)) = transparent_fallback {
                            try_send_transparent(*orig_dst, *peer, bytes)
                        } else {
                            Err(e)
                        }
                    }
                    res => res,
                }
            }
            Reply::Transparent { orig_dst, peer } => try_send_transparent(*orig_dst, *peer, bytes),
        }
    }

    pub(super) async fn send(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Reply::PktInfo {
                transparent_fallback,
                ..
            } => match socket
                .async_io(Interest::WRITABLE, || self.send_pktinfo_once(socket, bytes))
                .await
            {
                Err(e) if should_fallback_transparent(&e) => {
                    if let Some((orig_dst, peer)) = transparent_fallback {
                        send_transparent_async(*orig_dst, *peer, bytes).await
                    } else {
                        Err(e)
                    }
                }
                res => res,
            },
            Reply::Transparent { orig_dst, peer } => {
                send_transparent_async(*orig_dst, *peer, bytes).await
            }
        }
    }

    fn send_pktinfo_once(&self, socket: &UdpSocket, bytes: &[u8]) -> io::Result<usize> {
        let Reply::PktInfo {
            peer, len, local, ..
        } = self
        else {
            unreachable!("send_pktinfo_once only called for Reply::PktInfo");
        };
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        let mut control = [0usize; 16];
        // SAFETY: storage is aligned and large enough for a single packet
        // info cmsg on Linux. sendmsg only reads the payload and peer and
        // retains no pointers to any of these buffers on return.
        unsafe {
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_name = (peer as *const libc::sockaddr_storage).cast_mut().cast();
            msg.msg_namelen = *len;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            let c = control.as_mut_ptr().cast::<libc::cmsghdr>();
            let size = match local {
                Local::V4(info) => {
                    (*c).cmsg_level = libc::IPPROTO_IP;
                    (*c).cmsg_type = libc::IP_PKTINFO;
                    libc::CMSG_DATA(c)
                        .cast::<libc::in_pktinfo>()
                        .write_unaligned(*info);
                    size_of_val(info)
                }
                Local::V6(info) => {
                    (*c).cmsg_level = libc::IPPROTO_IPV6;
                    (*c).cmsg_type = libc::IPV6_PKTINFO;
                    libc::CMSG_DATA(c)
                        .cast::<libc::in6_pktinfo>()
                        .write_unaligned(*info);
                    size_of_val(info)
                }
            };
            (*c).cmsg_len = libc::CMSG_LEN(size as _) as _;
            msg.msg_controllen = libc::CMSG_SPACE(size as _) as _;
            loop {
                let n = libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT);
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(n as usize);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_unmaps_ipv4_mapped_v6_pair() {
        let orig = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53));
        let mapped_peer = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 168, 43, 10).to_ipv6_mapped(),
            54321,
            0,
            0,
        ));
        let (norm_orig, norm_peer) = normalize_transparent_pair(orig, mapped_peer, 0)
            .expect("v4-mapped pair should normalize");
        assert_eq!(norm_orig, orig);
        assert_eq!(
            norm_peer,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 43, 10), 54321))
        );
    }

    #[test]
    fn normalize_attaches_scope_id_for_link_local_v6_orig_dst() {
        let orig = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 0));
        let peer = SocketAddr::V6(SocketAddrV6::new(
            "fe80::abcd".parse().unwrap(),
            55555,
            0,
            7,
        ));
        let (norm_orig, norm_peer) =
            normalize_transparent_pair(orig, peer, 9).expect("link-local v6 pair should normalize");
        assert_eq!(norm_peer, peer);
        match norm_orig {
            SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 7),
            _ => panic!("expected v6"),
        }
    }

    #[test]
    fn normalize_falls_back_to_pktinfo_ifindex_for_link_local_orig_dst() {
        let orig = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, 0));
        let peer = SocketAddr::V6(SocketAddrV6::new(
            "2408:8462::10".parse().unwrap(),
            55555,
            0,
            0,
        ));
        let (norm_orig, _) =
            normalize_transparent_pair(orig, peer, 12).expect("should use pktinfo ifindex");
        match norm_orig {
            SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 12),
            _ => panic!("expected v6"),
        }
    }

    #[test]
    fn normalize_rejects_mismatched_families() {
        let orig = SocketAddr::V6(SocketAddrV6::new(
            "2606:4700:4700::1111".parse().unwrap(),
            53,
            0,
            0,
        ));
        let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 2), 54321));
        assert!(normalize_transparent_pair(orig, peer, 0).is_none());
    }

    #[test]
    fn classify_direct_when_port_differs() {
        let orig = SocketAddr::V6(SocketAddrV6::new(
            "2001:4860:4860::8888".parse().unwrap(),
            53,
            0,
            0,
        ));
        let peer = SocketAddr::V6(SocketAddrV6::new(
            "2408:8462::10".parse().unwrap(),
            55555,
            0,
            0,
        ));
        assert_eq!(
            classify_transparent_reply(1053, Some(orig), Some(peer), 0),
            Some(TransparentRoute::Direct {
                orig_dst: orig,
                peer,
            })
        );
    }

    #[test]
    fn classify_fallback_when_same_port_non_local() {
        let orig_v6 = SocketAddr::V6(SocketAddrV6::new(
            "2001:4860:4860::8888".parse().unwrap(),
            53,
            0,
            0,
        ));
        let peer_v6 = SocketAddr::V6(SocketAddrV6::new(
            "2408:8462::10".parse().unwrap(),
            55555,
            0,
            0,
        ));
        assert_eq!(
            classify_transparent_reply(53, Some(orig_v6), Some(peer_v6), 0),
            Some(TransparentRoute::Fallback {
                orig_dst: orig_v6,
                peer: peer_v6,
            })
        );

        let mapped_orig = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped(),
            53,
            0,
            0,
        ));
        let mapped_peer = SocketAddr::V6(SocketAddrV6::new(
            Ipv4Addr::new(192, 168, 1, 2).to_ipv6_mapped(),
            54321,
            0,
            0,
        ));
        assert_eq!(
            classify_transparent_reply(53, Some(mapped_orig), Some(mapped_peer), 0),
            Some(TransparentRoute::Fallback {
                orig_dst: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)),
                peer: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 2), 54321)),
            })
        );
    }

    #[test]
    fn classify_none_when_same_port_loopback_or_unspecified() {
        let peer_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 54321));
        for ip in [Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
            let orig = SocketAddr::V4(SocketAddrV4::new(ip, 53));
            assert_eq!(
                classify_transparent_reply(53, Some(orig), Some(peer_v4), 0),
                None
            );
        }

        let peer_v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 54321, 0, 0));
        for ip in [Ipv6Addr::LOCALHOST, Ipv6Addr::UNSPECIFIED] {
            let orig = SocketAddr::V6(SocketAddrV6::new(ip, 53, 0, 0));
            assert_eq!(
                classify_transparent_reply(53, Some(orig), Some(peer_v6), 0),
                None
            );
        }
    }

    #[test]
    fn should_fallback_only_on_einval_or_eaddrnotavail() {
        assert!(should_fallback_transparent(&io::Error::from_raw_os_error(
            libc::EINVAL
        )));
        assert!(should_fallback_transparent(&io::Error::from_raw_os_error(
            libc::EADDRNOTAVAIL
        )));
        assert!(!should_fallback_transparent(&io::Error::from_raw_os_error(
            libc::EAGAIN
        )));
        assert!(!should_fallback_transparent(&io::Error::from_raw_os_error(
            libc::EMSGSIZE
        )));
        assert!(!should_fallback_transparent(&io::Error::from_raw_os_error(
            libc::EPERM
        )));
    }

    #[test]
    fn sin6_flowinfo_round_trips_in_network_byte_order() {
        let flowinfo = 0x000a_bcde_u32;
        let orig = SocketAddr::V6(SocketAddrV6::new(
            "2001:db8::1".parse().unwrap(),
            53,
            flowinfo,
            3,
        ));
        let (storage, len) = with_sockaddr(orig, |sa, len| {
            // SAFETY: `sa` points to a valid `sockaddr_in6` of size `len`.
            let sa6 = unsafe { sa.cast::<libc::sockaddr_in6>().read_unaligned() };
            assert_eq!(sa6.sin6_flowinfo, flowinfo.to_be());
            let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    sa.cast::<u8>(),
                    (&mut storage as *mut libc::sockaddr_storage).cast::<u8>(),
                    len as usize,
                );
            }
            (storage, len)
        });
        assert_eq!(sockaddr_storage_to_addr(&storage, len), Some(orig));
    }
}
