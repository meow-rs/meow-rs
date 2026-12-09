//! Outbound-socket protector hook for Android `VpnService.protect(fd)`.
//!
//! When meow-rs runs *inside* an Android VPN app, every outbound socket it
//! opens must bypass the VPN itself — otherwise packets to proxy upstreams
//! loop back into the tunnel and deadlock. Android exposes a per-fd hook
//! for this: `android.net.VpnService.protect(int fd)`. This module is the
//! single place the JNI bridge installs that hook; the proxy adapters that
//! open outbound sockets dial through [`connect_tcp`] / [`connect_tcp_host`]
//! / [`bind_udp`] / [`bind_udp_for_peer`], which call the installed
//! protector before `connect()` / `bind()` so the very first SYN / UDP
//! packet already bypasses the tunnel.
//!
//! ## Why the second hook (`HostResolver`)
//!
//! `VpnService.protect(fd)` only protects sockets meow-rs creates itself.
//! Libc's `getaddrinfo` (called by `tokio::net::lookup_host` and
//! `TcpStream::connect("host:port")`) opens its own DNS sockets that
//! meow-rs never sees, so on a VPN-active device those DNS queries route
//! *through* the VPN — i.e. through meow-rs's own tunnel — which then needs
//! to dial a proxy upstream, which needs DNS, which loops. To break that
//! loop, [`connect_tcp_host`] consults an optionally-installed
//! `HostResolver` (typically backed by meow-rs's own `meow_dns::Resolver`
//! whose upstream sockets *are* protected) before falling back to the
//! system resolver.
//!
//! The `SocketProtector` (raw-fd) hook is compiled only on Android and
//! OpenHarmony (`target_env = "ohos"`) in production — the platforms whose
//! VPN model demands it. OpenHarmony is fail-closed: without a protector
//! [`connect_tcp`] / [`bind_udp`] refuse to open a socket, and hostname
//! lookups go to the embedder's bootstrap resolver
//! (`set_bootstrap_host_resolver`) instead of libc. For tests we
//! also enable it on any unix host so CI can exercise it against real
//! loopback sockets. The `HostResolver` hook carries no platform dependency
//! and is compiled everywhere: Android installs it alongside the protector,
//! iOS installs it on its own (the NE process needs the off-tunnel, async,
//! coalesced resolution but not raw-fd protection).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use parking_lot::RwLock;
use tokio::net::{TcpStream, ToSocketAddrs, UdpSocket};

mod dialer_opts;
mod host_resolver;
mod sys_dns_cache;
mod tcp_brutal;
#[cfg(test)]
mod tests;

pub use dialer_opts::*;
#[cfg(target_env = "ohos")]
use host_resolver::BOOTSTRAP_RESOLVER;
pub use host_resolver::*;
use host_resolver::{in_host_resolver, result_filter_ip_version, IN_HOST_RESOLVER};
use sys_dns_cache::{sys_cache_evict, sys_cache_get, sys_cache_put};
#[cfg(any(all(target_os = "linux", not(target_env = "ohos")), all(test, unix)))]
use tcp_brutal::brutal_carrier;
use tcp_brutal::BRUTAL_CARRIER;
pub use tcp_brutal::*;

// In production we only compile the protector hook on Android and
// OpenHarmony (`target_env = "ohos"`, whose VPN extension has the same
// per-fd `VpnConnection.protect(fd)` model) — the platforms whose VPN model
// demands it — and we don't want other binaries paying any footprint for it. For tests we additionally
// enable the module on any unix host so CI (which does not target Android)
// can actually exercise the protector path against real loopback sockets.
#[cfg(any(target_os = "android", target_env = "ohos", all(test, unix)))]
mod android {
    use super::*;
    use std::os::fd::{AsRawFd, RawFd};
    use std::sync::Arc;

    use parking_lot::RwLock;

    /// Hook invoked on every outbound socket fd just before `connect()` /
    /// `bind()`. Typically a thin JNI shim around
    /// `android.net.VpnService.protect(int)`, or on OpenHarmony a NAPI shim
    /// around `VpnConnection.protect(fd)`.
    ///
    /// On OpenHarmony a dial or bind made while none is installed fails
    /// with `NotConnected` instead of opening an unprotected socket.
    ///
    /// Implementations must not block — the call runs on the async runtime
    /// worker that is dialing the socket.
    pub trait SocketProtector: Send + Sync {
        /// Protect `fd`. Returning `Err` aborts the connect/bind and the
        /// error propagates back to the caller.
        fn protect(&self, fd: RawFd) -> io::Result<()>;
    }

    static PROTECTOR: RwLock<Option<Arc<dyn SocketProtector>>> = RwLock::new(None);

    /// Install the global socket protector. Call once during VPN startup,
    /// before any proxy adapter dials.
    ///
    /// Re-installing is allowed (e.g. VPN tear-down / re-create); the new
    /// protector takes effect on the next outbound socket.
    pub fn set_socket_protector(protector: Arc<dyn SocketProtector>) {
        *PROTECTOR.write() = Some(protector);
    }

    /// Remove the currently installed protector, if any.
    pub fn clear_socket_protector() {
        *PROTECTOR.write() = None;
    }

    /// Snapshot of the currently-installed protector. Exposed so callers
    /// that build sockets through `socket2` directly (e.g. for `SO_MARK`)
    /// can still apply protect on the fd they own.
    pub fn socket_protector() -> Option<Arc<dyn SocketProtector>> {
        PROTECTOR.read().clone()
    }

    pub(super) async fn connect_tcp_protected(
        dest: SocketAddr,
        protector: &dyn SocketProtector,
    ) -> io::Result<TcpStream> {
        use socket2::{Domain, Protocol, Socket, Type};

        let domain = if dest.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        protector.protect(socket.as_raw_fd())?;
        socket.set_nonblocking(true)?;

        match socket.connect(&dest.into()) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }

        let std_stream: std::net::TcpStream = socket.into();
        let stream = TcpStream::from_std(std_stream)?;
        stream.writable().await?;
        if let Some(err) = stream.take_error()? {
            return Err(err);
        }
        Ok(stream)
    }

    pub(super) fn bind_udp_protected(
        local: SocketAddr,
        protector: &dyn SocketProtector,
    ) -> io::Result<UdpSocket> {
        use socket2::{Domain, Protocol, Socket, Type};

        let domain = if local.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        protector.protect(socket.as_raw_fd())?;
        socket.set_nonblocking(true)?;
        socket.bind(&local.into())?;

        let std_socket: std::net::UdpSocket = socket.into();
        UdpSocket::from_std(std_socket)
    }
}

#[cfg(any(target_os = "android", target_env = "ohos", all(test, unix)))]
pub use android::{
    clear_socket_protector, set_socket_protector, socket_protector, SocketProtector,
};

/// mihomo's `routing-mark` — `SO_MARK` on every outbound
/// socket meow opens through this module (proxy servers, DIRECT, DNS,
/// health checks, provider fetches, TCP and UDP), so the deployer's
/// TPROXY/REDIRECT rules can exempt meow's own traffic. `0` = unset.
/// OpenHarmony is `target_os = "linux"` too, but its dials go through the
/// VPN protector — every mark consumer below is `not(target_env = "ohos")`,
/// so the state itself is excluded there as well.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
static ROUTING_MARK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Install (or clear with `None` / `Some(0)`) the global routing mark.
/// Setting `SO_MARK` needs `CAP_NET_ADMIN`; without it outbound sockets
/// fail to open, as in mihomo. Linux only; a no-op elsewhere.
pub fn set_routing_mark(mark: Option<u32>) {
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    ROUTING_MARK.store(mark.unwrap_or(0), std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    if mark.is_some_and(|m| m != 0) {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!("routing-mark (SO_MARK) is Linux-only; ignored on this platform");
        });
    }
}

/// The live routing mark (`0` = unset; always `0` off Linux).
pub fn routing_mark() -> u32 {
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    {
        ROUTING_MARK.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    {
        0
    }
}

/// `listeners[].routing-mark` — `SO_MARK` stamped on the *listener's own*
/// socket at bind (upstream `InboundOption.RoutingMark`, an ingress-side
/// mark: a TCP listen socket's mark is inherited by every accepted
/// socket, a UDP socket's datagrams carry it). Deliberately separate
/// from the top-level `routing-mark` handled above, which marks OUTBOUND
/// dials and feeds the TProxy firewall exemption — this one never
/// touches `ROUTING_MARK`.
///
/// Linux only; callers warn and skip elsewhere. `CAP_NET_ADMIN` is
/// required, same as the outbound mark.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
pub fn set_listener_socket_mark(fd: std::os::fd::RawFd, mark: u32) -> std::io::Result<()> {
    // SAFETY: `fd` is owned by the caller for the call's duration and
    // `mark` is a live `u32` of the size `SO_MARK` expects.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            std::ptr::addr_of!(mark).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// mihomo's top-level `interface-name` (issue #974): every outbound socket
/// meow opens binds to this interface unless the node's own
/// `interface-name` overrides it — and unless the socket's peer is
/// loopback, which stays exempt like the TUN owner binding. The name is
/// resolved to an index per dial (no cache), so a destroyed-and-recreated
/// interface is followed. `None`/`""` = unset. The state compiles on every
/// platform; the *binding* fails closed with `Unsupported` on platforms
/// without per-socket binding (iOS, the BSDs), matching
/// [`install_outbound_interface`]'s contract.
static GLOBAL_INTERFACE_NAME: RwLock<Option<Arc<str>>> = RwLock::new(None);

/// Install (or clear with `None`) the global `interface-name`. The name
/// is normalized here so no caller can store a degenerate binding:
/// trimmed, with an empty-after-trim or NUL-containing name meaning
/// unset — a NUL byte would make Linux `SO_BINDTODEVICE` silently bind
/// the truncated prefix's interface (the node parser rejects it first;
/// `outbound_iface::bind_socket_to_name` errors on it last).
pub fn set_global_interface_name(name: Option<&str>) {
    *GLOBAL_INTERFACE_NAME.write() = name
        .map(str::trim)
        .filter(|name| !name.is_empty() && !name.contains('\0'))
        .map(Arc::from);
}

/// The installed global `interface-name`, if any.
pub fn global_interface_name() -> Option<Arc<str>> {
    GLOBAL_INTERFACE_NAME.read().clone()
}

/// Default HTTP `User-Agent` sent by internal fetches and health checks
/// when `global-ua` is unset or empty (`clash.meta/<pkg_version>`).
pub const DEFAULT_USER_AGENT: &str = concat!("clash.meta/", env!("CARGO_PKG_VERSION"));

/// mihomo's top-level `global-ua` (issue #974): overrides the `User-Agent`
/// on the daemon's own HTTP requests (provider/subscription/geodata
/// fetches, latency probes). Process-wide like `GLOBAL_INTERFACE_NAME` —
/// the emitters live in meow-config and meow-proxy and share no config
/// struct, and every config commit re-asserts it.
static GLOBAL_UA: RwLock<Option<Arc<str>>> = RwLock::new(None);

/// Whether `value` is a legal HTTP header field value (RFC 9110 §5.5 /
/// Go `httpguts.ValidHeaderFieldValue`): HTAB, SP..='~', and obs-text
/// 0x80..=0xFF. Rejects CR, LF, NUL, and all other control bytes — the
/// emitters format the UA into a raw request head, so an unchecked
/// newline would be header injection.
#[inline]
pub fn is_valid_http_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b'\x20'..=b'\x7e').contains(&b) || b >= 0x80)
}

/// Install (or clear with `None` / empty / whitespace-only) the global
/// `User-Agent`. The value is trimmed; an invalid header value stores
/// `None` as a backstop — the config parser rejects it upfront (Class A).
pub fn set_global_ua(ua: Option<&str>) {
    *GLOBAL_UA.write() = ua
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_valid_http_header_value(s))
        .map(Arc::from);
}

/// The installed `global-ua` override, if any.
pub fn global_ua() -> Option<Arc<str>> {
    GLOBAL_UA.read().clone()
}

/// The effective `User-Agent` for internal HTTP requests and latency
/// probes: `global-ua` when set, else [`DEFAULT_USER_AGENT`].
pub fn effective_user_agent() -> Arc<str> {
    global_ua().unwrap_or_else(|| Arc::from(DEFAULT_USER_AGENT))
}

/// Holders of firewall rules that exempt the current routing mark (meow's
/// managed tproxy tables): while any is alive the mark cannot change at
/// runtime, or meow's own traffic would stop matching the exemption.
static ROUTING_MARK_PINS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Keeps the routing mark pinned until dropped (see [`routing_mark_pinned`]).
#[must_use = "the mark is pinned only while the guard lives"]
pub struct RoutingMarkPin(());

/// Pin the routing mark for the lifetime of the returned guard.
pub fn pin_routing_mark() -> RoutingMarkPin {
    ROUTING_MARK_PINS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    RoutingMarkPin(())
}

impl Drop for RoutingMarkPin {
    fn drop(&mut self) {
        ROUTING_MARK_PINS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Whether installed firewall rules exempt the current mark, so it must
/// not change before a restart.
pub fn routing_mark_pinned() -> bool {
    ROUTING_MARK_PINS.load(std::sync::atomic::Ordering::Relaxed) > 0
}

/// Dial an outbound TCP stream to an already-resolved [`SocketAddr`]. On
/// Android, applies the installed `SocketProtector` (if any) to the
/// socket fd before `connect()` so the connection bypasses the VPN.
/// Desktop targets apply the installed outbound-interface policy, on
/// Linux the `routing-mark` `SO_MARK` (see [`set_routing_mark`]), and on
/// all three the resolved per-node [`DialerOpts`] (issue #974).
///
/// Callers that only have a hostname must use [`connect_tcp_host`] —
/// passing a hostname here is a compile error by construction (the type
/// is `SocketAddr`, not `ToSocketAddrs`). That split exists to prevent
/// silent regressions back into the system resolver; see the module docs
/// for the loop-routing failure mode.
pub async fn connect_tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    // Snapshot the outbound keepalive policy before the socket is built —
    // one read per dial, then one application on the connected stream so
    // every terminal path below (Android/OHOS protected, socket2 with
    // mark/iface/TFO/MPTCP, and the plain-Tokio fast path) gets the same
    // posture exactly once. TLS/mux/logical hops wrap this stream and
    // never re-apply it; reused connections keep what they dialled with.
    let keepalive = crate::tcp_opts::outbound_tcp_keepalive();
    let stream = connect_tcp_dial(addr).await?;
    keepalive.apply(&stream);
    // Inside a brutal mux session dial the physical socket is collected
    // for the post-exchange rate cap — the `dup`'d fd (tokio's TcpStream
    // has no `try_clone`; `try_clone_to_owned` is `F_DUPFD_CLOEXEC`)
    // shares the same kernel socket so `apply_rate`'s setsockopts hit the
    // fd the dial actually uses (and the front hop's socket under
    // `dialer-proxy`, which is what the task-local outliving the front's
    // `dialer_opts_scope` buys). A dup failure is debug-only, matching
    // every other apply-side failure.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    if let Some(carrier) = brutal_carrier() {
        use std::os::fd::AsFd;
        match stream.as_fd().try_clone_to_owned() {
            Ok(owned) => carrier.stash(std::net::TcpStream::from(owned)),
            Err(error) => {
                tracing::debug!(%error, "brutal: failed to dup carrier socket");
            }
        }
    }
    Ok(stream)
}

/// [`connect_tcp`]'s dispatch across the platform dial paths; the wrapper
/// owns the keepalive snapshot + application around it.
async fn connect_tcp_dial(addr: SocketAddr) -> io::Result<TcpStream> {
    // Platforms without the socket2 dial path — OpenHarmony included:
    // an `interface-name` cannot be honored — fail closed rather than
    // dial unbound, ahead of the protector early-return so even an
    // Android- or OHOS-protected dial refuses to silently skip it; the
    // Linux-only knobs degrade to a one-time warning like
    // `set_routing_mark`'s.
    #[cfg(any(
        target_env = "ohos",
        not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
    ))]
    reject_unsupported_dialer_opts(&dialer_opts())?;
    #[cfg(any(target_os = "android", target_env = "ohos", all(test, unix)))]
    {
        if let Some(p) = android::socket_protector() {
            return android::connect_tcp_protected(addr, p.as_ref()).await;
        }
    }
    #[cfg(target_env = "ohos")]
    return Err(io::Error::new(
        io::ErrorKind::NotConnected,
        "OpenHarmony socket protector is not initialized",
    ));
    // TUN global-route loop avoidance (#375): when an outbound interface is
    // installed, bind the socket to it before connect() so the SYN already
    // takes the physical route past the TUN default routes. The resolved
    // dialer opts (mark/interface/tfo/mptcp — the live mark already folds
    // in through `dialer_opts()`) take the same socket2 path (issue #974).
    #[cfg(all(
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    {
        let opts = dialer_opts();
        if opts.needs_socket2()
            || (crate::outbound_iface::binds_peer(addr.ip())
                && crate::outbound_iface::outbound_interface().is_some())
        {
            return connect_tcp_with_opts(addr, &opts).await;
        }
    }
    #[cfg(not(target_env = "ohos"))]
    {
        TcpStream::connect(addr).await
    }
}

/// `connect_tcp`'s socket2 path — the resolved [`DialerOpts`]
/// (`routing-mark`, `interface-name`, `tfo`, `mptcp`; issue #974) applied
/// before `connect()`, alongside the global mark and the TUN owner
/// binding the fast-path check already routed through here.
/// `ip-version` never reaches this far — it filtered the resolution
/// upstream in `resolve_addrs`.
// Unused on OpenHarmony, whose dials fail closed without a protector.
#[cfg(all(
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
async fn connect_tcp_with_opts(addr: SocketAddr, opts: &DialerOpts) -> io::Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    // `opts.routing_mark` is the resolved mark — node mark when set, else
    // the global — so `Some` is exactly "this socket carries a mark".
    #[cfg(target_os = "linux")]
    let protocol = if opts.mptcp {
        socket2::Protocol::MPTCP
    } else {
        socket2::Protocol::TCP
    };
    #[cfg(not(target_os = "linux"))]
    let protocol = socket2::Protocol::TCP;
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(protocol))?;
    #[cfg(target_os = "linux")]
    if let Some(mark) = opts.routing_mark {
        socket.set_mark(mark)?;
    }
    #[cfg(target_os = "linux")]
    if opts.tfo {
        apply_tcp_fastopen_connect(&socket)?;
    }
    warn_linux_only_skipped(opts, true);
    apply_interface_binding(&socket, domain, addr.ip(), opts)?;
    socket.set_nonblocking(true)?;
    let tokio_socket = tokio::net::TcpSocket::from_std_stream(socket.into());
    tokio_socket.connect(addr).await
}

/// Compatibility shim for [`connect_tcp_with_opts`] under the options in
/// scope — the `outbound_iface` tests drive the bound path directly.
/// The shim keeps that test module's `linux`/`macos` cfg: on Windows it
/// would compile as dead code and trip `-D warnings`.
#[cfg(all(
    test,
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos")
))]
pub(crate) async fn connect_tcp_iface_bound(addr: SocketAddr) -> io::Result<TcpStream> {
    connect_tcp_with_opts(addr, &dialer_opts()).await
}

/// `TCP_FASTOPEN_CONNECT`: the `connect()` itself carries the TFO cookie
/// request — the `sendmsg`-with-`MSG_FASTOPEN` shape is the alternative
/// and stays an open question (see the issue's spec notes). Linux-only;
/// a failure here fails the dial like the other socket options.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
fn apply_tcp_fastopen_connect(socket: &socket2::Socket) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let enable: libc::c_int = 1;
    // SAFETY: `socket` keeps the fd alive for the call and `enable` is the
    // int value `TCP_FASTOPEN_CONNECT` expects.
    if unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN_CONNECT,
            std::ptr::addr_of!(enable).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Off-Linux the three socket-level dialer options have no setsockopt to
/// land on: mihomo skips them silently there, but a silent miss is harder
/// to debug than one line — warn once per option instead. `tcp` gates
/// `tfo`/`mptcp`: both are TCP-only, so the UDP path never warns on them.
#[cfg(all(
    not(target_env = "ohos"),
    any(target_os = "macos", target_os = "windows")
))]
fn warn_linux_only_skipped(opts: &DialerOpts, tcp: bool) {
    use std::sync::Once;
    static MARK: Once = Once::new();
    static TFO: Once = Once::new();
    static MPTCP: Once = Once::new();
    if opts.routing_mark.is_some() {
        MARK.call_once(|| {
            tracing::warn!("routing-mark is Linux-only; the per-node mark is ignored");
        });
    }
    if tcp && opts.tfo {
        TFO.call_once(|| tracing::warn!("tfo is Linux-only; ignored on this platform"));
    }
    if tcp && opts.mptcp {
        MPTCP.call_once(|| tracing::warn!("mptcp is Linux-only; ignored on this platform"));
    }
}

/// On Linux every knob lands — nothing to warn about.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
fn warn_linux_only_skipped(_opts: &DialerOpts, _tcp: bool) {}

/// Platforms with no socket2 dial path at all — OpenHarmony among them:
/// its dials go through the protector, which knows nothing of the
/// per-node fields, so a configured `interface-name` fails closed
/// (`Unsupported`) rather than passing silently, matching
/// [`install_outbound_interface`]'s posture; the Linux-only knobs warn
/// once and are skipped, as on macOS/Windows.
#[cfg(any(
    target_env = "ohos",
    not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
))]
fn reject_unsupported_dialer_opts(opts: &DialerOpts) -> io::Result<()> {
    if let Some(name) = &opts.interface_name {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("interface-name '{name}' is not supported on this platform"),
        ));
    }
    if opts.routing_mark.is_some() || opts.tfo || opts.mptcp {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                "per-node dialer options (routing-mark/tfo/mptcp) are not supported \
                 on this platform; ignored"
            );
        });
    }
    Ok(())
}

/// Interface binding shared by the TCP/UDP socket2 paths. An explicit
/// `interface-name` — node first, global otherwise — wins over the TUN
/// owner binding; a loopback peer stays unbound either way, the same
/// exemption `binds_peer` gives the TUN path (a socket scoped to a
/// physical interface cannot reach a loopback peer, and localhost dials
/// — external SIP003 plugin endpoints, test fixtures — must keep working).
#[cfg(all(
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
fn apply_interface_binding(
    socket: &socket2::Socket,
    domain: socket2::Domain,
    peer: IpAddr,
    opts: &DialerOpts,
) -> io::Result<()> {
    match &opts.interface_name {
        Some(name) if crate::outbound_iface::binds_peer(peer) => {
            crate::outbound_iface::bind_socket_to_name(socket, domain, name)
        }
        Some(_) => Ok(()),
        None => crate::outbound_iface::apply_outbound_interface_for_peer(socket, domain, peer),
    }
}

/// Run a re-entrant bootstrap lookup under the same DNS-plumbing socket
/// scope as [`resolve_via_hook`]. The caller is already inside
/// [`IN_HOST_RESOLVER`]; repeating that scope is unnecessary, but upstream
/// sockets still need the node's dialer options and carrier cell stripped.
async fn resolve_bootstrap_via_hook(
    r: &dyn HostResolver,
    host: &str,
    ip_version: IpVersion,
) -> Option<Vec<IpAddr>> {
    dialer_opts_scope(
        DialerOpts::global_only(),
        BRUTAL_CARRIER.scope(None, r.resolve_all_bootstrap_for(host, ip_version)),
    )
    .await
    .filter(|ips| !ips.is_empty())
}

/// Single resolution chokepoint shared by [`connect_tcp_host`],
/// [`resolve_host`] and [`resolve_host_all`]. Resolution order:
///
/// 1. IP literal → returned verbatim (no lookup, no hook).
/// 2. Installed [`HostResolver`] (e.g. `meow_dns::ResolverHostHook`) → all
///    addresses it knows about. Preferred on every platform when present: it
///    runs async (no blocking-pool `getaddrinfo`), caches + coalesces
///    concurrent lookups, and on a VPN-active device its upstream sockets
///    don't loop the query back through our own tunnel. Consulted
///    independently of whether a `SocketProtector` is installed — iOS uses
///    the resolver hook without a protector.
///    Skipped when the call is itself nested inside a hook call (see
///    [`in_host_resolver`]).
/// 3. Short-TTL cache of prior system-resolver results (Android / iOS only)
///    → collapses a wake-time burst of dials to one `getaddrinfo`.
/// 4. System resolver (`tokio::net::lookup_host`), result cached.
///
/// Never returns an empty `Vec`.
async fn resolve_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    // `metadata_ip_literal` folds bracketed IPv6 display forms (`[::1]`)
    // into the literal — a `server:`/`BND.ADDR` string may arrive in that
    // shape and must not fall through to DNS (issue #701). The literal
    // also bypasses `ip-version`: it is not resolution output.
    if let Some(ip) = crate::metadata_ip_literal(host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    // Every resolution path — hook, hook re-entry, system — converges here
    // so the applicable `ip-version` filter applies once to them all. For
    // re-entry that family is resolution metadata rather than the plumbing
    // `global_only` scope (spec-delta for issue #974: the hook path must
    // not escape it).
    let addrs = match host_resolver() {
        Some(r) if in_host_resolver() => {
            // Re-entered: use only the hook's bootstrap-safe view, never the
            // unrestricted resolver pipeline that may already be waiting on
            // this dial. The system resolver remains the final fallback.
            match resolve_bootstrap_via_hook(r.as_ref(), host, requested_ip_version()).await {
                Some(ips) => ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect(),
                None => {
                    tracing::debug!(
                        host,
                        "resolve: re-entrant host-resolver call (a DNS upstream dials through a \
                         proxy) — using the system resolver for this hop to avoid a lookup cycle"
                    );
                    resolve_addrs_system(host, port).await?
                }
            }
        }
        Some(r) => resolve_via_hook(r.as_ref(), host, port).await?,
        None => resolve_addrs_system(host, port).await?,
    };

    // The `ip-version` constraint is per-name, not per-port — the wrap
    // names the host only.
    apply_ip_version_filter(addrs, result_filter_ip_version())
        .map_err(|e| io::Error::new(e.kind(), format!("resolve {host}: {e}")))
}

/// Apply `version`'s family selection to resolved `addrs` (mihomo
/// `ip-version`, issue #974): `dual` keeps resolver order; the exact
/// modes keep one family and error when none remain; the `prefer` modes
/// stable-sort that family first — relative order inside each family
/// preserved, and an empty result is still an error. `to_canonical`
/// classifies IPv4-mapped IPv6 addresses as IPv4, the same fold
/// `bind_udp_for_peer`/`canonical_socket_addr` use downstream.
///
/// Public so `DirectAdapter::resolve_targets` applies the same filter to
/// its own resolver view (the `type: direct` node's *target* hostname,
/// where `ip-version` selects the egress family, not the server).
pub fn apply_ip_version_filter(
    addrs: Vec<SocketAddr>,
    version: IpVersion,
) -> io::Result<Vec<SocketAddr>> {
    if version == IpVersion::Dual {
        return Ok(addrs);
    }
    let v4 = matches!(version, IpVersion::Ipv4 | IpVersion::Ipv4Prefer);
    let (primary, secondary): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs
        .into_iter()
        .partition(|addr| addr.ip().to_canonical().is_ipv4() == v4);
    let filtered: Vec<SocketAddr> = match version {
        IpVersion::Ipv4 | IpVersion::Ipv6 => primary,
        _ => primary.into_iter().chain(secondary).collect(),
    };
    if filtered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ip-version {version}: no matching address family"),
        ));
    }
    Ok(filtered)
}

/// The system-resolver tail of [`resolve_addrs`]: warm single-flight cache,
/// then `tokio::net::lookup_host` (OpenHarmony substitutes the bootstrap
/// hook — libc's resolver sockets cannot be protected), then cache the
/// answer. Never returns an empty `Vec`.
async fn resolve_addrs_system(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Some(cached) = sys_cache_get(host, port) {
        return Ok(cached);
    }

    // Not on OpenHarmony: it never falls back to the system resolver.
    #[cfg(all(not(target_env = "ohos"), any(target_os = "android", all(test, unix))))]
    {
        if android::socket_protector().is_some() {
            tracing::warn!(
                host,
                "resolve: protector installed but no HostResolver — falling back \
                 to system resolver, which may loop DNS through the VPN"
            );
        }
    }

    // OpenHarmony: libc's resolver sockets cannot be protected, so the
    // embedder's physical-network resolver stands in for it (fail-closed).
    #[cfg(target_env = "ohos")]
    let addrs: Vec<SocketAddr> = {
        let bootstrap = BOOTSTRAP_RESOLVER.read().clone().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "OpenHarmony bootstrap resolver is not initialized",
            )
        })?;
        resolve_via_hook(bootstrap.as_ref(), host, port).await?
    };
    #[cfg(not(target_env = "ohos"))]
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("resolve: no address for {host}:{port}"),
        ));
    }
    sys_cache_put(host, &addrs);
    Ok(addrs)
}

/// `resolve_addrs` for a caller-supplied [`HostResolver`] rather than the
/// installed global hook — e.g. an adapter carrying its own injected
/// resolver (the WireGuard endpoint lookup). The lookup runs under the same
/// `IN_HOST_RESOLVER` scope `resolve_via_hook` applies to the global
/// hook: an *unscoped* `resolve_all` would let a `#PROXY`-tagged nameserver
/// inside the hook re-enter this very dial and deadlock on the resolver's
/// single-flight map (see `in_host_resolver`). A re-entrant call uses the
/// hook's bootstrap-safe view, then falls back to the system resolver,
/// matching `resolve_addrs`'s re-entry arm. Literal hosts short-circuit
/// before any hook, also as `resolve_addrs` does.
pub async fn resolve_host_all_via(
    r: &dyn HostResolver,
    host: &str,
    port: u16,
) -> io::Result<Vec<SocketAddr>> {
    if let Some(ip) = crate::metadata_ip_literal(host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs = if in_host_resolver() {
        match resolve_bootstrap_via_hook(r, host, requested_ip_version()).await {
            Some(ips) => ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
            None => {
                tracing::debug!(
                    host,
                    "resolve: re-entrant resolver call — using the system resolver for this \
                     hop to avoid a lookup cycle"
                );
                resolve_addrs_system(host, port).await?
            }
        }
    } else {
        // `resolve_via_hook` clears the carrier cell for the lookup —
        // the exclusion covers this caller-supplied-resolver path too.
        resolve_via_hook(r, host, port).await?
    };
    // The injected-resolver path resolves the same node-level names
    // `resolve_addrs` does (the WireGuard endpoint). Primary lookups use the
    // dial scope's `ip-version`; re-entered lookups use the carried family
    // metadata because the plumbing scope is deliberately `global_only`.
    apply_ip_version_filter(addrs, result_filter_ip_version())
        .map_err(|e| io::Error::new(e.kind(), format!("resolve {host}: {e}")))
}

/// Run one [`HostResolver`] lookup with [`IN_HOST_RESOLVER`] set, so a dial
/// made while answering it takes the system-resolver path instead of
/// re-entering the hook.
///
/// The lookup itself runs under [`DialerOpts::global_only`]: the hook's
/// upstream sockets — a DNS exchange's UDP/TCP dials, the pooled DoH H2
/// conn — are meow's own plumbing, not the dialing node's egress, so a
/// node `interface-name`/`routing-mark` must not steer them (a node bound
/// to an interface the DNS upstream is unreachable over would break its
/// own resolution; mihomo resolves through the central resolver without
/// node fields, issue #974). The node's `ip-version` is not a socket
/// option, so it travels separately as resolution metadata: bootstrap
/// re-entry uses it to decide whether an answer is usable, while the
/// result itself is still filtered in `resolve_addrs` on this side of
/// the scope.
async fn resolve_via_hook(
    r: &dyn HostResolver,
    host: &str,
    port: u16,
) -> io::Result<Vec<SocketAddr>> {
    // `BRUTAL_CARRIER.scope(None, …)` excludes the hook's upstream sockets
    // from a carrier cell: a `#PROXY` DNS exchange dialing through a
    // brutal-mux node opens *its own* session (and carrier cell), while a
    // non-mux upstream's sockets are DNS plumbing — never the dialing
    // node's egress, exactly like the `global_only` dialer opts.
    let requested_family = dialer_opts().ip_version;
    let ips = dialer_opts_scope(
        DialerOpts::global_only(),
        resolution_family_scope(
            requested_family,
            BRUTAL_CARRIER.scope(None, IN_HOST_RESOLVER.scope((), r.resolve_all(host))),
        ),
    )
    .await?;
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("resolve: no address for {host}:{port}"),
        ));
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// Dial an outbound TCP stream to `host:port`. The hostname is resolved
/// through `resolve_addrs` (installed `HostResolver` → cache → system
/// resolver). Address families race after a 250 ms fallback delay, retaining
/// resolver order within each family. Each candidate uses [`connect_tcp`] so the
/// `SocketProtector` (Android) still applies. If every candidate fails to
/// connect, any cached system-resolver entry is evicted so the next dial
/// re-resolves instead of reusing a dead address.
///
/// IP literals short-circuit inside `resolve_addrs` — no resolver hook is
/// consulted, but the protector still applies to the literal dial.
pub async fn connect_tcp_host(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs = resolve_addrs(host, port).await?;
    let result = connect_tcp_candidates(addrs, connect_tcp).await;
    if result.is_err() {
        sys_cache_evict(host);
    }
    result
}

/// Connect resolved physical addresses using the caller's existing dial budget.
/// With a deadline, at most two attempts run at once and later addresses receive
/// a share of the remaining time. Without a deadline, preserve the ordinary
/// two-family fallback without introducing a new overall timeout. Callers must
/// retain their socket protection/binding and configured per-connect timeout —
/// under a deadline that per-connect timeout is a ceiling the fairness window
/// may tighten, so no candidate is guaranteed its full configured slice.
///
/// `tcp-concurrent: false` (the [`crate::dial::tcp_concurrent`] live policy)
/// switches this to a strictly sequential walk of `addrs` — same order, one
/// live connect at a time, no family interleave — while keeping the shared
/// deadline's fair-share ceiling per non-final candidate. The policy is read
/// once here; a running selection keeps the snapshot it started with.
pub async fn connect_tcp_candidates<T, F, Fut>(addrs: Vec<SocketAddr>, dial: F) -> io::Result<T>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    dispatch_tcp_candidates(addrs, dial, crate::dial::tcp_concurrent()).await
}

/// The scheduling decision [`connect_tcp_candidates`] makes, with the policy
/// explicit so tests drive it without touching the process-global.
async fn dispatch_tcp_candidates<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    dial: F,
    concurrent: bool,
) -> io::Result<T>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    match (crate::dial::dial_deadline(), concurrent) {
        (Some(deadline), true) => connect_candidates_before(addrs, deadline, dial).await,
        (Some(deadline), false) => connect_candidates_sequential(addrs, deadline, dial).await,
        (None, true) => connect_resolved_candidates(addrs, dial).await,
        // The plain serial loop already walks the list in order, one live
        // connect at a time — `tcp-concurrent: false` with no caller deadline.
        (None, false) => connect_address_family(addrs, &dial).await,
    }
}

/// Sequential candidate dial under a shared deadline (`tcp-concurrent:
/// false`): the already filtered and ordered list is walked in order with at
/// most one live connect. A non-final candidate gets
/// `min(remaining / remaining_candidates, 10 s)` — the same fairness idea
/// [`connect_candidates_before`] staggers by, minus the overlap — and the
/// last candidate gets whatever budget remains. A timed-out candidate's
/// future is dropped before the next dial starts.
async fn connect_candidates_sequential<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    deadline: tokio::time::Instant,
    dial: F,
) -> io::Result<T>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    use tokio::time::{timeout_at, Duration, Instant};
    const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
    let total = addrs.len();
    let mut last_err = None;
    for (tried, addr) in addrs.into_iter().enumerate() {
        let now = Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            return Err(last_err.unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
        };
        let left = total - tried;
        let ceiling = if left == 1 {
            remaining
        } else {
            (remaining / left as u32).min(ATTEMPT_TIMEOUT)
        };
        let attempt = dial(addr);
        tokio::pin!(attempt);
        last_err = match timeout_at(now + ceiling, &mut attempt).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => crate::MeowError::prefer_errno_io(last_err, error),
            Err(_) => crate::MeowError::prefer_errno_io(
                last_err,
                io::Error::new(io::ErrorKind::TimedOut, "TCP candidate timed out"),
            ),
        };
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "no TCP candidate addresses")
    }))
}

async fn connect_candidates_before<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    deadline: tokio::time::Instant,
    mut dial: F,
) -> io::Result<T>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    use futures::{stream::FuturesUnordered, StreamExt};
    use tokio::time::{sleep_until, timeout_at, Duration, Instant};
    const STAGGER: Duration = Duration::from_millis(250);
    const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
    // `to_canonical` so an IPv4-mapped candidate races with the family the
    // `ip-version` filter classified it into, not the v6 literal family.
    let first_v6 = addrs
        .first()
        .is_some_and(|addr| addr.ip().to_canonical().is_ipv6());
    let (mut first, mut other): (std::collections::VecDeque<_>, std::collections::VecDeque<_>) =
        addrs
            .into_iter()
            .partition(|addr| addr.ip().to_canonical().is_ipv6() == first_v6);
    let mut ordered = std::collections::VecDeque::new();
    while !first.is_empty() || !other.is_empty() {
        if let Some(addr) = first.pop_front() {
            ordered.push_back(addr);
        }
        if let Some(addr) = other.pop_front() {
            ordered.push_back(addr);
        }
    }
    // All attempts belong to this one future. Once the queue is drained,
    // slicing no longer needs to free a slot: survivors can use the rest of
    // the caller budget. Atomic storage keeps the enclosing future Send.
    let all_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut pending = FuturesUnordered::new();
    let mut next = Instant::now();
    let mut last_err = None;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(last_err.unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
        }
        if pending.is_empty() || (pending.len() < 2 && now >= next) {
            let waves = (pending.len() + ordered.len()).div_ceil(2).max(1);
            let window = (deadline - now).div_f64(waves as f64).min(ATTEMPT_TIMEOUT);
            if let Some(addr) = ordered.pop_front() {
                let attempt = dial(addr);
                let attempt_deadline = (now + window).min(deadline);
                all_started.store(ordered.is_empty(), std::sync::atomic::Ordering::Relaxed);
                let all_started = Arc::clone(&all_started);
                pending.push(async move {
                    tokio::pin!(attempt);
                    match timeout_at(attempt_deadline, &mut attempt).await {
                        Ok(result) => result,
                        Err(_) if all_started.load(std::sync::atomic::Ordering::Relaxed) => {
                            // Keep the original connect future; never restart a socket.
                            attempt.await
                        }
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "TCP candidate timed out",
                        )),
                    }
                });
                // Compress staggering for a nearly exhausted caller budget;
                // reserve time for the remaining addresses rather than sleeping
                // through their entire opportunity.
                next = now + STAGGER.min((deadline - now).div_f64((ordered.len() + 1) as f64));
            } else if pending.is_empty() {
                return Err(last_err.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "no TCP candidate addresses")
                }));
            }
        }
        tokio::select! {
            () = sleep_until(deadline) => return Err(last_err.unwrap_or_else(|| io::ErrorKind::TimedOut.into())),
            result = pending.next(), if !pending.is_empty() => {
                match result.expect("pending candidate") {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_err = crate::MeowError::prefer_errno_io(last_err, error),
                }
                next = Instant::now();
            }
            () = sleep_until(next), if pending.len() < 2 && !ordered.is_empty() => {}
        }
    }
}

// Race address families, not protocol handshakes. Each family retains resolver
// order and has at most one physical connect pending. No spawned task can
// outlive the caller; returning a winner drops the other family's future.
async fn connect_resolved_candidates<T, F, Fut>(addrs: Vec<SocketAddr>, dial: F) -> io::Result<T>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    // `to_canonical`, the same classification `apply_ip_version_filter`
    // uses — a mapped `::ffff:x` candidate races as IPv4 either way.
    let first_v6 = addrs
        .first()
        .is_some_and(|addr| addr.ip().to_canonical().is_ipv6());
    let (preferred, fallback): (Vec<_>, Vec<_>) = addrs
        .into_iter()
        .partition(|addr| addr.ip().to_canonical().is_ipv6() == first_v6);
    if fallback.is_empty() {
        return connect_address_family(preferred, &dial).await;
    }
    let first = connect_address_family(preferred, &dial);
    tokio::pin!(first);
    // A failed preferred family starts fallback immediately. Otherwise allow
    // it 250 ms before racing the other family under the caller's deadline.
    tokio::select! {
        biased;
        result = &mut first => {
            return match result {
                Ok(stream) => Ok(stream),
                Err(error) => connect_address_family(fallback, &dial)
                    .await
                    .map_err(|other| {
                        crate::MeowError::prefer_errno_io(Some(error), other)
                            .expect("prefer_errno_io yields Some for a Some prev")
                    }),
            };
        }
        () = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
    }
    let second = connect_address_family(fallback, &dial);
    tokio::pin!(second);
    tokio::select! {
        biased;
        result = &mut first => match result {
            Ok(stream) => Ok(stream),
            Err(error) => second.await.map_err(|other| {
                crate::MeowError::prefer_errno_io(Some(error), other)
                    .expect("prefer_errno_io yields Some for a Some prev")
            }),
        },
        result = &mut second => match result {
            Ok(stream) => Ok(stream),
            Err(error) => first.await.map_err(|other| {
                crate::MeowError::prefer_errno_io(Some(error), other)
                    .expect("prefer_errno_io yields Some for a Some prev")
            }),
        },
    }
}

async fn connect_address_family<T, F, Fut>(addrs: Vec<SocketAddr>, dial: &F) -> io::Result<T>
where
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let mut last_err = None;
    for addr in addrs {
        match dial(addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last_err = crate::MeowError::prefer_errno_io(last_err, error),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "connect_tcp_host: no addresses resolved",
        )
    }))
}

/// Resolve `host` to a single [`SocketAddr`] (the first candidate from
/// [`resolve_host_all`]).
///
/// Prefer [`resolve_host_all`] for call sites that can try candidates in
/// order (e.g. a UDP `connect()` loop): taking only the first address
/// silently drops the family fallback that `TcpStream::connect` gets for
/// free, which strands the caller on an unreachable family when the
/// resolver orders AAAA first on an IPv4-only network (or vice versa).
pub async fn resolve_host(host: &str, port: u16) -> io::Result<SocketAddr> {
    resolve_host_all(host, port).await.map(|addrs| addrs[0])
}

/// Resolve `host` to every candidate [`SocketAddr`], in resolver order,
/// via `resolve_addrs`. Never returns an empty `Vec` — no-address
/// resolution is an `Err`, so callers may index `[0]` safely.
pub async fn resolve_host_all(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    resolve_addrs(host, port).await
}

/// Resolve through the platform system path only — the warm cache plus
/// libc resolution (OpenHarmony substitutes its protected bootstrap
/// hook), never the installed `HostResolver`. Callers that own a
/// separate DNS namespace (e.g. an encrypted proxy's inner destination
/// view) use this when no dedicated resolver slot exists, so the
/// lookup neither enters the endpoint hook nor bypasses the platform's
/// protected bootstrap.
pub async fn resolve_host_all_system(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Some(ip) = crate::metadata_ip_literal(host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    resolve_addrs_system(host, port).await
}

/// Bind an outbound UDP socket to `local`. On Android, applies the
/// installed `SocketProtector` (if any) to the socket fd before `bind()`.
/// Desktop targets apply the installed outbound-interface binding, which is
/// decided by the **local** address: only a socket pinned to a loopback
/// address is left unbound, so a wildcard bind is always bound. Sockets that
/// know their peer should use [`bind_udp_for_peer`] instead.
pub async fn bind_udp<A: ToSocketAddrs>(local: A) -> io::Result<UdpSocket> {
    bind_udp_with_peer(local, None).await
}

/// Bind an outbound wildcard UDP socket for traffic to `peer`. Like
/// [`bind_udp`], but the socket's family and the outbound-interface binding
/// follow the **peer**: a loopback peer is left unbound, so it stays
/// reachable under global route scope (the binding would make the send fail
/// with `EADDRNOTAVAIL` / `WSAEADDRNOTAVAIL`).
///
/// An IPv4-mapped `peer` gets an IPv4 socket, so the caller must send to /
/// `connect()` the [`canonical_socket_addr`] of its destination.
pub async fn bind_udp_for_peer(peer: IpAddr) -> io::Result<UdpSocket> {
    let peer = peer.to_canonical();
    let local = match peer {
        IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    };
    bind_udp_with_peer(SocketAddr::new(local, 0), Some(peer)).await
}

/// `addr` with an IPv4-mapped IPv6 address (`[::ffff:a.b.c.d]:p`) turned
/// into plain IPv4 (`a.b.c.d:p`), the form a [`bind_udp_for_peer`] socket
/// can reach. Native IPv6 addresses — scope id and flow info included — and
/// IPv4 addresses come back unchanged.
pub fn canonical_socket_addr(mut addr: SocketAddr) -> SocketAddr {
    // `set_ip` keeps the scope id for a V6 → V6 change and rebuilds the
    // address only on a family change (mapped → V4, which has no scope).
    addr.set_ip(addr.ip().to_canonical());
    addr
}

/// The receive buffer quic-go asks for. The OS default (about 208 KiB on
/// Linux) overflows whenever a reader falls a few milliseconds behind a
/// fast download, and each dropped datagram is a loss the sender must
/// detect and resend.
#[cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
))]
const UDP_RECV_BUFFER_BYTES: usize = 7 << 20;

/// Grow a UDP socket's receive buffer, best effort — for QUIC endpoint
/// sockets and the UDP associations that carry them: every datagram the
/// kernel drops at a full receive buffer is a loss the transport must
/// detect and resend, so the association's kernel queue gets the same
/// headroom as the raw path's. Linux caps the request at
/// `net.core.rmem_max`, so a privileged meow forces it past the cap as
/// quic-go does; macOS rejects a size above `kern.ipc.maxsockbuf`, so the
/// request halves until one is taken. The send buffer keeps the OS
/// default: the driver does not pace, and a full send buffer is what holds
/// its bursts back from the interface queue.
///
/// Gated to the targets `Cargo.toml` gives the socket2 dep
/// (Android/Linux/macOS/Windows) — iOS/tvOS and the BSDs keep the OS
/// default buffer via the stub below.
#[cfg(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
))]
pub fn enlarge_udp_recv_buffer(socket: &UdpSocket) {
    let sock = socket2::SockRef::from(socket);
    let mut size = UDP_RECV_BUFFER_BYTES;
    while size >= 1 << 20 && sock.set_recv_buffer_size(size).is_err() {
        size /= 2;
    }
    // getsockopt reports twice the size taken on Linux.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if sock
        .recv_buffer_size()
        .is_ok_and(|got| got < 2 * UDP_RECV_BUFFER_BYTES)
    {
        force_recv_buffer(socket);
    }
    tracing::debug!(size = ?sock.recv_buffer_size(), "udp socket receive buffer");
}

/// No-socket2 stub for the remaining targets — the enlargement is
/// best-effort headroom, never correctness.
#[cfg(not(any(
    target_os = "android",
    target_os = "linux",
    target_os = "macos",
    target_os = "windows"
)))]
pub fn enlarge_udp_recv_buffer(_socket: &UdpSocket) {}

/// `SO_RCVBUFFORCE` needs `CAP_NET_ADMIN`, so it fails harmlessly (EPERM)
/// for an unprivileged meow.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn force_recv_buffer(socket: &UdpSocket) {
    use std::os::fd::AsRawFd;
    let size = UDP_RECV_BUFFER_BYTES as libc::c_int;
    // SAFETY: the socket stays open for the call, and the option value is a
    // c_int of the size passed.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            std::ptr::addr_of!(size).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

async fn bind_udp_with_peer<A: ToSocketAddrs>(
    local: A,
    peer: Option<IpAddr>,
) -> io::Result<UdpSocket> {
    // Only the interface-bound path below consults the peer.
    #[cfg(not(all(
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    let _ = peer;
    // Ahead of the protector early-return for the same reason as
    // `connect_tcp` — OpenHarmony included: an `interface-name` the
    // platform cannot honor must fail closed, not dial unbound.
    #[cfg(any(
        target_env = "ohos",
        not(any(target_os = "linux", target_os = "macos", target_os = "windows"))
    ))]
    reject_unsupported_dialer_opts(&dialer_opts())?;
    #[cfg(any(target_os = "android", target_env = "ohos", all(test, unix)))]
    {
        if let Some(p) = android::socket_protector() {
            let resolved = tokio::net::lookup_host(local)
                .await?
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "bind_udp: no address resolved")
                })?;
            return android::bind_udp_protected(resolved, p.as_ref());
        }
    }
    #[cfg(target_env = "ohos")]
    return Err(io::Error::new(
        io::ErrorKind::NotConnected,
        "OpenHarmony socket protector is not initialized",
    ));
    // TUN global-route loop avoidance (#375): bind the socket to the
    // installed outbound interface before the local-address bind, mirroring
    // `connect_tcp` — so the first datagram already bypasses the TUN routes.
    // The resolved dialer opts (mark/interface; issue #974 — `tfo`/`mptcp`
    // are TCP-only) take the same socket2 path.
    #[cfg(all(
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    {
        let opts = dialer_opts();
        if opts.needs_socket2() || crate::outbound_iface::outbound_interface().is_some() {
            let resolved = tokio::net::lookup_host(local)
                .await?
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "bind_udp: no address resolved")
                })?;
            return bind_udp_with_opts(resolved, peer.unwrap_or(resolved.ip()), &opts);
        }
    }
    #[cfg(not(target_env = "ohos"))]
    {
        UdpSocket::bind(local).await
    }
}

/// `bind_udp_with_peer`'s socket2 path — the resolved [`DialerOpts`]
/// (`routing-mark`, `interface-name`; issue #974) applied before the
/// local-address bind, alongside the TUN owner binding the fast-path check
/// already routed here. `peer` decides the loopback exemption, exactly as
/// the installed-binding path's does. `tfo`/`mptcp` are TCP-only — they
/// never apply (nor warn) on a datagram socket.
// Unused on OpenHarmony, whose dials fail closed without a protector.
#[cfg(all(
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
fn bind_udp_with_opts(local: SocketAddr, peer: IpAddr, opts: &DialerOpts) -> io::Result<UdpSocket> {
    let domain = if local.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    #[cfg(target_os = "linux")]
    if let Some(mark) = opts.routing_mark {
        socket.set_mark(mark)?;
    }
    warn_linux_only_skipped(opts, false);
    apply_interface_binding(&socket, domain, peer, opts)?;
    socket.bind(&local.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// Compatibility shim for [`bind_udp_with_opts`] under the options in
/// scope — the `outbound_iface` tests drive the bound path directly.
/// Same `linux`/`macos` cfg as `connect_tcp_iface_bound` (the only
/// caller): Windows `-D warnings` would flag it as dead code.
#[cfg(all(
    test,
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos")
))]
pub(crate) fn bind_udp_iface_bound(local: SocketAddr, peer: IpAddr) -> io::Result<UdpSocket> {
    bind_udp_with_opts(local, peer, &dialer_opts())
}

/// Serialise tests that mutate process-global dialer state —
/// `SocketProtector`, `HostResolver`, `GLOBAL_INTERFACE_NAME`: the async
/// tests in this module and `outbound_iface`'s registry test run in the
/// same binary and would otherwise race — a global `interface-name`
/// installed mid-test would steer `connect_tcp_with_opts`/
/// `bind_udp_with_opts` onto the wrong interface and flake the
/// bound-socket assertions. `tokio::sync` (not `parking_lot`) so the
/// guard can be held across `.await`.
#[cfg(all(test, unix))]
pub(crate) static TEST_DIAL_STATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
