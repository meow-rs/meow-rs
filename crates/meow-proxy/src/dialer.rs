//! Pluggable TCP dialer for proxy chaining (mihomo `dialer-proxy` model).
//!
//! Each proxy adapter holds an `Arc<dyn TcpDialer>` and calls `dial()` to
//! obtain the raw underlying stream to its server.  The default
//! [`DirectDialer`] uses `meow_common::connect_tcp_host` (resolver-aware,
//! SocketProtector-aware).  When `dialer-proxy` is configured, a
//! [`ProxyDialer`] is injected instead — it tunnels through another proxy,
//! making chaining transparent to the adapter's TLS + protocol handshake.
//!
//! upstream: mihomo `component/proxydialer` + `BasicOption.NewDialer`.

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use parking_lot::RwLock;

use async_trait::async_trait;
use meow_common::atomic::Int;
use meow_common::conn_note;
use meow_common::traffic::{ProxyTraffic, ProxyTrafficSource};
use meow_common::{
    AdapterType, Blame, ChainTarget, ConnType, MeowError, Metadata, Network, PollPacketConn, Proxy,
    ProxyConn, ProxyPacketConn,
};
use meow_transport::Stream;
use smol_str::SmolStr;

#[cfg(any(
    feature = "hysteria2",
    feature = "tuic",
    feature = "masque",
    feature = "trusttunnel-h3",
    feature = "xhttp-h3"
))]
pub(crate) fn is_transient_udp_recv_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::ECONNREFUSED) | Some(libc::ECONNRESET) | Some(libc::EINTR) | Some(libc::EAGAIN)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10054) | Some(10035)) {
        return true;
    }
    false
}

#[cfg(any(feature = "hysteria2", feature = "tuic"))]
pub(crate) fn is_transient_udp_send_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        err.raw_os_error(),
        Some(libc::EMSGSIZE) | Some(libc::ENOBUFS) | Some(libc::EAGAIN) | Some(libc::EINTR)
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10040) | Some(10055) | Some(10035)) {
        return true;
    }
    false
}

/// UDP association target for [`TcpDialer::dial_udp_conn`].
///
/// `Addr` is a literal endpoint, bound by whichever side dials. `Name`
/// asks the *front* of a `dialer-proxy` chain to resolve `host` with its
/// own resolver view — on the wire, where the front's protocol carries
/// domains — so the UDP association lands on the same server the front
/// picked for the chained TCP/control leg (issue #657: a local resolution
/// can pick a different backend under split-horizon or GeoDNS, and the
/// association then blackholes replies while failing closed).
///
/// A front that cannot carry a domain target refuses with
/// `ErrorKind::Unsupported`; the caller then resolves `host` itself and
/// redials with [`UdpTarget::Addr`] — today's behavior, preserved as the
/// fallback. Conns returned for `Name` are *name-bound*: their
/// `write_packet` ignores the addr arg and they may report read sources
/// that differ from any local resolution of `host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpTarget {
    /// A literal endpoint.
    Addr(SocketAddr),
    /// A domain endpoint the front should resolve.
    Name { host: SmolStr, port: u16 },
}

impl UdpTarget {
    /// Build a target from a host string: IP literals collapse to
    /// [`UdpTarget::Addr`] (nothing to delegate — the stricter source
    /// filter stays available), anything else becomes [`UdpTarget::Name`].
    /// Bracketed IPv6 literals (`[::1]`, the usual `host:port` display
    /// form) unwrap first — otherwise they would masquerade as a domain
    /// and be delegated for resolution (issue #665). Shares the
    /// [`metadata_ip_literal`](meow_common::metadata_ip_literal) fold the
    /// inbound demux loops use (issue #648); `Name` keeps the caller's
    /// string verbatim so a non-IP bracketed input stays unresolvable
    /// rather than silently becoming a different name.
    pub fn named(host: &str, port: u16) -> Self {
        match meow_common::metadata_ip_literal(host) {
            Some(ip) => UdpTarget::Addr(SocketAddr::new(ip, port)),
            None => UdpTarget::Name {
                host: SmolStr::new(host),
                port,
            },
        }
    }

    /// The addr callers hand to `ProxyPacketConn::write_packet`.
    ///
    /// Bound conns (VLESS, mux, name-bound fronts) ignore the arg, so for
    /// `Name` — where the caller holds no literal — this returns an
    /// unspecified placeholder carrying only the port. **The placeholder
    /// is only valid as the `write_packet` arg of a conn known to ignore
    /// it**: it must never be stamped into a per-packet relay header,
    /// surfaced in logs, or used anywhere a real address is expected —
    /// callers needing one resolve `host` themselves (the WireGuard
    /// endpoint bind keeps a locally-resolved candidate for exactly this).
    /// Per-packet conns are only ever returned for [`UdpTarget::Addr`]
    /// (or a caller-side fallback to it), where the caller does hold the
    /// literal.
    pub fn write_dst(&self) -> SocketAddr {
        match self {
            UdpTarget::Addr(addr) => *addr,
            UdpTarget::Name { port, .. } => {
                SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), *port)
            }
        }
    }

    /// The association port — for `Name` targets the only locally-known
    /// half of the wire identity.
    pub fn port(&self) -> u16 {
        match self {
            UdpTarget::Addr(addr) => addr.port(),
            UdpTarget::Name { port, .. } => *port,
        }
    }

    /// Convert this UDP association target into a [`ChainTarget`] for
    /// front-hop blame accounting.
    pub(crate) fn to_chain_target(&self) -> ChainTarget {
        match self {
            UdpTarget::Addr(addr) => ChainTarget::Addr(*addr),
            UdpTarget::Name { host, port } => match meow_common::metadata_ip_literal(host) {
                Some(ip) => ChainTarget::Addr(SocketAddr::new(ip, *port)),
                None => ChainTarget::Host {
                    host: host.clone(),
                    port: *port,
                },
            },
        }
    }

    /// Whether `src` is a plausible responder for this target.
    ///
    /// `Addr`: full canonical IP+port match (IPv4-mapped IPv6 forms
    /// collapse). `Name`: the front resolved the name — the wire source
    /// *should* differ from local resolution whenever views diverge (that
    /// is the point of the fix), so only the port is checkable and a
    /// foreign datagram must at least spoof the right port.
    pub fn src_matches(&self, src: SocketAddr) -> bool {
        match self {
            UdpTarget::Addr(addr) => {
                src.ip().to_canonical() == addr.ip().to_canonical() && src.port() == addr.port()
            }
            UdpTarget::Name { port, .. } => src.port() == *port,
        }
    }
}

impl std::fmt::Display for UdpTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UdpTarget::Addr(addr) => write!(f, "{addr}"),
            UdpTarget::Name { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// The result of one concrete UDP association dispatch.
///
/// `carrier` and `path` are instance identities, not display names: they
/// describe the successful dispatch that produced `conn`. `transparent`
/// means the association is a child association forwarded unchanged through
/// groups/relays/shims, so only the child boundary may carry byte counters.
pub struct UdpDialDispatch {
    pub conn: Arc<dyn ProxyPacketConn>,
    pub carrier: Option<Arc<dyn Proxy>>,
    pub path: Vec<Arc<dyn Proxy>>,
    pub transparent: bool,
}

impl UdpDialDispatch {
    pub fn opaque(conn: Arc<dyn ProxyPacketConn>) -> Self {
        Self {
            conn,
            carrier: None,
            path: Vec::new(),
            transparent: false,
        }
    }
}

/// A pluggable dialer for the underlying connection to a proxy server.
///
/// Mirrors mihomo's `C.Dialer` interface.  Adapters call `dial()` instead of
/// `meow_common::connect_tcp_host()` directly so that `dialer-proxy` can
/// inject a proxied connection transparently.
///
/// # Performance note (review M10)
///
/// Every outbound connection pays two extra heap allocations versus the old
/// direct `connect_tcp_host` path: this trait is `#[async_trait]` (the
/// future is boxed) and it returns `Box<dyn Stream>`.  The direct path
/// previously allocated nothing.  This is accepted for now — ADR-0008's
/// allocation discipline tracks per-connection overhead via the conn-rate
/// benchmark (`cargo run -p meow-bench -- --only connrate`); if that
/// benchmark regresses, the candidate fix is replacing `#[async_trait]`
/// with RPITIT (`impl Future` in the trait) and/or an unboxed stream
/// return, at the cost of the vtable-style plugin seam.
#[async_trait]
pub trait TcpDialer: Send + Sync {
    /// Dial `host:port` and return a duplex stream.
    ///
    /// `internal` is [`Metadata::is_internal`] from the caller's metadata —
    /// `true` for housekeeping traffic (health probes, provider fetches).
    /// [`ProxyDialer`] copies it onto the reconstructed metadata so a lazy
    /// front-hop group does not count internal chained dials as user
    /// traffic; dialers with no metadata to construct ignore it.
    async fn dial(&self, host: &str, port: u16, internal: bool) -> io::Result<Box<dyn Stream>>;

    /// Dial an already-resolved [`SocketAddr`].
    ///
    /// Callers holding a literal address should prefer this over
    /// `dial(&addr.ip().to_string(), addr.port())`, which allocates a `String`
    /// only for the callee to parse it straight back into an `IpAddr`.
    /// The default implementation does exactly that round-trip, so
    /// implementors that can dial an address directly should override it.
    async fn dial_addr(&self, addr: SocketAddr, internal: bool) -> io::Result<Box<dyn Stream>> {
        self.dial(&addr.ip().to_string(), addr.port(), internal)
            .await
    }

    /// Whether this dialer tunnels through another proxy (vs. direct).
    fn is_proxy(&self) -> bool {
        false
    }

    /// The member that carries a dial to `host:port` over `network`
    /// through this dialer's front, as the next such dial picks it (see
    /// `ProxyAdapter::dialer_hop`): `Tcp` as [`Self::dial`] dials,
    /// `Udp` as [`Self::dial_udp_conn`] does. `None` for a dialer that
    /// dials itself, and for a pick that sends nothing.
    fn front_proxy(&self) -> Option<Arc<dyn Proxy>> {
        None
    }

    fn front_hop(&self, _host: &str, _port: u16, _network: Network) -> Option<Arc<dyn Proxy>> {
        None
    }

    /// UDP association to `remote` — mihomo's `dialer.ListenPacket`.
    ///
    /// A direct dialer binds a real socket; a proxy dialer asks its front
    /// hop for a UDP relay association to `remote`, so the caller's
    /// datagrams ride the `dialer-proxy` chain instead of leaking the real
    /// source path. `remote` is a [`UdpTarget`]: `Addr` is literal,
    /// `Name` asks the front to resolve the destination itself (issue
    /// #657 — the front's view is the one its TCP/control leg used). The
    /// returned conn is *bound* to `remote`: `write_packet`'s addr is
    /// advisory — bound-at-dial conns (VLESS, mux, name-bound fronts)
    /// ignore it; per-packet conns stamp it, so callers hand over
    /// [`UdpTarget::write_dst`]. `read_packet`'s reported source follows
    /// [`UdpTarget::src_matches`].
    ///
    /// `internal` mirrors `dial()` — housekeeping traffic marks it so a
    /// lazy front-hop group does not count the chained dial as use.
    ///
    /// `Arc` (not `Box`) because the kcptun transport wraps the conn in a
    /// `PacketConnSocket` whose pump tasks each hold a reference.
    ///
    /// The default errors — implementations without UDP cannot carry it.
    async fn dial_udp_conn(
        &self,
        _remote: UdpTarget,
        _internal: bool,
    ) -> io::Result<Arc<dyn ProxyPacketConn>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "dialer cannot provide a UDP endpoint",
        ))
    }

    /// [`dial_udp_conn`](Self::dial_udp_conn) plus the successful dispatch
    /// facts the implementation can prove. Implementations with no routing
    /// knowledge keep the default opaque result; `ProxyDialer` reports its
    /// own boundary carrier and committed path.
    async fn dial_udp_conn_dispatch(
        &self,
        remote: UdpTarget,
        internal: bool,
    ) -> io::Result<UdpDialDispatch> {
        self.dial_udp_conn(remote, internal)
            .await
            .map(UdpDialDispatch::opaque)
    }

    /// Whether [`dial_udp_conn`](Self::dial_udp_conn) can succeed — the
    /// dialer-layer counterpart of `ProxyAdapter::support_udp`.
    ///
    /// A by-name proxy dialer answers with the resolved front's snapshot.
    /// That answer is provisional when the front is a group (the member
    /// live at dial time decides), so callers must still fail closed on a
    /// `dial_udp_conn` error rather than trusting this flag.
    fn supports_udp(&self) -> bool {
        false
    }

    /// Connected UDP datagram endpoint for transports layered over UDP
    /// (kcptun). Equivalent to mihomo's `dialer.ListenPacket`: the direct
    /// dialer binds a real socket; a proxy dialer tunnels datagrams through
    /// the front proxy's UDP relay instead of leaking the real source path.
    ///
    /// The default errors — implementations without UDP simply cannot carry
    /// a UDP transport.
    #[cfg(feature = "kcptun")]
    async fn dial_udp_endpoint(
        &self,
        _remote: SocketAddr,
    ) -> io::Result<Box<dyn meow_transport::kcptun::SocketIo>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "dialer cannot provide a UDP endpoint",
        ))
    }
}

#[cfg(any(
    feature = "ss",
    feature = "hysteria2",
    feature = "tuic",
    feature = "wireguard",
    feature = "trusttunnel-h3",
    feature = "xhttp-h3"
))]
pub(crate) enum UdpNameFallbackError<E> {
    /// Local resolution failed after a `Name` target was refused with `Unsupported`.
    Resolve(E),
    /// The dialer returned an I/O error (possibly `Unsupported` on a literal target).
    Dial {
        #[cfg_attr(
            not(feature = "ss"),
            allow(
                dead_code,
                reason = "only shadowsocks formats the attempted target in its dial error"
            )
        )]
        target: UdpTarget,
        error: io::Error,
    },
    /// Local resolution returned an empty address list.
    NoCandidates,
}

/// Dial a UDP association through `dialer` under a [`crate::group::UdpSelectionLease`]
/// so a `Name` → resolved `Addr` fallback replays the exact same front group
/// picks. When `resolve_cosmetic_peer` is true, a successful `Name` dial
/// best-effort resolves one non-unspecified peer address for logging/quiche
/// (falling back to `target.write_dst()` if local resolution fails).
#[cfg(any(
    feature = "ss",
    feature = "hysteria2",
    feature = "tuic",
    feature = "wireguard",
    feature = "trusttunnel-h3",
    feature = "xhttp-h3"
))]
pub(crate) async fn dial_udp_with_name_fallback<F, Fut, E>(
    dialer: &dyn TcpDialer,
    target: UdpTarget,
    internal: bool,
    resolve_cosmetic_peer: bool,
    label: &str,
    mut resolve: F,
) -> std::result::Result<(Arc<dyn ProxyPacketConn>, UdpTarget, SocketAddr), UdpNameFallbackError<E>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<Vec<SocketAddr>, E>>,
    E: fmt::Display,
{
    let mut selection_lease = crate::group::UdpSelectionLease::default();
    match selection_lease
        .dial(dialer.dial_udp_conn(target.clone(), internal))
        .await
    {
        Ok(conn) => {
            let peer = match &target {
                UdpTarget::Addr(addr) => *addr,
                UdpTarget::Name { .. } if resolve_cosmetic_peer => match resolve().await {
                    Ok(addrs) => match addrs.into_iter().next() {
                        Some(addr) => addr,
                        None => {
                            tracing::warn!(
                                "{label}: front bound {target} but local resolution returned \
                                 no address — peer addr stays unspecified (inert on the bound conn)"
                            );
                            target.write_dst()
                        }
                    },
                    Err(e) => {
                        tracing::warn!(
                            "{label}: front bound {target} but local resolution failed ({e}) — \
                             peer addr stays unspecified (inert on the bound conn)"
                        );
                        target.write_dst()
                    }
                },
                UdpTarget::Name { .. } => target.write_dst(),
            };
            Ok((conn, target, peer))
        }
        Err(e)
            if e.kind() == io::ErrorKind::Unsupported
                && matches!(target, UdpTarget::Name { .. }) =>
        {
            let addrs = resolve().await.map_err(UdpNameFallbackError::Resolve)?;
            let mut last_err: Option<(UdpTarget, io::Error)> = None;
            for addr in addrs {
                let candidate = UdpTarget::Addr(addr);
                match selection_lease
                    .dial(dialer.dial_udp_conn(candidate.clone(), internal))
                    .await
                {
                    Ok(conn) => return Ok((conn, candidate, addr)),
                    Err(e) => {
                        let kept = match last_err {
                            Some((prev_t, prev_e))
                                if MeowError::io_errno_backed(&prev_e)
                                    && !MeowError::io_errno_backed(&e) =>
                            {
                                (prev_t, prev_e)
                            }
                            _ => (candidate, e),
                        };
                        last_err = Some(kept);
                    }
                }
            }
            match last_err {
                Some((target, error)) => Err(UdpNameFallbackError::Dial { target, error }),
                None => Err(UdpNameFallbackError::NoCandidates),
            }
        }
        Err(error) => Err(UdpNameFallbackError::Dial { target, error }),
    }
}

/// Direct TCP dialer — the default, equivalent to mihomo's `dialer.NewDialer()`.
///
/// Uses `meow_common::connect_tcp_host` which is resolver-aware and
/// SocketProtector-aware (Android `VpnService.protect(fd)` etc.).
pub struct DirectDialer;

#[async_trait]
impl TcpDialer for DirectDialer {
    async fn dial(&self, host: &str, port: u16, _internal: bool) -> io::Result<Box<dyn Stream>> {
        let tcp = meow_common::connect_tcp_host(host, port).await?;
        // Preserve TCP_NODELAY (disable Nagle) — all call sites that
        // previously called `tcp.set_nodelay(true)` on the raw
        // `TcpStream` now rely on the dialer to do it once here.
        let _ = tcp.set_nodelay(true);
        Ok(Box::new(tcp))
    }

    async fn dial_addr(&self, addr: SocketAddr, _internal: bool) -> io::Result<Box<dyn Stream>> {
        // Skip the default's `to_string()` + re-parse: `connect_tcp` takes the
        // `SocketAddr` as-is and keeps the SocketProtector hook.
        let tcp = meow_common::connect_tcp(addr).await?;
        let _ = tcp.set_nodelay(true);
        Ok(Box::new(tcp))
    }

    async fn dial_udp_conn(
        &self,
        remote: UdpTarget,
        _internal: bool,
    ) -> io::Result<Arc<dyn ProxyPacketConn>> {
        // A `Name` target has no remote to delegate resolution to — the
        // local resolver is the only view a direct dial can take. Resolve
        // here and fall into the literal path per candidate.
        let candidates = match &remote {
            UdpTarget::Addr(addr) => vec![*addr],
            UdpTarget::Name { host, port } => meow_common::resolve_host_all(host, *port).await?,
        };
        // Try candidates in resolver order: on a single-stack network the
        // resolver can order an unreachable family first and a UDP
        // connect() fails immediately with ENETUNREACH — falling through
        // keeps the association alive like the SS raw-socket arm does.
        let mut last_err: Option<io::Error> = None;
        for remote in candidates {
            // Same bind-family + protect-hook dance as the SS UDP relay
            // path: `bind_udp_for_peer` routes the fd through the installed
            // SocketProtector (Android VpnService.protect) before connect,
            // and leaves a loopback server outside the TUN interface binding.
            let remote = meow_common::canonical_socket_addr(remote);
            let udp = match meow_common::bind_udp_for_peer(remote.ip()).await {
                Ok(udp) => udp,
                Err(e) => {
                    // An errno-backed failure (e.g. EMFILE on socket())
                    // outranks a later errno-less error — it carries the
                    // local-vs-member classification (issue #668).
                    last_err = MeowError::prefer_errno_io(last_err, e);
                    continue;
                }
            };
            match udp.connect(remote).await {
                Ok(()) => {
                    // Same headroom the QUIC raw path gets: a chained QUIC
                    // transport can ride this association, and a full
                    // 208 KiB default receive buffer drops datagrams the
                    // transport then sees as loss.
                    meow_common::enlarge_udp_recv_buffer(&udp);
                    return Ok(Arc::new(ConnectedUdpConn {
                        socket: udp,
                        remote,
                    }));
                }
                Err(e) => last_err = MeowError::prefer_errno_io(last_err, e),
            }
        }
        Err(last_err
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no UDP dial candidates")))
    }

    fn supports_udp(&self) -> bool {
        true
    }

    #[cfg(feature = "kcptun")]
    async fn dial_udp_endpoint(
        &self,
        remote: SocketAddr,
    ) -> io::Result<Box<dyn meow_transport::kcptun::SocketIo>> {
        // Not shared with `dial_udp_conn` above: kcptun needs the raw
        // `UdpSocket` for `SocketIo::apply_socket_options` (sockbuf/DSCP),
        // which `ProxyPacketConn` does not expose.
        let remote = meow_common::canonical_socket_addr(remote);
        let udp = meow_common::bind_udp_for_peer(remote.ip()).await?;
        udp.connect(remote).await?;
        Ok(Box::new(udp))
    }
}

/// `ProxyPacketConn` over a connected raw UDP socket — the direct arm of
/// [`TcpDialer::dial_udp_conn`]. Datagrams always go to `remote`;
/// `write_packet`'s addr is ignored, matching the bound-destination
/// semantics a front proxy applies to a chained association.
struct ConnectedUdpConn {
    socket: tokio::net::UdpSocket,
    remote: SocketAddr,
}

#[async_trait]
impl ProxyPacketConn for ConnectedUdpConn {
    async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
        let n = self.socket.recv(buf).await.map_err(MeowError::Io)?;
        Ok((n, self.remote))
    }

    async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> meow_common::Result<usize> {
        self.socket.send(buf).await.map_err(MeowError::Io)
    }

    fn local_addr(&self) -> meow_common::Result<SocketAddr> {
        self.socket.local_addr().map_err(MeowError::Io)
    }

    /// Contract no-op like `Socks5UdpConn::close`: a connected socket has no
    /// association state to release — it dies on the last `Arc` drop and a
    /// parked `recv` is not interrupted.
    fn close(&self) -> meow_common::Result<()> {
        Ok(())
    }

    fn local_udp_destination(&self, _requested: SocketAddr) -> Option<SocketAddr> {
        Some(self.remote)
    }

    /// A connected raw UDP socket is the canonical poll-capable
    /// transport — one `poll_send`/`poll_recv` per datagram, nothing to
    /// queue for.
    fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn PollPacketConn>> {
        Some(self)
    }
}

impl PollPacketConn for ConnectedUdpConn {
    fn poll_read_packet(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<meow_common::Result<(usize, SocketAddr)>> {
        let mut rb = tokio::io::ReadBuf::new(buf);
        match self.socket.poll_recv(cx, &mut rb) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok((rb.filled().len(), self.remote))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(MeowError::Io(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_write_packet(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        _addr: &SocketAddr,
    ) -> Poll<meow_common::Result<usize>> {
        self.socket
            .poll_send(cx, buf)
            .map(|r| r.map_err(MeowError::Io))
    }
}

/// Proxy dialer — tunnels through another proxy.  Equivalent to mihomo's
/// `proxyDialer.DialContext()`.
///
/// Calls `proxy.dial_tcp()` with metadata targeting `host:port`, then adapts
/// the returned `ProxyConn` into a `Stream` for the caller's transport chain.
///
/// This is the *unguarded* inner of the by-name path: it carries no
/// `scoped_chain_dial` depth accounting, so nothing should be built on it
/// that can re-enter by-name resolution — use [`NamedProxyDialer`] for a
/// `dialer-proxy` chain edge (issue #489).
pub struct ProxyDialer {
    proxy: Arc<dyn Proxy>,
    /// Where each hop counts its bytes; see [`Self::counting_into`].
    traffic: Option<Arc<dyn ProxyTrafficSource>>,
}

impl ProxyDialer {
    pub fn new(proxy: Arc<dyn Proxy>) -> Self {
        Self {
            proxy,
            traffic: None,
        }
    }

    /// Count the bytes of every hop this dialer opens into `traffic`, under
    /// the member the front proxy's groups pick for it, the one its
    /// connection note names.
    #[must_use]
    pub fn counting_into(mut self, traffic: Option<Arc<dyn ProxyTrafficSource>>) -> Self {
        self.traffic = traffic;
        self
    }

    /// Dial the front proxy with a fully-formed [`Metadata`] target.
    async fn dial_metadata(&self, meta: Metadata) -> io::Result<Box<dyn Stream>> {
        note_front_hop(&self.proxy, meta.remote_address(), &meta);
        let (dial, committed) = crate::group::watch_dial_pick(self.proxy.dial_tcp(&meta)).await;
        let conn = dial.map_err(|e| e.into_io_error("dialer-proxy"))?;
        // Attribute the hop's bytes to the member the dial actually committed
        // to (not a pre-dial peek that can race concurrent round-robin dials).
        let carrier = committed.unwrap_or_else(|| Arc::clone(&self.proxy));
        let counters = hop_traffic_counters(&carrier, self.traffic.as_deref());
        // `Box<dyn ProxyConn>` is unsized (!Sized), so it cannot satisfy
        // the `Any` bound required by the blanket `Stream` impl.  `ConnStream`
        // is a sized newtype that forwards `AsyncRead`/`AsyncWrite` through
        // the boxed conn, bridging `ProxyConn` → `Stream`.
        Ok(Box::new(ConnStream(count_hop(conn, counters))))
    }
}

#[cfg(any(
    feature = "kcptun",
    feature = "hysteria2",
    feature = "tuic",
    feature = "trusttunnel-h3",
    feature = "xhttp-h3",
    feature = "masque"
))]
mod packet_conn_socket {
    //! `SocketIo` over a front proxy's UDP relay — the `dialer-proxy`
    //! counterpart of `DirectDialer`'s raw `UdpSocket`. `ProxyPacketConn`
    //! is async rather than poll-based, so pump tasks bridge it to
    //! bounded channels; the poll side then carries ordinary channel
    //! backpressure semantics. The pump tasks exit — and the association
    //! closes — when the socket drops.
    //!
    //! A conn that also carries [`PollPacketConn`] — a raw kernel
    //! datagram socket whose protocol layer encrypts synchronously —
    //! skips the per-datagram hops the bridge costs: `poll_recv` reads
    //! the socket inline (no read pump exists at all — the kernel
    //! receive buffer is the absorption this queue substitutes for) and
    //! `poll_send` writes it inline whenever the write pump owes the
    //! wire nothing. `Pending` sends, and every send behind an
    //! outstanding one, still take the queue+task lane — wire order is
    //! preserved because the inline lane only opens while that lane is
    //! empty.
    //!
    //! Compiled for every transport that can sit on a connected datagram
    //! endpoint — `kcptun`'s KCP stream and the hysteria2 / trusttunnel-h3
    //! QUIC drivers — none of which pulls the others' crypto deps (the
    //! module is pure tokio/mpsc, so `hysteria2` gets no kcptun crypto).

    use std::collections::VecDeque;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use super::UdpTarget;
    use meow_common::PollPacketConn;
    use meow_transport::datagram::{
        SocketIo, SocketIoStop, SocketSendError, SocketSendErrorEvidence,
    };
    use tokio::io::ReadBuf;
    use tokio::sync::mpsc;

    /// Inbound datagram queue depth — sized like a socket buffer, not a
    /// stream queue: a full queue drops a datagram and the transport's own
    /// loss recovery retransmits. 4096 × ~1400 B ≈ 5.7 MiB — the same order
    /// of headroom the raw path gets from its enlarged kernel `SO_RCVBUF`,
    /// whose absorption this queue substitutes for.
    pub(super) const INBOUND_QUEUE: usize = 4096;

    /// Outbound stays far shallower than [`INBOUND_QUEUE`] — a deep send
    /// queue is bufferbloat, not absorption. quic-go's `sendQueue` is 8
    /// deep; at 4096 a sustained front-congestion stall tail-drops only
    /// once ~5.7 MiB has piled up, so quiche's loss signal lands ~8×
    /// later and its RTT/BDP estimate soaks up the standing queue. 512
    /// still rides out jitter bursts, and the transport's own recovery
    /// retransmits what a drop loses — same contract as the send side
    /// documented on `outbound` below.
    pub(super) const OUTBOUND_QUEUE: usize = 512;

    /// What an injected [`SocketIo::mtu_hint`] reports to the QUIC drivers:
    /// the IPv6 minimum-link MTU. A front proxy's per-packet encapsulation
    /// (an SS SIP022 header + AEAD tag is ~60 B, a chained QUIC transport's
    /// own overhead more) sits on top of quiche's stock 1452 send cap —
    /// past a 1500 path MTU the wire datagram fragments, and a single lost
    /// fragment drops the whole QUIC packet. 1280 keeps datagram + front
    /// overhead under any standards-compliant path MTU.
    const FRONT_PATH_MTU: usize = 1280;

    /// What a full outbound queue means to this socket's consumer.
    /// QUIC drivers that poll synchronously and retain their own
    /// ciphertext outbox need retryable congestion; drivers that await
    /// `poll_send` inside their single task must instead get the UDP-like
    /// drop-or-park deadlock documented on `outbound`.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FullQueuePolicy {
        #[cfg(any(
            test,
            feature = "hysteria2",
            feature = "tuic",
            feature = "trusttunnel-h3",
            feature = "xhttp-h3"
        ))]
        DropAsUdp,
        RetryableCongestion,
    }

    pub struct PacketConnSocket {
        /// `Mutex` only because `Receiver` is `!Sync`; the `&mut` poll
        /// method goes through `get_mut`, never the lock. `None` on a
        /// poll-capable conn — no read pump is spawned, `poll_recv`
        /// reads `fast` inline and the kernel socket buffer absorbs
        /// bursts the queue would have.
        inbound: Option<Mutex<mpsc::Receiver<Vec<u8>>>>,
        /// Raw `try_send` side of the write pump's queue — deliberately not
        /// a `PollSender`: `poll_reserve` on a full queue parked the
        /// caller, which for the awaiting QUIC drivers is their single
        /// driver task. The default full-queue policy therefore keeps the
        /// UDP-like drop contract their loss recovery depends on; MASQUE's
        /// source-filtered construction opts into retryable congestion
        /// because its driver polls once non-blockingly and retains the
        /// ciphertext outbox head itself.
        outbound: mpsc::Sender<Vec<u8>>,
        /// The conn's synchronous-poll view, detected once at
        /// construction (`ProxyPacketConn::poll_packet_conn`). `Some`
        /// means every poll direction the conn can do inline bypasses
        /// the task hops: `poll_recv` reads it directly — there is no
        /// second waiter to steal the socket's single read waker, and
        /// kernel FIFO is the ordering — and `poll_send` writes it
        /// whenever [`pending_outbound`](Self::pending_outbound) is 0.
        fast: Option<Arc<dyn PollPacketConn>>,
        /// The bound remote `write_packet` gets on the pumped path —
        /// the fast path's `poll_write_packet` target too.
        remote: SocketAddr,
        /// MASQUE-only source check ([`UdpTarget::src_matches`]
        /// semantics): `None` keeps the WG injection's unfiltered
        /// behavior.
        src_filter: Option<UdpTarget>,
        full_policy: FullQueuePolicy,
        /// Datagrams the queue+write pump still own — incremented before
        /// each enqueue becomes dequeueable, decremented by the pump only
        /// after its `write_packet` resolves — so "queued" and "in-flight
        /// write" both count. The send fast path engages only at 0: a
        /// fast-path send and a queued send must preserve wire order,
        /// and anything the pump still owes the wire must land first.
        /// (Single-producer — only the `SocketIo` caller ever enqueues —
        /// so its view of the counter is never stale-low.)
        pending_outbound: Arc<AtomicU64>,
        /// Terminal send-side error on either the fast path or the async write
        /// pump: every later send returns the recorded terminal error rather
        /// than polling/queueing into a dead association.
        send_dead: Arc<AtomicBool>,
        /// Terminal read-side error on the fast path — mirrors the read
        /// pump's exit closing the inbound channel: every later recv
        /// reports the stored original error when one exists.
        recv_dead: AtomicBool,
        /// Original terminal read error captured before a pump/fast-path
        /// close can synthesize BrokenPipe behind it.
        recv_error: Arc<Mutex<Option<io::Error>>>,
        /// Bounded asynchronous write outcomes. Eight is ample for QUIC's
        /// control loop to consume probe/path feedback; once full the oldest
        /// information is intentionally retained and later duplicates drop,
        /// because the first causal error outranks repeated consequences.
        send_errors: Arc<Mutex<VecDeque<SocketSendError>>>,
        /// First recoverable-pressure and first terminal write error, both
        /// timestamped inside the pump before publication. Deadline
        /// adjudication reads this directly; the bounded queue above is
        /// control feedback, not evidence custody.
        send_evidence: SocketSendErrorEvidence,
        /// Smallest unconsumed size refusal and its errno. PMTU evidence is
        /// cumulative, so unlike ordinary feedback it must survive a full
        /// queue; a smaller refusal replaces a larger one before consumption.
        size_rejection: Arc<Mutex<Option<(usize, io::Error)>>>,
        /// Datagrams dropped by [`SocketIo::poll_send`] under the default
        /// UDP-like full-queue policy — retryable MASQUE congestion is not
        /// a drop and does not increment this. Per socket, never global.
        dropped_tx: AtomicU64,
        /// Datagrams the read pump dropped on a full inbound queue.
        /// `Arc` — the pump task owns an increment side too. Stays 0 on
        /// a poll-capable conn (no pump — the kernel buffer is the
        /// absorption, same as the raw `UdpSocket` path).
        dropped_rx: Arc<AtomicU64>,
        /// Aborted on drop: the read task parks inside `read_packet` and
        /// would otherwise outlive the socket, pinning the front-proxy UDP
        /// association open across KCP session churn. The write pump exits
        /// on its own once the `outbound` sender drops — but only after
        /// the in-flight `write_packet` completes, so a wedged front-proxy
        /// conn would pin it indefinitely; abort that one too. `None` on
        /// a poll-capable conn — there is no read task to abort.
        read_task: Option<tokio::task::JoinHandle<()>>,
        write_task: tokio::task::JoinHandle<()>,
        /// Write-pump completion independent of any bounded feedback
        /// queue. It is both the write-failure wake edge and the
        /// teardown barrier a chained QUIC driver waits on.
        write_stop: SocketIoStop,
        /// Kept so teardown and a terminal write can close the front
        /// association explicitly; aborting a pump task alone does not
        /// run the conn's close contract.
        conn: Arc<dyn meow_common::ProxyPacketConn>,
        /// `conn.local_addr()`, captured at construction so the QUIC drivers
        /// can stamp quiche's `to` without re-asking the (possibly dead)
        /// association later. An unspecified addr (`0.0.0.0:port`, the
        /// common shape of an unconnected-bind front conn) is *no* hint —
        /// `None` lets the caller pick its own unspecified placeholder
        /// rather than quiche recording a wildcard `to` with a real port.
        local_addr: Option<SocketAddr>,
    }

    impl Drop for PacketConnSocket {
        fn drop(&mut self) {
            // Final tally at association close — the powers-of-two log
            // during the socket's life shows drops arriving; this shows
            // how many it ended on.
            let (rx, tx) = (
                self.dropped_rx.load(Ordering::Relaxed),
                self.dropped_tx.load(Ordering::Relaxed),
            );
            if rx > 0 || tx > 0 {
                tracing::debug!(
                    dropped_rx = rx,
                    dropped_tx = tx,
                    "packet conn socket closed with dropped datagrams"
                );
            }
            if let Some(task) = &self.read_task {
                task.abort();
            }
            self.write_task.abort();
            let _ = self.conn.close();
        }
    }

    impl PacketConnSocket {
        #[cfg(any(
            test,
            feature = "hysteria2",
            feature = "tuic",
            feature = "trusttunnel-h3",
            feature = "xhttp-h3"
        ))]
        pub fn new(conn: Arc<dyn meow_common::ProxyPacketConn>, remote: SocketAddr) -> Self {
            Self::with_queue(conn, remote, INBOUND_QUEUE, OUTBOUND_QUEUE)
        }

        /// `new` plus the MASQUE-contract source check: datagrams whose
        /// source fails [`UdpTarget::src_matches`] never reach the QUIC
        /// endpoint — a shared front association cannot inject foreign
        /// packets into the tunnel path. Opt-in because the WG injection
        /// keeps its historical unfiltered behavior.
        #[cfg(any(test, feature = "masque", feature = "kcptun"))]
        pub fn new_source_filtered(
            conn: Arc<dyn meow_common::ProxyPacketConn>,
            remote: SocketAddr,
            target: UdpTarget,
        ) -> Self {
            Self::with_queue_filtered(
                conn,
                remote,
                INBOUND_QUEUE,
                OUTBOUND_QUEUE,
                Some(target),
                FullQueuePolicy::RetryableCongestion,
            )
        }

        /// `new` with explicit queue depths — tests shrink the channels
        /// to reach the drop path deterministically.
        #[cfg(any(
            test,
            feature = "hysteria2",
            feature = "tuic",
            feature = "trusttunnel-h3",
            feature = "xhttp-h3"
        ))]
        pub(super) fn with_queue(
            conn: Arc<dyn meow_common::ProxyPacketConn>,
            remote: SocketAddr,
            inbound_queue: usize,
            outbound_queue: usize,
        ) -> Self {
            Self::with_queue_filtered(
                conn,
                remote,
                inbound_queue,
                outbound_queue,
                None,
                FullQueuePolicy::DropAsUdp,
            )
        }

        fn with_queue_filtered(
            conn: Arc<dyn meow_common::ProxyPacketConn>,
            remote: SocketAddr,
            inbound_queue: usize,
            outbound_queue: usize,
            src_filter: Option<UdpTarget>,
            full_policy: FullQueuePolicy,
        ) -> Self {
            let local_addr = conn
                .local_addr()
                .ok()
                .filter(|addr| !addr.ip().is_unspecified());
            // Capability detection, once per socket: a conn that drives
            // its own I/O synchronously (a nonblocking kernel datagram
            // socket plus sync crypto) gets the no-copy/no-wake fast path;
            // an async-only conn keeps the full pump bridge below.
            let fast = Arc::clone(&conn).poll_packet_conn();
            let (outbound, mut out_rx) = mpsc::channel::<Vec<u8>>(outbound_queue);

            let dropped_rx = Arc::new(AtomicU64::new(0));
            // The read pump exists only for async conns — the channel
            // substitutes for the kernel receive buffer's absorption. A
            // poll-capable conn is the socket's own reader: kernel FIFO
            // is the ordering (no queue for an inline read to overtake),
            // there is no second task to steal the socket's single read
            // waker, and `SO_RCVBUF` does the absorbing.
            let recv_error = Arc::new(Mutex::new(None));
            let send_errors = Arc::new(Mutex::new(VecDeque::new()));
            let send_evidence = SocketSendErrorEvidence::default();
            let size_rejection = Arc::new(Mutex::new(None));
            let write_stop = SocketIoStop::new();
            let (inbound, read_task) = if fast.is_none() {
                let (in_tx, inbound) = mpsc::channel(inbound_queue);
                let reader = Arc::clone(&conn);
                let read_dropped = Arc::clone(&dropped_rx);
                let pump_filter = src_filter.clone();
                let pump_recv_error = Arc::clone(&recv_error);
                let read_task = tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    // try_send drops on a full queue: the transport retransmits,
                    // same as a full kernel socket buffer upstream.
                    loop {
                        let (n, src) = match reader.read_packet(&mut buf).await {
                            Ok(v) => v,
                            Err(e) => {
                                let io = e.into_io_error("udp endpoint recv");
                                *pump_recv_error
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(meow_common::rebuild_io_error_preserving_type(&io));
                                break;
                            }
                        };
                        // MASQUE-contract source check: a foreign
                        // datagram is dropped here, never occupying an
                        // inbound queue slot.
                        if let Some(filter) = &pump_filter {
                            if !filter.src_matches(src) {
                                continue;
                            }
                        }
                        match in_tx.try_send(buf[..n].to_vec()) {
                            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {
                                note_drop(&read_dropped, "read queue full");
                            }
                        }
                    }
                    let _ = reader.close();
                });
                (Some(Mutex::new(inbound)), Some(read_task))
            } else {
                (None, None)
            };
            let read_abort = read_task
                .as_ref()
                .map(tokio::task::JoinHandle::abort_handle);
            let pending_outbound = Arc::new(AtomicU64::new(0));
            let pending = Arc::clone(&pending_outbound);
            let send_dead = Arc::new(AtomicBool::new(false));
            let pump_send_dead = Arc::clone(&send_dead);
            let pump_send_errors = Arc::clone(&send_errors);
            let pump_send_evidence = send_evidence.clone();
            let pump_size_rejection = Arc::clone(&size_rejection);
            let pump_write_stop = write_stop.clone();
            let writer_conn = Arc::clone(&conn);
            // The completion owner must already be a captured field of the
            // spawned future. Constructing it in the future body instead
            // leaves an abort-before-first-poll with nothing to drop. Its
            // drop starts the front's queue-drain barrier; only that
            // barrier may publish wire quiescence.
            let write_done = WriteStopMark {
                stop: pump_write_stop,
                conn: Arc::clone(&conn),
                runtime: tokio::runtime::Handle::current(),
            };
            let write_task = tokio::spawn(async move {
                let _write_done = write_done;
                while let Some(pkt) = out_rx.recv().await {
                    let packet_len = pkt.len();
                    let result = writer_conn.write_packet(&pkt, &remote).await;
                    match result {
                        Ok(_) => {}
                        Err(e) => {
                            let local_resource = e.is_local_resource_error();
                            let recoverable = e.is_per_packet_payload_budget()
                                || local_resource
                                || e.is_io_kind(io::ErrorKind::WouldBlock)
                                || matches!(&e, meow_common::MeowError::Io(ioe) if is_message_too_large(ioe));
                            let io = e.into_io_error("udp endpoint send");
                            pump_send_evidence.record(
                                meow_common::rebuild_io_error_preserving_type(&io),
                                !recoverable,
                                local_resource,
                            );
                            if is_message_too_large(&io) {
                                let mut retained = pump_size_rejection
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if retained.as_ref().is_none_or(|(len, _)| packet_len < *len) {
                                    *retained = Some((
                                        packet_len,
                                        meow_common::rebuild_io_error_preserving_type(&io),
                                    ));
                                }
                            }
                            let feedback = SocketSendError {
                                packet_len,
                                error: meow_common::rebuild_io_error_preserving_type(&io),
                                terminal: !recoverable,
                            };
                            {
                                let mut queue = pump_send_errors
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if queue.len() < 8 {
                                    queue.push_back(feedback);
                                }
                            }
                            if !recoverable {
                                // A dead writer kills the association,
                                // not merely this direction: close it so
                                // close-aware fronts unblock their read,
                                // and abort the read pump for fronts
                                // whose close is only a control-plane
                                // no-op. The write-stop guard publishes
                                // completion even when either path wedges.
                                pump_send_dead.store(true, Ordering::Release);
                                let _ = writer_conn.close();
                                if let Some(abort) = &read_abort {
                                    abort.abort();
                                }
                                // Release the ordering slot before leaving;
                                // no later fast-path send may overtake even
                                // this failed datagram while it was in flight.
                                pending.fetch_sub(1, Ordering::AcqRel);
                                break;
                            }
                            // A per-packet refusal or transient local
                            // pressure drops that datagram as UDP loss; the
                            // association itself stays usable.
                            pending.fetch_sub(1, Ordering::AcqRel);
                            continue;
                        }
                    }
                    // The datagram is on the wire — release one ordering
                    // slot for the fast path.
                    pending.fetch_sub(1, Ordering::AcqRel);
                }
                let _ = writer_conn.close();
            });

            Self {
                inbound,
                outbound,
                fast,
                remote,
                src_filter,
                full_policy,
                pending_outbound,
                send_dead,
                recv_dead: AtomicBool::new(false),
                recv_error,
                send_errors,
                send_evidence,
                size_rejection,
                dropped_tx: AtomicU64::new(0),
                dropped_rx,
                read_task,
                write_task,
                write_stop,
                conn,
                local_addr,
            }
        }

        /// Datagrams [`SocketIo::poll_send`] dropped on a full outbound
        /// queue — the counter [`note_drop`] logs, mirroring the hysteria2
        /// driver's `dropped_udp` telemetry.
        #[cfg(test)]
        pub(super) fn dropped_tx(&self) -> u64 {
            self.dropped_tx.load(Ordering::Relaxed)
        }

        /// Datagrams the read pump dropped on a full inbound queue.
        #[cfg(test)]
        pub(super) fn dropped_rx(&self) -> u64 {
            self.dropped_rx.load(Ordering::Relaxed)
        }

        /// `(inbound, outbound)` capacity still available — on a fresh
        /// socket the permit counts are the depths themselves, so the
        /// [`INBOUND_QUEUE`]/[`OUTBOUND_QUEUE`] split is asserted
        /// through them. A poll-capable conn has no inbound queue at
        /// all: 0 there.
        #[cfg(test)]
        pub(super) fn queue_capacities(&self) -> (usize, usize) {
            (
                self.inbound
                    .as_ref()
                    .map_or(0, |rx| rx.lock().unwrap().capacity()),
                self.outbound.capacity(),
            )
        }

        /// Whether the conn brought a synchronous-poll view — the send
        /// fast path and the absence of a read pump hinge on it.
        #[cfg(test)]
        pub(super) fn fast_capable(&self) -> bool {
            self.fast.is_some()
        }

        /// Whether the read pump was spawned (i.e. the conn could not
        /// poll and got the queue bridge).
        #[cfg(test)]
        pub(super) fn has_read_pump(&self) -> bool {
            self.read_task.is_some()
        }

        /// Datagrams the queue+write pump still owe the wire — the
        /// ordering gate the send fast path checks.
        #[cfg(test)]
        pub(super) fn pending_outbound(&self) -> u64 {
            self.pending_outbound.load(Ordering::Relaxed)
        }

        fn poll_send_inner(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if self.send_dead.load(Ordering::Relaxed) {
                return Poll::Ready(Err(terminal_send_error_or_closed(&self.send_evidence)));
            }
            // Inline send: only while nothing sits between this datagram
            // and the wire — a queued or in-flight write must land first
            // (wire order), so `pending_outbound == 0` is the gate.
            if let Some(fast) = &self.fast {
                if self.pending_outbound.load(Ordering::Acquire) == 0 {
                    match fast.poll_write_packet(cx, buf, &self.remote) {
                        Poll::Ready(Ok(n)) => return Poll::Ready(Ok(n)),
                        Poll::Ready(Err(e)) => {
                            let local_resource = e.is_local_resource_error();
                            let recoverable = e.is_per_packet_payload_budget()
                                || local_resource
                                || e.is_io_kind(io::ErrorKind::WouldBlock)
                                || matches!(&e, meow_common::MeowError::Io(ioe) if is_message_too_large(ioe));
                            let io = e.into_io_error("udp endpoint send");
                            if !recoverable {
                                self.send_evidence.record(
                                    meow_common::rebuild_io_error_preserving_type(&io),
                                    true,
                                    local_resource,
                                );
                                self.send_dead.store(true, Ordering::Relaxed);
                                let _ = fast.close();
                                self.write_task.abort();
                            }
                            return Poll::Ready(Err(io));
                        }
                        Poll::Pending => {}
                    }
                }
            }
            // A full queue is congestion, not a dead socket.
            if self.outbound.capacity() == 0 && !self.outbound.is_closed() {
                if self.full_policy == FullQueuePolicy::RetryableCongestion {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "packet conn write queue full",
                    )));
                }
                note_drop(&self.dropped_tx, "write queue full");
                return Poll::Ready(Ok(buf.len()));
            }
            self.pending_outbound.fetch_add(1, Ordering::AcqRel);
            match self.outbound.try_send(buf.to_vec()) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.pending_outbound.fetch_sub(1, Ordering::AcqRel);
                    if self.full_policy == FullQueuePolicy::RetryableCongestion {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "packet conn write queue full",
                        )));
                    }
                    note_drop(&self.dropped_tx, "write queue full");
                    Poll::Ready(Ok(buf.len()))
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.pending_outbound.fetch_sub(1, Ordering::AcqRel);
                    Poll::Ready(Err(terminal_send_error_or_closed(&self.send_evidence)))
                }
            }
        }
    }

    struct WriteStopMark {
        stop: SocketIoStop,
        conn: Arc<dyn meow_common::ProxyPacketConn>,
        runtime: tokio::runtime::Handle,
    }

    impl Drop for WriteStopMark {
        fn drop(&mut self) {
            let _ = self.conn.close();
            let conn = Arc::clone(&self.conn);
            let stop = self.stop.clone();
            self.runtime.spawn(async move {
                conn.writes_quiesced().await;
                stop.mark();
            });
        }
    }

    /// Count a dropped datagram, logging at powers of two — the same
    /// telemetry shape as hysteria2's `note_drop` (`udp.rs`): a saturated
    /// association stays observable without flooding, and the counter is
    /// scoped to one socket so a busy flow cannot mask a quiet one's drops.
    fn note_drop(dropped: &AtomicU64, reason: impl std::fmt::Display) {
        let n = dropped.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if n.is_power_of_two() {
            tracing::debug!(
                dropped = n,
                "packet conn socket: datagram dropped ({reason})"
            );
        }
    }

    #[cfg(unix)]
    fn is_message_too_large(e: &io::Error) -> bool {
        e.raw_os_error() == Some(libc::EMSGSIZE)
    }

    #[cfg(windows)]
    fn is_message_too_large(e: &io::Error) -> bool {
        e.raw_os_error() == Some(10040)
    }

    #[cfg(not(any(unix, windows)))]
    fn is_message_too_large(_: &io::Error) -> bool {
        false
    }

    fn stored_or_closed(slot: &Mutex<Option<io::Error>>) -> io::Error {
        slot.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or_else(closed, meow_common::rebuild_io_error_preserving_type)
    }

    fn terminal_send_error_or_closed(evidence: &SocketSendErrorEvidence) -> io::Error {
        evidence.terminal().map_or_else(closed, |error| {
            meow_common::rebuild_io_error_preserving_type(&error)
        })
    }

    impl SocketIo for PacketConnSocket {
        fn poll_send(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.poll_send_inner(cx, buf)
        }

        fn poll_recv(
            &mut self,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if let Some(fast) = &self.fast {
                // No read pump on this conn — the socket itself is the
                // only reader. `Pending` is the kernel socket's own
                // not-ready; `Ready(Err)` is terminal like the pump's
                // exit was.
                if self.recv_dead.load(Ordering::Relaxed) {
                    return Poll::Ready(Err(stored_or_closed(&self.recv_error)));
                }
                // Datagram semantics: an oversized packet truncates —
                // the queued path's `min(remaining)` cut, kept.
                // Foreign-packet filtering counts as receive work:
                // each drop consumes one iteration of a hard per-call
                // cap, so a foreign flood can neither reach the QUIC
                // endpoint nor spin the driver's round unbounded — the
                // cap consumed, the round moves on and later polls
                // resume where the kernel queue continues.
                let mut foreign_budget = 8u32;
                loop {
                    match fast.poll_read_packet(cx, buf.initialize_unfilled()) {
                        Poll::Ready(Ok((n, src))) => {
                            if let Some(filter) = &self.src_filter {
                                if !filter.src_matches(src) {
                                    foreign_budget -= 1;
                                    if foreign_budget == 0 {
                                        // Re-schedule immediately: we stopped
                                        // early on a budget cap while more
                                        // packets may still be queued in the
                                        // kernel without having seen Pending.
                                        cx.waker().wake_by_ref();
                                        return Poll::Pending;
                                    }
                                    continue;
                                }
                            }
                            let n = n.min(buf.remaining());
                            buf.advance(n);
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Err(e)) => {
                            let io = e.into_io_error("udp endpoint recv");
                            *self
                                .recv_error
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(meow_common::rebuild_io_error_preserving_type(&io));
                            self.recv_dead.store(true, Ordering::Relaxed);
                            let _ = fast.close();
                            return Poll::Ready(Err(io));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
            match self
                .inbound
                .as_mut()
                .expect("an async conn always has an inbound queue")
                .get_mut()
                .unwrap()
                .poll_recv(cx)
            {
                // Datagram semantics: an oversized packet truncates.
                Poll::Ready(Some(pkt)) => {
                    let n = pkt.len().min(buf.remaining());
                    buf.put_slice(&pkt[..n]);
                    Poll::Ready(Ok(()))
                }
                // The read pump exited — surface the causal error rather
                // than the channel-close BrokenPipe it provoked.
                Poll::Ready(None) => Poll::Ready(Err(stored_or_closed(&self.recv_error))),
                Poll::Pending => Poll::Pending,
            }
        }

        fn take_send_error(&mut self) -> Option<SocketSendError> {
            self.send_errors
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front()
        }

        fn take_size_rejection(&mut self) -> Option<SocketSendError> {
            let taken = self
                .size_rejection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            taken.map(|(packet_len, error)| SocketSendError {
                packet_len,
                error,
                terminal: false,
            })
        }

        fn write_stop(&self) -> Option<SocketIoStop> {
            Some(self.write_stop.clone())
        }

        fn terminal_send_error(&self) -> Option<io::Error> {
            self.send_evidence
                .terminal()
                .map(|error| meow_common::rebuild_io_error_preserving_type(&error))
        }

        fn send_error_evidence(&self) -> Option<SocketSendErrorEvidence> {
            Some(self.send_evidence.clone())
        }

        fn close(&mut self) {
            if let Some(task) = &self.read_task {
                task.abort();
            }
            self.write_task.abort();
            let _ = self.conn.close();
        }

        /// The association's own `local_addr()` — quiche stamps it as this
        /// path's `to` on the hysteria2 / trusttunnel-h3 injection paths.
        fn local_addr_hint(&self) -> Option<SocketAddr> {
            self.local_addr
        }

        /// Every injected endpoint carries a front proxy's per-packet
        /// encapsulation, so the stock 1452 QUIC ceiling would fragment —
        /// report [`FRONT_PATH_MTU`].
        fn mtu_hint(&self) -> Option<usize> {
            Some(FRONT_PATH_MTU)
        }
    }

    fn closed() -> io::Error {
        io::Error::new(io::ErrorKind::BrokenPipe, "udp endpoint closed")
    }
}

#[cfg(any(
    feature = "kcptun",
    feature = "hysteria2",
    feature = "tuic",
    feature = "trusttunnel-h3",
    feature = "xhttp-h3",
    feature = "masque"
))]
pub(crate) use packet_conn_socket::PacketConnSocket;

/// Add the front hop of a `dialer-proxy` dial to the current connection's
/// notes, e.g. `Dialing ss.example.com:8443 via dialer-proxy fast → HK-01
/// (Vless)`. The tunnel's policy path ends at the outbound that owns the
/// `dialer-proxy`, so without this note a connection never shows which
/// member of the dialer group carried it. `metadata` must be what the
/// front's groups select with on the dial that follows.
pub(crate) fn note_front_hop(
    front: &Arc<dyn Proxy>,
    server: impl fmt::Display,
    metadata: &Metadata,
) {
    let udp = if metadata.network == Network::Udp {
        " over UDP"
    } else {
        ""
    };
    conn_note!(
        Dial,
        "Dialing {server}{udp} via dialer-proxy {}",
        FrontHopPath { front, metadata }
    );
}

/// `fast → HK-01 (Vless)`: the dialer, each group's pick, then the leaf's
/// type.
struct FrontHopPath<'a> {
    front: &'a Arc<dyn Proxy>,
    metadata: &'a Metadata,
}

impl fmt::Display for FrontHopPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.front.name())?;
        let mut leaf = Arc::clone(self.front);
        for next in front_hop_picks(self.front, self.metadata) {
            write!(f, " → {}", next.name())?;
            leaf = next;
        }
        write!(f, " ({})", leaf.adapter_type())
    }
}

/// The members `front`'s groups pick for `metadata`, outermost first; none
/// for a leaf front. Like the tunnel's policy path it peeks
/// `unwrap_proxy(metadata, false)`, which names the member the dial about to
/// start takes without advancing round-robin counters or recording group use.
fn front_hop_picks<'a>(
    front: &Arc<dyn Proxy>,
    metadata: &'a Metadata,
) -> impl Iterator<Item = Arc<dyn Proxy>> + 'a {
    let mut leaf = Arc::clone(front);
    std::iter::from_fn(move || {
        let next = leaf.unwrap_proxy(metadata, false)?;
        if Arc::ptr_eq(&leaf, &next) {
            return None;
        }
        leaf = Arc::clone(&next);
        Some(next)
    })
    // Config groups are acyclic (`reject_group_membership_cycles`); the
    // bound only guards hand-built registries, as the tunnel's walk does.
    .take(MAX_DIALER_CHAIN_DEPTH)
}

fn is_non_carrying_adapter(adapter_type: AdapterType) -> bool {
    matches!(
        adapter_type,
        AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule
            | AdapterType::Rematch
    )
}

/// Look up the traffic counters for `carrier`, returning `None` for
/// non-carrying control/rejection adapters (REJECT, PASS, REMATCH).
pub(crate) fn hop_traffic_counters(
    carrier: &Arc<dyn Proxy>,
    traffic: Option<&dyn ProxyTrafficSource>,
) -> Option<Arc<ProxyTraffic>> {
    if is_non_carrying_adapter(carrier.adapter_type()) {
        return None;
    }
    traffic?.proxy_counters(carrier.name())
}

/// The member a hop dialed through `front` for `metadata` takes, the one
/// [`note_front_hop`] names: the last pick of `front`'s groups, or `front`
/// when it is no group. `None` for a pick that sends nothing (REJECT,
/// PASS) — a rematch control outbound included (issue #974): its dial
/// fails closed at the leaf and nothing is charged to it.
pub(crate) fn front_hop_carrier(
    front: &Arc<dyn Proxy>,
    metadata: &Metadata,
) -> Option<Arc<dyn Proxy>> {
    let leaf = front_hop_picks(front, metadata)
        .last()
        .unwrap_or_else(|| Arc::clone(front));
    (!is_non_carrying_adapter(leaf.adapter_type())).then_some(leaf)
}

/// `conn` counting into `counters`, when there are any.
pub(crate) fn count_hop(
    conn: Box<dyn ProxyConn>,
    counters: Option<Arc<ProxyTraffic>>,
) -> Box<dyn ProxyConn> {
    match counters {
        Some(traffic) => Box::new(CountedHopConn::new(conn, traffic)),
        None => conn,
    }
}

#[cfg(any(test, feature = "ss"))]
pub(crate) fn stream_write_bytes(
    stream: &mut dyn meow_transport::Stream,
) -> Option<&mut dyn meow_common::WriteBytes> {
    let any = stream.as_any_mut();
    if any.is::<ConnStream>() {
        return any
            .downcast_mut::<ConnStream>()
            .and_then(|conn| conn.0.write_bytes());
    }
    if any.is::<Box<dyn ProxyConn>>() {
        return any
            .downcast_mut::<Box<dyn ProxyConn>>()
            .and_then(|conn| conn.write_bytes());
    }
    None
}

#[cfg(feature = "ss")]
pub(crate) fn can_split_dialed_stream(stream: &dyn meow_transport::Stream) -> bool {
    let any = stream.as_any();
    if let Some(conn) = any.downcast_ref::<ConnStream>() {
        return conn.can_split();
    }
    if let Some(conn) = any.downcast_ref::<Box<dyn ProxyConn>>() {
        return conn.can_split();
    }
    meow_transport::can_split_stream(stream)
}

#[cfg(feature = "ss")]
pub(crate) fn try_split_dialed_stream(
    stream: Box<dyn meow_transport::Stream>,
) -> Option<meow_common::SplitConn> {
    if (*stream).as_any().is::<ConnStream>() {
        let conn = <dyn meow_transport::Stream>::into_any(stream)
            .downcast::<ConnStream>()
            .expect("checked ConnStream TypeId");
        return conn.into_split();
    }
    if (*stream).as_any().is::<Box<dyn ProxyConn>>() {
        let conn = <dyn meow_transport::Stream>::into_any(stream)
            .downcast::<Box<dyn ProxyConn>>()
            .expect("checked Box<dyn ProxyConn> TypeId");
        return (*conn).into_split();
    }
    let (r, w) = meow_transport::try_split_stream(stream).ok()?;
    Some((
        Box::new(r),
        Box::new(crate::stream_conn::TransportWriteHalf(w)),
    ))
}

/// Build the `Metadata` for a chained front-hop dial by `host`/`port`.
///
/// An IP-literal `host` becomes a typed `dst_ip` so the front proxy encodes
/// an IP address rather than a domain name that happens to look like one.
/// `conn_type` is explicit `Inner`: `Metadata::default()` would yield
/// `ConnType::Http` (the first enum variant), but this is an internal
/// chained-relay dial — the front proxy's rules, /connections list, and
/// stats must not classify it as an HTTP inbound.
///
/// `internal` carries the caller's usage-accounting marker through the
/// reconstruction — otherwise a probe or fetch chained through
/// `dialer-proxy` would reach a lazy front-hop group as ordinary `Inner`
/// traffic and be counted as use, keeping the group's probe loop awake
/// forever (issue #555).
/// What a hop to `host:port` over `network` hands the front:
/// [`inner_dial_metadata`] for TCP, the metadata
/// [`TcpDialer::dial_udp_conn`] builds for a UDP association to it.
fn front_hop_metadata(host: &str, port: u16, network: Network) -> Metadata {
    Metadata {
        network,
        ..inner_dial_metadata(host, port, false)
    }
}

fn inner_dial_metadata(host: &str, port: u16, internal: bool) -> Metadata {
    // Bracketed IPv6 literals (`server: "[::1]"`) fold to the typed
    // address too — a bare `parse` would leave them in `host`, where the
    // front hop treats them as a domain that cannot resolve (issue #701).
    match meow_common::metadata_ip_literal(host) {
        Some(ip) => Metadata {
            network: Network::Tcp,
            conn_type: ConnType::Inner,
            dst_ip: Some(ip),
            dst_port: port,
            internal,
            ..Default::default()
        },
        None => Metadata {
            network: Network::Tcp,
            conn_type: ConnType::Inner,
            host: host.into(),
            dst_port: port,
            internal,
            ..Default::default()
        },
    }
}

/// Same as [`inner_dial_metadata`] for a typed `SocketAddr`: carries the
/// literal in `dst_ip` rather than rendering it into `host`, so adapters
/// emit an IP-typed address — what mihomo does and what SOCKS5/Trojan/VLESS
/// address encoding expects.
fn inner_dial_metadata_at(addr: SocketAddr, internal: bool) -> Metadata {
    Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Inner,
        dst_ip: Some(addr.ip()),
        dst_port: addr.port(),
        internal,
        ..Default::default()
    }
}

impl ProxyDialer {
    /// Build the `Metadata` handed to the front's `dial_udp`.
    ///
    /// - `client_context == None` (the default for injected `dialer-proxy`
    ///   outbounds): infrastructure traffic to a configured proxy server —
    ///   stamped `ConnType::Inner` so local front proxies are not blocked by
    ///   untrusted-inbound SSRF guards.
    /// - `client_context == Some(client)` (transparent `DialerProxyAdapter`
    ///   forwarding an end-user UDP flow): preserves the client's origin and
    ///   security policy fields (`conn_type`, `src_ip`, `local_origin`,
    ///   `disallow_private`, …) while replacing only the destination with
    ///   `remote`, so a direct-class front enforces `allow-inbound-loopback`
    ///   and `disallow-inbound-private` identically to the TCP relay path.
    #[inline(never)]
    fn udp_dial_metadata(
        remote: &UdpTarget,
        internal: bool,
        client_context: Option<&Metadata>,
    ) -> Metadata {
        let mut meta = match client_context {
            Some(client) => {
                let mut m = client.clone();
                m.network = Network::Udp;
                m.host = SmolStr::default();
                m.dst_ip = None;
                m.internal = internal;
                m
            }
            None => Metadata {
                network: Network::Udp,
                conn_type: ConnType::Inner,
                internal,
                ..Default::default()
            },
        };
        match remote {
            UdpTarget::Addr(addr) => {
                meta.dst_ip = Some(addr.ip());
                meta.dst_port = addr.port();
            }
            UdpTarget::Name { host, port } => {
                if let Some(ip) = meow_common::metadata_ip_literal(host) {
                    meta.dst_ip = Some(ip);
                } else {
                    meta.host = host.clone();
                }
                meta.dst_port = *port;
            }
        }
        meta
    }

    async fn dial_udp_conn_dispatch_with_context(
        &self,
        remote: UdpTarget,
        internal: bool,
        client_context: Option<&Metadata>,
    ) -> io::Result<UdpDialDispatch> {
        let meta = Self::udp_dial_metadata(&remote, internal, client_context);
        let inner = async move {
            let udp_dial_guard = crate::group::enter_udp_front_dial(&self.proxy);
            // Capability errors keep their class across the `io::Error`
            // boundary so the adapter can reconstitute `NotSupported`, and
            // `MeowError::Io` chains pass their errno through — a UDP-less
            // front or local fd exhaustion must not cost the member its
            // health (issues #663/#668).
            note_front_hop(&self.proxy, meta.remote_address(), &meta);
            let conn = self
                .proxy
                .dial_udp(&meta)
                .await
                .map_err(|e| e.into_io_error("dialer-proxy udp"))?;
            let facts =
                udp_dial_guard
                    .commit()
                    .unwrap_or_else(|| crate::group::UdpFrontDialFacts {
                        carrier: Arc::clone(&self.proxy),
                        path: vec![Arc::clone(&self.proxy)],
                        transparent_child: false,
                    });
            let counters = (!facts.transparent_child)
                .then_some(&facts.carrier)
                .and_then(|carrier| hop_traffic_counters(carrier, self.traffic.as_deref()));
            let conn = match counters {
                Some(traffic) => {
                    Arc::new(CountedHopPacketConn::new(conn, traffic)) as Arc<dyn ProxyPacketConn>
                }
                None => Arc::from(conn),
            };
            Ok(UdpDialDispatch {
                conn,
                carrier: Some(facts.carrier),
                path: facts.path,
                transparent: facts.transparent_child,
            })
        };
        crate::group::inherit_or_scope_udp_front_lease(inner).await
    }
}

#[async_trait]
impl TcpDialer for ProxyDialer {
    async fn dial(&self, host: &str, port: u16, internal: bool) -> io::Result<Box<dyn Stream>> {
        self.dial_metadata(inner_dial_metadata(host, port, internal))
            .await
    }

    async fn dial_addr(&self, addr: SocketAddr, internal: bool) -> io::Result<Box<dyn Stream>> {
        self.dial_metadata(inner_dial_metadata_at(addr, internal))
            .await
    }

    fn is_proxy(&self) -> bool {
        true
    }

    fn front_proxy(&self) -> Option<Arc<dyn Proxy>> {
        Some(Arc::clone(&self.proxy))
    }

    fn front_hop(&self, host: &str, port: u16, network: Network) -> Option<Arc<dyn Proxy>> {
        front_hop_carrier(&self.proxy, &front_hop_metadata(host, port, network))
    }

    async fn dial_udp_conn(
        &self,
        remote: UdpTarget,
        internal: bool,
    ) -> io::Result<Arc<dyn ProxyPacketConn>> {
        self.dial_udp_conn_dispatch(remote, internal)
            .await
            .map(|dispatch| dispatch.conn)
    }

    async fn dial_udp_conn_dispatch(
        &self,
        remote: UdpTarget,
        internal: bool,
    ) -> io::Result<UdpDialDispatch> {
        self.dial_udp_conn_dispatch_with_context(remote, internal, None)
            .await
    }

    fn supports_udp(&self) -> bool {
        // Point-in-time snapshot: a group front reports its live
        // selection's capability, so `dial_udp_conn` remains the
        // authoritative gate. Guarded the same way `NamedProxyDialer` is —
        // every in-tree `ProxyDialer` is ephemeral under a named frame, but
        // `ProxyDialer::new` is `pub` and an embedder could inject one where
        // the front group resolves back to the caller's own adapter.
        let Some(_depth) = SupportsUdpDepth::enter() else {
            return false;
        };
        self.proxy.support_udp()
    }

    #[cfg(feature = "kcptun")]
    async fn dial_udp_endpoint(
        &self,
        remote: SocketAddr,
    ) -> io::Result<Box<dyn meow_transport::kcptun::SocketIo>> {
        // `internal` stays false by the same rule as mux session
        // establishment: the pooled kcptun session is the ONLY dial signal
        // a lazy front hop sees for this chain — per-stream `open_stream`
        // calls never re-dial while a session lives — so marking it
        // internal would leave the front hop permanently "unused" while
        // user traffic flows (issue #555 boundary).
        let target = UdpTarget::Addr(remote);
        let conn = self.dial_udp_conn(target.clone(), false).await?;
        Ok(Box::new(PacketConnSocket::new_source_filtered(
            conn, remote, target,
        )))
    }
}

/// An immutable snapshot of a finished config build, shared with every
/// `dialer-proxy` bound from it.
pub type ProxySnapshot = Arc<HashMap<SmolStr, Arc<dyn Proxy>>>;

/// Shared cell a [`ProxyRegistry`] publishes into and [`DialerTarget`]s
/// resolve through. The cell is the *generation anchor*: keeping it alive
/// keeps the published snapshot — and every adapter inside it — alive.
#[derive(Default)]
pub struct RegistryCell {
    proxies: RwLock<Option<ProxySnapshot>>,
    /// See [`ProxyRegistry::count_traffic_into`]. Weak because a registry
    /// can outlive the tunnel that installed it: provider fetch contexts
    /// keep clones.
    traffic: RwLock<Option<Weak<dyn ProxyTrafficSource>>>,
}

/// The proxies built from one config, published when the build completes and
/// consulted by name on every chained dial.
///
/// mihomo resolves `dialer-proxy` the same way (`component/proxydialer/byname.go`).
/// Capturing the front proxy as an `Arc` while the config is still being built
/// freezes a stale entry instead: proxy groups clone their members before the
/// dialer pass replaces them, and a group-valued dialer does not exist yet when
/// the outbound chaining through it is built (issue #513).
///
/// # Ownership (issue #533)
///
/// [`DialerTarget`] holds the cell **weakly** — a strong edge would close
/// `registry → snapshot → adapter → registry` into a reference cycle that
/// leaks every superseded route generation. Whoever retains adapters built
/// from a build must therefore also retain this handle for as long as those
/// adapters may dial: the tunnel keeps it inside `RouteTable`, and provider
/// fetch contexts keep a clone so a retained download adapter still resolves
/// its front hop after later rebuilds. When the last handle drops, chained
/// adapters of that generation fail closed at dial time.
#[derive(Clone, Default)]
pub struct ProxyRegistry {
    cell: Arc<RegistryCell>,
}

impl ProxyRegistry {
    /// Publish the finished registry. Called once per config build, after every
    /// leaf proxy and group exists; a rebuild publishes into its own registry,
    /// so adapters from a previous config keep resolving their own snapshot.
    pub fn publish(&self, proxies: ProxySnapshot) {
        // Swap under the lock but drop the superseded snapshot — which runs
        // every adapter destructor — outside it.
        let old = self.cell.proxies.write().replace(proxies);
        drop(old);
    }

    /// Count the bytes every `dialer-proxy` hop dialed through this registry
    /// carries into `traffic`, under the front member that carries them.
    /// The tunnel installs its statistics when it takes the registry; the
    /// latest call wins.
    pub fn count_traffic_into(&self, traffic: Weak<dyn ProxyTrafficSource>) {
        *self.cell.traffic.write() = Some(traffic);
    }

    /// The weak edge [`DialerTarget`] stores. An upgrade succeeds only while
    /// some [`ProxyRegistry`] clone still owns the cell.
    pub fn downgrade(&self) -> Weak<RegistryCell> {
        Arc::downgrade(&self.cell)
    }

    /// Resolve `name` against the currently published snapshot — `None` when
    /// no generation has been published yet or the name is absent. For
    /// one-shot lookups (provider `proxy:` / subscription fetches); adapters
    /// that dial repeatedly keep a [`DialerTarget`] instead.
    pub fn resolve_name(&self, name: &str) -> Option<Arc<dyn Proxy>> {
        self.cell
            .proxies
            .read()
            .as_ref()
            .and_then(|map| map.get(name).cloned())
    }
}

impl std::fmt::Debug for ProxyRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The snapshot holds `Arc<dyn Proxy>` handles — not Debug — so report
        // only whether a generation is published, not its contents.
        f.debug_struct("ProxyRegistry")
            .field("published", &self.cell.proxies.read().is_some())
            .finish()
    }
}

/// The front hop of a `dialer-proxy` chain, addressed by name.
#[derive(Clone)]
pub struct DialerTarget {
    name: SmolStr,
    registry: Weak<RegistryCell>,
}

impl DialerTarget {
    pub fn new(name: impl Into<SmolStr>, registry: &ProxyRegistry) -> Self {
        Self {
            name: name.into(),
            registry: registry.downgrade(),
        }
    }

    /// Registry key of the front proxy, as written in the config.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `None` when the registry generation is gone, has not been published
    /// yet, or no longer holds the name. Callers must fail loudly — falling
    /// back to a direct dial would leak past a chain the user configured for
    /// policy reasons.
    pub fn resolve(&self) -> Option<Arc<dyn Proxy>> {
        self.registry.upgrade().and_then(|cell| {
            cell.proxies
                .read()
                .as_ref()
                .and_then(|map| map.get(&self.name).cloned())
        })
    }

    /// Where hops through this target count their bytes: `None` until a
    /// tunnel installs its statistics, and once it or the generation is gone.
    pub fn traffic(&self) -> Option<Arc<dyn ProxyTrafficSource>> {
        let cell = self.registry.upgrade()?;
        let traffic = cell.traffic.read().as_ref().and_then(Weak::upgrade);
        traffic
    }

    /// Error for an unresolvable target, worded for the two error types the
    /// chained dial paths report through. Distinguishes a name absent from a
    /// live registry (config names a nonexistent hop — a config bug) from a
    /// dropped generation (the route table that owned the cell was swapped —
    /// a reload crossed an in-flight dial, issue #533).
    pub fn missing_error(&self) -> String {
        if self.registry.upgrade().is_none() {
            format!(
                "dialer-proxy '{}': registry generation dropped (config reloaded mid-dial)",
                self.name
            )
        } else {
            format!("dialer-proxy '{}' is not in the proxy registry", self.name)
        }
    }
}

/// [`TcpDialer`] for a `dialer-proxy` front hop that is resolved by name at
/// dial time. Equivalent to mihomo's `proxydialer.NewByNameDialer`.
pub struct NamedProxyDialer {
    target: DialerTarget,
    /// The outbound this dialer belongs to. The front's automatic groups
    /// remember it per target, so the health check can probe the chain
    /// through it (see [`meow_common::chain_health`]).
    owner: Option<SmolStr>,
}

impl NamedProxyDialer {
    pub fn new(target: DialerTarget) -> Self {
        Self {
            target,
            owner: None,
        }
    }

    /// Name the outbound that dials through this dialer.
    #[must_use]
    pub fn owned_by(mut self, owner: impl Into<SmolStr>) -> Self {
        self.owner = Some(owner.into());
        self
    }

    /// The front hop, counting into the statistics of the tunnel that owns
    /// this generation. A group dialling the outbound learns the front (see
    /// [`crate::group::dialled_through`]).
    fn front(&self) -> io::Result<ProxyDialer> {
        let front = self
            .target
            .resolve()
            .ok_or_else(|| io::Error::other(self.target.missing_error()))?;
        crate::group::dialled_through(&front);
        Ok(ProxyDialer::new(front).counting_into(self.target.traffic()))
    }

    async fn dial_front(&self, meta: Metadata) -> io::Result<Box<dyn Stream>> {
        let result = self.front()?.dial_metadata(meta).await;
        self.judge_front(&result);
        result
    }

    /// A front hop through an automatic group that failed while the group
    /// still has a live member besides the one it took is the group's
    /// failure, not the outbound's; see [`crate::group::front_hop_failed`].
    /// A single front, or a group with nothing else left alive, is the
    /// outbound's only way out. A failure the group puts down to the
    /// server (see [`blame_front_hop`]) is the outbound's too.
    fn judge_front<T>(&self, result: &io::Result<T>) {
        let Err(err) = result else {
            return;
        };
        if MeowError::io_local_resource_error(err) {
            return;
        }
        if self
            .target
            .resolve()
            .and_then(crate::group::active_chain_front)
            .is_some_and(|front| {
                let is_carrier = front_pick_is_carrier(&front);
                let blame = blame_front_hop(&front);
                !is_carrier && blame == Blame::Member && has_live_member(&front)
            })
        {
            crate::group::front_hop_failed();
        }
    }
}

/// Whether the member the front group just picked is already the established
/// carrier for the front hop's target: matching [`FrontHopVerdict::settle`],
/// a carrier failing to reach its server counts against the chained outbound
/// rather than excusing it.
fn front_pick_is_carrier(front: &Arc<dyn Proxy>) -> bool {
    let (Some(health), Some(member)) = (front.chain_health(), crate::group::last_pick()) else {
        return false;
    };
    if member.chain_health().is_some() {
        return false;
    }
    FRONT_HOP
        .try_with(|hop| health.carrier(&hop.target).as_deref() == Some(member.name()))
        .unwrap_or(false)
}

/// Record a failed front hop through `front` in its chain health, for the
/// member it took, and say who it is put down to
/// ([`meow_common::ChainHealth::blame`]). The member, unless the group
/// keeps verdicts and the hop has a target (and not through a member that
/// is an automatic group itself, which keeps its own). A member the group
/// took with every usable one blocked for the target
/// ([`FrontHop::last_resort`]) puts it down to the target.
fn blame_front_hop(front: &Arc<dyn Proxy>) -> Blame {
    let (Some(health), Some(member)) = (front.chain_health(), crate::group::last_pick()) else {
        return Blame::Member;
    };
    if member.chain_health().is_some() {
        return Blame::Member;
    }
    FRONT_HOP
        .try_with(|hop| {
            let blame = health.blame(&hop.target, member.name());
            if hop.last_resort.get() {
                Blame::Target
            } else {
                blame
            }
        })
        .unwrap_or(Blame::Member)
}

/// Whether `front` is an automatic group with a live member other than the
/// one the failed dial took: the member stays alive until the group's
/// failure tracker gives up on it, and while it is the only one left, the
/// outbound has no other way out. Not the group's own `alive()`: a url-test
/// group answers for its last pick until it picks again, and that pick may
/// be the member that just failed.
fn has_live_member(front: &Arc<dyn Proxy>) -> bool {
    front.chain_health().is_some()
        && front.member_proxies().is_some_and(|members| {
            members
                .iter()
                .any(|m| m.alive() && !crate::group::last_pick_is(m.name()))
        })
}

tokio::task_local! {
    /// Set while a by-name `dialer-proxy` front hop is dialled over TCP.
    /// The scope ends when the front hop's stream is returned, before the
    /// chained protocol's handshake.
    static FRONT_HOP: FrontHop;
}

/// A `dialer-proxy` front hop being dialled on the current task.
#[derive(Clone)]
pub(crate) struct FrontHop {
    /// The server the front hop connects to.
    pub(crate) target: ChainTarget,
    /// Network of this front-hop dial (`Tcp` vs `Udp`). Only TCP front hops
    /// activate `ChainHealth` selection overrides; both TCP and UDP use
    /// `target` for `blame_front_hop` so repeated failures across
    /// `BLAMED_MEMBERS` converge to `Blame::Target`.
    pub(crate) network: Network,
    /// The outbound dialling through the front, when known.
    pub(crate) owner: Option<SmolStr>,
    /// The group dialling the front hop took a member blocked for the
    /// target, which it does only with every usable member blocked.
    /// The target is the likelier fault then, so a failure through that
    /// member counts against the chained outbound. Set by [`note_last_resort`].
    last_resort: Cell<bool>,
}

#[cfg(test)]
impl FrontHop {
    pub(crate) fn tcp(target: ChainTarget) -> Self {
        Self {
            target,
            network: Network::Tcp,
            owner: None,
            last_resort: Cell::new(false),
        }
    }
}

/// The front hop in flight, when a dial for `metadata` is one: a group on
/// the front's path dials with the front hop's own target. Any other dial
/// made while the front hop is set, such as a nested chain's front or a
/// lookup on the way, targets something else and gets `None`.
pub(crate) fn front_hop_for(metadata: &Metadata) -> Option<FrontHop> {
    if metadata.network != Network::Tcp {
        return None;
    }
    FRONT_HOP
        .try_with(|hop| {
            if hop.network != Network::Tcp {
                return None;
            }
            let target = ChainTarget::from_metadata(metadata)?;
            (target == hop.target).then(|| hop.clone())
        })
        .ok()
        .flatten()
}

/// Note whether the member a group took for the front hop in flight is its
/// last resort ([`FrontHop::last_resort`]).
pub(crate) fn note_last_resort(last_resort: bool) {
    let _ = FRONT_HOP.try_with(|hop| hop.last_resort.set(last_resort));
}

/// Whether the member a group took for the front hop in flight is its last
/// resort ([`FrontHop::last_resort`]).
pub(crate) fn front_hop_last_resort() -> bool {
    FRONT_HOP
        .try_with(|hop| hop.last_resort.get())
        .unwrap_or(false)
}

/// Run `f`, a front-hop dial, with [`FRONT_HOP`] set to `hop`.
pub(crate) async fn scoped_front_hop<F: std::future::Future>(
    hop: Option<FrontHop>,
    f: F,
) -> F::Output {
    match hop {
        Some(hop) => FRONT_HOP.scope(hop, f).await,
        None => f.await,
    }
}

tokio::task_local! {
    /// Depth of nested `dialer-proxy` chained dials on the current task.
    ///
    /// Static configs are cycle-checked at build time
    /// (`reject_group_membership_cycles`), but a *provider-sourced* node may
    /// also carry `dialer-proxy`, and group membership over provider slots is
    /// dynamic — `node → dialer G → G selects node` recurses in one task's
    /// poll chain and would exhaust the native stack. The counter lives on
    /// the task rather than in `Metadata` because every hop rebuilds the
    /// metadata it passes down (issue #489).
    static DIALER_CHAIN_DEPTH: usize;
}

/// Bound on nested `dialer-proxy` hops: the chain recurses inside one
/// task's poll chain, so an unbounded chain would exhaust the native
/// stack. 16 is far above any sane front-hop depth.
pub(crate) const MAX_DIALER_CHAIN_DEPTH: usize = 16;

/// How many `dialer-proxy` hops the current dial is nested in.
pub(crate) fn chain_depth() -> usize {
    DIALER_CHAIN_DEPTH.try_with(|d| *d).unwrap_or(0)
}

std::thread_local! {
    /// Depth of nested `supports_udp` resolution on the current thread —
    /// the synchronous counterpart of `DIALER_CHAIN_DEPTH`. A dynamic
    /// `node → group → node` cycle recurses through `front.support_udp()`
    /// with no await point for [`scoped_chain_dial`] to bound, so the sync
    /// capability query needs its own limit.
    static SUPPORTS_UDP_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RAII decrement for [`SUPPORTS_UDP_DEPTH`] — bounds `supports_udp`
/// recursion the way [`scoped_chain_dial`] bounds dial recursion.
struct SupportsUdpDepth;

impl SupportsUdpDepth {
    /// `None` once the chain exceeds [`MAX_DIALER_CHAIN_DEPTH`] (or during
    /// thread-local teardown) — treat as "capability unknown", which is
    /// fail-safe: a cyclic chain can't carry UDP anyway.
    fn enter() -> Option<Self> {
        SUPPORTS_UDP_DEPTH
            .try_with(|d| (d.get() < MAX_DIALER_CHAIN_DEPTH).then(|| d.set(d.get() + 1)))
            .ok()
            .flatten()
            .map(|()| Self)
    }
}

impl Drop for SupportsUdpDepth {
    fn drop(&mut self) {
        let _ = SUPPORTS_UDP_DEPTH.try_with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Run `f` as one nested `dialer-proxy` hop; `over_limit` produces the
/// caller's error type when the chain exceeds [`MAX_DIALER_CHAIN_DEPTH`].
/// Every by-name dial entry point — [`NamedProxyDialer`]'s TCP and UDP
/// endpoint paths and `DialerProxyAdapter`'s relay path — funnels through
/// this so a cycle that only becomes reachable through dynamic group
/// membership degrades to a dial error instead of unbounded same-task
/// recursion.
///
/// Mux-enabled nodes are the one shape that never reaches this guard: the
/// nested dial pends on the session mutex the outer frame holds and
/// surfaces as a session-setup timeout instead — bounded, but diagnosed as
/// a timeout rather than a cycle.
pub(crate) async fn scoped_chain_dial<F, T, E>(
    target_name: &str,
    over_limit: impl FnOnce(&str) -> E,
    f: F,
) -> Result<T, E>
where
    F: std::future::Future<Output = Result<T, E>>,
{
    let depth = chain_depth();
    if depth >= MAX_DIALER_CHAIN_DEPTH {
        return Err(over_limit(target_name));
    }
    DIALER_CHAIN_DEPTH.scope(depth + 1, f).await
}

fn chain_depth_io_error(name: &str) -> io::Error {
    io::Error::other(format!(
        "dialer-proxy '{name}': chain exceeds {MAX_DIALER_CHAIN_DEPTH} hops; \
         a provider member or group is routing the dial back into itself"
    ))
}

impl NamedProxyDialer {
    /// Shared UDP dispatch for both non-transparent injected chains
    /// (`client_context == None`, scoping `FRONT_HOP` on the fixed proxy server
    /// target so repeated failures converge to `Blame::Target`) and transparent
    /// `DialerProxyAdapter` flows (`client_context == Some(client)`, preserving
    /// client origin/SSRF policy fields without scoping `FRONT_HOP` on arbitrary
    /// client UDP destinations so `ChainHealth`'s bounded LRU is never polluted).
    #[inline(never)]
    async fn dial_udp_inner(
        &self,
        remote: UdpTarget,
        internal: bool,
        client_context: Option<&Metadata>,
    ) -> io::Result<UdpDialDispatch> {
        scoped_chain_dial(self.target.name(), chain_depth_io_error, async {
            let hop = client_context.is_none().then(|| FrontHop {
                target: remote.to_chain_target(),
                network: Network::Udp,
                owner: self.owner.clone(),
                last_resort: Cell::new(false),
            });
            scoped_front_hop(hop, async {
                let result = self
                    .front()?
                    .dial_udp_conn_dispatch_with_context(remote, internal, client_context)
                    .await;
                self.judge_front(&result);
                result
            })
            .await
        })
        .await
    }

    /// Transparent UDP dispatch for `DialerProxyAdapter` over a direct-class
    /// inner: preserves the client's origin and SSRF/private-target policy
    /// fields (`conn_type`, `src_ip`, `local_origin`, `disallow_private`) so
    /// a direct front enforces `allow-inbound-loopback` and
    /// `disallow-inbound-private` identically to the TCP relay path.
    pub(crate) async fn dial_udp_conn_dispatch_transparent(
        &self,
        remote: UdpTarget,
        client_meta: &Metadata,
    ) -> io::Result<UdpDialDispatch> {
        self.dial_udp_inner(remote, client_meta.is_internal(), Some(client_meta))
            .await
    }

    async fn dial_inner(&self, meta: Metadata) -> io::Result<Box<dyn Stream>> {
        scoped_chain_dial(self.target.name(), chain_depth_io_error, async {
            let hop = ChainTarget::from_metadata(&meta).map(|target| FrontHop {
                target,
                network: Network::Tcp,
                owner: self.owner.clone(),
                last_resort: Cell::new(false),
            });
            scoped_front_hop(hop, self.dial_front(meta)).await
        })
        .await
    }
}

#[async_trait]
impl TcpDialer for NamedProxyDialer {
    async fn dial(&self, host: &str, port: u16, internal: bool) -> io::Result<Box<dyn Stream>> {
        self.dial_inner(inner_dial_metadata(host, port, internal))
            .await
    }

    async fn dial_addr(&self, addr: SocketAddr, internal: bool) -> io::Result<Box<dyn Stream>> {
        self.dial_inner(inner_dial_metadata_at(addr, internal))
            .await
    }

    fn is_proxy(&self) -> bool {
        true
    }

    fn front_proxy(&self) -> Option<Arc<dyn Proxy>> {
        self.target.resolve()
    }

    fn front_hop(&self, host: &str, port: u16, network: Network) -> Option<Arc<dyn Proxy>> {
        let front = self.target.resolve()?;
        front_hop_carrier(&front, &front_hop_metadata(host, port, network))
    }

    async fn dial_udp_conn(
        &self,
        remote: UdpTarget,
        internal: bool,
    ) -> io::Result<Arc<dyn ProxyPacketConn>> {
        self.dial_udp_conn_dispatch(remote, internal)
            .await
            .map(|dispatch| dispatch.conn)
    }

    async fn dial_udp_conn_dispatch(
        &self,
        remote: UdpTarget,
        internal: bool,
    ) -> io::Result<UdpDialDispatch> {
        // Same guard as `dial_inner`: a UDP-capable node's association
        // setup calls this through the injected dialer, so
        // `node → group → node` cycles recurse here without ever touching
        // `dial`/`dial_addr`.
        self.dial_udp_inner(remote, internal, None).await
    }

    fn supports_udp(&self) -> bool {
        // Depth-bounded like the dial path: a provider-sourced dynamic
        // cycle (`node → group → node`) would otherwise recurse through
        // `front.support_udp()` until the native stack exhausts. The guard
        // lives in `ProxyDialer::supports_udp` so exactly one depth slot is
        // consumed per named hop — and direct `ProxyDialer` injection stays
        // covered too. `false` on overflow is fail-safe: the dial would
        // fail the same guard.
        self.target
            .resolve()
            .is_some_and(|front| ProxyDialer::new(front).supports_udp())
    }

    #[cfg(feature = "kcptun")]
    async fn dial_udp_endpoint(
        &self,
        remote: SocketAddr,
    ) -> io::Result<Box<dyn meow_transport::kcptun::SocketIo>> {
        // Same guard as `dial_inner`: a kcptun node's session setup calls
        // this through the injected dialer, so `node → group → node` cycles
        // recurse here without ever touching `dial`/`dial_addr`.
        scoped_chain_dial(self.target.name(), chain_depth_io_error, async {
            self.front()?.dial_udp_endpoint(remote).await
        })
        .await
    }
}

/// Wrap a `Box<dyn ProxyConn>` as a `meow_transport::Stream`.
///
/// `Stream` requires `Sized + Any`; `Box<dyn ProxyConn>` is `!Sized`, so it
/// cannot use the blanket `Stream` impl.  This newtype forwards
/// `AsyncRead`/`AsyncWrite` through the boxed conn.
///
/// Downcast-based optimizations are unaffected: the transport layers wrap
/// whatever they are handed in their own concrete type (e.g.
/// `RealityTlsStream` holds its inner stream as a `Box<dyn Stream>`), so
/// `as_any_mut()` still sees that outer type and the Reality raw-passthrough
/// shortcut fires the same whether the bottom of the stack is a `TcpStream` or
/// a `ConnStream`.
pub struct ConnStream(pub Box<dyn ProxyConn>);

impl ConnStream {
    #[cfg(feature = "ss")]
    pub(crate) fn can_split(&self) -> bool {
        self.0.can_split()
    }

    #[cfg(feature = "ss")]
    pub(crate) fn into_split(self) -> Option<meow_common::SplitConn> {
        self.0.into_split()
    }
}

impl tokio::io::AsyncRead for ConnStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ConnStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Unpin for ConnStream {}

/// A `dialer-proxy` hop's stream, counting what it carries into the totals
/// of the front member that carries it. Only those: the connection riding
/// the hop is already in the tunnel totals once, as upstream's hop tracker
/// stays out of the manager totals (`pushToManager` false).
struct CountedHopConn {
    conn: Box<dyn ProxyConn>,
    wb_headroom: Option<usize>,
    wb_recycles: bool,
    traffic: Arc<ProxyTraffic>,
}

impl CountedHopConn {
    fn new(mut conn: Box<dyn ProxyConn>, traffic: Arc<ProxyTraffic>) -> Self {
        let (wb_headroom, wb_recycles) = conn.write_bytes().map_or((None, false), |wb| {
            (Some(wb.want_write_headroom()), wb.recycles_write_bufs())
        });
        Self {
            conn,
            wb_headroom,
            wb_recycles,
            traffic,
        }
    }
}

impl tokio::io::AsyncRead for CountedHopConn {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut this.conn).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = poll {
            this.traffic
                .add_download((buf.filled().len() - before) as Int);
        }
        poll
    }
}

impl tokio::io::AsyncWrite for CountedHopConn {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.conn).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = poll {
            this.traffic.add_upload(n as Int);
        }
        poll
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.conn).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = poll {
            this.traffic.add_upload(n as Int);
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.conn.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().conn).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().conn).poll_shutdown(cx)
    }
}

impl meow_common::WriteBytes for CountedHopConn {
    fn poll_write_bytes(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &mut Option<bytes::BytesMut>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(wb) = this.conn.write_bytes() else {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "counted hop inner lost WriteBytes path",
            )));
        };
        let headroom = this.wb_headroom.unwrap_or(0);
        let before = bytes
            .as_ref()
            .map_or(0, |b| b.len().saturating_sub(headroom));
        let poll = std::pin::Pin::new(wb).poll_write_bytes(cx, bytes);
        if matches!(poll, std::task::Poll::Ready(Ok(()))) {
            let after = bytes
                .as_ref()
                .map_or(0, |b| b.len().saturating_sub(headroom));
            let sent = before.saturating_sub(after);
            if sent > 0 {
                this.traffic.add_upload(sent as Int);
            }
        }
        poll
    }

    fn want_write_headroom(&self) -> usize {
        self.wb_headroom.unwrap_or(0)
    }

    fn take_write_buf(&mut self, min_cap: usize) -> Option<bytes::BytesMut> {
        self.conn
            .write_bytes()
            .and_then(|wb| wb.take_write_buf(min_cap))
    }

    fn recycles_write_bufs(&self) -> bool {
        self.wb_recycles
    }
}

impl ProxyConn for CountedHopConn {
    fn open_observation(&self) -> Option<&meow_common::conn::OpenObservation> {
        self.conn.open_observation()
    }

    fn remote_destination(&self) -> String {
        self.conn.remote_destination()
    }

    fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
        self.wb_headroom
            .map(|_| self as &mut dyn meow_common::WriteBytes)
    }

    fn preferred_bulk_write_size(&self) -> Option<usize> {
        self.conn.preferred_bulk_write_size()
    }

    fn can_split(&self) -> bool {
        self.conn.can_split()
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        let (r, w) = self.conn.into_split()?;
        let read_traffic = Arc::clone(&self.traffic);
        Some((
            Box::new(CountedHopReadHalf {
                inner: r,
                traffic: read_traffic,
            }),
            Box::new(CountedHopWriteHalf::new(w, self.traffic)),
        ))
    }
}

struct CountedHopReadHalf {
    inner: Box<dyn meow_common::ConnReadHalf>,
    traffic: Arc<ProxyTraffic>,
}

impl tokio::io::AsyncRead for CountedHopReadHalf {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = poll {
            this.traffic
                .add_download((buf.filled().len() - before) as Int);
        }
        poll
    }
}

struct CountedHopWriteHalf {
    inner: Box<dyn meow_common::ConnWriteHalf>,
    wb_headroom: Option<usize>,
    wb_recycles: bool,
    traffic: Arc<ProxyTraffic>,
}

impl CountedHopWriteHalf {
    fn new(mut inner: Box<dyn meow_common::ConnWriteHalf>, traffic: Arc<ProxyTraffic>) -> Self {
        let (wb_headroom, wb_recycles) = inner.write_bytes().map_or((None, false), |wb| {
            (Some(wb.want_write_headroom()), wb.recycles_write_bufs())
        });
        Self {
            inner,
            wb_headroom,
            wb_recycles,
            traffic,
        }
    }
}

impl tokio::io::AsyncWrite for CountedHopWriteHalf {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = poll {
            this.traffic.add_upload(n as Int);
        }
        poll
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = poll {
            this.traffic.add_upload(n as Int);
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl meow_common::WriteBytes for CountedHopWriteHalf {
    fn poll_write_bytes(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &mut Option<bytes::BytesMut>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(wb) = this.inner.write_bytes() else {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "counted hop write half lost WriteBytes path",
            )));
        };
        let headroom = this.wb_headroom.unwrap_or(0);
        let before = bytes
            .as_ref()
            .map_or(0, |b| b.len().saturating_sub(headroom));
        let poll = std::pin::Pin::new(wb).poll_write_bytes(cx, bytes);
        if matches!(poll, std::task::Poll::Ready(Ok(()))) {
            let after = bytes
                .as_ref()
                .map_or(0, |b| b.len().saturating_sub(headroom));
            let sent = before.saturating_sub(after);
            if sent > 0 {
                this.traffic.add_upload(sent as Int);
            }
        }
        poll
    }

    fn want_write_headroom(&self) -> usize {
        self.wb_headroom.unwrap_or(0)
    }

    fn take_write_buf(&mut self, min_cap: usize) -> Option<bytes::BytesMut> {
        self.inner
            .write_bytes()
            .and_then(|wb| wb.take_write_buf(min_cap))
    }

    fn recycles_write_bufs(&self) -> bool {
        self.wb_recycles
    }
}

impl meow_common::ConnWriteHalf for CountedHopWriteHalf {
    fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
        self.wb_headroom
            .map(|_| self as &mut dyn meow_common::WriteBytes)
    }

    fn preferred_bulk_write_size(&self) -> Option<usize> {
        self.inner.preferred_bulk_write_size()
    }
}

/// The datagram counterpart of [`CountedHopConn`].
struct CountedHopPacketConn {
    /// `Arc` because the poll-capability probe takes `self: Arc<Self>`.
    conn: Arc<dyn ProxyPacketConn>,
    /// The inner conn's synchronous-poll view, detected once at
    /// construction — `None` on an async-only inner, in which case this
    /// wrapper answers `poll_packet_conn` with `None` too. When `Some`,
    /// the wrapper itself is the [`PollPacketConn`]: it delegates to this
    /// handle and counts the same bytes the async path counts, so a
    /// fast-path datagram cannot slip past hop traffic accounting.
    fast: Option<Arc<dyn PollPacketConn>>,
    traffic: Arc<ProxyTraffic>,
}

impl CountedHopPacketConn {
    fn new(conn: Box<dyn ProxyPacketConn>, traffic: Arc<ProxyTraffic>) -> Self {
        let conn: Arc<dyn ProxyPacketConn> = Arc::from(conn);
        let fast = Arc::clone(&conn).poll_packet_conn();
        Self {
            conn,
            fast,
            traffic,
        }
    }
}

#[async_trait]
impl ProxyPacketConn for CountedHopPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
        let (n, from) = self.conn.read_packet(buf).await?;
        self.traffic.add_download(n as Int);
        Ok((n, from))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> meow_common::Result<usize> {
        let n = self.conn.write_packet(buf, addr).await?;
        self.traffic.add_upload(n as Int);
        Ok(n)
    }

    fn local_addr(&self) -> meow_common::Result<SocketAddr> {
        self.conn.local_addr()
    }

    fn close(&self) -> meow_common::Result<()> {
        self.conn.close()
    }

    async fn writes_quiesced(&self) {
        self.conn.writes_quiesced().await;
    }

    fn local_udp_destination(&self, requested: SocketAddr) -> Option<SocketAddr> {
        self.conn.local_udp_destination(requested)
    }

    fn udp_target_is_delegated(&self) -> bool {
        self.conn.udp_target_is_delegated()
    }

    /// The counting wrapper keeps the inner conn's fast path *through
    /// itself*: handing out the inner handle would let a `PacketConnSocket`
    /// move datagrams the hop counters never see.
    fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn PollPacketConn>> {
        self.fast.as_ref()?;
        Some(self)
    }
}

impl PollPacketConn for CountedHopPacketConn {
    fn poll_read_packet(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<meow_common::Result<(usize, SocketAddr)>> {
        let fast = self
            .fast
            .as_deref()
            .expect("poll capability is gated on the inner conn's");
        match fast.poll_read_packet(cx, buf) {
            Poll::Ready(Ok((n, from))) => {
                self.traffic.add_download(n as Int);
                Poll::Ready(Ok((n, from)))
            }
            other => other,
        }
    }

    fn poll_write_packet(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        addr: &SocketAddr,
    ) -> Poll<meow_common::Result<usize>> {
        let fast = self
            .fast
            .as_deref()
            .expect("poll capability is gated on the inner conn's");
        match fast.poll_write_packet(cx, buf, addr) {
            Poll::Ready(Ok(n)) => {
                self.traffic.add_upload(n as Int);
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::{
        AdapterType, DelayHistory, ProxyAdapter, ProxyHealth, ProxyPacketConn, Result as MeowResult,
    };
    use std::sync::Mutex;

    /// Front-proxy mock: captures the [`Metadata`] of every `dial_tcp` call
    /// and refuses the connection. The captured metadata is what the front
    /// proxy's rule engine, `/connections` list, and stats would see.
    struct CapturingProxy {
        seen: Mutex<Vec<Metadata>>,
    }

    #[async_trait]
    impl ProxyAdapter for CapturingProxy {
        fn name(&self) -> &str {
            "front"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Socks5
        }
        fn addr(&self) -> &str {
            "127.0.0.1:1080"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            self.seen.lock().unwrap().push(metadata.clone());
            Err(meow_common::MeowError::NotSupported(
                "test mock refuses connections".to_string(),
            ))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            unimplemented!("test mock has no UDP")
        }
        fn health(&self) -> &ProxyHealth {
            static H: std::sync::OnceLock<ProxyHealth> = std::sync::OnceLock::new();
            H.get_or_init(ProxyHealth::new)
        }
    }

    impl Proxy for CapturingProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    fn last_seen(mock: &CapturingProxy) -> Metadata {
        let seen = mock.seen.lock().unwrap();
        seen.last()
            .expect("a dial must reach the front proxy")
            .clone()
    }

    /// Sink conn returned by [`CapturingUdpProxy`]'s `dial_udp` — dial tests
    /// never pump it, so reads pend forever and writes are black-holed.
    struct SinkPacketConn;

    #[async_trait]
    impl ProxyPacketConn for SinkPacketConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            std::future::pending().await
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            Ok(buf.len())
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
    }

    /// UDP-aware front mock: captures `dial_udp` metadata and honours the
    /// `udp` flag — a false flag produces `UdpNotSupported` like a real
    /// UDP-incapable front (HTTP, Reject).
    struct CapturingUdpProxy {
        udp: bool,
        seen: Mutex<Vec<Metadata>>,
    }

    #[async_trait]
    impl ProxyAdapter for CapturingUdpProxy {
        fn name(&self) -> &str {
            "udp-front"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Socks5
        }
        fn addr(&self) -> &str {
            "127.0.0.1:1080"
        }
        fn support_udp(&self) -> bool {
            self.udp
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(meow_common::MeowError::NotSupported(
                "test mock refuses connections".to_string(),
            ))
        }
        async fn dial_udp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            self.seen.lock().unwrap().push(metadata.clone());
            if !self.udp {
                return Err(meow_common::MeowError::UdpNotSupported);
            }
            Ok(Box::new(SinkPacketConn))
        }
        fn health(&self) -> &ProxyHealth {
            static H: std::sync::OnceLock<ProxyHealth> = std::sync::OnceLock::new();
            H.get_or_init(ProxyHealth::new)
        }
    }

    impl Proxy for CapturingUdpProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn proxy_dialer_udp_conn_is_inner_udp_to_remote() {
        // mihomo `proxyDialer.ListenPacket`: a chained UDP endpoint must
        // reach the front as `Inner` + `Udp` metadata addressed at the
        // *inner proxy's server endpoint* (here `remote`), not at the
        // user's target — the caller layers its own per-packet addressing
        // inside.
        let mock = Arc::new(CapturingUdpProxy {
            udp: true,
            seen: Mutex::new(Vec::new()),
        });
        let dialer = ProxyDialer::new(Arc::clone(&mock) as Arc<dyn Proxy>);
        let remote: SocketAddr = "203.0.113.7:8388".parse().unwrap();

        let conn = dialer
            .dial_udp_conn(UdpTarget::Addr(remote), false)
            .await
            .expect("UDP-capable front yields a conn");
        {
            let meta = mock.seen.lock().unwrap().last().unwrap().clone();
            assert_eq!(meta.network, Network::Udp);
            assert_eq!(meta.conn_type, ConnType::Inner);
            assert_eq!(meta.dst_ip, Some(remote.ip()));
            assert_eq!(meta.dst_port, remote.port());
            assert!(!meta.internal);
        }

        // The `internal` housekeeping marker rides the UDP path too.
        let _ = dialer.dial_udp_conn(UdpTarget::Addr(remote), true).await;
        assert!(mock.seen.lock().unwrap().last().unwrap().internal);

        // The bound-destination contract: writes target `remote`.
        assert_eq!(conn.write_packet(b"x", &remote).await.unwrap(), 1);
        assert!(dialer.supports_udp(), "capability delegates to the front");

        // A UDP-incapable front advertises false and fails the dial loudly.
        let incapable = ProxyDialer::new(Arc::new(CapturingUdpProxy {
            udp: false,
            seen: Mutex::new(Vec::new()),
        }) as Arc<dyn Proxy>);
        assert!(!incapable.supports_udp());
        match incapable
            .dial_udp_conn(UdpTarget::Addr(remote), false)
            .await
        {
            Err(e) => assert!(
                e.to_string().contains("dialer-proxy udp"),
                "front error must propagate with chain context, got: {e}"
            ),
            Ok(_) => panic!("UDP-incapable front must fail the chained dial"),
        }
    }

    #[tokio::test]
    async fn named_dialer_udp_conn_resolves_front_per_dial() {
        let registry = ProxyRegistry::default();
        let remote: SocketAddr = "203.0.113.9:8388".parse().unwrap();

        let mock = Arc::new(CapturingUdpProxy {
            udp: true,
            seen: Mutex::new(Vec::new()),
        });
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(SmolStr::from("front"), Arc::clone(&mock) as Arc<dyn Proxy>);
        registry.publish(Arc::new(proxies));

        let dialer = NamedProxyDialer::new(DialerTarget::new("front", &registry));
        assert!(dialer.supports_udp());
        dialer
            .dial_udp_conn(UdpTarget::Addr(remote), true)
            .await
            .expect("by-name UDP dial resolves");
        let meta = mock.seen.lock().unwrap().last().unwrap().clone();
        assert_eq!(meta.network, Network::Udp);
        assert_eq!(meta.dst_ip, Some(remote.ip()));
        assert!(meta.internal, "internal must survive NamedProxyDialer");

        // A rebuilt generation swapping in a UDP-incapable front flips the
        // advertisement and closes the dial — no stale capability survives.
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::from("front"),
            Arc::new(CapturingUdpProxy {
                udp: false,
                seen: Mutex::new(Vec::new()),
            }) as Arc<dyn Proxy>,
        );
        registry.publish(Arc::new(proxies));
        assert!(!dialer.supports_udp());
        assert!(dialer
            .dial_udp_conn(UdpTarget::Addr(remote), false)
            .await
            .is_err());

        // A dropped registry fails closed (never a direct fallback).
        drop(registry);
        assert!(!dialer.supports_udp());
        match dialer.dial_udp_conn(UdpTarget::Addr(remote), false).await {
            Err(e) => assert!(
                e.to_string().contains("registry generation dropped"),
                "got: {e}"
            ),
            Ok(_) => panic!("dropped registry must fail closed"),
        }
    }

    /// `named()` collapses IP literals to `Addr` (nothing to delegate) and
    /// keeps real domains as `Name`.
    #[test]
    fn udp_target_named_collapses_ip_literals() {
        assert_eq!(
            UdpTarget::named("127.0.0.1", 8388),
            UdpTarget::Addr("127.0.0.1:8388".parse().unwrap())
        );
        assert_eq!(
            UdpTarget::named("::1", 53),
            UdpTarget::Addr("[::1]:53".parse().unwrap())
        );
        // Bracketed IPv6 literals (the `host:port` display form) collapse
        // too — delegating them as a name would send a bogus domain to the
        // front's resolver (issue #665).
        assert_eq!(
            UdpTarget::named("[::1]", 53),
            UdpTarget::Addr("[::1]:53".parse().unwrap())
        );
        assert_eq!(
            UdpTarget::named("[fe80::1]", 5353),
            UdpTarget::Addr("[fe80::1]:5353".parse().unwrap())
        );
        // Mismatched/lone brackets stay names — unchanged behavior — and
        // a non-IP bracketed string keeps its verbatim text: stripping
        // would silently mint a *different, possibly resolvable* name.
        assert_eq!(
            UdpTarget::named("[x", 53),
            UdpTarget::Name {
                host: "[x".into(),
                port: 53
            }
        );
        assert_eq!(
            UdpTarget::named("[foo]", 53),
            UdpTarget::Name {
                host: "[foo]".into(),
                port: 53
            }
        );
        assert_eq!(
            UdpTarget::named("[]", 53),
            UdpTarget::Name {
                host: "[]".into(),
                port: 53
            }
        );
        assert_eq!(
            UdpTarget::named("ss.example.com", 8388),
            UdpTarget::Name {
                host: "ss.example.com".into(),
                port: 8388
            }
        );
    }

    /// Issue #701: a bracketed IPv6 `server:` folds into `dst_ip` so the
    /// chained front hop encodes an IP address; a bare parse would leave
    /// `"[::1]"` in `host`, where it dies as an unresolvable "domain".
    #[test]
    fn inner_dial_metadata_folds_bracketed_ipv6_literal() {
        let m = inner_dial_metadata("[::1]", 443, false);
        assert_eq!(m.dst_ip, Some("::1".parse().unwrap()));
        assert_eq!(m.dst_port, 443);
        assert!(m.host.is_empty());
        // Non-IP bracketed text stays a name — verbatim (same rule as
        // UdpTarget::named's [foo] case above).
        let m = inner_dial_metadata("[foo]", 443, false);
        assert_eq!(m.dst_ip, None);
        assert_eq!(&*m.host, "[foo]");
    }

    /// MASQUE-contract source check: datagrams from a foreign source
    /// never surface through a filtered socket — neither the async
    /// pump path — while the matching peer's datagrams pass.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn source_filtered_socket_drops_foreign_datagrams() {
        use super::packet_conn_socket::PacketConnSocket;
        use meow_transport::datagram::SocketIo as _;
        use std::future::poll_fn;
        use tokio::io::ReadBuf;

        struct MixedConn {
            remote: SocketAddr,
            read_rx:
                tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
        }

        #[async_trait]
        impl ProxyPacketConn for MixedConn {
            async fn read_packet(&self, buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                match self.read_rx.lock().await.recv().await {
                    Some((pkt, src)) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        Ok((n, src))
                    }
                    None => Err(MeowError::Proxy("closed".into())),
                }
            }
            async fn write_packet(&self, data: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                Ok(data.len())
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok(self.remote)
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let remote: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let foreign: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let conn: Arc<dyn ProxyPacketConn> = Arc::new(MixedConn {
            remote,
            read_rx: tokio::sync::Mutex::new(rx),
        });
        let target = UdpTarget::Addr(remote);
        let mut sock = PacketConnSocket::new_source_filtered(conn, remote, target);

        // Foreign first, legitimate behind it: only the legitimate one
        // may surface — the foreign datagram is dropped inside the pump
        // and never occupies a queue slot.
        tx.send((b"evil".to_vec(), foreign)).unwrap();
        tx.send((b"good".to_vec(), remote)).unwrap();
        let mut raw = [0u8; 64];
        let mut rb = ReadBuf::new(&mut raw);
        poll_fn(|cx| sock.poll_recv(cx, &mut rb))
            .await
            .expect("poll_recv");
        assert_eq!(
            rb.filled(),
            b"good",
            "the foreign datagram must be filtered out before the endpoint"
        );
        // A v4-mapped alias of the peer passes the canonical match.
        tx.send((b"good2".to_vec(), foreign)).unwrap();
        tx.send((
            b"alias".to_vec(),
            "[::ffff:203.0.113.7]:443".parse().unwrap(),
        ))
        .unwrap();
        let mut raw2 = [0u8; 64];
        let mut rb2 = ReadBuf::new(&mut raw2);
        poll_fn(|cx| sock.poll_recv(cx, &mut rb2))
            .await
            .expect("poll_recv");
        assert_eq!(rb2.filled(), b"alias");
    }

    /// `src_matches`: literal targets compare canonically (IPv4-mapped
    /// aliases collapse); name targets compare port only — the front's
    /// resolution legitimately differs from any local view (issue #657).
    #[test]
    fn udp_target_src_matches() {
        let addr: SocketAddr = "203.0.113.7:8388".parse().unwrap();
        let t = UdpTarget::Addr(addr);
        assert!(t.src_matches(addr));
        // IPv4-mapped IPv6 alias of the same peer.
        assert!(t.src_matches("[::ffff:203.0.113.7]:8388".parse().unwrap()));
        assert!(!t.src_matches("203.0.113.7:9999".parse().unwrap()));
        assert!(!t.src_matches("203.0.113.8:8388".parse().unwrap()));

        let t = UdpTarget::named("ss.example.com", 8388);
        assert!(t.src_matches("198.51.100.1:8388".parse().unwrap()));
        assert!(t.src_matches("[2001:db8::1]:8388".parse().unwrap()));
        assert!(!t.src_matches("198.51.100.1:5300".parse().unwrap()));
    }

    /// `write_dst`/`port`: literals return the real endpoint; names return
    /// an unspecified placeholder carrying the port (bound conns ignore it).
    #[test]
    fn udp_target_write_dst() {
        let addr: SocketAddr = "203.0.113.7:8388".parse().unwrap();
        assert_eq!(UdpTarget::Addr(addr).write_dst(), addr);
        assert_eq!(UdpTarget::Addr(addr).port(), 8388);
        let name = UdpTarget::named("ss.example.com", 8388);
        assert_eq!(name.write_dst(), "0.0.0.0:8388".parse().unwrap());
        assert_eq!(name.port(), 8388);
    }

    /// A `Name` target arrives at the front as host-only metadata — `host`
    /// populated, `dst_ip` absent — the contract `Metadata::domain_udp_target`
    /// detects downstream (issue #657).
    #[tokio::test]
    async fn proxy_dialer_udp_conn_name_sends_host_only_metadata() {
        let mock = Arc::new(CapturingUdpProxy {
            udp: true,
            seen: Mutex::new(Vec::new()),
        });
        let dialer = ProxyDialer::new(Arc::clone(&mock) as Arc<dyn Proxy>);

        dialer
            .dial_udp_conn(UdpTarget::named("ss.example.com", 8388), true)
            .await
            .expect("UDP-capable front yields a conn");

        let meta = mock.seen.lock().unwrap().last().unwrap().clone();
        assert_eq!(meta.network, Network::Udp);
        assert_eq!(meta.conn_type, ConnType::Inner);
        assert_eq!(meta.host, "ss.example.com");
        assert_eq!(meta.dst_ip, None, "Name targets carry no local resolution");
        assert_eq!(meta.dst_port, 8388);
        assert!(meta.internal);
        let (host, port) = meta
            .domain_udp_target()
            .expect("the front adapter detects the domain request via this signal");
        assert_eq!(host.as_str(), "ss.example.com");
        assert_eq!(port, 8388);
    }

    /// `NamedProxyDialer` forwards a `Name` target unchanged — the front
    /// resolves it, not an intermediate hop.
    #[tokio::test]
    async fn named_dialer_udp_conn_forwards_name_target() {
        let registry = ProxyRegistry::default();
        let mock = Arc::new(CapturingUdpProxy {
            udp: true,
            seen: Mutex::new(Vec::new()),
        });
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(SmolStr::from("front"), Arc::clone(&mock) as Arc<dyn Proxy>);
        registry.publish(Arc::new(proxies));

        let dialer = NamedProxyDialer::new(DialerTarget::new("front", &registry));
        dialer
            .dial_udp_conn(UdpTarget::named("relay.example.com", 5300), false)
            .await
            .expect("by-name UDP dial resolves");
        let meta = mock.seen.lock().unwrap().last().unwrap().clone();
        assert_eq!(meta.host, "relay.example.com");
        assert_eq!(meta.dst_ip, None);
        assert_eq!(meta.dst_port, 5300);
    }

    /// `DirectDialer` on a `Name` target resolves locally — there is no
    /// further resolver view to delegate to — and connects the socket.
    /// Loopback echo proves the bound conn actually lands datagrams.
    #[tokio::test]
    async fn direct_dialer_udp_conn_name_resolves_and_exchanges() {
        // `localhost` resolves to ::1 + 127.0.0.1 and the dialer picks the
        // resolver's first candidate — echo on both families so whichever
        // wins is served.
        let echo4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo6 = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let port = echo4.local_addr().unwrap().port();
        let echo6 = {
            // Rebind v6 onto the same port — the dial target is one port.
            drop(echo6);
            tokio::net::UdpSocket::bind(("::1", port)).await.unwrap()
        };
        for sock in [echo4, echo6] {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                    let _ = sock.send_to(&buf[..n], src).await;
                }
            });
        }

        let conn = DirectDialer
            .dial_udp_conn(UdpTarget::named("localhost", port), false)
            .await
            .expect("localhost resolves");
        conn.write_packet(b"ping", &conn.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, src) = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert!(src.ip().is_loopback(), "loopback echo source, got {src}");
    }

    /// A proxy whose `support_udp` consults a `dialer-proxy` dialer that
    /// resolves back to itself — the `node → group → node` dynamic-cycle
    /// shape, reproduced without a group. Without the
    /// [`SUPPORTS_UDP_DEPTH`] guard this recurses until the stack blows.
    struct LoopyProxy {
        dialer: NamedProxyDialer,
    }

    #[async_trait]
    impl ProxyAdapter for LoopyProxy {
        fn name(&self) -> &str {
            "loopy"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Socks5
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            self.dialer.supports_udp()
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(meow_common::MeowError::NotSupported("loopy".into()))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            Err(meow_common::MeowError::UdpNotSupported)
        }
        fn health(&self) -> &ProxyHealth {
            static H: std::sync::OnceLock<ProxyHealth> = std::sync::OnceLock::new();
            H.get_or_init(ProxyHealth::new)
        }
    }

    impl Proxy for LoopyProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    #[test]
    fn supports_udp_bounds_dynamic_cycles() {
        let registry = ProxyRegistry::default();
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::from("loopy"),
            Arc::new(LoopyProxy {
                dialer: NamedProxyDialer::new(DialerTarget::new("loopy", &registry)),
            }) as Arc<dyn Proxy>,
        );
        registry.publish(Arc::new(proxies));

        let dialer = NamedProxyDialer::new(DialerTarget::new("loopy", &registry));
        assert!(
            !dialer.supports_udp(),
            "a cyclic capability query must bottom out at the depth guard"
        );
    }

    #[tokio::test]
    async fn proxy_dialer_dials_are_inner_tcp_connections() {
        // Review B2: `Metadata::default()` carries `ConnType::Http` (the
        // first enum variant), but a dialer-proxy chained relay is an
        // internal connection. The front proxy must see `ConnType::Inner`
        // + `Network::Tcp` so its rules route it as infrastructure traffic
        // and `/connections`/stats don't mislabel it as an HTTP inbound.
        let mock = Arc::new(CapturingProxy {
            seen: Mutex::new(Vec::new()),
        });
        let dialer = ProxyDialer::new(Arc::clone(&mock) as Arc<dyn Proxy>);

        // Hostname target — dial() must produce host + port metadata.
        let _ = dialer.dial("chain.example", 443, false).await;
        let meta = last_seen(&mock);
        assert_eq!(meta.conn_type, ConnType::Inner);
        assert_eq!(meta.network, Network::Tcp);
        assert_eq!(meta.host.as_str(), "chain.example");
        assert_eq!(meta.dst_port, 443);
        assert!(!meta.internal);

        // Internal traffic keeps the `Inner` conn_type but carries the
        // marker through the reconstruction, so a lazy front-hop group
        // would not count this dial as user traffic.
        let _ = dialer.dial("chain.example", 443, true).await;
        let meta = last_seen(&mock);
        assert_eq!(meta.conn_type, ConnType::Inner);
        assert!(meta.internal);

        // IP-literal target through dial() — typed dst_ip, no host string.
        let _ = dialer.dial("192.0.2.9", 853, false).await;
        let meta = last_seen(&mock);
        assert_eq!(meta.conn_type, ConnType::Inner);
        assert_eq!(meta.network, Network::Tcp);
        assert_eq!(meta.dst_ip, Some("192.0.2.9".parse().unwrap()));
        assert_eq!(meta.dst_port, 853);
        assert!(!meta.internal);

        // The internal arm of the same IP-literal path — the marker rides
        // the `Ok(ip)` rebuild branch too.
        let _ = dialer.dial("192.0.2.9", 853, true).await;
        let meta = last_seen(&mock);
        assert_eq!(meta.conn_type, ConnType::Inner);
        assert_eq!(meta.dst_ip, Some("192.0.2.9".parse().unwrap()));
        assert!(meta.internal);

        // SocketAddr target through dial_addr() — typed dst_ip + marker.
        let addr: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let _ = dialer.dial_addr(addr, true).await;
        let meta = last_seen(&mock);
        assert_eq!(meta.conn_type, ConnType::Inner);
        assert_eq!(meta.network, Network::Tcp);
        assert_eq!(meta.dst_ip, Some(addr.ip()));
        assert!(meta.internal);
        assert_eq!(meta.dst_port, 443);

        assert_eq!(mock.seen.lock().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn named_proxy_dialer_forwards_internal_marker() {
        // `NamedProxyDialer` is the dialer every `dialer-proxy` adapter
        // actually receives — the production path for #555. It must
        // forward `internal` into `ProxyDialer`'s reconstruction, or the
        // lazy front-hop group counts housekeeping dials as use while
        // every `ProxyDialer` test still passes.
        let registry = ProxyRegistry::default();
        let mock = Arc::new(CapturingProxy {
            seen: Mutex::new(Vec::new()),
        });
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(SmolStr::from("front"), Arc::clone(&mock) as Arc<dyn Proxy>);
        registry.publish(Arc::new(proxies));

        let dialer = NamedProxyDialer::new(DialerTarget::new("front", &registry));
        let _ = dialer.dial("chain.example", 443, true).await;
        let meta = last_seen(&mock);
        assert_eq!(meta.conn_type, ConnType::Inner);
        assert!(meta.internal, "internal must survive NamedProxyDialer");

        let _ = dialer.dial("chain.example", 443, false).await;
        assert!(!last_seen(&mock).internal, "user dials stay unmarked");

        let addr: SocketAddr = "192.0.2.10:8443".parse().unwrap();
        let _ = dialer.dial_addr(addr, true).await;
        assert!(last_seen(&mock).internal, "dial_addr forwards it too");
    }

    /// The tunnel's policy path ends at the outbound that owns the
    /// `dialer-proxy`, so the front hop's dial must name the dialer group's
    /// pick in the connection's notes, IPv6 servers bracketed.
    #[tokio::test]
    async fn front_hop_dial_notes_the_dialer_groups_pick() {
        use crate::group::fallback::FallbackGroup;
        use crate::group::test_support::MockProxy;
        use meow_common::conn_notes::ConnNotes;

        let down = MockProxy::new_failing("down", AdapterType::Vless, "unused");
        down.set_alive(false);
        let pick = MockProxy::new_failing("HK-01", AdapterType::Vless, "boom");
        let fast: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("fast", vec![down, pick]));
        let registry = ProxyRegistry::default();
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(SmolStr::from("fast"), fast);
        registry.publish(Arc::new(proxies));
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));

        let notes = ConnNotes::new();
        ConnNotes::scope(Some(notes.clone()), async {
            let _ = dialer.dial("ss.example.com", 8443, false).await;
            let addr: SocketAddr = "[2001:db8::1]:8443".parse().unwrap();
            let _ = dialer.dial_addr(addr, false).await;
        })
        .await;
        assert_eq!(
            notes.texts(),
            [
                "Dialing ss.example.com:8443 via dialer-proxy fast → HK-01 (Vless)",
                "Dialing [2001:db8::1]:8443 via dialer-proxy fast → HK-01 (Vless)",
            ]
        );

        // Outside a recording connection the dial notes nothing.
        let _ = dialer.dial("ss.example.com", 8443, false).await;
        assert_eq!(notes.len(), 2);
    }

    /// A UDP association through the front (kcptun sessions, chained SS
    /// UDP) notes its hop too, marked as UDP.
    #[tokio::test]
    async fn front_hop_udp_dial_is_noted_as_udp() {
        use meow_common::conn_notes::ConnNotes;

        let dialer = ProxyDialer::new(Arc::new(CapturingUdpProxy {
            udp: true,
            seen: Mutex::new(Vec::new()),
        }) as Arc<dyn Proxy>);
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();
        let notes = ConnNotes::new();
        ConnNotes::scope(Some(notes.clone()), async {
            let _ = dialer.dial_udp_conn(UdpTarget::Addr(remote), false).await;
        })
        .await;
        assert_eq!(
            notes.texts(),
            ["Dialing 203.0.113.7:29900 over UDP via dialer-proxy udp-front (Socks5)"]
        );
    }

    #[tokio::test]
    async fn internal_marker_survives_reconstruction_for_lazy_groups() {
        // #555: housekeeping dials chained through `dialer-proxy` reach the
        // front hop as `ConnType::Inner` — the `internal` flag must carry
        // the usage-accounting marker across the reconstruction, or a lazy
        // front-hop group counts every probe/fetch as use and its probe
        // loop never goes idle.
        use crate::group::fallback::FallbackGroup;
        use crate::group::test_support::MockProxy;

        let member = MockProxy::new("member");
        let group = Arc::new(FallbackGroup::new("lazy-fb", vec![member]));
        let dialer = ProxyDialer::new(Arc::clone(&group) as Arc<dyn Proxy>);

        // Housekeeping dial (probe/fetch) — the marker reaches the group.
        let _ = dialer.dial("chain.example", 443, true).await;
        assert_eq!(
            group.usage_generation(),
            0,
            "internal chained dial must not record group use"
        );

        // Real user traffic through the same chain still counts.
        let _ = dialer.dial("chain.example", 443, false).await;
        assert_eq!(
            group.usage_generation(),
            1,
            "user chained dial records group use"
        );
    }

    /// `DialerTarget` holds the registry cell weakly (issue #533): it resolves
    /// while a `ProxyRegistry` clone keeps the generation alive and fails
    /// closed once the last owner drops — the cycle the strong edge used to
    /// pin forever now dies with its generation.
    #[test]
    fn target_resolves_while_owned_and_fails_closed_after_drop() {
        let registry = ProxyRegistry::default();
        let target = DialerTarget::new("front", &registry);
        // Unpublished cell: alive but empty.
        assert!(target.resolve().is_none());

        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::from("front"),
            Arc::new(CapturingProxy {
                seen: Mutex::new(Vec::new()),
            }),
        );
        registry.publish(Arc::new(proxies));
        assert!(target.resolve().is_some());

        // A clone keeps the cell alive; dropping one handle is not enough.
        let retained = registry.clone();
        drop(registry);
        assert!(target.resolve().is_some());
        drop(retained);
        assert!(target.resolve().is_none());
    }

    /// `NamedProxyDialer` is the chained path most adapters take — its
    /// fail-closed arm must surface the dead-registry error, never fall
    /// through to direct egress (issue #533 review).
    #[tokio::test]
    async fn named_proxy_dialer_fails_closed_when_registry_drops() {
        let registry = ProxyRegistry::default();
        let dialer = NamedProxyDialer::new(DialerTarget::new("ghost", &registry));
        drop(registry);

        let err = dialer
            .dial("example.com", 443, false)
            .await
            .err()
            .expect("a dead registry must fail the dial");
        assert!(
            err.to_string().contains("registry generation dropped"),
            "expected the dead-cell error, got: {err}"
        );
    }

    /// A `dialer-proxy` cycle that static analysis cannot see — here a
    /// provider-member-style loop where `loop`'s own dial re-enters the
    /// by-name dialer — must degrade to a dial error at
    /// [`MAX_DIALER_CHAIN_DEPTH`] instead of recursing until the native
    /// stack overflows (issue #489).
    #[tokio::test]
    async fn named_dialer_recursion_is_depth_bounded() {
        struct LoopProxy {
            dialer: NamedProxyDialer,
        }

        #[async_trait]
        impl ProxyAdapter for LoopProxy {
            fn name(&self) -> &str {
                "loop"
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::Socks5
            }
            fn addr(&self) -> &str {
                "127.0.0.1:1"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
                // Re-enter the by-name chain — the loop only terminates via
                // the depth guard.
                self.dialer
                    .dial("127.0.0.1", 1, false)
                    .await
                    .map_err(|e| meow_common::MeowError::Proxy(e.to_string()))?;
                Err(meow_common::MeowError::NotSupported(
                    "unreachable past the depth bound".to_string(),
                ))
            }
            async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
                unimplemented!("test mock has no UDP")
            }
            fn health(&self) -> &ProxyHealth {
                static H: std::sync::OnceLock<ProxyHealth> = std::sync::OnceLock::new();
                H.get_or_init(ProxyHealth::new)
            }
        }

        impl Proxy for LoopProxy {
            fn alive(&self) -> bool {
                true
            }
            fn alive_for_url(&self, _url: &str) -> bool {
                true
            }
            fn last_delay(&self) -> u16 {
                0
            }
            fn last_delay_for_url(&self, _url: &str) -> u16 {
                0
            }
            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }
        }

        let registry = ProxyRegistry::default();
        let target = DialerTarget::new("loop", &registry);
        let looper: Arc<dyn Proxy> = Arc::new(LoopProxy {
            dialer: NamedProxyDialer::new(target),
        });
        registry.publish(Arc::new(HashMap::from([(SmolStr::from("loop"), looper)])));

        // Dial through the chain; recursion must stop at the bound with a
        // named error, not a stack overflow.
        let dialer = NamedProxyDialer::new(DialerTarget::new("loop", &registry));
        let err = dialer
            .dial("203.0.113.1", 443, false)
            .await
            .err()
            .expect("the cycle must surface as an error");
        assert!(
            err.to_string().contains("exceeds"),
            "depth bound must be the surfaced error: {err}"
        );
    }

    /// The bound is pinned to exactly [`MAX_DIALER_CHAIN_DEPTH`] hops: a
    /// self-looping front must be entered that many times before the guard
    /// fires — a bound of 1 or 2 would still produce an "exceeds" error
    /// while breaking legitimate multi-hop chains.
    #[tokio::test]
    async fn named_dialer_recursion_hops_are_counted() {
        struct CountingLoop {
            dialer: NamedProxyDialer,
            dials: Arc<std::sync::atomic::AtomicUsize>,
        }

        #[async_trait]
        impl ProxyAdapter for CountingLoop {
            fn name(&self) -> &str {
                "loop"
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::Socks5
            }
            fn addr(&self) -> &str {
                "127.0.0.1:1"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
                self.dials
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.dialer
                    .dial("127.0.0.1", 1, false)
                    .await
                    .map_err(|e| meow_common::MeowError::Proxy(e.to_string()))?;
                Err(meow_common::MeowError::NotSupported(
                    "unreachable past the depth bound".to_string(),
                ))
            }
            async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
                unimplemented!("test mock has no UDP")
            }
            fn health(&self) -> &ProxyHealth {
                static H: std::sync::OnceLock<ProxyHealth> = std::sync::OnceLock::new();
                H.get_or_init(ProxyHealth::new)
            }
        }

        impl Proxy for CountingLoop {
            fn alive(&self) -> bool {
                true
            }
            fn alive_for_url(&self, _url: &str) -> bool {
                true
            }
            fn last_delay(&self) -> u16 {
                0
            }
            fn last_delay_for_url(&self, _url: &str) -> u16 {
                0
            }
            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }
        }

        let registry = ProxyRegistry::default();
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let looper: Arc<dyn Proxy> = Arc::new(CountingLoop {
            dialer: NamedProxyDialer::new(DialerTarget::new("loop", &registry)),
            dials: Arc::clone(&dials),
        });
        registry.publish(Arc::new(HashMap::from([(SmolStr::from("loop"), looper)])));

        let dialer = NamedProxyDialer::new(DialerTarget::new("loop", &registry));
        dialer
            .dial("127.0.0.1", 1, false)
            .await
            .err()
            .expect("the cycle must surface as an error");
        assert_eq!(
            dials.load(std::sync::atomic::Ordering::Relaxed),
            MAX_DIALER_CHAIN_DEPTH,
            "the guard must admit exactly MAX_DIALER_CHAIN_DEPTH hops"
        );
    }

    /// The flip side of the bound: a *legal* multi-hop chain must dial
    /// end to end. A → B → C exercises the depth counter on the success
    /// path — an off-by-one that rejects depth ≥ 2 would fail here.
    #[tokio::test]
    async fn named_dialer_legal_multi_hop_chain_dials() {
        /// A front that forwards to another named hop, or records the dial
        /// when built without one.
        struct Hop {
            name: &'static str,
            next: Option<NamedProxyDialer>,
            seen: Mutex<Vec<Metadata>>,
        }

        #[async_trait]
        impl ProxyAdapter for Hop {
            fn name(&self) -> &str {
                self.name
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::Socks5
            }
            fn addr(&self) -> &str {
                "127.0.0.1:1"
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
                if let Some(dialer) = &self.next {
                    // `dial` yields a transport `Stream`, not a `ProxyConn` —
                    // the terminal always refuses, so this only ever
                    // propagates the downstream error.
                    dialer
                        .dial("127.0.0.1", 1, false)
                        .await
                        .map_err(|e| meow_common::MeowError::Proxy(e.to_string()))?;
                    return Err(meow_common::MeowError::NotSupported(
                        "unreachable: the terminal always refuses".to_string(),
                    ));
                }
                self.seen.lock().unwrap().push(metadata.clone());
                Err(meow_common::MeowError::NotSupported(
                    "terminal hop refuses".to_string(),
                ))
            }
            async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
                unimplemented!("test mock has no UDP")
            }
            fn health(&self) -> &ProxyHealth {
                static H: std::sync::OnceLock<ProxyHealth> = std::sync::OnceLock::new();
                H.get_or_init(ProxyHealth::new)
            }
        }

        impl Proxy for Hop {
            fn alive(&self) -> bool {
                true
            }
            fn alive_for_url(&self, _url: &str) -> bool {
                true
            }
            fn last_delay(&self) -> u16 {
                0
            }
            fn last_delay_for_url(&self, _url: &str) -> u16 {
                0
            }
            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }
        }

        let registry = ProxyRegistry::default();
        let terminal = Arc::new(Hop {
            name: "c",
            next: None,
            seen: Mutex::new(Vec::new()),
        });
        let hop_b = Arc::new(Hop {
            name: "b",
            next: Some(NamedProxyDialer::new(DialerTarget::new("c", &registry))),
            seen: Mutex::new(Vec::new()),
        });
        let hop_a = Arc::new(Hop {
            name: "a",
            next: Some(NamedProxyDialer::new(DialerTarget::new("b", &registry))),
            seen: Mutex::new(Vec::new()),
        });
        registry.publish(Arc::new(HashMap::from([
            (SmolStr::from("a"), hop_a as Arc<dyn Proxy>),
            (SmolStr::from("b"), hop_b as Arc<dyn Proxy>),
            (SmolStr::from("c"), Arc::clone(&terminal) as Arc<dyn Proxy>),
        ])));

        let dialer = NamedProxyDialer::new(DialerTarget::new("a", &registry));
        dialer
            .dial("127.0.0.1", 1, false)
            .await
            .err()
            .expect("the terminal hop refuses");
        assert_eq!(
            terminal.seen.lock().unwrap().len(),
            1,
            "a 3-hop chain must reach the terminal front"
        );
    }

    /// `NamedProxyDialer` must produce the same `Inner`/`Tcp` metadata the
    /// `ProxyDialer` path produces — a regression would misclassify chained
    /// dials in the front proxy's rules, /connections, and stats.
    #[tokio::test]
    async fn named_dialer_metadata_matches_proxy_dialer() {
        let registry = ProxyRegistry::default();
        let front = Arc::new(CapturingProxy {
            seen: Mutex::new(Vec::new()),
        });
        registry.publish(Arc::new(HashMap::from([(
            SmolStr::from("front"),
            Arc::clone(&front) as Arc<dyn Proxy>,
        )])));

        let dialer = NamedProxyDialer::new(DialerTarget::new("front", &registry));
        // Hostname → `host` field; IP literal → typed `dst_ip`.
        let _ = dialer.dial("example.com", 443, false).await;
        let _ = dialer.dial("203.0.113.7", 8443, false).await;
        let _ = dialer
            .dial_addr("[2001:db8::1]:1080".parse().unwrap(), false)
            .await;

        let seen = front.seen.lock().unwrap();
        let [host_meta, ip_meta, v6_meta] = seen.as_slice() else {
            panic!("three dials must reach the front: {seen:?}")
        };
        assert_eq!(host_meta.host, "example.com");
        assert_eq!(host_meta.dst_ip, None);
        assert_eq!(host_meta.dst_port, 443);
        assert_eq!(ip_meta.dst_ip, Some("203.0.113.7".parse().unwrap()));
        assert!(ip_meta.host.is_empty());
        assert_eq!(v6_meta.dst_ip, Some("2001:db8::1".parse().unwrap()));
        for m in seen.iter() {
            assert_eq!(m.conn_type, ConnType::Inner);
            assert_eq!(m.network, Network::Tcp);
        }
    }

    /// The relay-wrapper entry point needs the same bound: a
    /// `DialerProxyAdapter` registered under the very name it resolves
    /// recurses through `relay_tcp` on every hop (issue #489).
    #[tokio::test]
    async fn dialer_proxy_adapter_recursion_is_depth_bounded() {
        let registry = ProxyRegistry::default();
        let target = DialerTarget::new("x", &registry);
        let inner: Arc<dyn Proxy> = Arc::new(CapturingProxy {
            seen: Mutex::new(Vec::new()),
        });
        let dpa: Arc<dyn Proxy> = Arc::new(crate::DialerProxyAdapter::new(inner, target));
        registry.publish(Arc::new(HashMap::from([(
            SmolStr::from("x"),
            Arc::clone(&dpa),
        )])));

        let err = dpa
            .dial_tcp(&Metadata::default())
            .await
            .err()
            .expect("the self-referencing wrapper must fail");
        assert!(
            err.to_string().contains("exceeds"),
            "depth bound must be the surfaced error: {err}"
        );
    }

    /// `PacketConnSocket` bridges an async `ProxyPacketConn` onto the
    /// poll-based `SocketIo` surface kcptun consumes: poll_send queues into
    /// the write pump (which `write_packet`s the bound remote), poll_recv
    /// surfaces pumped inbound datagrams, and a dead read pump turns recv
    /// into BrokenPipe.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_bridges_poll_and_async() {
        use futures::future::poll_fn;
        use meow_transport::datagram::SocketIo;
        use tokio::io::ReadBuf;

        /// A datagram conn fed by a channel: `read_packet` parks on the
        /// receiver until the test pushes a datagram; dropping `tx` makes
        /// the pump error out, mimicking a dead association.
        struct MockConn {
            remote: SocketAddr,
            // tokio Mutex: the std MutexGuard is !Send and cannot be held
            // across `recv().await` inside the spawned read pump.
            read_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
            written: Mutex<Vec<Vec<u8>>>,
            closed: std::sync::atomic::AtomicBool,
        }

        #[async_trait]
        impl ProxyPacketConn for MockConn {
            async fn read_packet(&self, buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                match self.read_rx.lock().await.recv().await {
                    Some(pkt) => {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        Ok((n, self.remote))
                    }
                    None => Err(MeowError::Proxy("mock conn closed".into())),
                }
            }
            async fn write_packet(&self, data: &[u8], addr: &SocketAddr) -> MeowResult<usize> {
                assert_eq!(*addr, self.remote);
                self.written.lock().unwrap().push(data.to_vec());
                Ok(data.len())
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok(self.remote)
            }
            fn close(&self) -> MeowResult<()> {
                self.closed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
        }

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let conn = Arc::new(MockConn {
            remote,
            read_rx: tokio::sync::Mutex::new(rx),
            written: Mutex::new(Vec::new()),
            closed: std::sync::atomic::AtomicBool::new(false),
        });
        let conn_cloned = Arc::clone(&conn);
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn_cloned;
        let mut sock = super::packet_conn_socket::PacketConnSocket::new(conn_dyn, remote);

        // The hint the QUIC drivers stamp as quiche's `to`: the
        // association's own `local_addr()`, captured at construction.
        assert_eq!(sock.local_addr_hint(), Some(remote));

        // Outbound: poll_send → write pump → conn.write_packet(remote).
        poll_fn(|cx| sock.poll_send(cx, b"ping"))
            .await
            .expect("poll_send");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(conn.written.lock().unwrap().as_slice(), &[b"ping"]);

        // Inbound: a pushed datagram surfaces through poll_recv.
        tx.send(b"pong".to_vec()).unwrap();
        let mut raw = [0u8; 64];
        let mut rb = ReadBuf::new(&mut raw);
        poll_fn(|cx| sock.poll_recv(cx, &mut rb))
            .await
            .expect("poll_recv");
        assert_eq!(rb.filled(), b"pong");

        // Oversized inbound datagram truncates like a datagram socket.
        tx.send(vec![7u8; 60000]).unwrap();
        let mut small = [0u8; 16];
        let mut rb2 = ReadBuf::new(&mut small);
        poll_fn(|cx| sock.poll_recv(cx, &mut rb2))
            .await
            .expect("truncated recv");
        assert_eq!(rb2.filled().len(), 16);

        // Dead read pump (channel closed) → recv keeps the causal pump
        // error instead of replacing it with the channel-close BrokenPipe.
        drop(tx);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut sink = [0u8; 64];
        let mut rb3 = ReadBuf::new(&mut sink);
        let err = poll_fn(|cx| sock.poll_recv(cx, &mut rb3))
            .await
            .unwrap_err();
        assert_ne!(err.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(
            err.to_string().contains("mock conn closed"),
            "the original pump error must survive close: {err}"
        );
    }

    /// The send side's contract under congestion: a full outbound queue
    /// *drops* the datagram — the transport retransmits it — and still
    /// answers `Ready(Ok)`, never `Pending`. `PollSender::poll_reserve`
    /// suspended the poll here, which for the single-task QUIC drivers
    /// froze the inbound drain along with the send, so the queue could
    /// never empty.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_drops_on_a_full_outbound_queue() {
        use meow_transport::datagram::SocketIo;

        /// A conn whose write path never completes: the write pump parks
        /// on the first packet forever, so the bounded queue is the only
        /// place sends can go.
        struct StalledConn;
        #[async_trait]
        impl ProxyPacketConn for StalledConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                std::future::pending().await
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn: Arc<dyn ProxyPacketConn> = Arc::new(StalledConn);
        let mut sock = super::packet_conn_socket::PacketConnSocket::with_queue(conn, remote, 2, 2);

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        // A pump parked on one write accepts at most queue + 1 packets;
        // every other send must drop — and count — without suspending.
        const SENDS: usize = 32;
        for _ in 0..SENDS {
            match sock.poll_send(&mut cx, b"ping") {
                std::task::Poll::Ready(Ok(n)) => assert_eq!(n, 4),
                other => {
                    panic!("poll_send must drop, not suspend or fail, on a full queue: {other:?}")
                }
            }
        }
        assert!(
            sock.dropped_tx() >= (SENDS - 3) as u64,
            "dropped_tx must count every queue-full drop: {}",
            sock.dropped_tx()
        );
    }

    /// The bounded feedback queue may be full of ordinary congestion when
    /// the path's smallest size refusal arrives. That refusal is cumulative
    /// PMTU evidence, so the bridge retains it independently until consumed.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn packet_conn_socket_retains_smallest_size_rejection_when_feedback_is_full() {
        use crate::test_socket_errno as test_errno;
        use futures::future::poll_fn;
        use meow_transport::datagram::SocketIo;

        struct RejectingConn {
            writes: Mutex<usize>,
        }
        #[async_trait]
        impl ProxyPacketConn for RejectingConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                let mut writes = self.writes.lock().unwrap();
                *writes += 1;
                if *writes <= 8 {
                    Err(std::io::Error::from_raw_os_error(test_errno::SOCKET_ENOBUFS).into())
                } else {
                    Err(std::io::Error::from_raw_os_error(test_errno::SOCKET_EMSGSIZE).into())
                }
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn = Arc::new(RejectingConn {
            writes: Mutex::new(0),
        });
        let conn_dyn = Arc::clone(&conn);
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn_dyn;
        let mut sock =
            super::packet_conn_socket::PacketConnSocket::with_queue(conn_dyn, remote, 2, 16);
        for len in [100usize; 8].into_iter().chain(std::iter::once(1200usize)) {
            poll_fn(|cx| sock.poll_send(cx, &vec![0u8; len]))
                .await
                .expect("recoverable write feedback is still accepted as UDP loss");
        }
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if *conn.writes.lock().unwrap() == 9 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("write pump must consume every feedback probe");

        let pump_evidence = sock
            .send_error_evidence()
            .expect("the async write pump owns direct error evidence");
        let (error, observed_at) = pump_evidence
            .adjudication_before(std::time::Instant::now())
            .expect("the first ENOBUFS is readable before feedback consumption");
        assert_eq!(error.raw_os_error(), Some(test_errno::SOCKET_ENOBUFS));
        assert!(observed_at <= std::time::Instant::now());

        let mut drained = 0;
        while sock.take_send_error().is_some() {
            drained += 1;
        }
        assert_eq!(
            drained, 8,
            "the bounded queue retained only congestion feedback"
        );
        let rejection = sock
            .take_size_rejection()
            .expect("the smallest size refusal must survive a full feedback queue");
        assert_eq!(rejection.packet_len, 1200);
        assert_eq!(
            rejection.error.raw_os_error(),
            Some(test_errno::SOCKET_EMSGSIZE)
        );
    }

    /// Once the write pump dies — a `write_packet` error ends the
    /// association — sends stop queueing, the pump-completion edge
    /// fires independently of the bounded feedback queue, and the
    /// terminal write errno remains available after that queue drains.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_write_pump_death_has_terminal_evidence() {
        use meow_transport::datagram::SocketIo;

        struct FailingConn;
        #[async_trait]
        impl ProxyPacketConn for FailingConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                Err(std::io::Error::from_raw_os_error(libc::EPERM).into())
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn: Arc<dyn ProxyPacketConn> = Arc::new(FailingConn);
        let mut sock = super::packet_conn_socket::PacketConnSocket::with_queue(conn, remote, 2, 2);

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        // The pump hasn't run yet on the first send — it queues fine.
        assert!(matches!(
            sock.poll_send(&mut cx, b"ping"),
            std::task::Poll::Ready(Ok(4))
        ));
        let stop = sock
            .write_stop()
            .expect("the async bridge has a write pump");
        tokio::time::timeout(std::time::Duration::from_secs(2), stop.wait())
            .await
            .expect("a terminal write must publish pump completion");
        assert!(stop.is_stopped());
        let terminal = sock
            .terminal_send_error()
            .expect("the terminal write cause survives feedback drain");
        assert_eq!(terminal.raw_os_error(), Some(libc::EPERM));
        while sock.take_send_error().is_some() {}
        let terminal = sock
            .terminal_send_error()
            .expect("draining bounded feedback must not erase the terminal cause");
        assert_eq!(terminal.raw_os_error(), Some(libc::EPERM));
        assert!(matches!(
            sock.poll_send(&mut cx, b"ping"),
            std::task::Poll::Ready(Err(_))
        ));
    }

    /// Closing the bridge before the runtime has ever polled its write
    /// pump is still a completed write-side barrier: cancellation drops
    /// the pump future, so the completion owner must already live in the
    /// future the spawn captured. A current-thread runtime makes the
    /// interleaving exact — no yield between construction and close means
    /// the pump cannot have had its first poll.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test(flavor = "current_thread")]
    async fn packet_conn_socket_close_before_first_write_poll_marks_stop() {
        use meow_transport::datagram::SocketIo;

        struct PendingConn;
        #[async_trait]
        impl ProxyPacketConn for PendingConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                std::future::pending().await
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn: Arc<dyn ProxyPacketConn> = Arc::new(PendingConn);
        let mut sock = super::packet_conn_socket::PacketConnSocket::with_queue(conn, remote, 2, 2);
        let stop = sock.write_stop().expect("the bridge has a write pump");
        sock.close();
        tokio::time::timeout(std::time::Duration::from_millis(100), stop.wait())
            .await
            .expect("cancelling the pump before its first poll must still publish completion");
        assert!(stop.is_stopped());
    }

    /// The read pump's side of the same contract: an association flooding
    /// faster than the consumer drains drops the excess — counted like
    /// the outbound side — instead of growing memory unboundedly.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_read_pump_drops_on_a_full_inbound_queue() {
        /// Answers every read with a fresh datagram — the pump then
        /// out-produces an undrained queue. The yield keeps the
        /// single-threaded test runtime scheduling the test task itself.
        struct FloodingConn;
        #[async_trait]
        impl ProxyPacketConn for FloodingConn {
            async fn read_packet(&self, buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                tokio::task::yield_now().await;
                buf[0] = 0x55;
                Ok((1, "10.0.0.1:7777".parse().unwrap()))
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                Ok(buf.len())
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let conn: Arc<dyn ProxyPacketConn> = Arc::new(FloodingConn);
        let sock = super::packet_conn_socket::PacketConnSocket::with_queue(
            conn,
            "10.0.0.1:7777".parse().unwrap(),
            2,
            2,
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while sock.dropped_rx() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("an undrained read pump must drop and count");
    }

    /// The queue split: inbound stays deep (it substitutes for the raw
    /// path's enlarged `SO_RCVBUF`), outbound stays shallow — a stalled
    /// front must surface the loss signal to the transport ~8× sooner
    /// than the old symmetric 4096, not bufferbloat into quiche's
    /// RTT/BDP estimate.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_splits_inbound_and_outbound_depths() {
        use super::packet_conn_socket::{INBOUND_QUEUE, OUTBOUND_QUEUE};

        struct IdleConn;
        #[async_trait]
        impl ProxyPacketConn for IdleConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                std::future::pending().await
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let conn: Arc<dyn ProxyPacketConn> = Arc::new(IdleConn);
        let sock = super::packet_conn_socket::PacketConnSocket::new(
            conn,
            "10.0.0.1:7777".parse().unwrap(),
        );
        // Nothing has moved through either channel, so the permit
        // counts are the queue depths themselves.
        assert_eq!(sock.queue_capacities(), (INBOUND_QUEUE, OUTBOUND_QUEUE));
        assert_eq!(INBOUND_QUEUE, 4096, "inbound absorbs like SO_RCVBUF");
        assert_eq!(OUTBOUND_QUEUE, 512, "outbound stays shallow");
    }

    /// An injected endpoint carries a front proxy's per-packet
    /// encapsulation, so it reports the conservative front-path cap —
    /// `connect_addr_with_io` clamps quiche's send size to it (the wire
    /// behaviour is pinned in `driver_tests`).
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_reports_the_front_path_mtu_hint() {
        use meow_transport::datagram::SocketIo;

        struct ParkedConn;
        #[async_trait]
        impl ProxyPacketConn for ParkedConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                Ok(buf.len())
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("10.0.0.2:7777".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let conn: Arc<dyn ProxyPacketConn> = Arc::new(ParkedConn);
        let sock = super::packet_conn_socket::PacketConnSocket::new(
            conn,
            "10.0.0.1:7777".parse().unwrap(),
        );
        assert_eq!(sock.mtu_hint(), Some(1280));
    }

    /// An unconnected-bind front conn reports `local_addr()` as
    /// `0.0.0.0:port` — wildcard with a real port. That is *no* usable
    /// hint: the socket must yield `None` so the QUIC driver stamps its
    /// own unspecified `to` instead of a wildcard+port pair.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_drops_an_unspecified_local_addr_hint() {
        use meow_transport::datagram::SocketIo;

        struct WildcardConn;
        #[async_trait]
        impl ProxyPacketConn for WildcardConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                Ok(buf.len())
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("0.0.0.0:1234".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }

        let conn: Arc<dyn ProxyPacketConn> = Arc::new(WildcardConn);
        let sock = super::packet_conn_socket::PacketConnSocket::new(
            conn,
            "10.0.0.1:7777".parse().unwrap(),
        );
        assert_eq!(sock.local_addr_hint(), None);
    }

    /// A poll-capable datagram conn: every poll call is counted and the
    /// async pump lanes stay separately observable, so a test can tell
    /// which lane each datagram took. `write_pend` makes
    /// `poll_write_packet` report the kernel socket not-ready;
    /// `write_permits` parks the async `write_packet` so a queued
    /// datagram stays outstanding on demand; `fail_*` makes the next
    /// poll error terminally. Ungated — the `CountedHopPacketConn`
    /// capability test needs it under every feature set.
    struct PollableConn {
        remote: SocketAddr,
        /// Datagrams sent through `poll_write_packet` (the inline lane).
        fast_written: Mutex<Vec<Vec<u8>>>,
        /// Datagrams sent through async `write_packet` (the pump lane).
        pumped_written: Mutex<Vec<Vec<u8>>>,
        /// Datagrams staged for `poll_read_packet`, served oldest first.
        staged_reads: Mutex<std::collections::VecDeque<Vec<u8>>>,
        poll_write_calls: std::sync::atomic::AtomicU64,
        poll_read_calls: std::sync::atomic::AtomicU64,
        async_write_calls: std::sync::atomic::AtomicU64,
        async_read_calls: std::sync::atomic::AtomicU64,
        write_pend: std::sync::atomic::AtomicBool,
        /// Permits async `write_packet` must consume one of per
        /// datagram — starts empty, so the write pump parks mid-write
        /// until the test hands permits out.
        write_permits: tokio::sync::Semaphore,
        fail_write: std::sync::atomic::AtomicBool,
        fail_read: std::sync::atomic::AtomicBool,
        record_fast_writes: bool,
    }

    impl PollableConn {
        fn new(remote: SocketAddr) -> Self {
            Self {
                remote,
                fast_written: Mutex::new(Vec::new()),
                pumped_written: Mutex::new(Vec::new()),
                staged_reads: Mutex::new(std::collections::VecDeque::new()),
                poll_write_calls: std::sync::atomic::AtomicU64::new(0),
                poll_read_calls: std::sync::atomic::AtomicU64::new(0),
                async_write_calls: std::sync::atomic::AtomicU64::new(0),
                async_read_calls: std::sync::atomic::AtomicU64::new(0),
                write_pend: std::sync::atomic::AtomicBool::new(false),
                write_permits: tokio::sync::Semaphore::new(0),
                fail_write: std::sync::atomic::AtomicBool::new(false),
                fail_read: std::sync::atomic::AtomicBool::new(false),
                record_fast_writes: true,
            }
        }

        fn stage(&self, pkt: &[u8]) {
            self.staged_reads.lock().unwrap().push_back(pkt.to_vec());
        }

        /// Lane counters — only the `PacketConnSocket` tests read them.
        #[cfg(any(
            feature = "kcptun",
            feature = "hysteria2",
            feature = "tuic",
            feature = "trusttunnel-h3",
            feature = "xhttp-h3",
            feature = "masque"
        ))]
        fn calls(counter: &std::sync::atomic::AtomicU64) -> u64 {
            counter.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[async_trait]
    impl ProxyPacketConn for PollableConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            // The async lane must never serve a poll-capable socket —
            // if the bridge is honest this parks forever unread.
            self.async_read_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::future::pending().await
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            self.async_write_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // One permit per datagram: the pump stays parked until the
            // test releases it, keeping queued writes outstanding.
            self.write_permits
                .acquire()
                .await
                .expect("write permits never close")
                .forget();
            self.pumped_written.lock().unwrap().push(buf.to_vec());
            Ok(buf.len())
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok(self.remote)
        }
        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
        fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn meow_common::PollPacketConn>> {
            Some(self)
        }
    }

    impl meow_common::PollPacketConn for PollableConn {
        fn poll_read_packet(
            &self,
            _cx: &mut std::task::Context<'_>,
            buf: &mut [u8],
        ) -> std::task::Poll<MeowResult<(usize, SocketAddr)>> {
            self.poll_read_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self
                .fail_read
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                return std::task::Poll::Ready(Err(MeowError::Proxy("poll read failed".into())));
            }
            match self.staged_reads.lock().unwrap().pop_front() {
                Some(pkt) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    std::task::Poll::Ready(Ok((n, self.remote)))
                }
                None => std::task::Poll::Pending,
            }
        }
        fn poll_write_packet(
            &self,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
            addr: &SocketAddr,
        ) -> std::task::Poll<MeowResult<usize>> {
            self.poll_write_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(*addr, self.remote);
            if self
                .fail_write
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                return std::task::Poll::Ready(Err(MeowError::Proxy("poll write failed".into())));
            }
            if self.write_pend.load(std::sync::atomic::Ordering::Relaxed) {
                return std::task::Poll::Pending;
            }
            if self.record_fast_writes {
                self.fast_written.lock().unwrap().push(buf.to_vec());
            }
            std::task::Poll::Ready(Ok(buf.len()))
        }
    }

    /// A synchronous inline datagram must not allocate merely to build a
    /// settlement batch: no asynchronous bridge obligation exists unless the
    /// packet is actually queued. Warm the recording vec first so the count
    /// measures the socket path, not test-fixture growth.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_inline_send_is_allocation_free() {
        use meow_transport::datagram::SocketIo;

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let mut fixture = PollableConn::new(remote);
        fixture.record_fast_writes = false;
        let conn = Arc::new(fixture);
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn;
        let mut sock = super::packet_conn_socket::PacketConnSocket::new(conn_dyn, remote);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            sock.poll_send(&mut cx, b"warm"),
            std::task::Poll::Ready(Ok(4))
        ));

        let (allocations, poll) =
            crate::test_alloc::allocation_count(|| sock.poll_send(&mut cx, b"sync"));
        assert!(matches!(poll, std::task::Poll::Ready(Ok(4))));
        assert_eq!(
            allocations, 0,
            "a synchronous inline send must not allocate a settlement batch"
        );
    }

    /// A poll-capable conn skips the whole pump bridge: `poll_send`
    /// writes inline — nothing enqueued, nothing for the write pump to
    /// do — and `poll_recv` reads inline — no read pump is even spawned
    /// (there is no second task to steal the socket's one waker).
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_poll_capable_conn_bypasses_the_pumps() {
        use meow_transport::datagram::SocketIo;
        use tokio::io::ReadBuf;

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn = Arc::new(PollableConn::new(remote));
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<PollableConn> → Arc<dyn ProxyPacketConn> unsize cannot ride Arc::clone(&conn)"
        )]
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn.clone();
        let mut sock = super::packet_conn_socket::PacketConnSocket::new(conn_dyn, remote);

        assert!(sock.fast_capable());
        assert!(
            !sock.has_read_pump(),
            "a poll-capable conn must not spawn a read pump"
        );
        assert_eq!(sock.queue_capacities().0, 0, "no inbound queue either");

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            sock.poll_send(&mut cx, b"ping"),
            std::task::Poll::Ready(Ok(4))
        ));
        // Inline: one poll call, nothing queued, the pump lane untouched.
        assert_eq!(conn.fast_written.lock().unwrap().as_slice(), &[b"ping"]);
        assert_eq!(sock.pending_outbound(), 0);
        assert_eq!(
            sock.queue_capacities().1,
            super::packet_conn_socket::OUTBOUND_QUEUE,
            "the outbound queue must be untouched"
        );
        assert_eq!(
            PollableConn::calls(&conn.async_write_calls),
            0,
            "the write pump must not be woken"
        );

        // Inbound: a staged datagram surfaces inline, then the empty
        // queue answers Pending — the async read lane is never used.
        conn.stage(b"pong");
        let mut raw = [0u8; 64];
        let mut rb = ReadBuf::new(&mut raw);
        assert!(matches!(
            sock.poll_recv(&mut cx, &mut rb),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"pong");
        let mut raw2 = [0u8; 64];
        let mut rb2 = ReadBuf::new(&mut raw2);
        assert!(matches!(
            sock.poll_recv(&mut cx, &mut rb2),
            std::task::Poll::Pending
        ));
        assert_eq!(
            PollableConn::calls(&conn.async_read_calls),
            0,
            "the conn's async read is never the source"
        );
    }

    /// `Poll::Pending` on the fast send — the kernel socket not ready —
    /// falls back to the queue, and the write pump carries the datagram
    /// out through `write_packet` like any queued send.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_pending_send_falls_back_to_the_queue() {
        use meow_transport::datagram::SocketIo;

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn = Arc::new(PollableConn::new(remote));
        conn.write_pend
            .store(true, std::sync::atomic::Ordering::Relaxed);
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<PollableConn> → Arc<dyn ProxyPacketConn> unsize cannot ride Arc::clone(&conn)"
        )]
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn.clone();
        let mut sock =
            super::packet_conn_socket::PacketConnSocket::with_queue(conn_dyn, remote, 2, 4);

        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            sock.poll_send(&mut cx, b"ping"),
            std::task::Poll::Ready(Ok(4))
        ));
        assert_eq!(PollableConn::calls(&conn.poll_write_calls), 1);
        assert_eq!(sock.pending_outbound(), 1, "the datagram went to the queue");

        // The pump delivers it through the async lane once permitted.
        conn.write_permits.add_permits(1);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while conn.pumped_written.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the write pump must carry a queued datagram");
        assert_eq!(conn.pumped_written.lock().unwrap().as_slice(), &[b"ping"]);
        assert_eq!(conn.fast_written.lock().unwrap().len(), 0);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while sock.pending_outbound() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the pump must release the ordering slot after writing");
    }

    /// Ordering: while the pump still owes the wire a datagram — queued
    /// or mid-`write_packet` — a later send MUST NOT take the inline
    /// lane even though the conn would answer Ready. It enqueues, and
    /// the pump emits both in order.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_a_queued_send_keeps_later_sends_in_order() {
        use meow_transport::datagram::SocketIo;

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn = Arc::new(PollableConn::new(remote));
        // The first poll reports not-ready so send1 lands in the queue;
        // the pump parks inside `write_packet` on the empty permit
        // semaphore, keeping the datagram outstanding.
        conn.write_pend
            .store(true, std::sync::atomic::Ordering::Relaxed);
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<PollableConn> → Arc<dyn ProxyPacketConn> unsize cannot ride Arc::clone(&conn)"
        )]
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn.clone();
        let mut sock =
            super::packet_conn_socket::PacketConnSocket::with_queue(conn_dyn, remote, 2, 4);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());

        assert!(matches!(
            sock.poll_send(&mut cx, b"p1"),
            std::task::Poll::Ready(Ok(2))
        ));
        assert_eq!(sock.pending_outbound(), 1);
        conn.write_pend
            .store(false, std::sync::atomic::Ordering::Relaxed);

        // The conn is Ready again, but the pump still owns p1 — send2
        // must queue behind it rather than overtake on the wire.
        assert!(matches!(
            sock.poll_send(&mut cx, b"p2"),
            std::task::Poll::Ready(Ok(2))
        ));
        assert_eq!(
            PollableConn::calls(&conn.poll_write_calls),
            1,
            "a queued send must never be bypassed inline"
        );
        assert_eq!(sock.pending_outbound(), 2);

        conn.write_permits.add_permits(2);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while conn.pumped_written.lock().unwrap().len() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the pump must drain both queued datagrams");
        assert_eq!(
            conn.pumped_written.lock().unwrap().as_slice(),
            &[b"p1".to_vec(), b"p2".to_vec()],
            "queued datagrams reach the wire in order"
        );

        // Queue drained: the next send takes the inline lane again.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while sock.pending_outbound() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            sock.poll_send(&mut cx, b"p3"),
            std::task::Poll::Ready(Ok(2))
        ));
        assert_eq!(conn.fast_written.lock().unwrap().as_slice(), &[b"p3"]);
        assert_eq!(PollableConn::calls(&conn.poll_write_calls), 2);
    }

    /// A terminal fast-path write error kills the association like the
    /// write pump dying on `write_packet`: every later send reports
    /// BrokenPipe and the conn is not polled again.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_fast_send_error_is_terminal() {
        use meow_transport::datagram::SocketIo;

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn = Arc::new(PollableConn::new(remote));
        conn.fail_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<PollableConn> → Arc<dyn ProxyPacketConn> unsize cannot ride Arc::clone(&conn)"
        )]
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn.clone();
        let mut sock = super::packet_conn_socket::PacketConnSocket::new(conn_dyn, remote);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());

        assert!(matches!(
            sock.poll_send(&mut cx, b"ping"),
            std::task::Poll::Ready(Err(_))
        ));
        match sock.poll_send(&mut cx, b"ping") {
            std::task::Poll::Ready(Err(e)) => {
                assert_ne!(e.kind(), std::io::ErrorKind::BrokenPipe);
                assert!(
                    e.to_string().contains("poll write failed"),
                    "the terminal errno/message must survive dead association replay: {e}"
                );
            }
            other => panic!("a dead association must report its terminal error: {other:?}"),
        }
        assert_eq!(
            PollableConn::calls(&conn.poll_write_calls),
            1,
            "a terminal error does not re-poll the conn"
        );
    }

    /// A recoverable kernel-size refusal must not kill the production
    /// poll-capable bridge: the refused probe is one dropped datagram,
    /// while a later confirmed-size datagram still uses the association.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn packet_conn_socket_fast_emsgsize_is_per_packet() {
        use crate::test_socket_errno as test_errno;
        use meow_transport::datagram::SocketIo;

        struct SizeOnceConn {
            remote: SocketAddr,
            reject: std::sync::atomic::AtomicBool,
            written: Mutex<Vec<Vec<u8>>>,
        }
        #[async_trait]
        impl ProxyPacketConn for SizeOnceConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                self.written.lock().unwrap().push(buf.to_vec());
                Ok(buf.len())
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok(self.remote)
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
            fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn meow_common::PollPacketConn>> {
                Some(self)
            }
        }
        impl meow_common::PollPacketConn for SizeOnceConn {
            fn poll_read_packet(
                &self,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut [u8],
            ) -> std::task::Poll<MeowResult<(usize, SocketAddr)>> {
                std::task::Poll::Pending
            }
            fn poll_write_packet(
                &self,
                _cx: &mut std::task::Context<'_>,
                buf: &[u8],
                _addr: &SocketAddr,
            ) -> std::task::Poll<MeowResult<usize>> {
                if buf.len() > 1200
                    && self
                        .reject
                        .swap(false, std::sync::atomic::Ordering::Relaxed)
                {
                    return std::task::Poll::Ready(Err(MeowError::Io(
                        std::io::Error::from_raw_os_error(test_errno::SOCKET_EMSGSIZE),
                    )));
                }
                self.written.lock().unwrap().push(buf.to_vec());
                std::task::Poll::Ready(Ok(buf.len()))
            }
        }

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn = Arc::new(SizeOnceConn {
            remote,
            reject: std::sync::atomic::AtomicBool::new(true),
            written: Mutex::new(Vec::new()),
        });
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the concrete Arc → Arc<dyn ProxyPacketConn> unsize cannot ride Arc::clone"
        )]
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn.clone();
        let mut sock = super::packet_conn_socket::PacketConnSocket::new(conn_dyn, remote);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match sock.poll_send(&mut cx, &vec![1u8; 1300]) {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.raw_os_error(), Some(test_errno::SOCKET_EMSGSIZE));
            }
            other => panic!("the probe rejection must surface with its errno: {other:?}"),
        }
        assert!(
            matches!(
                sock.poll_send(&mut cx, b"legal"),
                std::task::Poll::Ready(Ok(5))
            ),
            "a probe-only rejection must leave the association writable"
        );
        assert_eq!(conn.written.lock().unwrap().as_slice(), &[b"legal"]);
    }

    /// Same terminal contract on the read side: a fast-path read error
    /// stands in for the read pump's exit — the next `poll_recv`
    /// reports BrokenPipe, permanently.
    #[cfg(any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
        feature = "masque"
    ))]
    #[tokio::test]
    async fn packet_conn_socket_fast_recv_error_is_terminal() {
        use meow_transport::datagram::SocketIo;
        use tokio::io::ReadBuf;

        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let conn = Arc::new(PollableConn::new(remote));
        conn.fail_read
            .store(true, std::sync::atomic::Ordering::Relaxed);
        #[allow(
            clippy::clone_on_ref_ptr,
            reason = "the Arc<PollableConn> → Arc<dyn ProxyPacketConn> unsize cannot ride Arc::clone(&conn)"
        )]
        let conn_dyn: Arc<dyn ProxyPacketConn> = conn.clone();
        let mut sock = super::packet_conn_socket::PacketConnSocket::new(conn_dyn, remote);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let mut raw = [0u8; 64];

        let mut rb = ReadBuf::new(&mut raw);
        assert!(matches!(
            sock.poll_recv(&mut cx, &mut rb),
            std::task::Poll::Ready(Err(_))
        ));
        let mut rb2 = ReadBuf::new(&mut raw);
        match sock.poll_recv(&mut cx, &mut rb2) {
            std::task::Poll::Ready(Err(e)) => {
                assert_ne!(e.kind(), std::io::ErrorKind::BrokenPipe);
                assert!(
                    e.to_string().contains("poll read failed"),
                    "the terminal errno/message must survive dead association replay: {e}"
                );
            }
            other => panic!("a dead association must report its terminal error: {other:?}"),
        }
        assert_eq!(
            PollableConn::calls(&conn.poll_read_calls),
            1,
            "a terminal error does not re-poll the conn"
        );
    }

    /// The hop-counting wrapper forwards the inner conn's poll
    /// capability *through itself*: a fast-path datagram counts the
    /// same upload/download bytes the async path would.
    #[tokio::test]
    async fn counted_hop_packet_conn_keeps_the_fast_path_counted() {
        let remote: SocketAddr = "10.0.0.1:7777".parse().unwrap();
        let inner = PollableConn::new(remote);
        inner.stage(b"pong");
        let boxed: Box<dyn ProxyPacketConn> = Box::new(inner);
        let traffic = Arc::new(ProxyTraffic::default());
        let conn: Arc<dyn ProxyPacketConn> = Arc::new(super::CountedHopPacketConn::new(
            boxed,
            Arc::clone(&traffic),
        ));

        let Some(fast) = Arc::clone(&conn).poll_packet_conn() else {
            panic!("a counted conn over a poll-capable inner must stay capable");
        };
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            fast.poll_write_packet(&mut cx, b"ping", &remote),
            std::task::Poll::Ready(Ok(4))
        ));
        assert_eq!(traffic.upload_bytes(), 4);

        let mut buf = [0u8; 64];
        match fast.poll_read_packet(&mut cx, &mut buf) {
            std::task::Poll::Ready(Ok((n, src))) => {
                assert_eq!(n, 4);
                assert_eq!(src, remote);
            }
            other => panic!("staged datagram must read back: {other:?}"),
        }
        assert_eq!(traffic.download_bytes(), 4);
        assert_eq!(&buf[..4], b"pong");

        // An async-only inner keeps the wrapper incapable.
        struct AsyncConn;
        #[async_trait]
        impl ProxyPacketConn for AsyncConn {
            async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
                Ok(buf.len())
            }
            fn local_addr(&self) -> MeowResult<SocketAddr> {
                Ok("0.0.0.0:0".parse().unwrap())
            }
            fn close(&self) -> MeowResult<()> {
                Ok(())
            }
        }
        let conn: Arc<dyn ProxyPacketConn> = Arc::new(super::CountedHopPacketConn::new(
            Box::new(AsyncConn),
            Arc::clone(&traffic),
        ));
        assert!(conn.poll_packet_conn().is_none());
    }

    /// Per-proxy totals for the hop-counting tests, keyed like the tunnel's.
    #[derive(Default)]
    struct TestTraffic(Mutex<HashMap<String, Arc<ProxyTraffic>>>);

    impl ProxyTrafficSource for TestTraffic {
        fn proxy_counters(&self, proxy: &str) -> Option<Arc<ProxyTraffic>> {
            let mut map = self.0.lock().unwrap();
            Some(Arc::clone(map.entry(proxy.to_owned()).or_default()))
        }
    }

    impl TestTraffic {
        /// `(upload, download)` counted for `proxy`, `None` when it never
        /// carried a flow.
        fn of(&self, proxy: &str) -> Option<(Int, Int)> {
            let map = self.0.lock().unwrap();
            map.get(proxy)
                .map(|t| (t.upload_bytes(), t.download_bytes()))
        }
    }

    fn counting_into(traffic: &Arc<TestTraffic>) -> Weak<dyn ProxyTrafficSource> {
        Arc::<TestTraffic>::downgrade(traffic)
    }

    /// One end of an in-memory pipe as a [`ProxyConn`].
    struct PipeConn(tokio::io::DuplexStream);

    impl tokio::io::AsyncRead for PipeConn {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for PipeConn {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl ProxyConn for PipeConn {}

    /// What a [`PipeProxy`] server says first on every stream.
    const GREETING: &[u8] = b"hello, client";

    /// Datagram conn whose server answers every read with [`GREETING`].
    struct GreetingPacketConn;

    #[async_trait]
    impl ProxyPacketConn for GreetingPacketConn {
        async fn read_packet(&self, buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            buf[..GREETING.len()].copy_from_slice(GREETING);
            Ok((GREETING.len(), "203.0.113.7:29900".parse().unwrap()))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            Ok(buf.len())
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
    }

    /// Leaf whose dials succeed: each TCP stream is a pipe whose server
    /// sends [`GREETING`] and keeps what it is sent, and `connect_over`
    /// passes the stream through, as a hop whose handshake adds nothing.
    struct PipeProxy {
        name: &'static str,
        addr: &'static str,
        health: ProxyHealth,
        servers: Mutex<Vec<tokio::io::DuplexStream>>,
    }

    impl PipeProxy {
        fn new(name: &'static str, addr: &'static str) -> Arc<Self> {
            Arc::new(Self {
                name,
                addr,
                health: ProxyHealth::new(),
                servers: Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait]
    impl ProxyAdapter for PipeProxy {
        fn name(&self) -> &str {
            self.name
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Vless
        }
        fn addr(&self) -> &str {
            self.addr
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            use tokio::io::AsyncWriteExt;
            let (client, mut server) = tokio::io::duplex(1024);
            server.write_all(GREETING).await?;
            self.servers.lock().unwrap().push(server);
            Ok(Box::new(PipeConn(client)))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            Ok(Box::new(GreetingPacketConn))
        }
        async fn connect_over(
            &self,
            stream: Box<dyn ProxyConn>,
            _metadata: &Metadata,
        ) -> MeowResult<Box<dyn ProxyConn>> {
            Ok(stream)
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for PipeProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    /// A UDP front that cannot express a domain target but accepts the
    /// literal fallback, the shape SS/SOCKS5 chained dials retry through.
    #[cfg(feature = "masque")]
    struct NameRefusingUdpProxy(Arc<PipeProxy>);

    #[cfg(feature = "masque")]
    #[async_trait]
    impl ProxyAdapter for NameRefusingUdpProxy {
        fn name(&self) -> &str {
            self.0.name()
        }
        fn adapter_type(&self) -> AdapterType {
            self.0.adapter_type()
        }
        fn addr(&self) -> &str {
            self.0.addr()
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            self.0.dial_tcp(metadata).await
        }
        async fn dial_udp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            if !metadata.host.is_empty() {
                return Err(MeowError::NotSupported("test front: no UDP names".into()));
            }
            self.0.dial_udp(metadata).await
        }
        fn health(&self) -> &ProxyHealth {
            self.0.health()
        }
    }

    #[cfg(feature = "masque")]
    impl Proxy for NameRefusingUdpProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    /// First UDP dial never completes; later dials delegate normally. That
    /// gives the lease test a cancellation point after the group pick is
    /// fixed but before any dispatch result exists.
    #[cfg(feature = "masque")]
    struct BlockingFirstUdpProxy {
        inner: Arc<PipeProxy>,
        first: std::sync::atomic::AtomicBool,
    }

    #[cfg(feature = "masque")]
    #[async_trait]
    impl ProxyAdapter for BlockingFirstUdpProxy {
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn adapter_type(&self) -> AdapterType {
            self.inner.adapter_type()
        }
        fn addr(&self) -> &str {
            self.inner.addr()
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            self.inner.dial_tcp(metadata).await
        }
        async fn dial_udp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            if self.first.swap(false, std::sync::atomic::Ordering::Relaxed) {
                std::future::pending::<()>().await;
            }
            self.inner.dial_udp(metadata).await
        }
        fn health(&self) -> &ProxyHealth {
            self.inner.health()
        }
    }

    #[cfg(feature = "masque")]
    impl Proxy for BlockingFirstUdpProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    /// Send `ping` up `stream` and read the greeting back: 4 bytes up,
    /// [`GREETING`] down.
    async fn exchange<S>(stream: &mut S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream.write_all(b"ping").await.unwrap();
        let mut greeting = [0u8; GREETING.len()];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, GREETING);
    }

    /// `fast` picks `HK-01`, the registry's `dialer-proxy` front for a
    /// chained outbound.
    fn fast_group_registry() -> ProxyRegistry {
        use crate::group::fallback::FallbackGroup;
        use crate::group::test_support::MockProxy;

        let down = MockProxy::new_failing("down", AdapterType::Vless, "unused");
        down.set_alive(false);
        let pick: Arc<dyn Proxy> = PipeProxy::new("HK-01", "10.0.0.1:443");
        let fast: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("fast", vec![down, pick]));
        let registry = ProxyRegistry::default();
        registry.publish(Arc::new(HashMap::from([(SmolStr::from("fast"), fast)])));
        registry
    }

    /// The tunnel credits a connection only to the outbound at the end of
    /// its chain, so the bytes a chained outbound's front hop carries count
    /// for the member of the dialer group that carries them, not the group.
    #[tokio::test]
    async fn front_hop_counts_for_the_dialer_groups_pick() {
        let registry = fast_group_registry();
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));

        let mut stream = dialer.dial("ss.example.com", 8443, false).await.unwrap();
        exchange(&mut stream).await;
        assert_eq!(traffic.of("HK-01"), Some((4, GREETING.len() as Int)));
        assert_eq!(traffic.of("fast"), None, "a group carries nothing itself");

        let addr: SocketAddr = "[2001:db8::1]:8443".parse().unwrap();
        let mut stream = dialer.dial_addr(addr, false).await.unwrap();
        exchange(&mut stream).await;
        assert_eq!(traffic.of("HK-01"), Some((8, 2 * GREETING.len() as Int)));
    }

    /// Probes and fetches chained through the front (`internal`) count
    /// too: the member carried them, whatever the chained outbound pools.
    #[tokio::test]
    async fn internal_front_hops_count_too() {
        let registry = fast_group_registry();
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));

        let mut stream = dialer.dial("ss.example.com", 8443, true).await.unwrap();
        exchange(&mut stream).await;
        assert_eq!(traffic.of("HK-01"), Some((4, GREETING.len() as Int)));
    }

    /// A UDP association through the front (chained SS/Snell UDP, kcptun
    /// sessions) counts its datagrams the same way.
    #[tokio::test]
    async fn front_hop_udp_counts_for_the_dialer_groups_pick() {
        let registry = fast_group_registry();
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));

        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();
        let conn = dialer
            .dial_udp_conn(UdpTarget::Addr(remote), false)
            .await
            .unwrap();
        assert_eq!(conn.write_packet(b"query", &remote).await.unwrap(), 5);
        let mut buf = [0u8; 64];
        let (n, _) = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], GREETING);
        assert_eq!(traffic.of("HK-01"), Some((5, GREETING.len() as Int)));
    }

    /// Ordinary chained UDP has no MASQUE preparation lease, yet its
    /// traffic still belongs to the member the serial dispatch actually
    /// used. Re-reading round-robin after that dial would charge the next
    /// member instead.
    #[tokio::test]
    async fn ordinary_udp_front_traffic_follows_the_dispatched_member() {
        use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};

        let a: Arc<dyn Proxy> = PipeProxy::new("A", "10.0.0.1:443");
        let b: Arc<dyn Proxy> = PipeProxy::new("B", "10.0.0.2:443");
        let lb: Arc<dyn Proxy> = Arc::new(LoadBalanceGroup::new(
            "fast",
            vec![a, b],
            LbStrategy::RoundRobin,
        ));
        let registry = registry_of(&lb);
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();

        let conn = dialer
            .dial_udp_conn(UdpTarget::Addr(remote), false)
            .await
            .unwrap();
        conn.write_packet(b"query", &remote).await.unwrap();

        assert_eq!(
            traffic.of("A"),
            Some((5, 0)),
            "the serial round-robin dial dispatched through A"
        );
        assert_eq!(
            traffic.of("B"),
            None,
            "the next round-robin member carried nothing"
        );
    }

    /// Server side of a real SS UDP association, sharing no code with the
    /// client conn under test beyond the wire format. It records the exact
    /// ciphertext sizes crossing the front association in both directions
    /// and echoes a differently-sized plaintext reply.
    #[cfg(feature = "ss")]
    struct RecordingSsServerConn {
        bound: SocketAddr,
        context: shadowsocks::context::SharedContext,
        method: shadowsocks::crypto::CipherKind,
        key: Vec<u8>,
        client_ciphertexts: Mutex<Vec<usize>>,
        server_ciphertexts: Mutex<Vec<usize>>,
        reply_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        reply_rx: Mutex<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    }

    #[cfg(feature = "ss")]
    impl RecordingSsServerConn {
        fn new(bound: SocketAddr) -> Self {
            let method = "aes-256-gcm"
                .parse::<shadowsocks::crypto::CipherKind>()
                .unwrap();
            let config = shadowsocks::config::ServerConfig::new(
                (bound.ip().to_string().as_str(), bound.port()),
                "password",
                method,
            )
            .unwrap();
            let (reply_tx, reply_rx) = tokio::sync::mpsc::unbounded_channel();
            Self {
                bound,
                context: shadowsocks::context::Context::new_shared(
                    shadowsocks::config::ServerType::Local,
                ),
                method,
                key: config.key().to_vec(),
                client_ciphertexts: Mutex::new(Vec::new()),
                server_ciphertexts: Mutex::new(Vec::new()),
                reply_tx,
                reply_rx: Mutex::new(reply_rx),
            }
        }
    }

    #[cfg(feature = "ss")]
    #[async_trait]
    impl ProxyPacketConn for RecordingSsServerConn {
        async fn read_packet(&self, buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            let pkt = self
                .reply_rx
                .lock()
                .unwrap()
                .try_recv()
                .map_err(|_| MeowError::Proxy("no scripted ss reply".into()))?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.bound))
        }

        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            use shadowsocks::relay::udprelay::crypto_io::{
                decrypt_client_payload, encrypt_server_payload,
            };
            self.client_ciphertexts.lock().unwrap().push(buf.len());
            let mut pkt = buf.to_vec();
            let (n, target, control) =
                decrypt_client_payload(&self.context, self.method, &self.key, &mut pkt, None)
                    .map_err(|e| MeowError::Proxy(format!("test ss server decrypt: {e}")))?;
            let mut reply_payload = pkt[..n].to_vec();
            reply_payload.extend_from_slice(b"/reply");
            let mut reply = bytes::BytesMut::new();
            encrypt_server_payload(
                &self.context,
                self.method,
                &self.key,
                &target,
                &control.unwrap_or_default(),
                &reply_payload,
                &mut reply,
            );
            self.server_ciphertexts.lock().unwrap().push(reply.len());
            let _ = self.reply_tx.send(reply.to_vec());
            Ok(buf.len())
        }

        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok(self.bound)
        }

        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
    }

    /// `Box`-returning view of the shared fake server conn.
    #[cfg(feature = "ss")]
    struct SharedPacketConn(Arc<dyn ProxyPacketConn>);

    #[cfg(feature = "ss")]
    #[async_trait]
    impl ProxyPacketConn for SharedPacketConn {
        async fn read_packet(&self, buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            self.0.read_packet(buf).await
        }
        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> MeowResult<usize> {
            self.0.write_packet(buf, addr).await
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            self.0.local_addr()
        }
        fn close(&self) -> MeowResult<()> {
            self.0.close()
        }
    }

    /// Terminal front leaf `C` in the nested SS counting fixture.
    #[cfg(feature = "ss")]
    struct SsFrontLeaf {
        conn: Arc<RecordingSsServerConn>,
        health: ProxyHealth,
    }

    #[cfg(feature = "ss")]
    #[async_trait]
    impl ProxyAdapter for SsFrontLeaf {
        fn name(&self) -> &str {
            "C"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Socks5
        }
        fn addr(&self) -> &str {
            "10.0.0.3:443"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("test leaf: no TCP".into()))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            Ok(Box::new(SharedPacketConn(Arc::clone(&self.conn) as _)))
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    #[cfg(feature = "ss")]
    impl Proxy for SsFrontLeaf {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    /// Groups store `Arc<dyn Proxy>`; the fixture's real SS adapter needs
    /// the same thin leaf wrapper the config build applies outside this crate.
    #[cfg(feature = "ss")]
    struct SsLeafProxy(crate::ShadowsocksAdapter);

    #[cfg(feature = "ss")]
    #[async_trait]
    impl ProxyAdapter for SsLeafProxy {
        fn name(&self) -> &str {
            self.0.name()
        }
        fn adapter_type(&self) -> AdapterType {
            self.0.adapter_type()
        }
        fn addr(&self) -> &str {
            self.0.addr()
        }
        fn support_udp(&self) -> bool {
            self.0.support_udp()
        }
        async fn dial_tcp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            self.0.dial_tcp(metadata).await
        }
        async fn dial_udp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            self.0.dial_udp(metadata).await
        }
        fn health(&self) -> &ProxyHealth {
            self.0.health()
        }
    }

    #[cfg(feature = "ss")]
    impl Proxy for SsLeafProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    /// `MASQUE → SS B → C` is two independent protocol boundaries: B's
    /// association counts the plaintext its caller reads/writes, while C's
    /// association counts the ciphertext B actually submits and receives.
    #[cfg(feature = "ss")]
    #[tokio::test]
    async fn nested_ss_udp_counts_each_protocol_boundary_at_its_own_wire_size() {
        use crate::group::fallback::FallbackGroup;

        let bound: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let server = Arc::new(RecordingSsServerConn::new(bound));
        let c: Arc<dyn Proxy> = Arc::new(SsFrontLeaf {
            conn: Arc::clone(&server),
            health: ProxyHealth::new(),
        });
        let inner: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("inner", vec![c]));

        let registry = ProxyRegistry::default();
        let b_dialer = NamedProxyDialer::new(DialerTarget::new("inner", &registry));
        let b: Arc<dyn Proxy> = Arc::new(SsLeafProxy(
            crate::ShadowsocksAdapter::new(
                "B",
                "127.0.0.1",
                8388,
                "password",
                "aes-256-gcm",
                true,
                None,
                None,
                None,
                Arc::new(b_dialer),
            )
            .unwrap(),
        ));
        let b_member = Arc::clone(&b);
        let outer: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("outer", vec![b]));
        registry.publish(Arc::new(HashMap::from([
            (SmolStr::from("inner"), inner),
            (SmolStr::from("outer"), outer),
        ])));
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("outer", &registry));

        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();
        let dispatch = dialer
            .dial_udp_conn_dispatch(UdpTarget::Addr(remote), false)
            .await
            .unwrap();
        assert!(
            dispatch
                .carrier
                .as_ref()
                .is_some_and(|carrier| Arc::ptr_eq(carrier, &b_member)),
            "the dispatch result names this frame's own protocol boundary"
        );
        assert_eq!(
            dispatch
                .path
                .iter()
                .map(|proxy| proxy.name().to_owned())
                .collect::<Vec<_>>(),
            vec!["outer", "B", "inner", "C"]
        );
        let conn = dispatch.conn;
        let target: SocketAddr = "198.51.100.53:53".parse().unwrap();
        conn.write_packet(b"up", &target).await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"up/reply");

        let up_cipher = server.client_ciphertexts.lock().unwrap()[0];
        let down_cipher = server.server_ciphertexts.lock().unwrap()[0];
        assert_ne!(up_cipher, 2, "SS overhead must make ciphertext distinct");
        assert_ne!(
            down_cipher, n,
            "reply ciphertext length must be its own fact"
        );
        assert_eq!(
            traffic.of("B"),
            Some((2, n as Int)),
            "B carries exactly the plaintext bytes crossing its association"
        );
        assert_eq!(
            traffic.of("C"),
            Some((up_cipher as Int, down_cipher as Int)),
            "C carries exactly the ciphertext bytes B delegated to it"
        );
    }

    /// A transparent `dialer-proxy` inside the front re-enters a nested
    /// `ProxyDialer`. The association must still be charged once, to the
    /// innermost carrier the successful dispatch actually used — never once
    /// per nesting level and never to the transparent wrapper.
    #[tokio::test]
    async fn nested_transparent_udp_front_traffic_is_counted_once_at_the_inner_carrier() {
        use crate::group::fallback::FallbackGroup;
        use crate::group::test_support::MockProxy;

        let x: Arc<dyn Proxy> = PipeProxy::new("X", "10.0.0.9:443");
        let inner_group: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("inner", vec![x]));
        let transparent: Arc<dyn Proxy> = MockProxy::new("transparent-direct");
        let registry = ProxyRegistry::default();
        let wrapper: Arc<dyn Proxy> = Arc::new(crate::DialerProxyAdapter::new(
            transparent,
            DialerTarget::new("inner", &registry),
        ));
        let outer_group: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("outer", vec![wrapper]));
        registry.publish(Arc::new(HashMap::from([
            (SmolStr::from("inner"), inner_group),
            (SmolStr::from("outer"), outer_group),
        ])));
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("outer", &registry));
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();

        let conn = dialer
            .dial_udp_conn(UdpTarget::Addr(remote), false)
            .await
            .unwrap();
        conn.write_packet(b"abcd", &remote).await.unwrap();

        assert_eq!(
            traffic.of("X"),
            Some((4, 0)),
            "transparent nesting must not double-count the same association"
        );
        assert_eq!(traffic.of("transparent-direct"), None);
        assert_eq!(traffic.of("inner"), None);
        assert_eq!(traffic.of("outer"), None);
    }

    /// Relay forwarding is transparent too: `group → relay → shim → group
    /// → C` is one association, so only C may carry its bytes even though
    /// dispatch crosses a relay and re-enters `ProxyDialer` in one task.
    #[tokio::test]
    async fn relayed_transparent_udp_front_traffic_is_counted_once_at_the_inner_carrier() {
        use crate::group::fallback::FallbackGroup;
        use crate::group::relay::RelayGroup;
        use crate::group::test_support::MockProxy;

        let c: Arc<dyn Proxy> = PipeProxy::new("C", "10.0.0.10:443");
        let inner_group: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("inner", vec![c]));
        let transparent: Arc<dyn Proxy> = MockProxy::new("transparent-direct");
        let registry = ProxyRegistry::default();
        let shim: Arc<dyn Proxy> = Arc::new(crate::DialerProxyAdapter::new(
            Arc::clone(&transparent),
            DialerTarget::new("inner", &registry),
        ));
        let relay: Arc<dyn Proxy> = Arc::new(RelayGroup::new(
            "relay",
            vec![shim, MockProxy::new("tail-direct")],
        ));
        let outer_group: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("outer", vec![relay]));
        registry.publish(Arc::new(HashMap::from([
            (SmolStr::from("inner"), inner_group),
            (SmolStr::from("outer"), outer_group),
        ])));
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("outer", &registry));
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();

        let conn = dialer
            .dial_udp_conn(UdpTarget::Addr(remote), false)
            .await
            .unwrap();
        conn.write_packet(b"abcdef", &remote).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = conn.read_packet(&mut buf).await.unwrap();

        assert_eq!(traffic.of("C"), Some((6, n as Int)));
        for name in [
            "transparent-direct",
            "tail-direct",
            "inner",
            "relay",
            "outer",
        ] {
            assert_eq!(
                traffic.of(name),
                None,
                "{name} only forwards this association"
            );
        }
    }

    /// The same nested dispatch proves its full ordered path to the lease:
    /// outer group → transparent wrapper → bare inner root. Omitting the
    /// inner root would make same-name replacement invisible to MTU keys.
    #[cfg(feature = "masque")]
    #[tokio::test]
    async fn nested_transparent_udp_lease_path_includes_the_bare_inner_root() {
        use crate::group::fallback::FallbackGroup;
        use crate::group::test_support::MockProxy;

        let x: Arc<dyn Proxy> = PipeProxy::new("X", "10.0.0.9:443");
        let transparent: Arc<dyn Proxy> = MockProxy::new("transparent-direct");
        let registry = ProxyRegistry::default();
        let wrapper: Arc<dyn Proxy> = Arc::new(crate::DialerProxyAdapter::new(
            transparent,
            DialerTarget::new("inner", &registry),
        ));
        let outer_group: Arc<dyn Proxy> = Arc::new(FallbackGroup::new("outer", vec![wrapper]));
        registry.publish(Arc::new(HashMap::from([
            (SmolStr::from("inner"), Arc::clone(&x)),
            (SmolStr::from("outer"), outer_group),
        ])));
        let dialer = NamedProxyDialer::new(DialerTarget::new("outer", &registry));
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();

        let ((result,), path) = crate::group::with_udp_front_lease(async {
            (dialer.dial_udp_conn(UdpTarget::Addr(remote), false).await,)
        })
        .await;
        result.unwrap();
        let names = path
            .path()
            .iter()
            .map(|proxy| proxy.name().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["outer", "transparent-direct", "X"]);
    }

    /// Nested group delegation must preserve every real dispatch segment in
    /// order: outer group → transparent wrapper → inner group → inner member.
    /// Display names alone cannot prove this because the wrapper borrows the
    /// transparent inner adapter's name.
    #[cfg(feature = "masque")]
    #[tokio::test]
    async fn nested_transparent_udp_lease_path_preserves_nested_group_order() {
        use crate::group::fallback::FallbackGroup;
        use crate::group::test_support::MockProxy;

        let x: Arc<dyn Proxy> = PipeProxy::new("X", "10.0.0.9:443");
        let inner_group: Arc<dyn Proxy> =
            Arc::new(FallbackGroup::new("inner", vec![Arc::clone(&x)]));
        let transparent: Arc<dyn Proxy> = MockProxy::new("transparent-direct");
        let registry = ProxyRegistry::default();
        let wrapper: Arc<dyn Proxy> = Arc::new(crate::DialerProxyAdapter::new(
            transparent,
            DialerTarget::new("inner", &registry),
        ));
        let outer_group: Arc<dyn Proxy> =
            Arc::new(FallbackGroup::new("outer", vec![Arc::clone(&wrapper)]));
        registry.publish(Arc::new(HashMap::from([
            (SmolStr::from("inner"), Arc::clone(&inner_group)),
            (SmolStr::from("outer"), Arc::clone(&outer_group)),
        ])));
        let dialer = NamedProxyDialer::new(DialerTarget::new("outer", &registry));
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();

        let ((result,), path) = crate::group::with_udp_front_lease(async {
            (dialer.dial_udp_conn(UdpTarget::Addr(remote), false).await,)
        })
        .await;
        result.unwrap();
        let path = path.path();
        assert_eq!(path.len(), 4);
        assert!(Arc::ptr_eq(&path[0], &outer_group));
        assert!(Arc::ptr_eq(&path[1], &wrapper));
        assert!(Arc::ptr_eq(&path[2], &inner_group));
        assert!(Arc::ptr_eq(&path[3], &x));
    }

    /// Inside one pinned UDP-front lease, traffic must follow the member
    /// the successful association actually replayed, not a fresh
    /// round-robin peek. The independent spawned dial deliberately moves
    /// the three-member group off the member a fresh pick would reach
    /// again between the two leased dials.
    #[cfg(feature = "masque")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn leased_udp_front_traffic_follows_the_replayed_member() {
        use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};

        let a: Arc<dyn Proxy> = PipeProxy::new("A", "10.0.0.1:443");
        let b: Arc<dyn Proxy> = PipeProxy::new("B", "10.0.0.2:443");
        let c: Arc<dyn Proxy> = PipeProxy::new("C", "10.0.0.3:443");
        let lb: Arc<dyn Proxy> = Arc::new(LoadBalanceGroup::new(
            "fast",
            vec![Arc::clone(&a), Arc::clone(&b), c],
            LbStrategy::RoundRobin,
        ));
        let registry = registry_of(&lb);
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();

        crate::group::with_udp_front_lease(async {
            let first = dialer
                .dial_udp_conn(UdpTarget::Addr(remote), false)
                .await
                .unwrap();
            first.write_packet(b"1", &remote).await.unwrap();

            // A different task is outside this preparation's task-local
            // lease: it moves round-robin to B and proves the later
            // leased association did not merely happen to pick A again.
            let lb_outside = Arc::clone(&lb);
            tokio::spawn(async move {
                let _ = ProxyDialer::new(lb_outside)
                    .dial_udp_conn(UdpTarget::Addr(remote), false)
                    .await;
            })
            .await
            .unwrap();

            let second = dialer
                .dial_udp_conn(UdpTarget::Addr(remote), false)
                .await
                .unwrap();
            second.write_packet(b"2", &remote).await.unwrap();
        })
        .await;

        assert_eq!(
            traffic.of("A"),
            Some((2, 0)),
            "both leased associations must be charged to replayed member A"
        );
        assert_eq!(traffic.of("B"), None, "the outside dial is uncounted");
        assert_eq!(traffic.of("C"), None, "a fresh re-pick must not charge C");
    }

    /// A failed `Name` attempt may keep the fixed group pick for retry, but
    /// its dispatch events and accounting attribution must be discarded.
    /// The literal fallback therefore replays A even though round-robin
    /// would otherwise advance to B, and the successful path contains no
    /// failed-attempt residue.
    #[cfg(feature = "masque")]
    #[tokio::test]
    async fn failed_name_udp_attempt_replays_the_fixed_member_without_path_residue() {
        use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};

        let a_inner = PipeProxy::new("A", "10.0.0.1:443");
        let a: Arc<dyn Proxy> = Arc::new(NameRefusingUdpProxy(a_inner));
        let b: Arc<dyn Proxy> = PipeProxy::new("B", "10.0.0.2:443");
        let lb: Arc<dyn Proxy> = Arc::new(LoadBalanceGroup::new(
            "fast",
            vec![a, b],
            LbStrategy::RoundRobin,
        ));
        let registry = registry_of(&lb);
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();

        crate::group::with_udp_front_lease(async {
            let first = dialer
                .dial_udp_conn(
                    UdpTarget::Name {
                        host: SmolStr::from("ss.example.com"),
                        port: 8388,
                    },
                    false,
                )
                .await;
            assert!(first.is_err(), "the name-only attempt must be refused");

            let dispatch = dialer
                .dial_udp_conn_dispatch(UdpTarget::Addr(remote), false)
                .await
                .unwrap();
            assert_eq!(
                dispatch
                    .path
                    .iter()
                    .map(|proxy| proxy.name().to_owned())
                    .collect::<Vec<_>>(),
                vec!["fast", "A"],
                "failed/cancelled dispatch evidence must not survive into the successful path"
            );
            dispatch.conn.write_packet(b"ok", &remote).await.unwrap();
        })
        .await;

        assert_eq!(
            traffic.of("A"),
            Some((2, 0)),
            "the literal retry must replay the member fixed by the failed Name attempt"
        );
        assert_eq!(traffic.of("B"), None);
    }

    /// Cancellation uses the same rule as a failed attempt: the pinned
    /// member survives for convergence, while dispatch proof and accounting
    /// attribution are dropped with the cancelled future.
    #[cfg(feature = "masque")]
    #[tokio::test]
    async fn cancelled_udp_attempt_replays_the_fixed_member_without_path_residue() {
        use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};

        let a_inner = PipeProxy::new("A", "10.0.0.1:443");
        let a: Arc<dyn Proxy> = Arc::new(BlockingFirstUdpProxy {
            inner: a_inner,
            first: std::sync::atomic::AtomicBool::new(true),
        });
        let b: Arc<dyn Proxy> = PipeProxy::new("B", "10.0.0.2:443");
        let lb: Arc<dyn Proxy> = Arc::new(LoadBalanceGroup::new(
            "fast",
            vec![a, b],
            LbStrategy::RoundRobin,
        ));
        let registry = registry_of(&lb);
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));
        let remote: SocketAddr = "203.0.113.7:29900".parse().unwrap();

        crate::group::with_udp_front_lease(async {
            let mut first = Box::pin(dialer.dial_udp_conn(UdpTarget::Addr(remote), false));
            tokio::select! {
                biased;
                _ = &mut first => unreachable!("the blocking dial must not complete"),
                _ = tokio::task::yield_now() => {}
            }
            drop(first);

            let dispatch = dialer
                .dial_udp_conn_dispatch(UdpTarget::Addr(remote), false)
                .await
                .unwrap();
            assert_eq!(
                dispatch
                    .path
                    .iter()
                    .map(|proxy| proxy.name().to_owned())
                    .collect::<Vec<_>>(),
                vec!["fast", "A"],
                "a cancelled attempt must leave no dispatch-path residue"
            );
            dispatch.conn.write_packet(b"z", &remote).await.unwrap();
        })
        .await;

        assert_eq!(traffic.of("A"), Some((1, 0)));
        assert_eq!(traffic.of("B"), None);
    }

    /// Outbounds that cannot take an injected dialer reach their front
    /// through `DialerProxyAdapter`'s relay instead; that hop counts too.
    #[tokio::test]
    async fn relay_wrapper_front_hop_counts_for_the_dialer_groups_pick() {
        let registry = fast_group_registry();
        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        let daniel: Arc<dyn Proxy> = PipeProxy::new("daniel", "ss.example.com:8443");
        let dpa = crate::DialerProxyAdapter::new(daniel, DialerTarget::new("fast", &registry));

        let target = Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let mut conn = dpa.dial_tcp(&target).await.unwrap();
        exchange(&mut conn).await;
        assert_eq!(traffic.of("HK-01"), Some((4, GREETING.len() as Int)));
        assert_eq!(
            traffic.of("daniel"),
            None,
            "the tunnel counts the chained outbound itself"
        );
    }

    /// The traffic ledger files a chained outbound's flow under the member
    /// that carries its hop too: both paths to the front name the member a
    /// dial would take, before any dial, and a front that sends nothing
    /// names none.
    #[test]
    fn the_front_hop_names_the_member_that_carries_it() {
        let registry = fast_group_registry();
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &registry));
        let hop = dialer
            .front_hop("ss.example.com", 8443, Network::Tcp)
            .unwrap();
        assert_eq!(hop.name(), "HK-01");

        let daniel: Arc<dyn Proxy> = PipeProxy::new("daniel", "ss.example.com:8443");
        let dpa = crate::DialerProxyAdapter::new(daniel, DialerTarget::new("fast", &registry));
        let target = Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert_eq!(dpa.dialer_hop(&target).unwrap().name(), "HK-01");

        // A front that is no group carries the hop itself.
        let plain: Arc<dyn Proxy> = PipeProxy::new("JP-02", "10.0.0.2:443");
        let plain = registry_of(&plain);
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &plain));
        assert_eq!(
            dialer
                .front_hop("ss.example.com", 8443, Network::Tcp)
                .unwrap()
                .name(),
            "JP-02"
        );

        let reject: Arc<dyn Proxy> = crate::group::test_support::MockProxy::new_failing(
            "REJECT",
            AdapterType::Reject,
            "rejected",
        );
        let reject = registry_of(&reject);
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &reject));
        assert!(dialer
            .front_hop("ss.example.com", 8443, Network::Tcp)
            .is_none());
        // A dialer that is no proxy has no hop.
        assert!(DirectDialer
            .front_hop("ss.example.com", 8443, Network::Tcp)
            .is_none());

        // A UDP hop (an SS association, a kcptun session) is picked as
        // `dial_udp_conn` picks it: among a load-balance front's
        // UDP-capable members, which a TCP hop is not limited to.
        use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};
        use crate::group::test_support::MockProxy;
        let tcp_only: Arc<dyn Proxy> = MockProxy::new("TCP-01");
        let udp: Arc<dyn Proxy> = MockProxy::new_udp("UDP-01");
        let lb: Arc<dyn Proxy> = Arc::new(LoadBalanceGroup::new(
            "fast",
            vec![tcp_only, udp],
            LbStrategy::RoundRobin,
        ));
        let lb = registry_of(&lb);
        let dialer = NamedProxyDialer::new(DialerTarget::new("fast", &lb));
        let hop = |network| {
            let hop = dialer.front_hop("ss.example.com", 8443, network).unwrap();
            hop.name().to_owned()
        };
        assert_eq!(hop(Network::Tcp), "TCP-01");
        assert_eq!(hop(Network::Udp), "UDP-01");
    }

    /// The registry with `fast` as the only entry.
    fn registry_of(fast: &Arc<dyn Proxy>) -> ProxyRegistry {
        let registry = ProxyRegistry::default();
        registry.publish(Arc::new(HashMap::from([(
            SmolStr::from("fast"),
            Arc::clone(fast),
        )])));
        registry
    }

    /// Run one chain over `dialer` to `host:port` as a chained protocol
    /// would: send a header, read the reply. The bytes read come back.
    async fn chain(dialer: &NamedProxyDialer, host: &str, port: u16) -> usize {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = dialer.dial(host, port, false).await.unwrap();
        stream.write_all(b"chained header").await.unwrap();
        let mut buf = [0u8; 128];
        stream.read(&mut buf).await.unwrap_or(0)
    }

    /// The fastest member of a url-test front audits the chained outbound's
    /// port (it passes the group's URL test): two chains it closes before a
    /// reply block it for that server, and the next front hop there takes
    /// the next fastest member. Chains to other servers, plain dials
    /// through the group, and its displayed pick keep the fastest.
    #[tokio::test]
    async fn a_front_hop_skips_the_member_that_closes_its_chains() {
        use crate::group::test_support::{StreamProxy, REPLY};
        use crate::group::urltest::UrlTestGroup;

        let audited = StreamProxy::auditing("SG-01", "10.0.0.1:443", 8443);
        audited.set_delay(10);
        let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
        clean.set_delay(20);
        let fast: Arc<dyn Proxy> = Arc::new(UrlTestGroup::new(
            "fast",
            vec![
                Arc::clone(&audited) as Arc<dyn Proxy>,
                Arc::clone(&clean) as Arc<dyn Proxy>,
            ],
            0,
        ));
        let registry = registry_of(&fast);
        let daniel = NamedProxyDialer::new(DialerTarget::new("fast", &registry)).owned_by("daniel");

        assert_eq!(chain(&daniel, "snell.example.com", 8443).await, 0);
        assert_eq!(chain(&daniel, "snell.example.com", 8443).await, 0);
        assert_eq!((audited.dials(), clean.dials()), (2, 0));
        assert_eq!(chain(&daniel, "snell.example.com", 8443).await, REPLY.len());
        assert_eq!((audited.dials(), clean.dials()), (2, 1));

        let target = ChainTarget::from_server_addr("snell.example.com:8443").unwrap();
        let health = fast.chain_health().expect("url-test keeps chain verdicts");
        assert_eq!(
            health.targets(),
            vec![(target, vec![SmolStr::from("daniel")])],
            "the owner is known to the chain probe"
        );

        let trojan = NamedProxyDialer::new(DialerTarget::new("fast", &registry));
        assert_eq!(chain(&trojan, "trojan.example.com", 443).await, REPLY.len());
        assert_eq!(audited.dials(), 3, "another server still takes the fastest");
        let plain = Metadata {
            host: "snell.example.com".into(),
            dst_port: 8443,
            ..Default::default()
        };
        drop(fast.dial_tcp(&plain).await.unwrap());
        assert_eq!(audited.dials(), 4, "a dial that is no front hop too");
        assert_eq!(fast.current().as_deref(), Some("SG-01"));
    }

    /// Fallback and load-balance fronts skip a blocked member the same way.
    #[tokio::test]
    async fn fallback_and_load_balance_fronts_skip_blocked_members() {
        use crate::group::fallback::FallbackGroup;
        use crate::group::load_balance::{LbStrategy, LoadBalanceGroup};
        use crate::group::test_support::StreamProxy;

        let target = ChainTarget::from_server_addr("snell.example.com:8443").unwrap();
        for kind in ["fallback", "round-robin", "consistent-hashing"] {
            let audited = StreamProxy::auditing("SG-01", "10.0.0.1:443", 8443);
            let clean = StreamProxy::new("HK-01", "10.0.0.2:443");
            let members = vec![
                Arc::clone(&audited) as Arc<dyn Proxy>,
                Arc::clone(&clean) as Arc<dyn Proxy>,
            ];
            let fast: Arc<dyn Proxy> = match kind {
                "fallback" => Arc::new(FallbackGroup::new("fast", members)),
                "round-robin" => Arc::new(LoadBalanceGroup::new(
                    "fast",
                    members,
                    LbStrategy::RoundRobin,
                )),
                _ => Arc::new(LoadBalanceGroup::new(
                    "fast",
                    members,
                    LbStrategy::ConsistentHashing,
                )),
            };
            fast.chain_health().unwrap().record_failed(
                &target,
                "SG-01",
                meow_common::ChainVerdict::Probe {
                    hold: std::time::Duration::from_secs(600),
                },
                "timed out",
            );
            let registry = registry_of(&fast);
            let daniel =
                NamedProxyDialer::new(DialerTarget::new("fast", &registry)).owned_by("daniel");
            for _ in 0..4 {
                chain(&daniel, "snell.example.com", 8443).await;
            }
            assert_eq!(
                (audited.dials(), clean.dials()),
                (0, 4),
                "{kind}: every front hop avoids the blocked member"
            );
        }
    }

    /// Hops count only while the statistics they were given live; nothing
    /// is counted before a tunnel installs them.
    #[test]
    fn target_traffic_follows_the_installed_source() {
        let registry = ProxyRegistry::default();
        let target = DialerTarget::new("fast", &registry);
        assert!(target.traffic().is_none());

        let traffic = Arc::new(TestTraffic::default());
        registry.count_traffic_into(counting_into(&traffic));
        assert!(target.traffic().is_some());

        drop(traffic);
        assert!(target.traffic().is_none());
    }

    #[cfg(any(
        feature = "ss",
        feature = "hysteria2",
        feature = "tuic",
        feature = "wireguard",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
    ))]
    #[tokio::test]
    async fn udp_name_fallback_retries_past_per_family_unsupported_and_pairs_errno_target() {
        struct StubPacketConn;
        #[async_trait]
        impl ProxyPacketConn for StubPacketConn {
            async fn read_packet(
                &self,
                _buf: &mut [u8],
            ) -> meow_common::Result<(usize, SocketAddr)> {
                Err(MeowError::NotSupported("stub".into()))
            }
            async fn write_packet(
                &self,
                _buf: &[u8],
                _addr: &SocketAddr,
            ) -> meow_common::Result<usize> {
                Ok(0)
            }
            fn close(&self) -> meow_common::Result<()> {
                Ok(())
            }
            fn local_addr(&self) -> meow_common::Result<SocketAddr> {
                Ok("127.0.0.1:0".parse().unwrap())
            }
        }

        const SAMPLE_ERRNO: i32 = 111;
        struct FamilyStubDialer {
            fail_v4_with_errno: bool,
        }
        #[async_trait]
        impl TcpDialer for FamilyStubDialer {
            async fn dial(
                &self,
                _host: &str,
                _port: u16,
                _internal: bool,
            ) -> io::Result<Box<dyn Stream>> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "tcp unused"))
            }
            async fn dial_udp_conn(
                &self,
                target: UdpTarget,
                _internal: bool,
            ) -> io::Result<Arc<dyn ProxyPacketConn>> {
                match target {
                    UdpTarget::Name { .. } => {
                        Err(io::Error::new(io::ErrorKind::Unsupported, "no domain udp"))
                    }
                    UdpTarget::Addr(SocketAddr::V6(_)) => {
                        Err(io::Error::new(io::ErrorKind::Unsupported, "no ipv6"))
                    }
                    UdpTarget::Addr(SocketAddr::V4(_)) => {
                        if self.fail_v4_with_errno {
                            Err(io::Error::from_raw_os_error(SAMPLE_ERRNO))
                        } else {
                            Ok(Arc::new(StubPacketConn))
                        }
                    }
                }
            }
        }

        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v4: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let name = UdpTarget::Name {
            host: "dual.example".into(),
            port: 443,
        };

        // Per-family Unsupported on IPv6 must fall through to IPv4 and succeed.
        let ok_dialer = FamilyStubDialer {
            fail_v4_with_errno: false,
        };
        let Ok((_, bound, peer)) = dial_udp_with_name_fallback(
            &ok_dialer,
            name.clone(),
            false,
            false,
            "test",
            || async move { Ok::<_, &str>(vec![v6, v4]) },
        )
        .await
        else {
            panic!("v4 candidate must succeed after v6 Unsupported");
        };
        assert_eq!(bound, UdpTarget::Addr(v4));
        assert_eq!(peer, v4);

        // When v6 fails without errno and v4 fails with an errno-backed error,
        // the returned target must match the v4 candidate that produced the errno.
        let err_dialer = FamilyStubDialer {
            fail_v4_with_errno: true,
        };
        match dial_udp_with_name_fallback(&err_dialer, name, false, false, "test", || async move {
            Ok::<_, &str>(vec![v6, v4])
        })
        .await
        {
            Err(UdpNameFallbackError::Dial { target, error }) => {
                assert_eq!(target, UdpTarget::Addr(v4));
                assert_eq!(error.raw_os_error(), Some(SAMPLE_ERRNO));
            }
            Ok(_) => panic!("expected Dial error when both candidates fail"),
            Err(UdpNameFallbackError::Resolve(_)) | Err(UdpNameFallbackError::NoCandidates) => {
                panic!("expected Dial error")
            }
        }
    }

    #[test]
    fn counted_hop_conn_forwards_write_bytes_and_bulk_size_and_counts_payload_only() {
        use bytes::{BufMut, BytesMut};
        use meow_common::WriteBytes;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct FakeWbConn {
            headroom: usize,
            partial_limit: Option<usize>,
            preferred_bulk: Option<usize>,
            received: Vec<Vec<u8>>,
            pool: Vec<BytesMut>,
        }

        impl tokio::io::AsyncRead for FakeWbConn {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl tokio::io::AsyncWrite for FakeWbConn {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl WriteBytes for FakeWbConn {
            fn want_write_headroom(&self) -> usize {
                self.headroom
            }
            fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
                while let Some(buf) = self.pool.pop() {
                    if buf.capacity() >= min_cap {
                        return Some(buf);
                    }
                }
                None
            }
            fn recycles_write_bufs(&self) -> bool {
                true
            }
            fn poll_write_bytes(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bytes: &mut Option<BytesMut>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                let Some(mut buf) = bytes.take() else {
                    return Poll::Ready(Ok(()));
                };
                if let Some(limit) = this.partial_limit.take() {
                    if buf.len() > this.headroom + limit {
                        let chunk = buf.split_to(this.headroom + limit);
                        this.received.push(chunk[this.headroom..].to_vec());
                        let mut rem = BytesMut::with_capacity(this.headroom + buf.len());
                        rem.put_bytes(0, this.headroom);
                        rem.extend_from_slice(&buf);
                        *bytes = Some(rem);
                        return Poll::Ready(Ok(()));
                    }
                }
                this.received.push(buf[this.headroom..].to_vec());
                Poll::Ready(Ok(()))
            }
        }

        impl ProxyConn for FakeWbConn {
            fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
                Some(self)
            }
            fn preferred_bulk_write_size(&self) -> Option<usize> {
                self.preferred_bulk
            }
        }

        let pooled_slab = BytesMut::with_capacity(64 * 1024);
        let pooled_ptr = pooled_slab.as_ptr();
        let traffic = Arc::new(ProxyTraffic::default());
        let counted: Box<dyn ProxyConn> = count_hop(
            Box::new(FakeWbConn {
                headroom: 7,
                partial_limit: Some(10),
                preferred_bulk: Some(65_392),
                received: Vec::new(),
                pool: vec![pooled_slab],
            }),
            Some(Arc::clone(&traffic)),
        );
        assert_eq!(counted.preferred_bulk_write_size(), Some(65_392));

        let mut stream: Box<dyn meow_transport::Stream> = Box::new(ConnStream(counted));
        let wb = stream_write_bytes(&mut *stream).expect("ConnStream exposes WriteBytes");
        assert_eq!(wb.want_write_headroom(), 7);
        assert!(wb.recycles_write_bufs());
        let taken = wb
            .take_write_buf(64 * 1024)
            .expect("CountedHopConn must forward take_write_buf");
        assert_eq!(taken.as_ptr(), pooled_ptr);

        let mut slot = BytesMut::with_capacity(7 + 25);
        slot.put_bytes(0, 7);
        slot.extend_from_slice(&[0xABu8; 25]);
        let mut pending = Some(slot);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Partial acceptance: 10 payload bytes counted, headroom excluded.
        assert!(matches!(
            Pin::new(&mut *wb).poll_write_bytes(&mut cx, &mut pending),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(traffic.upload_bytes(), 10);
        assert!(pending.is_some());

        // Remainder acceptance: remaining 15 payload bytes counted.
        assert!(matches!(
            Pin::new(&mut *wb).poll_write_bytes(&mut cx, &mut pending),
            Poll::Ready(Ok(()))
        ));
        assert!(pending.is_none());
        assert_eq!(traffic.upload_bytes(), 25);
    }
}
