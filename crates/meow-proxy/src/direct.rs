use async_trait::async_trait;
use meow_common::{
    global_host_addr_cache, AdapterType, ConnType, DirectPolicyCell, MeowError, Metadata,
    PollPacketConn, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, Result,
};
use meow_dns::Resolver;
use smol_str::SmolStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};

const ALIYUN_IMDS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
const AWS_IMDS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);

#[inline]
fn is_host_local_target(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.octets()[0] == 0 || v4 == ALIYUN_IMDS_V4
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6 == AWS_IMDS_V6
        }
    }
}

#[inline]
pub(crate) fn is_non_global_target(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            is_host_local_target(IpAddr::V4(v4))
                || v4.is_private()
                || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 0b0100_0000)
                || (octets[0] == 198 && (octets[1] & 0b1111_1110) == 18)
                || (octets[0] == 192
                    && octets[1] == 0
                    && octets[2] == 0
                    && octets[3] != 9
                    && octets[3] != 10)
                || v4.is_multicast()
                || (octets[0] & 0b1111_0000) == 0b1111_0000
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            is_host_local_target(IpAddr::V6(v6))
                || v6.is_unique_local()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfec0
        }
    }
}

#[inline]
fn is_untrusted_inbound_source(metadata: &Metadata) -> bool {
    if metadata.is_internal() || metadata.local_origin || metadata.conn_type == ConnType::Inner {
        return false;
    }
    if metadata.conn_type == ConnType::WireGuard {
        return true;
    }
    match metadata.src_ip {
        None => false,
        Some(src) => !src.to_canonical().is_loopback(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockReason {
    HostLocal,
    NonGlobal,
}

impl BlockReason {
    fn tcp_error(self, metadata: &Metadata) -> MeowError {
        match self {
            Self::HostLocal => MeowError::Proxy(format!(
                "direct dial to loopback/link-local/host-local target {} blocked for non-loopback inbound client {:?} (set allow-inbound-loopback: true to permit)",
                metadata.remote_address(),
                metadata.src_ip
            )),
            Self::NonGlobal => MeowError::Proxy(format!(
                "direct dial to private/non-global target {} blocked for inbound client {:?} (disallow-private policy)",
                metadata.remote_address(),
                metadata.src_ip
            )),
        }
    }

    fn udp_dial_error(self, metadata: &Metadata) -> MeowError {
        let msg = match self {
            Self::HostLocal => format!(
                "direct UDP dial to loopback/link-local/host-local target {} blocked for non-loopback inbound client {:?} (set allow-inbound-loopback: true to permit)",
                metadata.remote_address(),
                metadata.src_ip
            ),
            Self::NonGlobal => format!(
                "direct UDP dial to private/non-global target {} blocked for inbound client {:?} (disallow-private policy)",
                metadata.remote_address(),
                metadata.src_ip
            ),
        };
        MeowError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            msg,
        ))
    }

    fn udp_send_error(self) -> MeowError {
        let msg = match self {
            Self::HostLocal => {
                "direct UDP send to loopback/link-local/host-local target blocked for non-loopback inbound client"
            }
            Self::NonGlobal => {
                "direct UDP send to private/non-global target blocked by disallow-private policy"
            }
        };
        MeowError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            msg,
        ))
    }
}

#[derive(Clone, Default)]
enum LocalTargetGuard {
    #[default]
    Disabled,
    Active {
        untrusted_source: bool,
        force_disallow_private: bool,
        policy: Option<DirectPolicyCell>,
    },
}

impl LocalTargetGuard {
    #[inline]
    fn check(&self, ip: IpAddr) -> Option<BlockReason> {
        let Self::Active {
            untrusted_source,
            force_disallow_private,
            policy,
        } = self
        else {
            return None;
        };
        let allow_loopback = policy
            .as_ref()
            .is_some_and(DirectPolicyCell::allow_inbound_loopback);
        if *untrusted_source && !allow_loopback && is_host_local_target(ip) {
            return Some(BlockReason::HostLocal);
        }
        let block_private = *force_disallow_private
            || (*untrusted_source
                && policy
                    .as_ref()
                    .is_some_and(DirectPolicyCell::disallow_inbound_private));
        if block_private {
            let is_self_ip = || match policy {
                Some(p) => p.is_host_interface_ip(ip),
                None => global_host_addr_cache().contains(ip),
            };
            if is_non_global_target(ip) || is_self_ip() {
                return Some(BlockReason::NonGlobal);
            }
        }
        None
    }

    fn filter_candidates(&self, dests: &mut Vec<SocketAddr>) -> Option<BlockReason> {
        if matches!(self, Self::Disabled) {
            return None;
        }
        let mut first_reason = None;
        dests.retain(|addr| match self.check(addr.ip()) {
            None => true,
            Some(reason) => {
                first_reason.get_or_insert(reason);
                false
            }
        });
        if dests.is_empty() {
            first_reason
        } else {
            None
        }
    }
}

pub struct DirectAdapter {
    /// `Direct` normally; `Compatible` for the built-in `COMPATIBLE`
    /// adapter (upstream `outbound.NewCompatible()` — a `*Direct` with the
    /// `C.Compatible` type tag, used as GLOBAL's default member).
    adapter_type: AdapterType,
    /// Configured node name, or the fixed name of a built-in adapter.
    name: SmolStr,
    /// Optional internal DNS resolver. When set, `dial_tcp` resolves
    /// hostnames via this resolver instead of the OS resolver — this is
    /// important when meow-rs *is* the system DNS, because routing a direct
    /// DNS query back through the OS would loop the query back into meow-rs.
    /// Behind a slot so `Tunnel::set_resolver` can hot-swap the generation
    /// on `PUT /configs` without rebuilding the adapter (issue #514). When
    /// built via `with_resolver_slot` the slot is shared with the tunnel,
    /// so map `DIRECT` and `TunnelInner.direct` track one generation.
    resolver: Option<meow_dns::ResolverSlot>,
    /// The tunnel's shared slot, consulted only for its
    /// `dns.direct-nameserver` resolver. Set on user-declared `type: direct`
    /// proxies without a `dns:` override so they follow `direct-nameserver`
    /// like the built-in DIRECT, while every other lookup keeps the
    /// adapter's own resolution (`resolver`, else the OS resolver).
    direct_slot: Option<meow_dns::ResolverSlot>,
    /// Wall-clock bound on `TcpStream::connect`. iOS / macOS scoped-routing
    /// and reachability-cache transients can leave a `connect()` hanging
    /// indefinitely against a destination whose route is in flux (Wi-Fi
    /// assoc churn, IPv6 RA churn, post-wake route reassessment). Without
    /// this bound the dial holds whatever upstream scheduling resource the
    /// caller allocated to it until the OS gives up (~75 s on iOS BSD-style
    /// SYN retransmit grid). `None` preserves the legacy unbounded
    /// behaviour for downstream consumers that haven't opted in.
    connect_timeout: Option<Duration>,
    direct_policy: Option<DirectPolicyCell>,
    health: ProxyHealth,
}

impl DirectAdapter {
    pub fn new() -> Self {
        Self::with_type_and_name(AdapterType::Direct, SmolStr::new_static("DIRECT"))
    }

    /// A user-declared direct proxy, retaining its configured name in groups and the API.
    pub fn named(name: impl Into<SmolStr>) -> Self {
        Self::with_type_and_name(AdapterType::Direct, name.into())
    }

    fn with_type_and_name(adapter_type: AdapterType, name: SmolStr) -> Self {
        Self {
            adapter_type,
            name,
            resolver: None,
            direct_slot: None,
            connect_timeout: None,
            direct_policy: None,
            health: ProxyHealth::new(),
        }
    }

    /// `COMPATIBLE` built-in — a direct dialer carrying the `Compatible`
    /// type tag, like upstream `NewCompatible`. Receives the same
    /// resolver/timeout options as `DIRECT` via the `with_*`
    /// builders.
    pub fn compatible() -> Self {
        Self::with_type_and_name(AdapterType::Compatible, SmolStr::new_static("COMPATIBLE"))
    }

    /// Wrap `resolver` in a fresh private slot — this adapter will not
    /// follow later `Tunnel::set_resolver` swaps. Prefer
    /// [`Self::with_resolver_slot`] when a shared generation is intended.
    pub fn with_resolver(mut self, resolver: Arc<Resolver>) -> Self {
        self.resolver = Some(meow_dns::new_resolver_slot(resolver));
        self
    }

    /// Share an existing resolver slot — writes to the slot (e.g.
    /// `Tunnel::set_resolver`) are observed by this adapter on every dial
    /// (issue #514).
    pub fn with_resolver_slot(mut self, slot: meow_dns::ResolverSlot) -> Self {
        self.resolver = Some(slot);
        self
    }

    /// Follow `slot`'s `dns.direct-nameserver` resolver (see the
    /// `direct_slot` field doc). Ignored while `resolver` is set: a shared
    /// resolver slot already carries the direct resolver, and a private one
    /// is an explicit per-proxy `dns:` override.
    pub fn with_direct_resolver_slot(mut self, slot: meow_dns::ResolverSlot) -> Self {
        self.direct_slot = Some(slot);
        self
    }

    /// Bound `TcpStream::connect` on `dial_tcp`. Returns `MeowError::Io`
    /// with `ErrorKind::TimedOut` if the connect exceeds `timeout`. See
    /// the `connect_timeout` field doc for the motivating failure mode
    /// (iOS routing-cache transients) and meow-ios'
    /// `docs/INVESTIGATION-2026-05-18-tcp-direct-rule-disconnect.md` for
    /// the device-side trace.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Read back the configured connect bound. `None` = unbounded. Lets
    /// config-layer tests assert the `tcp-connect-timeout` /
    /// `connect-timeout` wiring without dialing anything.
    pub fn connect_timeout(&self) -> Option<Duration> {
        self.connect_timeout
    }

    pub fn with_direct_policy(mut self, policy: DirectPolicyCell) -> Self {
        self.direct_policy = Some(policy);
        self
    }

    #[inline]
    fn local_target_guard(&self, metadata: &Metadata) -> LocalTargetGuard {
        if metadata.is_internal() || metadata.conn_type == ConnType::Inner {
            return LocalTargetGuard::Disabled;
        }
        let untrusted_source = is_untrusted_inbound_source(metadata);
        let force_disallow_private = metadata.disallow_private;
        if !untrusted_source && !force_disallow_private {
            return LocalTargetGuard::Disabled;
        }
        LocalTargetGuard::Active {
            untrusted_source,
            force_disallow_private,
            policy: self.direct_policy.clone(),
        }
    }

    /// Determine the concrete `SocketAddr` candidates to dial for `metadata`,
    /// avoiding the OS resolver whenever possible.
    async fn resolve_targets(&self, metadata: &Metadata) -> Result<Vec<SocketAddr>> {
        // 0. `dns.direct-nameserver` (mihomo `DirectHostResolver`): a named
        //    destination resolves through it even when rule matching already
        //    pre-resolved `dst_ip` via the main nameservers — mihomo's direct
        //    dial prefers `Host` over `DstIP` for the same reason.
        if let Some(direct) = self.direct_resolver() {
            if Self::is_named(metadata) {
                return Self::resolve_host_with(&direct, true, metadata).await;
            }
        }

        // 1. Destination already resolved (e.g. by rule-matching pre_resolve,
        //    or when the client supplied an IP literal).
        if let Some(ip) = metadata.dst_ip {
            return Ok(vec![SocketAddr::new(ip, metadata.dst_port)]);
        }

        // 2. `host` is an IP literal — no DNS needed. The fold also
        //    unwraps a bracketed display form (e.g. a SOCKS5 domain
        //    BND.ADDR of `[::1]`) so it cannot fall into DNS (issue #701).
        if let Some(ip) = meow_common::metadata_ip_literal(&metadata.host) {
            return Ok(vec![SocketAddr::new(ip, metadata.dst_port)]);
        }

        // 3. Resolve via meow-rs's internal resolver when `dns.enable` is
        //    true, or via `resolve_ips_system` (`hosts:` + OS/protected
        //    platform DNS) when the shared slot is disabled. Falls back to
        //    plain `lookup_host` only when no slot was injected.
        if !metadata.host.is_empty() {
            if let Some(slot) = &self.resolver {
                let (resolver, enabled) = {
                    let gen = slot.read();
                    (Arc::clone(&gen.resolver), gen.enabled)
                };
                return Self::resolve_host_with(&resolver, enabled, metadata).await;
            }

            // Legacy fallback: let tokio use getaddrinfo. Reachable whenever
            // no resolver was injected — the built-in DIRECT always injects,
            // but a `type: direct` user node without `dns:` does not, so this
            // path is live in production and libc folds inet_aton spellings
            // (`0x7f000001`) into IPs here.
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((&*metadata.host, metadata.dst_port))
                    .await
                    .map_err(MeowError::Io)?
                    .collect();
            if addrs.is_empty() {
                return Err(MeowError::Dns(format!(
                    "direct: no address for {}:{}",
                    metadata.host, metadata.dst_port
                )));
            }
            // The node's `ip-version` applies here exactly as it does to
            // the resolver paths above (issue #974).
            return apply_ip_version(addrs, metadata);
        }

        Err(MeowError::Proxy(
            "direct: metadata has no destination".into(),
        ))
    }

    /// The current generation's `dns.direct-nameserver` resolver, if any.
    fn direct_resolver(&self) -> Option<Arc<Resolver>> {
        self.resolver
            .as_ref()
            .or(self.direct_slot.as_ref())
            .and_then(|slot| {
                let gen = slot.read();
                gen.enabled
                    .then(|| gen.resolver.direct_resolver().map(Arc::clone))
                    .flatten()
            })
    }

    /// `true` when `metadata` names a host (not an IP literal) that the
    /// `dns.direct-nameserver` resolver will resolve at dial time.
    fn direct_resolver_applies(&self, metadata: &Metadata) -> bool {
        Self::is_named(metadata) && self.direct_resolver().is_some()
    }

    /// `true` when `metadata` names a host the `dns.direct-nameserver`
    /// resolver should answer for: a real name (not an IP literal), except
    /// a UDP flow whose name was only snooped back from the destination IP
    /// (`DnsMode::Mapping`, redir-host). mihomo's UDP dial drops that host
    /// (`Metadata.Pure()`) and sends to the address the client chose; TCP
    /// keeps the host and re-resolves it, so it stays covered here.
    fn is_named(metadata: &Metadata) -> bool {
        let snooped_udp = metadata.network == meow_common::Network::Udp
            && metadata.dns_mode == meow_common::DnsMode::Mapping
            && metadata.dst_ip.is_some();
        !snooped_udp
            && !metadata.host.is_empty()
            && meow_common::metadata_ip_literal(&metadata.host).is_none()
    }

    async fn resolve_host_with(
        resolver: &Resolver,
        enabled: bool,
        metadata: &Metadata,
    ) -> Result<Vec<SocketAddr>> {
        let lookup = if enabled {
            resolver.resolve_ips(&metadata.host).await
        } else {
            resolver.resolve_ips_system(&metadata.host).await
        };
        match lookup {
            Ok(Some(ips)) if !ips.is_empty() => apply_ip_version(
                ips.into_iter()
                    .map(|ip| SocketAddr::new(ip, metadata.dst_port))
                    .collect(),
                metadata,
            ),
            // The lookup itself failed — the io error keeps its
            // raw_os_error, so a local EMFILE while opening the
            // resolver socket stays `is_local_resource_error`
            // instead of dead-marking this member (#682).
            Err(e) => Err(MeowError::Io(e)),
            Ok(None) => Err(MeowError::Dns(format!(
                "direct: failed to resolve {}",
                metadata.host
            ))),
            Ok(Some(_)) => Err(MeowError::Dns(format!(
                "direct: no address for {}",
                metadata.host
            ))),
        }
    }
}

/// The node's `ip-version` (issue #974) applied to *resolved* direct
/// candidates: the dial scope `WrappedProxy` installs names the egress
/// family — a `dual`/unscoped read is the identity, so the built-in
/// DIRECT's callers never observe it. Literal/`dst_ip` candidates return
/// above, ahead of any resolution, so they bypass the filter — matching
/// the `resolve_addrs` chokepoint, where a literal short-circuits too.
/// The io error keeps `InvalidInput` — no `raw_os_error`, so a filtered
/// family miss is a dial failure, not a local-resource one (#682/#668).
fn apply_ip_version(addrs: Vec<SocketAddr>, metadata: &Metadata) -> Result<Vec<SocketAddr>> {
    meow_common::apply_ip_version_filter(addrs, meow_common::dialer_opts().ip_version).map_err(
        |e| {
            MeowError::Io(std::io::Error::new(
                e.kind(),
                format!("direct: {}:{}: {e}", metadata.host, metadata.dst_port),
            ))
        },
    )
}

impl Default for DirectAdapter {
    fn default() -> Self {
        Self::new()
    }
}

struct DirectConn(TcpStream);

impl tokio::io::AsyncRead for DirectConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for DirectConn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Unpin for DirectConn {}
impl ProxyConn for DirectConn {
    fn tcp_stream(&self) -> Option<&TcpStream> {
        Some(&self.0)
    }

    fn has_owned_tcp_stream(&self) -> bool {
        true
    }

    fn into_tcp_stream(self: Box<Self>) -> Option<Box<TcpStream>> {
        Some(Box::new(self.0))
    }

    fn can_split(&self) -> bool {
        true
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        let (r, w) = self.0.into_split();
        Some((Box::new(r), Box::new(w)))
    }
}

// UDP wrapper
enum DirectPacketConn {
    /// Literal-IP or single-candidate pinned UDP socket: zero heap
    /// allocations, zero locks, full-duplex concurrent read/write.
    Single {
        socket: UdpSocket,
        bound: Option<SocketAddr>,
        local_guard: LocalTargetGuard,
    },
    /// Multi-candidate name-resolved UDP session with first-send fallback
    /// across address families / outbound-binding classes.
    MultiCandidate(MultiCandidateDirectConn),
}

struct MultiCandidateDirectConn {
    /// One socket per outbound-binding class in the candidate set (address
    /// family plus the loopback exemption). First-send fallback may cross
    /// families after admission, and a receive pending on the old-family
    /// socket cannot observe replies to the new one, so reads poll them all.
    sockets: std::sync::Mutex<Vec<(u8, UdpSocket)>>,
    /// Until the first payload send succeeds, a definite output failure
    /// advances to the next resolved candidate; the sockets themselves stay
    /// unconnected so second-endpoint replies remain readable.
    bound: std::sync::Mutex<DirectUdpBound>,
    /// Serialize async write futures: each `poll_send_to` direction supports
    /// only one registered waiter, so concurrent writers must queue before
    /// entering the poll loop rather than stealing one another's wakeups.
    write_serializer: tokio::sync::Mutex<()>,
    local_guard: LocalTargetGuard,
}

/// Outbound-binding class of a peer: family plus loopback. Interface-bound
/// sockets must not carry loopback traffic, and a v4 socket can never carry
/// a v6 candidate (or vice versa).
fn udp_socket_key(ip: std::net::IpAddr) -> u8 {
    let canonical = ip.to_canonical();
    (matches!(canonical, std::net::IpAddr::V6(_)) as u8) << 1 | u8::from(canonical.is_loopback())
}

impl MultiCandidateDirectConn {
    fn socket_index_for(sockets: &[(u8, UdpSocket)], peer: std::net::IpAddr) -> Option<usize> {
        let key = udp_socket_key(peer);
        sockets.iter().position(|(k, _)| *k == key)
    }

    fn poll_read_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<Result<(usize, SocketAddr)>> {
        let sockets = self.sockets.lock().unwrap();
        for (_, socket) in sockets.iter() {
            let mut rb = tokio::io::ReadBuf::new(buf);
            match socket.poll_recv_from(cx, &mut rb) {
                std::task::Poll::Ready(Ok(src)) => {
                    return std::task::Poll::Ready(Ok((rb.filled().len(), src)));
                }
                std::task::Poll::Ready(Err(e)) => {
                    return std::task::Poll::Ready(Err(MeowError::Io(e)));
                }
                std::task::Poll::Pending => {}
            }
        }
        std::task::Poll::Pending
    }

    fn poll_write_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize>> {
        let mut sockets = self.sockets.lock().unwrap();
        loop {
            let (dest, socket_index) = {
                let mut state = self.bound.lock().unwrap();
                let dest = state.current;
                if let Some(reason) = self.local_guard.check(dest.ip()) {
                    if !state.proven {
                        if let Some(next) = state.candidates.pop_front() {
                            state.current = next;
                            continue;
                        }
                    }
                    return std::task::Poll::Ready(Err(reason.udp_send_error()));
                }
                if let Some(index) = Self::socket_index_for(&sockets, dest.ip()) {
                    (dest, index)
                } else {
                    if state.proven {
                        return std::task::Poll::Ready(Err(MeowError::Proxy(
                            "direct udp: no socket for proven peer".into(),
                        )));
                    }
                    let Some(next) = state.candidates.pop_front() else {
                        return std::task::Poll::Ready(Err(MeowError::Proxy(
                            "direct udp: no socket for candidate".into(),
                        )));
                    };
                    state.current = next;
                    continue;
                }
            };
            match sockets[socket_index].1.poll_send_to(cx, buf, dest) {
                std::task::Poll::Ready(Ok(n)) => {
                    // Keep the socket lock across the state update and
                    // retirement. A concurrent failed first write may
                    // advance `current` before this success resumes;
                    // retiring inside the same critical section makes
                    // the proven peer and its socket class atomic.
                    self.bound.lock().unwrap().proven = true;
                    let key = udp_socket_key(dest.ip());
                    sockets.retain(|(existing, _)| *existing == key);
                    return std::task::Poll::Ready(Ok(n));
                }
                std::task::Poll::Ready(Err(e)) => {
                    let mut state = self.bound.lock().unwrap();
                    if state.proven {
                        return std::task::Poll::Ready(Err(MeowError::Io(e)));
                    }
                    let Some(next) = state.candidates.pop_front() else {
                        return std::task::Poll::Ready(Err(MeowError::Io(e)));
                    };
                    state.current = next;
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

struct DirectUdpBound {
    current: SocketAddr,
    candidates: std::collections::VecDeque<SocketAddr>,
    proven: bool,
}

#[async_trait]
impl ProxyPacketConn for DirectPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        match self {
            Self::Single { socket, .. } => socket.recv_from(buf).await.map_err(MeowError::Io),
            Self::MultiCandidate(multi) => {
                std::future::poll_fn(|cx| multi.poll_read_packet(cx, buf)).await
            }
        }
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        match self {
            Self::Single {
                socket,
                bound,
                local_guard,
            } => {
                let dest = match *bound {
                    Some(pinned) => pinned,
                    None => meow_common::canonical_socket_addr(*addr),
                };
                if let Some(reason) = local_guard.check(dest.ip()) {
                    return Err(reason.udp_send_error());
                }
                socket.send_to(buf, dest).await.map_err(MeowError::Io)
            }
            Self::MultiCandidate(multi) => {
                let _write = multi.write_serializer.lock().await;
                std::future::poll_fn(|cx| multi.poll_write_packet(cx, buf)).await
            }
        }
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        match self {
            Self::Single { socket, .. } => socket.local_addr().map_err(MeowError::Io),
            Self::MultiCandidate(multi) => {
                let sockets = multi.sockets.lock().unwrap();
                let current = multi.bound.lock().unwrap().current;
                MultiCandidateDirectConn::socket_index_for(&sockets, current.ip())
                    .map(|index| &sockets[index].1)
                    .ok_or_else(|| MeowError::Proxy("direct udp: no socket for peer".into()))?
                    .local_addr()
                    .map_err(MeowError::Io)
            }
        }
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }

    /// A raw direct socket is the one conn whose answer is local fact:
    /// pinned writes go to the resolved peer; unpinned `send_to` goes exactly
    /// to the canonical requested address.
    fn local_udp_destination(&self, requested: SocketAddr) -> Option<SocketAddr> {
        Some(match self {
            Self::Single { bound, .. } => {
                bound.unwrap_or_else(|| meow_common::canonical_socket_addr(requested))
            }
            Self::MultiCandidate(multi) => multi.bound.lock().unwrap().current,
        })
    }

    /// A raw UDP socket — poll-capable by definition (one
    /// `poll_recv_from`/`poll_send[_to]` per datagram).
    fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn PollPacketConn>> {
        Some(self)
    }
}

impl PollPacketConn for DirectPacketConn {
    fn poll_read_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<Result<(usize, SocketAddr)>> {
        match self {
            Self::Single { socket, .. } => {
                let mut rb = tokio::io::ReadBuf::new(buf);
                socket
                    .poll_recv_from(cx, &mut rb)
                    .map(|r| r.map(|src| (rb.filled().len(), src)).map_err(MeowError::Io))
            }
            Self::MultiCandidate(multi) => multi.poll_read_packet(cx, buf),
        }
    }

    fn poll_write_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
        addr: &SocketAddr,
    ) -> std::task::Poll<Result<usize>> {
        match self {
            Self::Single {
                socket,
                bound,
                local_guard,
            } => {
                let dest = match *bound {
                    Some(pinned) => pinned,
                    None => meow_common::canonical_socket_addr(*addr),
                };
                if let Some(reason) = local_guard.check(dest.ip()) {
                    return std::task::Poll::Ready(Err(reason.udp_send_error()));
                }
                socket
                    .poll_send_to(cx, buf, dest)
                    .map(|r| r.map_err(MeowError::Io))
            }
            Self::MultiCandidate(multi) => multi.poll_write_packet(cx, buf),
        }
    }
}

/// Wrap a connect future in the adapter-configured timeout. Returns the
/// stream on success, or a `MeowError::Io(TimedOut)` whose message identifies
/// the destination and the budget that elapsed when the budget is hit.
///
/// Lives next to `dial_tcp` rather than inline so the timeout behaviour can
/// be exercised in tests against a deterministic future (e.g. `pending()`)
/// instead of relying on a real-network black-hole — see the unit tests at
/// the bottom of this file.
async fn apply_connect_timeout<F>(
    connect: F,
    timeout: Option<Duration>,
    dest: SocketAddr,
) -> Result<TcpStream>
where
    F: std::future::Future<Output = std::io::Result<TcpStream>>,
{
    match timeout {
        Some(t) => match tokio::time::timeout(t, connect).await {
            Ok(res) => res.map_err(MeowError::Io),
            Err(_) => Err(MeowError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("direct: connect to {dest} timed out after {t:?}"),
            ))),
        },
        None => connect.await.map_err(MeowError::Io),
    }
}

#[async_trait]
impl ProxyAdapter for DirectAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        self.adapter_type
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        true
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        let local_guard = self.local_target_guard(metadata);
        let mut dests = self.resolve_targets(metadata).await?;
        if let Some(policy) = &self.direct_policy {
            let mut blocked_self_dial = None;
            dests.retain(|addr| {
                if policy.is_local_tcp_listener(*addr) {
                    blocked_self_dial.get_or_insert(*addr);
                    false
                } else {
                    true
                }
            });
            if dests.is_empty() {
                if let Some(addr) = blocked_self_dial {
                    return Err(MeowError::Io(meow_common::local_self_dial_error(format!(
                        "direct dial to local listener {} ({}) refused to prevent self-dial loop",
                        metadata.remote_address(),
                        addr
                    ))));
                }
            }
        }
        if let Some(reason) = local_guard.filter_candidates(&mut dests) {
            return Err(reason.tcp_error(metadata));
        }
        let stream = meow_common::connect_tcp_candidates(dests, |dest| async move {
            apply_connect_timeout(meow_common::connect_tcp(dest), self.connect_timeout, dest)
                .await
                .map_err(|error| error.into_io_error("direct candidate"))
        })
        .await
        .map_err(MeowError::Io)?;
        Ok(Box::new(DirectConn(stream)))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        // Bind the reply socket in the destination's address family. Hardcoding
        // an IPv4 (`0.0.0.0:0`) bind here broke QUIC/HTTP3 direct connections:
        // HTTP/3 origins are almost always dual-stack and the client prefers
        // IPv6 (Happy Eyeballs), so `send_to()` to a v6 destination failed on
        // the AF_INET socket. `handle_udp`'s initial write then errored and the
        // NAT session was never inserted, so no reply reader could ever form —
        // server→app QUIC replies had no socket to arrive on.
        //
        // A chained `UdpTarget::Name` reaching a `direct` front arrives as
        // host-only metadata (issue #657): direct is the terminal hop —
        // there is no further resolver view to delegate to, so resolve
        // through this adapter's configured resolver (the front's own view)
        // and pin its write destination without connecting the socket. The
        // conn is bound: the caller holds no
        // literal for a name target and its write arg is only an advisory
        // placeholder.
        //
        // A named destination under `dns.direct-nameserver` takes the same
        // bound path: the listener's `dst_ip` came from the main
        // nameservers (NAT key), while `resolve_targets` re-resolves the
        // host through the direct resolver, so the socket pins writes there
        // and the caller's main-resolved write address is ignored.
        let local_guard = self.local_target_guard(metadata);
        if metadata.domain_udp_target().is_some() || self.direct_resolver_applies(metadata) {
            let mut last_err = None;
            let mut resolved = self.resolve_targets(metadata).await?;
            if let Some(reason) = local_guard.filter_candidates(&mut resolved) {
                return Err(reason.udp_dial_error(metadata));
            }
            let candidates: Vec<_> = resolved
                .into_iter()
                .map(meow_common::canonical_socket_addr)
                .collect();
            for (index, addr) in candidates.iter().copied().enumerate() {
                // Resolve once at dial time, but deliberately do NOT
                // connect(2) the receive socket: TFTP-style servers answer
                // from a second endpoint/port and a connected kernel
                // socket would discard those replies. Probe the candidate
                // with a short-lived connected socket before binding the real
                // flow socket so unreachable candidates cost only one fd.
                let probe = match meow_common::bind_udp_for_peer(addr.ip()).await {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = MeowError::prefer_errno_io(last_err, e);
                        continue;
                    }
                };
                if let Err(e) = probe.connect(addr).await {
                    last_err = MeowError::prefer_errno_io(last_err, e);
                    continue;
                }
                drop(probe);
                let socket = match meow_common::bind_udp_for_peer(addr.ip()).await {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = MeowError::prefer_errno_io(last_err, e);
                        continue;
                    }
                };
                meow_common::enlarge_udp_recv_buffer(&socket);
                let remaining = &candidates[index + 1..];
                if remaining.is_empty() {
                    return Ok(Box::new(DirectPacketConn::Single {
                        socket,
                        bound: Some(addr),
                        local_guard,
                    }));
                }
                let mut sockets = vec![(udp_socket_key(addr.ip()), socket)];
                let mut failed_classes = [false; 4];
                for candidate in remaining {
                    let key = udp_socket_key(candidate.ip());
                    if failed_classes[key as usize]
                        || sockets.iter().any(|(existing, _)| *existing == key)
                    {
                        continue;
                    }
                    if let Ok(extra) = meow_common::bind_udp_for_peer(candidate.ip()).await {
                        meow_common::enlarge_udp_recv_buffer(&extra);
                        sockets.push((key, extra));
                    } else {
                        failed_classes[key as usize] = true;
                    }
                }
                // A fallback whose socket class could not be bound is not a
                // viable candidate at all. Drop it here rather than letting
                // the first-write path skip it later and mask the original
                // output error with a bookkeeping failure.
                let fallback_candidates: std::collections::VecDeque<_> = remaining
                    .iter()
                    .copied()
                    .filter(|candidate| {
                        let key = udp_socket_key(candidate.ip());
                        sockets.iter().any(|(existing, _)| *existing == key)
                    })
                    .collect();
                if fallback_candidates.is_empty() {
                    let (_, socket) = sockets.swap_remove(0);
                    return Ok(Box::new(DirectPacketConn::Single {
                        socket,
                        bound: Some(addr),
                        local_guard,
                    }));
                }
                return Ok(Box::new(DirectPacketConn::MultiCandidate(
                    MultiCandidateDirectConn {
                        sockets: std::sync::Mutex::new(sockets),
                        bound: std::sync::Mutex::new(DirectUdpBound {
                            current: addr,
                            candidates: fallback_candidates,
                            proven: false,
                        }),
                        write_serializer: tokio::sync::Mutex::new(()),
                        local_guard,
                    },
                )));
            }
            return Err(MeowError::Io(last_err.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "direct udp: no candidates for {}",
                        metadata.remote_address()
                    ),
                )
            })));
        }

        // The NAT key in `handle_udp` is `(src, dst)`, so a single direct UDP
        // session only ever targets one destination → one address family; we
        // bind the matching family up front. Falls back to IPv4 when the
        // destination family is unknown (preserves the legacy behaviour).
        let literal_peer = metadata
            .dst_ip
            .or_else(|| meow_common::metadata_ip_literal(&metadata.host));
        if let Some(reason) = literal_peer.and_then(|ip| local_guard.check(ip)) {
            return Err(reason.udp_dial_error(metadata));
        }
        let peer = literal_peer.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
        let socket = meow_common::bind_udp_for_peer(peer)
            .await
            .map_err(MeowError::Io)?;
        meow_common::enlarge_udp_recv_buffer(&socket);
        Ok(Box::new(DirectPacketConn::Single {
            socket,
            bound: None,
            local_guard,
        }))
    }

    /// Pass the stream through unchanged.
    ///
    /// A direct hop in a relay chain is a no-op — useful for
    /// `relay: [direct, ss-node]` topologies where the first hop is a
    /// plain TCP connection without any proxy framing.
    ///
    /// upstream: adapter/outbound/direct.go — no DialContextWithDialer defined;
    /// relay skips direct hops by convention.  Class A ADR-0002: we make it
    /// explicit so the compiler enforces the override.
    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        _metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        Ok(stream)
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn direct_conn_preserves_vectored_writes() {
        use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let expected = stream.is_write_vectored();
        assert!(
            expected,
            "fixture socket must support scatter/gather writes"
        );
        let mut conn = super::DirectConn(stream);
        assert_eq!(
            conn.is_write_vectored(),
            expected,
            "wrapper lost the socket capability"
        );
        let chunks = [
            std::io::IoSlice::new(b"head"),
            std::io::IoSlice::new(b"body"),
        ];
        assert_eq!(conn.write_vectored(&chunks).await.unwrap(), 8);
        let mut received = [0; 8];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"headbody");
    }

    use super::*;
    use meow_common::DnsMode;
    use meow_dns::HostEntry;
    use meow_trie::DomainTrie;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn direct_names_and_adapter_types() {
        let direct = DirectAdapter::new();
        assert_eq!(direct.name(), "DIRECT");
        assert_eq!(direct.adapter_type(), AdapterType::Direct);

        let compatible = DirectAdapter::compatible();
        assert_eq!(compatible.name(), "COMPATIBLE");
        assert_eq!(compatible.adapter_type(), AdapterType::Compatible);

        for name in ["uplink-a", "a configured direct proxy with a long name"] {
            let named = DirectAdapter::named(name);
            assert_eq!(named.name(), name);
            assert_eq!(named.adapter_type(), AdapterType::Direct);
        }
    }

    fn fake_dest() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 1)
    }

    fn udp_metadata(dst_ip: IpAddr) -> Metadata {
        Metadata {
            dst_ip: Some(dst_ip),
            dst_port: 443,
            ..Default::default()
        }
    }

    fn tcp_metadata(host: &str, port: u16) -> Metadata {
        Metadata {
            host: host.into(),
            dst_port: port,
            ..Default::default()
        }
    }

    fn hosts_only_resolver(host: &str, ip: IpAddr) -> Resolver {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert(host, vec![ip].into());
        Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true)
    }

    #[tokio::test]
    async fn direct_resolver_overrides_pre_resolved_destination() {
        let main_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let direct_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let mut main = hosts_only_resolver("node.test", main_ip);
        main.set_direct_resolver(Arc::new(hosts_only_resolver("node.test", direct_ip)));
        let adapter = DirectAdapter::new().with_resolver(Arc::new(main));

        // Rule matching pre-resolved through the main nameservers.
        let mut metadata = tcp_metadata("node.test", 443);
        metadata.dst_ip = Some(main_ip);
        assert_eq!(
            adapter.resolve_targets(&metadata).await.unwrap(),
            vec![SocketAddr::new(direct_ip, 443)]
        );

        // No name to resolve — the literal destination is dialed as-is.
        assert_eq!(
            adapter
                .resolve_targets(&udp_metadata(main_ip))
                .await
                .unwrap(),
            vec![SocketAddr::new(main_ip, 443)]
        );
    }

    #[tokio::test]
    async fn without_direct_resolver_pre_resolved_destination_is_kept() {
        let main_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let adapter = DirectAdapter::new().with_resolver(Arc::new(hosts_only_resolver(
            "node.test",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
        )));
        let mut metadata = tcp_metadata("node.test", 443);
        metadata.dst_ip = Some(main_ip);
        assert_eq!(
            adapter.resolve_targets(&metadata).await.unwrap(),
            vec![SocketAddr::new(main_ip, 443)]
        );
    }

    #[tokio::test]
    async fn dial_tcp_tries_next_resolved_address_after_first_fails() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert(
            "multi.test",
            vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ]
            .into(),
        );
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let adapter = DirectAdapter::new()
            .with_resolver(resolver)
            .with_connect_timeout(Duration::from_secs(2));

        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let conn = adapter
            .dial_tcp(&tcp_metadata("multi.test", port))
            .await
            .expect("second resolved address should connect");
        let _ = accept.await.unwrap();
        drop(conn);
    }

    /// `COMPATIBLE` is a real direct dialer under the `Compatible` tag —
    /// not a display alias. Prove it with a real loopback exchange.
    #[tokio::test]
    async fn compatible_dials_direct_tcp_and_udp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let adapter = DirectAdapter::compatible();
        assert_eq!(adapter.adapter_type(), AdapterType::Compatible);
        let mut conn = adapter
            .dial_tcp(&tcp_metadata("127.0.0.1", port))
            .await
            .expect("COMPATIBLE must dial direct");
        // The relay splices a direct connection through this socket.
        assert!(conn.tcp_stream().is_some());
        conn.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        echo.await.unwrap();

        let udp = adapter
            .dial_udp(&udp_metadata(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .await
            .expect("COMPATIBLE must bind a UDP session");
        assert!(udp.local_addr().unwrap().is_ipv4());
    }

    /// Regression for QUIC/HTTP3 direct: `dial_udp` must bind the reply socket
    /// in the destination's address family. A v6 destination on an AF_INET
    /// socket cannot be written, so the NAT session — and thus the reply
    /// reader — never forms. We only assert the *bound family* here so the
    /// test is independent of host IPv6 routing.
    #[tokio::test]
    async fn dial_udp_binds_v6_socket_for_v6_destination() {
        let adapter = DirectAdapter::new();
        let conn = adapter
            .dial_udp(&udp_metadata(IpAddr::V6(Ipv6Addr::LOCALHOST)))
            .await
            .expect("dial_udp must succeed for a v6 destination");
        let local = conn.local_addr().expect("local_addr");
        assert!(
            local.is_ipv6(),
            "v6 destination must bind a v6 socket, got {local}"
        );
    }

    #[tokio::test]
    async fn dial_udp_binds_v4_socket_for_v4_destination() {
        let adapter = DirectAdapter::new();
        let conn = adapter
            .dial_udp(&udp_metadata(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .await
            .expect("dial_udp must succeed for a v4 destination");
        let local = conn.local_addr().expect("local_addr");
        assert!(
            local.is_ipv4(),
            "v4 destination must bind a v4 socket, got {local}"
        );
    }

    /// Full bidirectional round-trip over IPv6: prove server→app replies flow
    /// back through the direct UDP conn. Skipped when the host has no IPv6
    /// loopback (some minimal CI sandboxes).
    #[tokio::test]
    async fn dial_udp_v6_round_trip_delivers_reply() {
        let Ok(echo) = tokio::net::UdpSocket::bind("[::1]:0").await else {
            eprintln!("no IPv6 loopback available; skipping v6 round-trip test");
            return;
        };
        let echo_addr = echo.local_addr().unwrap();

        let adapter = DirectAdapter::new();
        let conn = adapter
            .dial_udp(&udp_metadata(echo_addr.ip()))
            .await
            .expect("dial_udp v6");

        // app → server
        conn.write_packet(b"ping", &echo_addr)
            .await
            .expect("write_packet to v6 destination must succeed");

        // server receives and replies
        let mut sbuf = [0u8; 16];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), echo.recv_from(&mut sbuf))
            .await
            .expect("echo recv timed out")
            .expect("echo recv");
        assert_eq!(&sbuf[..n], b"ping");
        echo.send_to(b"pong", from).await.expect("echo reply");

        // server → app: the reply must flow back through the same conn
        let mut cbuf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), conn.read_packet(&mut cbuf))
            .await
            .expect("reply read timed out")
            .expect("read_packet");
        assert_eq!(&cbuf[..n], b"pong");
    }

    /// Drive `apply_connect_timeout` against a future that never completes,
    /// using `tokio::time::pause()` so the timeout fires in virtual time.
    /// Deterministic — no real network, no wall-clock dependence on test-net
    /// blackholing.
    #[tokio::test(start_paused = true)]
    async fn apply_connect_timeout_fires_on_pending_future() {
        let pending = std::future::pending::<std::io::Result<TcpStream>>();
        let task = tokio::spawn(apply_connect_timeout(
            pending,
            Some(Duration::from_millis(500)),
            fake_dest(),
        ));
        // Advance past the budget; the timeout must now have fired.
        tokio::time::advance(Duration::from_millis(501)).await;
        let res = task.await.expect("join");
        let err = res.expect_err("must surface TimedOut");
        match err {
            MeowError::Io(io) => {
                assert_eq!(io.kind(), std::io::ErrorKind::TimedOut);
                let msg = io.to_string();
                assert!(
                    msg.contains("192.0.2.1") && msg.contains("500"),
                    "error message should name the destination and budget: {msg}"
                );
            }
            other => panic!("expected MeowError::Io(TimedOut), got {other:?}"),
        }
    }

    /// With `timeout = None`, the helper awaits the inner future to
    /// completion. Verify it does not preempt a fast-succeeding connect.
    #[tokio::test]
    async fn apply_connect_timeout_none_passes_through_success() {
        // Build a satisfied future by dialling a real local listener.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            // Hold open so the client's connect completes; drop after.
            drop(s);
        });
        let connect = TcpStream::connect(addr);
        let res = apply_connect_timeout(connect, None, addr).await;
        assert!(res.is_ok(), "no timeout configured → must pass through");
        let _ = accept.await;
    }

    /// With `timeout = Some(..)` but the inner future is ready immediately,
    /// we must NOT spuriously surface TimedOut.
    #[tokio::test]
    async fn apply_connect_timeout_does_not_fire_when_connect_is_fast() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let connect = TcpStream::connect(addr);
        let res = apply_connect_timeout(connect, Some(Duration::from_secs(5)), addr).await;
        assert!(
            res.is_ok(),
            "successful local connect must not race the timeout"
        );
        let _ = accept.await;
    }

    /// When the inner connect itself errors (e.g. `ECONNREFUSED` from a
    /// closed port), the helper surfaces the real IO error rather than
    /// disguising it as a timeout.
    #[tokio::test]
    async fn apply_connect_timeout_propagates_io_error() {
        // Bind a listener to claim a port, then drop it so connects RST.
        let port = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let p = l.local_addr().unwrap().port();
            drop(l);
            p
        };
        let dest: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let connect = TcpStream::connect(dest);
        let res = apply_connect_timeout(connect, Some(Duration::from_secs(5)), dest).await;
        let Err(MeowError::Io(io)) = res else {
            panic!("expected MeowError::Io(_), got {res:?}");
        };
        // The exact kind is OS-dependent (ConnectionRefused on most systems)
        // — just assert it isn't TimedOut, which would be a wrong-bucket bug.
        assert_ne!(
            io.kind(),
            std::io::ErrorKind::TimedOut,
            "real IO error must not be relabeled as TimedOut: {io}"
        );
    }

    /// Front role: a chained `UdpTarget::Name` arrives as host-only UDP
    /// metadata (issue #657). Direct resolves once and pins writes to that
    /// answer, but the socket stays unconnected so TFTP-style cross-port
    /// replies are not filtered by the kernel.
    #[tokio::test]
    async fn dial_udp_host_only_resolves_and_accepts_cross_port_reply() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let (n, src) = echo.recv_from(&mut buf).await.unwrap();
            let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            second.send_to(&buf[..n], src).await.unwrap();
        });

        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert("bound.test", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)].into());
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let adapter = DirectAdapter::new().with_resolver(resolver);

        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "bound.test".into(),
            dst_port: port,
            ..Default::default()
        };
        assert!(meta.domain_udp_target().is_some());
        let conn = adapter.dial_udp(&meta).await.expect("host-only dial_udp");

        // The caller's placeholder arg is ignored — the socket is bound.
        conn.write_packet(b"ping", &"0.0.0.0:0".parse().unwrap())
            .await
            .expect("write");
        let mut buf = [0u8; 16];
        let (n, src) = conn.read_packet(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(src.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(
            src.port(),
            port,
            "the fixture must answer from a second endpoint"
        );
        echo_task.await.unwrap();
    }

    /// Candidate iteration did not end with connect(2): a first answer
    /// whose UDP connect/write probe is nonviable must advance to the next
    /// resolved address while the accepted socket remains unconnected.
    /// The limited-broadcast first candidate deterministically fails an
    /// unprivileged UDP connect on sockets that did not opt in to broadcast.
    #[tokio::test]
    async fn dial_udp_host_only_skips_nonviable_first_candidate() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let (n, src) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], src).await.unwrap();
        });

        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert(
            "fallback.test",
            vec![
                IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ]
            .into(),
        );
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let adapter = DirectAdapter::new().with_resolver(resolver);
        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "fallback.test".into(),
            dst_port: port,
            ..Default::default()
        };
        let conn = adapter.dial_udp(&meta).await.expect("host-only dial_udp");
        conn.write_packet(b"ping", &"0.0.0.0:0".parse().unwrap())
            .await
            .expect("write must use the viable fallback candidate");
        let mut buf = [0u8; 16];
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), conn.read_packet(&mut buf))
            .await
            .expect("reply from fallback candidate")
            .expect("read");
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(src, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        echo_task.await.unwrap();
    }

    /// A first-write failure may advance across address families after the
    /// conn was admitted. The fallback write and its reply must use the v6
    /// socket rather than failing family-mismatched on the admitted v4 one.
    #[tokio::test]
    async fn udp_first_write_fallback_crosses_address_family() {
        let Ok(echo) = tokio::net::UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let (n, src) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], src).await.unwrap();
        });
        let v4 = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let v6 = tokio::net::UdpSocket::bind("[::]:0").await.unwrap();
        let conn = Arc::new(DirectPacketConn::MultiCandidate(MultiCandidateDirectConn {
            sockets: std::sync::Mutex::new(vec![
                (udp_socket_key(Ipv4Addr::UNSPECIFIED.into()), v4),
                (udp_socket_key(Ipv6Addr::LOCALHOST.into()), v6),
            ]),
            bound: std::sync::Mutex::new(DirectUdpBound {
                current: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), port),
                candidates: [SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)]
                    .into_iter()
                    .collect(),
                proven: false,
            }),
            write_serializer: tokio::sync::Mutex::new(()),
            local_guard: LocalTargetGuard::Disabled,
        }));
        // Park the reply reader before the first write: fallback must leave it
        // registered on the replacement family socket, not stranded on v4.
        let reader_conn = Arc::clone(&conn);
        let (pending_tx, pending_rx) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let mut pending_tx = Some(pending_tx);
            std::future::poll_fn(|cx| match reader_conn.poll_read_packet(cx, &mut buf) {
                std::task::Poll::Ready(result) => {
                    std::task::Poll::Ready(result.map(|(n, _)| (n, buf)))
                }
                std::task::Poll::Pending => {
                    if let Some(tx) = pending_tx.take() {
                        let _ = tx.send(());
                    }
                    std::task::Poll::Pending
                }
            })
            .await
        });
        pending_rx
            .await
            .expect("reader must reach a registered pending read before the first write");
        conn.write_packet(b"ping", &"0.0.0.0:0".parse().unwrap())
            .await
            .expect("cross-family first-write fallback reaches v6 loopback");
        let DirectPacketConn::MultiCandidate(multi) = conn.as_ref() else {
            unreachable!()
        };
        assert_eq!(multi.sockets.lock().unwrap().len(), 1);
        assert_eq!(
            conn.local_udp_destination("0.0.0.0:0".parse().unwrap()),
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port))
        );
        let (n, buf) = tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ping");
        echo_task.await.unwrap();
    }

    /// Concurrent first writes serialize the proven-state/socket retirement
    /// critical section. Mixed successful and definitely-failing datagrams
    /// must never leave `proven` set while the socket for `current` is gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn udp_concurrent_first_writes_keep_proven_socket_invariant() {
        let Ok(_v6_probe) = tokio::net::UdpSocket::bind("[::1]:0").await else {
            return;
        };
        for _ in 0..16 {
            let v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let v6 = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
            let conn = Arc::new(DirectPacketConn::MultiCandidate(MultiCandidateDirectConn {
                sockets: std::sync::Mutex::new(vec![
                    (udp_socket_key(Ipv4Addr::LOCALHOST.into()), v4),
                    (udp_socket_key(Ipv6Addr::LOCALHOST.into()), v6),
                ]),
                bound: std::sync::Mutex::new(DirectUdpBound {
                    current: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
                    candidates: [SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9)]
                        .into_iter()
                        .collect(),
                    proven: false,
                }),
                write_serializer: tokio::sync::Mutex::new(()),
                local_guard: LocalTargetGuard::Disabled,
            }));
            let barrier = Arc::new(tokio::sync::Barrier::new(9));
            let mut tasks = Vec::new();
            for large in [false, true, false, true, false, true, false, true] {
                let conn = Arc::clone(&conn);
                let barrier = Arc::clone(&barrier);
                tasks.push(tokio::spawn(async move {
                    let payload = if large {
                        vec![0u8; 70_000]
                    } else {
                        b"ok".to_vec()
                    };
                    barrier.wait().await;
                    let _ = conn
                        .write_packet(&payload, &"0.0.0.0:0".parse().unwrap())
                        .await;
                }));
            }
            barrier.wait().await;
            for task in tasks {
                task.await.unwrap();
            }
            let DirectPacketConn::MultiCandidate(multi) = conn.as_ref() else {
                unreachable!()
            };
            let bound = multi.bound.lock().unwrap();
            if bound.proven {
                let sockets = multi.sockets.lock().unwrap();
                assert!(
                    MultiCandidateDirectConn::socket_index_for(&sockets, bound.current.ip())
                        .is_some(),
                    "proven peer {} lost its socket class; keys={sockets:?}",
                    bound.current
                );
            }
        }
    }

    /// The dial-time connect probe cannot prove output viability on every
    /// platform. The first real payload write on the flow socket is itself
    /// the final proof: a definite failure advances to the next candidate.
    #[tokio::test]
    async fn udp_first_write_failure_advances_candidates_without_connecting() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let (n, src) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], src).await.unwrap();
        });
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let loopback_socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let conn = DirectPacketConn::MultiCandidate(MultiCandidateDirectConn {
            sockets: std::sync::Mutex::new(vec![
                (udp_socket_key(Ipv4Addr::UNSPECIFIED.into()), socket),
                (udp_socket_key(Ipv4Addr::LOCALHOST.into()), loopback_socket),
            ]),
            bound: std::sync::Mutex::new(DirectUdpBound {
                current: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), port),
                candidates: [SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]
                    .into_iter()
                    .collect(),
                proven: false,
            }),
            write_serializer: tokio::sync::Mutex::new(()),
            local_guard: LocalTargetGuard::Disabled,
        });
        conn.write_packet(b"ping", &"0.0.0.0:0".parse().unwrap())
            .await
            .expect("first-write fallback reaches loopback");
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), conn.read_packet(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ping");
        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn single_direct_packet_conn_handles_literal_and_pinned_udp_without_locks() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            for _ in 0..2 {
                let (n, src) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], src).await.unwrap();
            }
        });

        // Literal path: unpinned Single socket.
        let s1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let literal_conn = DirectPacketConn::Single {
            socket: s1,
            bound: None,
            local_guard: LocalTargetGuard::Disabled,
        };
        assert_eq!(
            literal_conn.local_udp_destination(echo_addr),
            Some(echo_addr)
        );
        literal_conn.write_packet(b"lit", &echo_addr).await.unwrap();
        let mut buf = [0u8; 32];
        let (n, src) = literal_conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"lit");
        assert_eq!(src, echo_addr);

        // Single-candidate pinned path: ignores advisory write target.
        let s2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pinned_conn = DirectPacketConn::Single {
            socket: s2,
            bound: Some(echo_addr),
            local_guard: LocalTargetGuard::Disabled,
        };
        assert_eq!(
            pinned_conn.local_udp_destination("0.0.0.0:0".parse().unwrap()),
            Some(echo_addr)
        );
        pinned_conn
            .write_packet(b"pin", &"0.0.0.0:0".parse().unwrap())
            .await
            .unwrap();
        let (n, src) = pinned_conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pin");
        assert_eq!(src, echo_addr);
        echo_task.await.unwrap();
    }

    /// Ordinary listener UDP carries a main-resolved `dst_ip` (NAT key).
    /// Under `dns.direct-nameserver` the named destination re-resolves
    /// through the direct resolver and the socket pins writes there; the
    /// caller's main-resolved write address is ignored.
    #[tokio::test]
    async fn dial_udp_named_destination_uses_direct_resolver() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let (n, src) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], src).await.unwrap();
        });

        let main_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut main = hosts_only_resolver("node.test", main_ip);
        main.set_direct_resolver(Arc::new(hosts_only_resolver(
            "node.test",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )));
        let adapter = DirectAdapter::new().with_resolver(Arc::new(main));

        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "node.test".into(),
            dst_ip: Some(main_ip),
            dst_port: port,
            ..Default::default()
        };
        assert!(meta.domain_udp_target().is_none());
        let conn = adapter.dial_udp(&meta).await.expect("dial_udp");
        conn.write_packet(b"ping", &SocketAddr::new(main_ip, port))
            .await
            .expect("write");
        let mut buf = [0u8; 16];
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), conn.read_packet(&mut buf))
            .await
            .expect("reply from the direct-resolved address")
            .expect("read");
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(src, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        echo_task.await.unwrap();
    }

    /// A redir-host snooped name on UDP is only a label for the address
    /// the client chose (upstream `DNSMapping` + `Metadata.Pure()`): the
    /// direct resolver must not re-resolve it, so the socket keeps sending
    /// to `dst_ip`. TCP still re-resolves the name, as upstream does.
    #[tokio::test]
    async fn snooped_udp_name_keeps_client_destination() {
        let main_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let direct_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let mut main = hosts_only_resolver("node.test", main_ip);
        main.set_direct_resolver(Arc::new(hosts_only_resolver("node.test", direct_ip)));
        let adapter = DirectAdapter::new().with_resolver(Arc::new(main));

        let snooped = |network| Metadata {
            network,
            host: "node.test".into(),
            dst_ip: Some(main_ip),
            dst_port: 443,
            dns_mode: DnsMode::Mapping,
            ..Default::default()
        };
        let udp = snooped(meow_common::Network::Udp);
        assert!(!adapter.direct_resolver_applies(&udp));
        assert_eq!(
            adapter.resolve_targets(&udp).await.unwrap(),
            vec![SocketAddr::new(main_ip, 443)]
        );
        assert_eq!(
            adapter
                .resolve_targets(&snooped(meow_common::Network::Tcp))
                .await
                .unwrap(),
            vec![SocketAddr::new(direct_ip, 443)]
        );
    }

    /// A user-declared direct proxy shares the tunnel slot for
    /// `direct-nameserver` only: without one its pre-resolved destination
    /// is kept, with one the name re-resolves through it.
    #[tokio::test]
    async fn direct_resolver_slot_only_supplies_direct_nameserver() {
        let main_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let direct_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let slot = meow_dns::new_resolver_slot(Arc::new(hosts_only_resolver(
            "node.test",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
        )));
        let adapter = DirectAdapter::new().with_direct_resolver_slot(Arc::clone(&slot));
        let mut metadata = tcp_metadata("node.test", 443);
        metadata.dst_ip = Some(main_ip);
        assert_eq!(
            adapter.resolve_targets(&metadata).await.unwrap(),
            vec![SocketAddr::new(main_ip, 443)]
        );

        // A config swap installs a generation carrying `direct-nameserver`.
        let mut main = hosts_only_resolver("node.test", main_ip);
        main.set_direct_resolver(Arc::new(hosts_only_resolver("node.test", direct_ip)));
        *slot.write() = meow_dns::ResolverGen {
            resolver: Arc::new(main),
            enabled: true,
        };
        assert_eq!(
            adapter.resolve_targets(&metadata).await.unwrap(),
            vec![SocketAddr::new(direct_ip, 443)]
        );

        // An explicit per-proxy `dns:` resolver wins over the shared slot.
        let own = DirectAdapter::new()
            .with_resolver(Arc::new(hosts_only_resolver("node.test", main_ip)))
            .with_direct_resolver_slot(slot);
        assert_eq!(
            own.resolve_targets(&metadata).await.unwrap(),
            vec![SocketAddr::new(main_ip, 443)]
        );
    }

    /// Issue #974: a `type: direct` node's `ip-version` selects the egress
    /// family of the *destination* — resolved candidates only. `dst_ip`
    /// and literal hosts still short-circuit above the filter.
    #[tokio::test]
    async fn resolve_targets_applies_scope_ip_version() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert("node.test", vec![v4, v6].into());
        let resolver = Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true);
        let adapter = DirectAdapter::new().with_resolver(Arc::new(resolver));

        let scoped = meow_common::DialerOpts {
            ip_version: meow_common::IpVersion::Ipv6,
            ..Default::default()
        };
        let got = meow_common::dialer_opts_scope(
            scoped,
            adapter.resolve_targets(&tcp_metadata("node.test", 443)),
        )
        .await
        .unwrap();
        assert_eq!(got, vec![SocketAddr::new(v6, 443)]);

        // A literal destination bypasses the filter — it never resolved.
        let scoped_v4 = meow_common::DialerOpts {
            ip_version: meow_common::IpVersion::Ipv4,
            ..Default::default()
        };
        let mut literal = tcp_metadata("[::1]", 443);
        literal.dst_ip = None;
        assert_eq!(
            meow_common::dialer_opts_scope(scoped_v4, adapter.resolve_targets(&literal),)
                .await
                .unwrap(),
            vec!["[::1]:443".parse().unwrap()]
        );
        // A pre-resolved dst_ip likewise.
        let mut pre = tcp_metadata("node.test", 443);
        pre.dst_ip = Some(v4);
        assert_eq!(
            meow_common::dialer_opts_scope(
                meow_common::DialerOpts {
                    ip_version: meow_common::IpVersion::Ipv6,
                    ..Default::default()
                },
                adapter.resolve_targets(&pre),
            )
            .await
            .unwrap(),
            vec![SocketAddr::new(v4, 443)]
        );
    }

    /// `EMFILE` on unix, `WSAEMFILE` on Windows — both are in
    /// `is_local_resource_error`'s set.
    #[cfg(unix)]
    const EMFILE: i32 = 24;
    #[cfg(windows)]
    const EMFILE: i32 = 10024;

    /// `Proxy` whose `dial_tcp` fails with an errno-bearing io error —
    /// the dns-via-proxy upstream path hits a local-resource failure
    /// without touching real sockets (#682).
    struct ErrnoProxy {
        health: ProxyHealth,
    }

    #[async_trait]
    impl ProxyAdapter for ErrnoProxy {
        fn name(&self) -> &str {
            "errno"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, _m: &Metadata) -> Result<Box<dyn ProxyConn>> {
            Err(MeowError::Io(std::io::Error::from_raw_os_error(EMFILE)))
        }
        async fn dial_udp(&self, _m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            unimplemented!("errno mock has no UDP")
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for ErrnoProxy {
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
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    /// Issue #701: a bracketed IPv6 display form in `metadata.host` (e.g. a
    /// SOCKS5 domain `BND.ADDR` of `[::1]`, or a `server: "[::1]"` config)
    /// folds to the literal instead of falling into DNS, where the
    /// bracketed "domain" can never resolve.
    #[tokio::test]
    async fn resolve_targets_folds_bracketed_ipv6_host() {
        // No resolver injected: without the fold the bracketed "domain"
        // hits getaddrinfo and fails — the Ok arm below cannot be reached
        // from DNS on this input.
        let adapter = DirectAdapter::new();
        let metadata = tcp_metadata("[::1]", 443);
        let addrs = adapter
            .resolve_targets(&metadata)
            .await
            .expect("bracketed literal must fold, not resolve");
        assert_eq!(addrs, vec!["[::1]:443".parse().unwrap()]);
    }

    /// #682 end-to-end: a resolver whose upstream fails with EMFILE must
    /// reach `resolve_targets` as `MeowError::Io` carrying the errno — the
    /// classifier then treats it as local resource pressure instead of a
    /// member-health failure.
    #[tokio::test]
    async fn resolve_targets_surfaces_resolver_io_errno() {
        use meow_dns::NameServerEntry;
        use smol_str::SmolStr;
        use std::collections::HashMap;

        let mut registry: HashMap<SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        registry.insert(
            SmolStr::from("emfile"),
            Arc::new(ErrnoProxy {
                health: ProxyHealth::new(),
            }),
        );
        let resolver = Resolver::new_with_bootstrap_with_proxies(
            vec![NameServerEntry::parse("udp://203.0.113.53#emfile").unwrap()],
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
            None,
            None,
            &registry,
            false,
        )
        .await
        .expect("resolver builds");
        let adapter = DirectAdapter::new().with_resolver(Arc::new(resolver));

        let err = adapter
            .resolve_targets(&tcp_metadata("dial.example", 443))
            .await
            .expect_err("errno-bearing lookup failure must surface");
        assert!(
            matches!(&err, MeowError::Io(io) if io.raw_os_error() == Some(EMFILE)),
            "errno must survive into MeowError::Io, got {err:?}"
        );
        assert!(
            err.is_local_resource_error(),
            "the classifier must see local resource pressure: {err:?}"
        );
    }

    #[tokio::test]
    async fn non_loopback_inbound_blocks_loopback_link_local_and_unspecified_tcp() {
        let adapter = DirectAdapter::new();
        let remote_client: IpAddr = "198.51.100.7".parse().unwrap();
        for blocked in [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "::",
        ] {
            let dst_ip: IpAddr = blocked.parse().unwrap();
            let meta = Metadata {
                src_ip: Some(remote_client),
                dst_ip: Some(dst_ip),
                dst_port: 9090,
                ..Default::default()
            };
            let err =
                adapter.dial_tcp(&meta).await.err().unwrap_or_else(|| {
                    panic!("{blocked} must be blocked for remote inbound client")
                });
            assert!(
                matches!(&err, MeowError::Proxy(msg) if msg.contains("allow-inbound-loopback")),
                "unexpected error for {blocked}: {err:?}"
            );

            let udp_meta = Metadata {
                network: meow_common::Network::Udp,
                ..meta
            };
            let udp_err = adapter
                .dial_udp(&udp_meta)
                .await
                .err()
                .unwrap_or_else(|| panic!("UDP {blocked} must be blocked"));
            assert!(
                matches!(&udp_err, MeowError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
                "unexpected UDP error for {blocked}: {udp_err:?}"
            );
        }

        for rfc1918_or_ula in ["10.0.0.5", "172.16.4.2", "192.168.1.10", "fd00::10"] {
            let ip: IpAddr = rfc1918_or_ula.parse().unwrap();
            assert!(!is_host_local_target(ip), "{ip} must remain permitted");
        }
    }

    #[tokio::test]
    async fn non_loopback_inbound_blocks_dns_rebinding_to_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert(
            "rebind.example.test",
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)].into(),
        );
        hosts.insert(
            "mixed-udp.example.test",
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "198.51.100.20".parse().unwrap(),
            ]
            .into(),
        );
        let non_local_bind = std::net::UdpSocket::bind("0.0.0.0:0")
            .ok()
            .and_then(|probe| {
                probe.connect("198.51.100.20:80").ok()?;
                let ip = probe.local_addr().ok()?.ip();
                (!is_host_local_target(ip)).then_some(ip)
            });
        let lan_listener = match non_local_bind {
            Some(ip) => tokio::net::TcpListener::bind((ip, 0)).await.ok(),
            None => None,
        };
        if let Some(ref lan_srv) = lan_listener {
            let lan_ip = lan_srv.local_addr().unwrap().ip();
            hosts.insert(
                "mixed-tcp.example.test",
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST), lan_ip].into(),
            );
        }
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let adapter = DirectAdapter::new()
            .with_resolver(resolver)
            .with_direct_policy(DirectPolicyCell::with_fixed_host_addrs(false, false, []));
        let meta = Metadata {
            src_ip: Some("192.168.1.20".parse().unwrap()),
            host: "rebind.example.test".into(),
            dst_port: port,
            ..Default::default()
        };
        let err = adapter
            .dial_tcp(&meta)
            .await
            .err()
            .expect("rebind to 127.0.0.1 must fail closed");
        assert!(matches!(err, MeowError::Proxy(_)));

        let udp_meta = Metadata {
            network: meow_common::Network::Udp,
            ..meta.clone()
        };
        let udp_err = adapter
            .dial_udp(&udp_meta)
            .await
            .err()
            .expect("UDP domain target resolving to 127.0.0.1 must fail closed");
        assert!(
            matches!(&udp_err, MeowError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied)
        );

        let mixed_udp = Metadata {
            network: meow_common::Network::Udp,
            host: "mixed-udp.example.test".into(),
            ..meta.clone()
        };
        adapter
            .dial_udp(&mixed_udp)
            .await
            .expect("mixed [127.0.0.1, public] must filter loopback and keep public target");

        if let Some(lan_srv) = lan_listener {
            let lan_port = lan_srv.local_addr().unwrap().port();
            let accept = tokio::spawn(async move { lan_srv.accept().await.unwrap() });
            let mixed_tcp = Metadata {
                host: "mixed-tcp.example.test".into(),
                dst_port: lan_port,
                ..meta
            };
            let conn = adapter
                .dial_tcp(&mixed_tcp)
                .await
                .expect("mixed [127.0.0.1, lan_ip] must filter 127.0.0.1 and dial lan_ip");
            let _ = accept.await.unwrap();
            drop(conn);
        }
    }

    #[tokio::test]
    async fn non_loopback_inbound_blocks_unpinned_udp_send_to_loopback() {
        let adapter = DirectAdapter::new();
        let meta = Metadata {
            network: meow_common::Network::Udp,
            src_ip: Some("192.168.1.50".parse().unwrap()),
            dst_ip: Some("198.51.100.10".parse().unwrap()),
            dst_port: 53,
            ..Default::default()
        };
        let conn: Arc<dyn ProxyPacketConn> = Arc::from(adapter.dial_udp(&meta).await.unwrap());
        for blocked in ["127.0.0.1:9090", "0.0.0.0:9090", "[::ffff:127.0.0.1]:53"] {
            let addr: SocketAddr = blocked.parse().unwrap();
            let err = conn.write_packet(b"probe", &addr).await.unwrap_err();
            assert!(
                matches!(&err, MeowError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied),
                "write_packet to {blocked} must fail with PermissionDenied: {err:?}"
            );
        }
        let poll_conn = conn.poll_packet_conn().expect("poll_packet_conn");
        let blocked_addr: SocketAddr = "127.0.0.1:9090".parse().unwrap();
        let poll_err =
            std::future::poll_fn(|cx| poll_conn.poll_write_packet(cx, b"probe", &blocked_addr))
                .await
                .unwrap_err();
        assert!(
            matches!(&poll_err, MeowError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied)
        );
    }

    #[tokio::test]
    async fn loopback_client_and_internal_metadata_exempt_from_local_guard() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            for _ in 0..6 {
                let _ = listener.accept().await.unwrap();
            }
        });

        let adapter = DirectAdapter::new();
        let cases = [
            Metadata {
                src_ip: Some("127.0.0.1".parse().unwrap()),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                ..Default::default()
            },
            Metadata {
                src_ip: Some("::1".parse().unwrap()),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                ..Default::default()
            },
            Metadata {
                src_ip: None,
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                ..Default::default()
            },
            Metadata {
                src_ip: Some("198.51.100.7".parse().unwrap()),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                internal: true,
                ..Default::default()
            },
            Metadata {
                conn_type: ConnType::Tunnel,
                src_ip: Some("198.51.100.7".parse().unwrap()),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                ..Default::default()
            },
            Metadata {
                conn_type: ConnType::Inner,
                src_ip: Some("198.51.100.7".parse().unwrap()),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                ..Default::default()
            },
        ];
        for meta in &cases {
            let conn = adapter.dial_tcp(meta).await.expect("exempt flow must dial");
            drop(conn);
        }
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn wireguard_conn_type_never_exempt_even_with_loopback_inner_src() {
        let policy = DirectPolicyCell::new(false, false);
        let adapter = DirectAdapter::new().with_direct_policy(policy.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let meta = Metadata {
            conn_type: ConnType::WireGuard,
            src_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: port,
            ..Default::default()
        };
        assert!(adapter.dial_tcp(&meta).await.is_err());

        policy.set_allow_inbound_loopback(true);
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let conn = adapter
            .dial_tcp(&meta)
            .await
            .expect("explicit opt-in allows WG loopback dial");
        let _ = accept.await.unwrap();
        drop(conn);
    }

    #[tokio::test]
    async fn allow_inbound_loopback_cell_toggles_live() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let policy = DirectPolicyCell::new(false, false);
        let adapter = DirectAdapter::new().with_direct_policy(policy.clone());
        let meta = Metadata {
            src_ip: Some("192.0.2.42".parse().unwrap()),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: port,
            ..Default::default()
        };

        assert!(adapter.dial_tcp(&meta).await.is_err());

        policy.set_allow_inbound_loopback(true);
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let conn = adapter.dial_tcp(&meta).await.expect("live toggle true");
        let _ = accept.await.unwrap();
        drop(conn);

        policy.set_allow_inbound_loopback(false);
        assert!(adapter.dial_tcp(&meta).await.is_err());
    }

    #[tokio::test]
    async fn local_origin_exempts_tun_and_tproxy_but_blocks_forwarded() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let adapter = DirectAdapter::new();

        for (conn_type, src_ip) in [
            (ConnType::Tun, "198.18.0.1"),
            (ConnType::TProxy, "192.168.1.10"),
        ] {
            let local = Metadata {
                conn_type,
                src_ip: Some(src_ip.parse().unwrap()),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                local_origin: true,
                ..Default::default()
            };
            let accept = tokio::spawn({
                let addr = listener.local_addr().unwrap();
                async move { addr }
            });
            let _ = accept.await.unwrap();
            let (conn, accepted) = tokio::join!(adapter.dial_tcp(&local), listener.accept());
            let _conn = conn.expect("local_origin flow must reach loopback");
            let _ = accepted.unwrap();

            let forwarded = Metadata {
                conn_type,
                src_ip: Some("192.168.1.50".parse().unwrap()),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                local_origin: false,
                ..Default::default()
            };
            assert!(
                adapter.dial_tcp(&forwarded).await.is_err(),
                "forwarded {conn_type:?} flow must remain blocked"
            );
        }
    }

    #[tokio::test]
    async fn live_allow_inbound_loopback_toggle_tightens_existing_udp_session() {
        let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let policy = DirectPolicyCell::new(true, false);
        let adapter = DirectAdapter::new().with_direct_policy(policy.clone());

        let meta = Metadata {
            network: meow_common::Network::Udp,
            src_ip: Some("192.0.2.42".parse().unwrap()),
            dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_port: sink_addr.port(),
            ..Default::default()
        };

        let conn = adapter
            .dial_udp(&meta)
            .await
            .expect("dial_udp allowed while cell=true");
        conn.write_packet(b"hi", &sink_addr)
            .await
            .expect("write allowed while cell=true");

        policy.set_allow_inbound_loopback(false);
        let err = conn
            .write_packet(b"blocked", &sink_addr)
            .await
            .expect_err("existing UDP session must block immediately after cell=false");
        assert!(
            matches!(err, MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "expected PermissionDenied, got {err:?}"
        );
    }

    #[tokio::test]
    async fn multi_candidate_udp_tighten_before_proven_falls_back_to_non_local() {
        let policy = DirectPolicyCell::with_fixed_host_addrs(true, false, []);
        let local_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let non_local_sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let blocked_first: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let non_local_fallback: SocketAddr = "198.51.100.20:9".parse().unwrap();

        let multi = MultiCandidateDirectConn {
            sockets: std::sync::Mutex::new(vec![
                (udp_socket_key(blocked_first.ip()), local_sock),
                (udp_socket_key(non_local_fallback.ip()), non_local_sock),
            ]),
            bound: std::sync::Mutex::new(DirectUdpBound {
                current: blocked_first,
                candidates: std::collections::VecDeque::from([non_local_fallback]),
                proven: false,
            }),
            write_serializer: tokio::sync::Mutex::new(()),
            local_guard: LocalTargetGuard::Active {
                untrusted_source: true,
                force_disallow_private: false,
                policy: Some(policy.clone()),
            },
        };

        // Tighten allow-inbound-loopback before the first packet proves `current`.
        policy.set_allow_inbound_loopback(false);
        let res = std::future::poll_fn(|cx| multi.poll_write_packet(cx, b"probe")).await;
        // Whether the host/sandbox routes 198.51.100.20 or returns ENETUNREACH,
        // `current` must advance off the blocked loopback candidate rather than
        // failing immediately with PermissionDenied.
        assert_eq!(multi.bound.lock().unwrap().current, non_local_fallback);
        assert!(
            !matches!(
                res,
                Err(MeowError::Io(ref io)) if io.kind() == std::io::ErrorKind::PermissionDenied
            ),
            "pre-proven multi-candidate conn must fall back to non-local candidate, got {res:?}"
        );

        // When every remaining candidate is host-local, tightening fails closed.
        let sock_only_local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let all_local = MultiCandidateDirectConn {
            sockets: std::sync::Mutex::new(vec![(
                udp_socket_key(blocked_first.ip()),
                sock_only_local,
            )]),
            bound: std::sync::Mutex::new(DirectUdpBound {
                current: blocked_first,
                candidates: std::collections::VecDeque::from(["169.254.169.254:9"
                    .parse()
                    .unwrap()]),
                proven: false,
            }),
            write_serializer: tokio::sync::Mutex::new(()),
            local_guard: LocalTargetGuard::Active {
                untrusted_source: true,
                force_disallow_private: false,
                policy: Some(policy),
            },
        };
        let err = std::future::poll_fn(|cx| all_local.poll_write_packet(cx, b"probe"))
            .await
            .expect_err("all-local candidates must fail closed with PermissionDenied");
        assert!(
            matches!(err, MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "expected PermissionDenied, got {err:?}"
        );
    }

    #[tokio::test]
    async fn untrusted_inbound_blocks_host_own_interface_ips_and_cloud_imds() {
        let policy = DirectPolicyCell::with_fixed_host_addrs(
            false,
            false,
            [
                "203.0.113.50".parse().unwrap(),
                "10.0.0.5".parse().unwrap(),
                "2001:db8::50".parse().unwrap(),
            ],
        );
        let mut hosts = DomainTrie::new();
        hosts.insert(
            "self-nic.example.test",
            meow_dns::HostEntry::Addresses(vec!["203.0.113.50".parse().unwrap()]),
        );
        hosts.insert(
            "aliyun-imds.example.test",
            meow_dns::HostEntry::Addresses(vec!["100.100.100.200".parse().unwrap()]),
        );
        hosts.insert(
            "aws-v6-imds.example.test",
            meow_dns::HostEntry::Addresses(vec!["fd00:ec2::254".parse().unwrap()]),
        );
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let adapter = DirectAdapter::new()
            .with_resolver(resolver)
            .with_connect_timeout(Duration::from_millis(200))
            .with_direct_policy(policy.clone());
        let untrusted_src = Some("198.51.100.20".parse().unwrap());

        for blocked_default in [
            "0.1.2.3",
            "::ffff:0.1.2.3",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "fd00:ec2::254",
        ] {
            let meta = Metadata {
                src_ip: untrusted_src,
                dst_ip: Some(blocked_default.parse().unwrap()),
                dst_port: 9090,
                ..Default::default()
            };
            let err = adapter
                .dial_tcp(&meta)
                .await
                .err()
                .unwrap_or_else(|| panic!("{blocked_default} must be blocked by default"));
            assert!(
                err.to_string().contains("blocked"),
                "unexpected error for {blocked_default}: {err}"
            );
        }

        let default_guard = adapter.local_target_guard(&Metadata {
            src_ip: untrusted_src,
            dst_port: 80,
            ..Default::default()
        });
        for allowed_self_ip in [
            "203.0.113.50",
            "::ffff:203.0.113.50",
            "10.0.0.5",
            "2001:db8::50",
        ] {
            assert_eq!(
                default_guard.check(allowed_self_ip.parse().unwrap()),
                None,
                "{allowed_self_ip} must remain reachable when disallow-inbound-private is false"
            );
        }

        for rebound_imds in ["aliyun-imds.example.test", "aws-v6-imds.example.test"] {
            let meta = Metadata {
                src_ip: untrusted_src,
                host: rebound_imds.into(),
                dst_port: 80,
                ..Default::default()
            };
            let err = adapter
                .dial_tcp(&meta)
                .await
                .err()
                .unwrap_or_else(|| panic!("{rebound_imds} must be blocked post-resolution"));
            assert!(
                err.to_string().contains("blocked"),
                "unexpected error for {rebound_imds}: {err}"
            );
        }

        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink_port = sink.local_addr().unwrap().port();
        let udp_meta = Metadata {
            network: meow_common::Network::Udp,
            src_ip: untrusted_src,
            dst_ip: Some("100.100.100.201".parse().unwrap()),
            dst_port: sink_port,
            ..Default::default()
        };
        let conn = adapter
            .dial_udp(&udp_meta)
            .await
            .expect("100.100.100.201 must remain allowed when disallow-inbound-private is false");
        for blocked_udp in ["0.1.2.3:53", "100.100.100.200:80", "[fd00:ec2::254]:80"] {
            let target: SocketAddr = blocked_udp.parse().unwrap();
            let err = conn
                .write_packet(b"probe", &target)
                .await
                .expect_err("unpinned UDP write to 0.0.0.0/8 or cloud IMDS must fail");
            assert!(
                matches!(err, MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
                "expected PermissionDenied for {blocked_udp}, got {err:?}"
            );
        }

        policy.set_disallow_inbound_private(true);
        for blocked_self in [
            "203.0.113.50",
            "::ffff:203.0.113.50",
            "10.0.0.5",
            "2001:db8::50",
        ] {
            let meta = Metadata {
                src_ip: untrusted_src,
                dst_ip: Some(blocked_self.parse().unwrap()),
                dst_port: 9090,
                ..Default::default()
            };
            let err =
                adapter.dial_tcp(&meta).await.err().unwrap_or_else(|| {
                    panic!("{blocked_self} must be blocked under disallow-private")
                });
            assert!(
                err.to_string().contains("private/non-global"),
                "unexpected error for {blocked_self}: {err}"
            );
        }
        let rebound_self = Metadata {
            src_ip: untrusted_src,
            host: "self-nic.example.test".into(),
            dst_port: 80,
            ..Default::default()
        };
        assert!(adapter.dial_tcp(&rebound_self).await.is_err());
        let self_udp_err = conn
            .write_packet(b"probe", &"203.0.113.50:53".parse().unwrap())
            .await
            .expect_err("unpinned UDP write to host self-IP must fail under disallow-private");
        assert!(matches!(
            self_udp_err,
            MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert_eq!(
            default_guard.check("203.0.113.51".parse().unwrap()),
            None,
            "non-self global IP must remain allowed under disallow-private"
        );

        policy.set_allow_inbound_loopback(true);
        for blocked_with_loopback in [
            "203.0.113.50",
            "::ffff:203.0.113.50",
            "10.0.0.5",
            "2001:db8::50",
            "127.0.0.1",
        ] {
            assert_eq!(
                default_guard.check(blocked_with_loopback.parse().unwrap()),
                Some(BlockReason::NonGlobal),
                "disallow-inbound-private=true must block {blocked_with_loopback} even when allow-inbound-loopback=true"
            );
        }
        assert!(adapter.dial_tcp(&rebound_self).await.is_err());
        let self_udp_with_loopback = conn
            .write_packet(b"probe", &"203.0.113.50:53".parse().unwrap())
            .await
            .expect_err("disallow-inbound-private=true must still block UDP write to public host self-IP when allow-inbound-loopback=true");
        assert!(matches!(
            self_udp_with_loopback,
            MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
        ));

        policy.set_disallow_inbound_private(false);
        for allowed_with_loopback in ["203.0.113.50", "10.0.0.5", "127.0.0.1"] {
            assert_eq!(
                default_guard.check(allowed_with_loopback.parse().unwrap()),
                None,
                "allow-inbound-loopback=true permits {allowed_with_loopback} once disallow-inbound-private=false"
            );
        }

        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let local_policy = DirectPolicyCell::with_fixed_host_addrs(false, true, [echo_addr.ip()]);
        let local_adapter = DirectAdapter::new().with_direct_policy(local_policy);
        let local_meta = Metadata {
            src_ip: untrusted_src,
            local_origin: true,
            dst_ip: Some(echo_addr.ip()),
            dst_port: echo_addr.port(),
            ..Default::default()
        };
        let accept = tokio::spawn(async move { echo.accept().await.unwrap() });
        let stream = local_adapter
            .dial_tcp(&local_meta)
            .await
            .expect("local_origin flow must remain exempt from host-IP guard");
        let _ = accept.await.unwrap();
        drop(stream);
    }

    #[test]
    fn is_non_global_target_classifies_private_cgnat_ula_fakeip_and_public_ips() {
        for non_global in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.17.0.2",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.0.8",
            "192.0.0.11",
            "192.168.1.1",
            "198.18.0.2",
            "198.19.255.254",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.5",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd00:ec2::254",
            "fd7a:115c:a1e0::1",
            "ff02::1",
        ] {
            let ip: IpAddr = non_global.parse().unwrap();
            assert!(
                is_non_global_target(ip),
                "expected {non_global} to classify as non-global"
            );
        }

        for public_global in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.254",
            "100.128.0.1",
            "172.15.255.254",
            "172.32.0.1",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.1",
            "192.0.2.1",
            "198.17.255.254",
            "198.20.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "223.255.255.254",
            "::ffff:1.1.1.1",
            "2001:db8::1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            let ip: IpAddr = public_global.parse().unwrap();
            assert!(
                !is_non_global_target(ip),
                "expected {public_global} to classify as public global"
            );
        }
    }

    #[tokio::test]
    async fn disallow_inbound_private_toggles_live_across_tcp_and_existing_udp_sessions() {
        let policy = DirectPolicyCell::with_fixed_host_addrs(
            true,
            true,
            [
                "203.0.113.50".parse().unwrap(),
                "2001:db8::50".parse().unwrap(),
            ],
        );
        let adapter = DirectAdapter::new().with_direct_policy(policy.clone());
        let untrusted_src = Some("198.51.100.20".parse().unwrap());

        for blocked_target in [
            "10.0.0.1",
            "172.17.0.2",
            "192.168.1.1",
            "100.64.0.5",
            "198.18.0.2",
            "fc00::1",
            "fd7a:115c:a1e0::1",
            "203.0.113.50",
            "::ffff:203.0.113.50",
            "2001:db8::50",
        ] {
            let dst_ip: IpAddr = blocked_target.parse().unwrap();
            let meta = Metadata {
                src_ip: untrusted_src,
                dst_ip: Some(dst_ip),
                dst_port: 80,
                ..Default::default()
            };
            let err = adapter.dial_tcp(&meta).await.err().unwrap_or_else(|| {
                panic!("{blocked_target} must be blocked when disallow_inbound_private=true")
            });
            assert!(err.to_string().contains("private/non-global"));

            let udp_meta = Metadata {
                network: meow_common::Network::Udp,
                ..meta
            };
            let udp_err = adapter.dial_udp(&udp_meta).await.err().unwrap_or_else(|| {
                panic!("UDP {blocked_target} must be blocked when disallow_inbound_private=true")
            });
            assert!(matches!(
                udp_err,
                MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
            ));
        }

        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let loopback_meta = Metadata {
            src_ip: untrusted_src,
            dst_ip: Some(echo_addr.ip()),
            dst_port: echo_addr.port(),
            ..Default::default()
        };
        assert!(
            adapter.dial_tcp(&loopback_meta).await.is_err(),
            "disallow_inbound_private=true must still block non-global loopback even when allow_inbound_loopback=true"
        );

        policy.set_disallow_inbound_private(false);
        let accept = tokio::spawn(async move { echo.accept().await.unwrap() });
        let stream = adapter
            .dial_tcp(&loopback_meta)
            .await
            .expect("toggling disallow_inbound_private=false must immediately permit dial");
        let _ = accept.await.unwrap();
        drop(stream);

        let udp_sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_sink_addr = udp_sink.local_addr().unwrap();
        let udp_meta = Metadata {
            network: meow_common::Network::Udp,
            src_ip: untrusted_src,
            dst_ip: Some(udp_sink_addr.ip()),
            dst_port: udp_sink_addr.port(),
            ..Default::default()
        };
        let conn: Arc<dyn ProxyPacketConn> = Arc::from(adapter.dial_udp(&udp_meta).await.unwrap());
        conn.write_packet(b"ok", &udp_sink_addr).await.unwrap();

        policy.set_disallow_inbound_private(true);
        for blocked_addr in [udp_sink_addr, "203.0.113.50:53".parse().unwrap()] {
            let err = conn
                .write_packet(b"blocked", &blocked_addr)
                .await
                .expect_err("open UDP session must enforce disallow_inbound_private toggle live");
            assert!(matches!(
                err,
                MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
            ));
            let poll_conn = Arc::clone(&conn)
                .poll_packet_conn()
                .expect("poll_packet_conn");
            let poll_err = std::future::poll_fn(|cx| {
                poll_conn.poll_write_packet(cx, b"blocked", &blocked_addr)
            })
            .await
            .expect_err("poll_write_packet must enforce disallow_inbound_private toggle live");
            assert!(matches!(
                poll_err,
                MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
            ));
        }

        let self_first: SocketAddr = "203.0.113.50:9".parse().unwrap();
        let public_fallback: SocketAddr = "198.51.100.20:9".parse().unwrap();
        let v4_sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let multi = MultiCandidateDirectConn {
            sockets: std::sync::Mutex::new(vec![(udp_socket_key(self_first.ip()), v4_sock)]),
            bound: std::sync::Mutex::new(DirectUdpBound {
                current: self_first,
                candidates: std::collections::VecDeque::from([public_fallback]),
                proven: false,
            }),
            write_serializer: tokio::sync::Mutex::new(()),
            local_guard: LocalTargetGuard::Active {
                untrusted_source: true,
                force_disallow_private: false,
                policy: Some(policy.clone()),
            },
        };
        let res = std::future::poll_fn(|cx| multi.poll_write_packet(cx, b"probe")).await;
        assert_eq!(multi.bound.lock().unwrap().current, public_fallback);
        assert!(!matches!(
            res,
            Err(MeowError::Io(ref io)) if io.kind() == std::io::ErrorKind::PermissionDenied
        ));
    }

    #[tokio::test]
    async fn per_listener_disallow_private_blocks_even_loopback_client_on_that_listener() {
        let policy = DirectPolicyCell::with_fixed_host_addrs(
            true,
            false,
            [
                "203.0.113.50".parse().unwrap(),
                "2001:db8::50".parse().unwrap(),
            ],
        );
        let mut hosts = DomainTrie::new();
        hosts.insert(
            "self-nic.example.test",
            meow_dns::HostEntry::Addresses(vec!["203.0.113.50".parse().unwrap()]),
        );
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let adapter = DirectAdapter::new()
            .with_resolver(resolver)
            .with_direct_policy(policy);
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();

        for src_ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "198.51.100.20".parse().unwrap(),
        ] {
            for blocked in [
                echo_addr.ip(),
                "192.168.1.10".parse().unwrap(),
                "10.0.0.8".parse().unwrap(),
                "203.0.113.50".parse().unwrap(),
                "::ffff:203.0.113.50".parse().unwrap(),
                "2001:db8::50".parse().unwrap(),
            ] {
                let isolated_meta = Metadata {
                    src_ip: Some(src_ip),
                    dst_ip: Some(blocked),
                    dst_port: echo_addr.port(),
                    disallow_private: true,
                    ..Default::default()
                };
                let err = adapter
                    .dial_tcp(&isolated_meta)
                    .await
                    .err()
                    .unwrap_or_else(|| {
                        panic!("disallow_private=true must block {blocked} for client {src_ip}")
                    });
                assert!(err.to_string().contains("private/non-global"));

                let isolated_udp = Metadata {
                    network: meow_common::Network::Udp,
                    ..isolated_meta
                };
                let udp_err = adapter
                    .dial_udp(&isolated_udp)
                    .await
                    .err()
                    .unwrap_or_else(|| {
                        panic!("disallow_private=true must block UDP {blocked} for client {src_ip}")
                    });
                assert!(matches!(
                    udp_err,
                    MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
                ));
            }

            let isolated_named = Metadata {
                src_ip: Some(src_ip),
                host: "self-nic.example.test".into(),
                dst_port: echo_addr.port(),
                disallow_private: true,
                ..Default::default()
            };
            let named_tcp_err =
                adapter.dial_tcp(&isolated_named).await.err().expect(
                    "DNS-resolved public host self-IP must fail closed on isolated listener",
                );
            assert!(named_tcp_err.to_string().contains("private/non-global"));
            let named_udp_err = adapter
                .dial_udp(&Metadata {
                    network: meow_common::Network::Udp,
                    ..isolated_named
                })
                .await
                .err()
                .expect(
                    "UDP DNS-resolved public host self-IP must fail closed on isolated listener",
                );
            assert!(matches!(
                named_udp_err,
                MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
            ));

            let isolated_guard = adapter.local_target_guard(&Metadata {
                src_ip: Some(src_ip),
                disallow_private: true,
                ..Default::default()
            });
            let mut mixed_candidates = vec![
                "203.0.113.50:443".parse().unwrap(),
                "[::ffff:203.0.113.50]:443".parse().unwrap(),
                "198.51.100.20:443".parse().unwrap(),
            ];
            assert_eq!(
                isolated_guard.filter_candidates(&mut mixed_candidates),
                None
            );
            assert_eq!(mixed_candidates, vec!["198.51.100.20:443".parse().unwrap()]);

            let isolated_udp_conn: Arc<dyn ProxyPacketConn> = Arc::from(
                adapter
                    .dial_udp(&Metadata {
                        network: meow_common::Network::Udp,
                        src_ip: Some(src_ip),
                        dst_ip: Some("203.0.113.51".parse().unwrap()),
                        dst_port: 53,
                        disallow_private: true,
                        ..Default::default()
                    })
                    .await
                    .expect("non-self public IP must remain dialable on isolated listener"),
            );
            let write_err = isolated_udp_conn
                .write_packet(b"probe", &"203.0.113.50:53".parse().unwrap())
                .await
                .expect_err(
                    "unpinned UDP write to public host self-IP must fail on isolated listener",
                );
            assert!(matches!(
                write_err,
                MeowError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied
            ));
        }

        let policy_less = DirectAdapter::new();
        let host_addrs = meow_common::local_interface_addrs().unwrap();
        assert!(!host_addrs.is_empty());
        for (client_ip, expect_host_local_first) in [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), false),
            ("198.51.100.20".parse().unwrap(), true),
        ] {
            let policy_less_guard = policy_less.local_target_guard(&Metadata {
                src_ip: Some(client_ip),
                disallow_private: true,
                ..Default::default()
            });
            for &host_ip in &host_addrs {
                let expected = if expect_host_local_first && is_host_local_target(host_ip) {
                    BlockReason::HostLocal
                } else {
                    BlockReason::NonGlobal
                };
                assert_eq!(
                    policy_less_guard.check(host_ip),
                    Some(expected),
                    "global_host_addr_cache fallback must block live host address {host_ip} for {client_ip}"
                );
            }
        }

        let sibling_guard = adapter.local_target_guard(&Metadata {
            src_ip: Some("198.51.100.20".parse().unwrap()),
            disallow_private: false,
            ..Default::default()
        });
        assert_eq!(sibling_guard.check("203.0.113.50".parse().unwrap()), None);

        let normal_meta = Metadata {
            src_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            dst_ip: Some(echo_addr.ip()),
            dst_port: echo_addr.port(),
            disallow_private: false,
            ..Default::default()
        };
        let accept = tokio::spawn(async move { echo.accept().await.unwrap() });
        let stream = adapter
            .dial_tcp(&normal_meta)
            .await
            .expect("sibling listener with disallow_private=false must keep local access");
        let _ = accept.await.unwrap();
        drop(stream);
    }

    #[tokio::test]
    async fn disabled_resolver_slot_uses_system_dns_and_preserves_local_target_guard() {
        let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();

        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert("alias.test", meow_dns::HostEntry::Alias("localhost".into()));

        let mut custom = Resolver::new(
            vec![blackhole_addr],
            vec![],
            meow_common::DnsMode::Normal,
            hosts,
            true,
            false,
        );
        custom.set_direct_resolver(Arc::new(Resolver::new(
            vec![blackhole_addr],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            false,
        )));
        let slot = meow_dns::new_resolver_slot_state(Arc::new(custom), false);

        let direct = DirectAdapter::new().with_resolver_slot(Arc::clone(&slot));
        let compat = DirectAdapter::compatible().with_resolver_slot(Arc::clone(&slot));

        let tcp_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_echo.local_addr().unwrap().port();
        for (adapter, host) in [(&direct, "localhost"), (&compat, "alias.test")] {
            let meta = Metadata {
                host: host.into(),
                dst_port: tcp_port,
                network: meow_common::Network::Tcp,
                ..Default::default()
            };
            let (conn, accepted) = tokio::join!(adapter.dial_tcp(&meta), tcp_echo.accept());
            let _conn = conn.expect("disabled slot must resolve via system DNS");
            let _accepted = accepted.expect("loopback listener must accept");
        }

        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_echo.local_addr().unwrap().port();
        let udp_meta = Metadata {
            host: "localhost".into(),
            dst_port: udp_port,
            network: meow_common::Network::Udp,
            ..Default::default()
        };
        let pkt = direct
            .dial_udp(&udp_meta)
            .await
            .expect("UDP direct dial with disabled slot must resolve via system DNS");
        assert_eq!(
            pkt.local_udp_destination("0.0.0.0:0".parse().unwrap()),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_port))
        );
        pkt.write_packet(b"ping", &"0.0.0.0:0".parse().unwrap())
            .await
            .unwrap();
        let mut ubuf = [0u8; 16];
        let (n, _) = udp_echo.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..n], b"ping");

        // Per-node `ip-version: ipv6` must still reject an IPv4-only answer (`ipv6: false`).
        let v6_only_scope = meow_common::DialerOpts {
            ip_version: meow_common::IpVersion::Ipv6,
            ..Default::default()
        };
        let err = meow_common::dialer_opts_scope(
            v6_only_scope,
            direct.dial_tcp(&Metadata {
                host: "localhost".into(),
                dst_port: tcp_port,
                ..Default::default()
            }),
        )
        .await
        .err()
        .expect("ipv6 scope over v4-only system resolution must fail");
        assert!(err.to_string().contains("ip-version ipv6"), "{err}");

        // Untrusted inbound with `disallow_private: true` must still block loopback targets.
        for host in ["localhost", "0x7f000001"] {
            let blocked = direct
                .dial_tcp(&Metadata {
                    src_ip: Some("198.51.100.20".parse().unwrap()),
                    host: host.into(),
                    dst_port: tcp_port,
                    disallow_private: true,
                    ..Default::default()
                })
                .await
                .err()
                .unwrap_or_else(|| panic!("{host} must be blocked by LocalTargetGuard"));
            assert!(
                blocked.to_string().contains("disallow-private")
                    || blocked.to_string().contains("loopback")
                    || blocked.to_string().contains("local")
                    || blocked.to_string().contains("failed to resolve"),
                "unexpected error for {host}: {blocked}"
            );
        }

        let mut buf = [0u8; 64];
        assert!(
            blackhole.try_recv_from(&mut buf).is_err(),
            "disabled ResolverSlot must never query its internal main or direct upstream"
        );
    }

    #[tokio::test]
    async fn dial_tcp_refuses_registered_local_listeners_including_dns_resolved_hostnames() {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert("router.lan", vec!["192.168.1.1".parse().unwrap()].into());
        hosts.insert("self.test", vec!["127.0.0.1".parse().unwrap()].into());
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let policy =
            DirectPolicyCell::with_fixed_host_addrs(false, false, ["192.168.1.1".parse().unwrap()]);
        let adapter = DirectAdapter::new()
            .with_resolver(resolver)
            .with_direct_policy(policy.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let guard = policy.register_local_tcp_listener(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            false,
        );

        // Literal IP, localhost, and DNS/hosts-resolved LAN hostname all fail
        // with `is_local_self_dial()` before any TCP connect occurs.
        for meta in [
            Metadata {
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                ..Default::default()
            },
            Metadata {
                host: "self.test".into(),
                dst_port: port,
                ..Default::default()
            },
            Metadata {
                host: "router.lan".into(),
                dst_port: port,
                ..Default::default()
            },
        ] {
            let err = adapter
                .dial_tcp(&meta)
                .await
                .err()
                .unwrap_or_else(|| panic!("expected self-dial refusal for {meta:?}"));
            assert!(
                err.is_local_self_dial(),
                "expected LocalSelfDial, got {err}"
            );
        }

        // Unregistering via Drop restores direct dial reachability on that port.
        drop(guard);
        let accept = tokio::spawn(async move { listener.accept().await });
        let _conn = adapter
            .dial_tcp(&Metadata {
                dst_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                dst_port: port,
                ..Default::default()
            })
            .await
            .expect("after guard drop, the port is dialable again");
        accept.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn dial_tcp_filters_only_self_candidates_and_keeps_other_resolved_addresses() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();

        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert(
            "dual.test",
            vec![
                "192.168.1.1".parse().unwrap(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ]
            .into(),
        );
        let resolver = Arc::new(Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            hosts,
            true,
            true,
        ));
        let policy =
            DirectPolicyCell::with_fixed_host_addrs(false, false, ["192.168.1.1".parse().unwrap()]);
        // Only the LAN IP `192.168.1.1:port` is registered as our listener;
        // `127.0.0.1:port` is an unrelated local service and must stay dialed.
        let _guard = policy.register_local_tcp_listener(
            SocketAddr::new("192.168.1.1".parse().unwrap(), port),
            false,
        );
        let adapter = DirectAdapter::new()
            .with_resolver(resolver)
            .with_direct_policy(policy);

        let accept = tokio::spawn(async move { backend.accept().await });
        let _conn = adapter
            .dial_tcp(&Metadata {
                host: "dual.test".into(),
                dst_port: port,
                ..Default::default()
            })
            .await
            .expect("non-self candidate 127.0.0.1 must still connect");
        accept.await.unwrap().unwrap();
    }
}
