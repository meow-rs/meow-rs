use crate::statistics::{ConnCounters, Statistics};
use crate::tunnel::{MatchedRule, ResolvedTarget, TunnelInner, UsingProxy};
use dashmap::DashMap;
use meow_common::atomic::{AtomicU, Int};
use meow_common::{
    with_dial_timeout, AdapterType, MeowError, Metadata, ProxyAdapter, ProxyPacketConn,
};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

/// Idle timeout before a UDP NAT session is swept. Matches upstream mihomo-go.
pub const DEFAULT_UDP_IDLE: Duration = Duration::from_secs(60);

/// How often the sweeper scans for expired sessions.
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// NAT table entry for UDP sessions.
// M2 layout change (ADR-0011 T3):
//   proxy_name: String (24 B) → Arc<str> (16 B fat-ptr, −8 B per struct
//   instance). Note this is *not* interning: the slow path in `handle_udp`
//   builds a fresh `Arc::from(proxy.name())` per dial, so two sessions using
//   the same proxy each hold their own heap allocation, not a shared one.
pub struct UdpSession {
    pub conn: Box<dyn ProxyPacketConn>,
    pub proxy_name: Arc<str>,
    /// Monotonic millis since process start. Bumped on every fast-path forward
    /// so idle sessions can be evicted by [`spawn_nat_sweeper`].
    last_activity_ms: AtomicU,
}

impl UdpSession {
    pub fn new(conn: Box<dyn ProxyPacketConn>, proxy_name: Arc<str>) -> Self {
        Self {
            conn,
            proxy_name,
            last_activity_ms: AtomicU::new(monotonic_ms() as meow_common::atomic::Uint),
        }
    }

    /// Mark the session active as of now. Called on every outbound fast-path
    /// forward so [`spawn_nat_sweeper`] keeps the entry alive. `pub` so an
    /// out-of-crate reply reader (e.g. the meow-ios FFI, which owns the
    /// inbound read loop) can refresh the same clock on server→app traffic —
    /// otherwise a receive-active / send-quiet session is wrongly swept.
    pub fn touch(&self) {
        self.last_activity_ms.store(
            monotonic_ms() as meow_common::atomic::Uint,
            Ordering::Relaxed,
        );
    }

    /// Time since the last [`touch`](Self::touch). `pub` so an out-of-crate
    /// reply reader can gate its own idle backstop on the same bidirectional
    /// clock the sweeper uses, instead of a one-directional wall-clock timer.
    pub fn idle_for(&self) -> Duration {
        let now = monotonic_ms() as meow_common::atomic::Uint;
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        #[allow(
            clippy::useless_conversion,
            reason = "identity on 64-bit; u32→u64 widening on mips32"
        )]
        Duration::from_millis(u64::from(now.wrapping_sub(last)))
    }
}

fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(Instant::now);
    start.elapsed().as_millis() as u64
}

// Direction A (ADR-0008 §6): key is a (src, dst) SocketAddr tuple — zero heap
// allocation on the per-packet fast path, replacing the previous String built
// by `format!("{}:{}", src, metadata.remote_address())`.
type NatSessions = DashMap<(SocketAddr, SocketAddr), Arc<UdpSession>>;
pub type NatTable = Arc<NatSessions>;

/// Controller handle for flows with no listener task waiting on a read.
/// Keep only weak references: the counted socket already owns Statistics.
pub(crate) struct NatBinding {
    table: Weak<NatSessions>,
    key: (SocketAddr, SocketAddr),
    session: Weak<UdpSession>,
}

impl NatBinding {
    pub(crate) fn close(self) {
        let Some(session) = self.session.upgrade() else {
            return;
        };
        if let Some(table) = self.table.upgrade() {
            table.remove_if(&self.key, |_, current| Arc::ptr_eq(current, &session));
        }
        let _ = session.conn.close();
    }
}

pub fn new_nat_table() -> NatTable {
    Arc::new(DashMap::new())
}

/// A UDP flow's outbound, counting the payload it carries into the tunnel
/// totals, its proxy's and the traffic ledger's, as the TCP relay counts a
/// stream. Wraps the conn rather than the relay loops because the NAT
/// table's replies are read outside the crate (the mobile FFIs read
/// `UdpSession::conn`). Forwards [`meow_common::PollPacketConn`] so
/// synchronous-poll callers pay no boxed future per datagram.
struct CountedPacketConn {
    conn: Arc<dyn ProxyPacketConn>,
    fast: Option<Arc<dyn meow_common::PollPacketConn>>,
    stats: Arc<Statistics>,
    counters: Arc<ConnCounters>,
    id: Option<uuid::Uuid>,
}

impl CountedPacketConn {
    fn new(
        conn: Box<dyn ProxyPacketConn>,
        stats: Arc<Statistics>,
        id: Option<uuid::Uuid>,
        counters: Arc<ConnCounters>,
    ) -> Self {
        let conn: Arc<dyn ProxyPacketConn> = Arc::from(conn);
        let fast = Arc::clone(&conn).poll_packet_conn();
        Self {
            conn,
            fast,
            stats,
            counters,
            id,
        }
    }

    async fn until_closed<T>(
        &self,
        io: impl std::future::Future<Output = meow_common::Result<T>>,
    ) -> meow_common::Result<T> {
        if self.id.is_none() {
            return io.await;
        }
        tokio::select! {
            biased;
            () = self.counters.closed() => Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted).into()),
            result = io => result,
        }
    }
}

#[async_trait::async_trait]
impl ProxyPacketConn for CountedPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
        let (n, from) = self.until_closed(self.conn.read_packet(buf)).await?;
        self.stats.record_download(&self.counters, n as Int);
        Ok((n, from))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> meow_common::Result<usize> {
        let n = self.until_closed(self.conn.write_packet(buf, addr)).await?;
        self.stats.record_upload(&self.counters, n as Int);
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

    fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn meow_common::PollPacketConn>> {
        self.fast
            .is_some()
            .then_some(self as Arc<dyn meow_common::PollPacketConn>)
    }

    fn controller_closed(&self) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        if self.id.is_some() {
            Box::pin(self.counters.closed())
        } else {
            Box::pin(std::future::pending())
        }
    }

    fn local_udp_destination(&self, requested: SocketAddr) -> Option<SocketAddr> {
        self.conn.local_udp_destination(requested)
    }

    fn udp_target_is_delegated(&self) -> bool {
        self.conn.udp_target_is_delegated()
    }
}

impl meow_common::PollPacketConn for CountedPacketConn {
    fn poll_read_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<meow_common::Result<(usize, SocketAddr)>> {
        if self.id.is_some() && self.counters.is_closed() {
            return std::task::Poll::Ready(Err(std::io::Error::from(
                std::io::ErrorKind::ConnectionAborted,
            )
            .into()));
        }
        let fast = self.fast.as_ref().expect("poll_packet_conn checked fast");
        match fast.poll_read_packet(cx, buf) {
            std::task::Poll::Ready(res) => {
                if let Ok((n, _)) = &res {
                    self.stats.record_download(&self.counters, *n as Int);
                }
                std::task::Poll::Ready(res)
            }
            std::task::Poll::Pending => {
                if self.id.is_some() && self.counters.register_close_waker(0, cx.waker()) {
                    return std::task::Poll::Ready(Err(std::io::Error::from(
                        std::io::ErrorKind::ConnectionAborted,
                    )
                    .into()));
                }
                std::task::Poll::Pending
            }
        }
    }

    fn poll_write_packet(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
        addr: &SocketAddr,
    ) -> std::task::Poll<meow_common::Result<usize>> {
        if self.id.is_some() && self.counters.is_closed() {
            return std::task::Poll::Ready(Err(std::io::Error::from(
                std::io::ErrorKind::ConnectionAborted,
            )
            .into()));
        }
        let fast = self.fast.as_ref().expect("poll_packet_conn checked fast");
        match fast.poll_write_packet(cx, buf, addr) {
            std::task::Poll::Ready(res) => {
                if let Ok(n) = &res {
                    self.stats.record_upload(&self.counters, *n as Int);
                }
                std::task::Poll::Ready(res)
            }
            std::task::Poll::Pending => {
                if self.id.is_some() && self.counters.register_close_waker(1, cx.waker()) {
                    return std::task::Poll::Ready(Err(std::io::Error::from(
                        std::io::ErrorKind::ConnectionAborted,
                    )
                    .into()));
                }
                std::task::Poll::Pending
            }
        }
    }
}

impl Drop for CountedPacketConn {
    fn drop(&mut self) {
        self.stats.end_udp_flow(self.id, &self.counters);
    }
}

impl TunnelInner {
    /// Dial a committed UDP route and retry a name capability refusal once
    /// with a resolved address. Both dials use the same group member picks.
    pub async fn dial_udp_with_literal_retry(
        &self,
        proxy: &dyn ProxyAdapter,
        metadata: &mut Metadata,
    ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        self.dial_udp_with_literal_retry_routed(proxy, metadata, "", "")
            .await
    }

    /// Preserve the original routing decision through a name-to-IP retry.
    pub async fn dial_udp_with_literal_retry_routed(
        &self,
        proxy: &dyn ProxyAdapter,
        metadata: &mut Metadata,
        rule_name: &str,
        rule_payload: &str,
    ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        if metadata.domain_udp_target().is_none() {
            return self
                .dial_udp_routed(proxy, metadata, rule_name, rule_payload)
                .await;
        }
        let mut lease = meow_proxy::group::UdpSelectionLease::default();
        match lease
            .dial(self.dial_udp_routed(proxy, metadata, rule_name, rule_payload))
            .await
        {
            Err(err) if err.is_capability_error() => {
                metadata.dst_ip = self.resolver().resolve_ip_real(&metadata.host).await;
                if metadata.dst_ip.is_none() {
                    return Err(MeowError::Dns(format!(
                        "failed to resolve {}",
                        metadata.host
                    )));
                }
                lease
                    .dial(self.dial_udp_routed(proxy, metadata, rule_name, rule_payload))
                    .await
            }
            result => result,
        }
    }

    /// Dial a UDP flow through `proxy`, bounded like mihomo's
    /// `C.DefaultUDPTimeout`, and count what it carries toward the totals,
    /// the proxy it ends at (a group's current member, the `chains[0]` a
    /// TCP connection records) and the traffic ledger. Every inbound dials
    /// its UDP flows here. A flow ending at REJECT or PASS is not counted:
    /// those swallow each write and report it sent.
    pub async fn dial_udp(
        &self,
        proxy: &dyn ProxyAdapter,
        metadata: &Metadata,
    ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        self.dial_udp_routed(proxy, metadata, "", "").await
    }

    /// Dial on behalf of an inbound that already matched a rule.
    pub async fn dial_udp_routed(
        &self,
        proxy: &dyn ProxyAdapter,
        metadata: &Metadata,
        rule_name: &str,
        rule_payload: &str,
    ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        self.dial_udp_tracked(proxy, metadata, None, rule_name, rule_payload)
            .await
            .map(|(conn, _)| conn)
            .map_err(|(e, _)| e)
    }

    /// Dial a hosts override after the listener has pinned the group picks.
    /// Only the terminal dial uses the literal. The controller and ledger
    /// still identify the request by the client's original hostname.
    pub async fn dial_udp_hosts_override(
        &self,
        target: &ResolvedTarget,
        metadata: &mut Metadata,
    ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        debug_assert!(metadata.dst_ip.is_some());
        let request = metadata.clone();
        metadata.host = Default::default();
        self.dial_udp_tracked(
            target.adapter.as_ref(),
            metadata,
            Some(&request),
            &target.rule_name,
            &target.rule_payload,
        )
        .await
        .map(|(conn, _)| conn)
        .map_err(|(e, _)| e)
    }

    async fn dial_udp_tracked(
        &self,
        proxy: &dyn ProxyAdapter,
        metadata: &Metadata,
        request: Option<&Metadata>,
        rule_name: &str,
        rule_payload: &str,
    ) -> std::result::Result<
        (Box<dyn ProxyPacketConn>, Option<uuid::Uuid>),
        (MeowError, Option<Arc<dyn meow_common::Proxy>>),
    > {
        let counted = udp_leaf(proxy, metadata);
        // The member carrying the leaf's dialer-proxy hop is peeked before
        // the dial, as the leaf is: the dial commits the front's pick, and
        // a round-robin front has moved on to the next member after it.
        let via = match &counted {
            Some(leaf) if meow_common::traffic_ledger::enabled() => match leaf {
                Some(leaf) => leaf.dialer_hop(metadata),
                None => proxy.dialer_hop(metadata),
            },
            _ => None,
        };
        let dial = with_dial_timeout(proxy.name(), proxy.dial_udp(metadata));
        let (dial, pick, path) = if self.stats.is_headless() {
            let (result, pick) = meow_proxy::group::watch_dial_pick(dial).await;
            (result, pick, smallvec::SmallVec::new())
        } else {
            let (result, path) = meow_proxy::group::watch_dial_chain(dial).await;
            (result, path.last().cloned(), path)
        };
        let conn = match dial {
            Ok(conn) => conn,
            Err(e) => return Err((e, pick)),
        };
        // The peeks behind `counted`/`via` guessed the leaf the dial would
        // take; the dial commits its own picks — a concurrent dial moves a
        // round-robin group past the member the peek named, and a leaf
        // that was a rematch at peek time can have been swapped for a real
        // member, which the `counted` gate would leave uncounted.
        // Attribute the member the dial went through when a conn-path
        // group committed one. When nothing reported — a node, or a front
        // the pick channel does not reach — keep the original peek: a
        // post-dial read would only name the *current* selection, which is
        // not evidence of what the dial spent (issue #974 review).
        let counted = match pick {
            Some(pick) => {
                let leaf = crate::tcp::leaf_proxy(pick.as_ref(), metadata).unwrap_or(pick);
                udp_counted(leaf.adapter_type()).then(|| {
                    let via = match &counted {
                        Some(Some(peeked)) if Arc::ptr_eq(peeked, &leaf) => via,
                        _ => None,
                    };
                    (Some(leaf), via)
                })
            }
            None => counted.map(|leaf| (leaf, via)),
        };
        let Some((leaf, via)) = counted else {
            return Ok((conn, None));
        };
        let leaf = leaf.as_deref().map_or(proxy.name(), |leaf| leaf.name());
        // The first element is always the accounted leaf. Append the
        // enclosing groups in reverse dial order, ending at the rule target.
        let groups = path
            .iter()
            .rev()
            .map(|hop| hop.name())
            .chain(std::iter::once(proxy.name()))
            .filter(|name| *name != leaf);
        let request = request.unwrap_or(metadata);
        let (id, counters) =
            self.stats
                .begin_udp_flow(leaf, || via, request, (rule_name, rule_payload), groups);
        Ok((
            Box::new(CountedPacketConn::new(
                conn,
                Arc::clone(&self.stats),
                id,
                counters,
            )),
            id,
        ))
    }
}

/// The leaf a UDP flow through `adapter` ends at ([`crate::tcp::leaf_proxy`],
/// `None` inside for `adapter` itself), or `None` when that leaf sends
/// nothing — a rematch control outbound included (issue #974): the flow
/// re-enters routing before any of these dials, and a leaf that still
/// ends here fails closed without a counter.
fn udp_leaf(
    adapter: &dyn ProxyAdapter,
    metadata: &Metadata,
) -> Option<Option<Arc<dyn meow_common::Proxy>>> {
    let leaf = crate::tcp::leaf_proxy(adapter, metadata);
    let kind = leaf.as_deref().map_or(
        adapter.adapter_type(),
        meow_common::ProxyAdapter::adapter_type,
    );
    udp_counted(kind).then_some(leaf)
}

/// Whether a resolved leaf's adapter kind carries a counted UDP flow —
/// shared by the pre-dial peek and the post-dial attribution of the
/// member a conn-path group's dial actually committed.
fn udp_counted(kind: AdapterType) -> bool {
    !matches!(
        kind,
        AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule
            | AdapterType::Rematch
    )
}

/// One UDP flow's handle on the tunnel's flush signal (issue #695).
///
/// The listeners own their UDP flow tables (TUN, SOCKS5, TProxy and the
/// Shadowsocks inbound each run one task per flow), so the tunnel cannot
/// close those flows directly. Each flow takes a watch from
/// [`TunnelInner::udp_flush_watch`] *before* dialling its outbound and adds
/// [`flushed`](Self::flushed) to its relay `select!`: once
/// [`Tunnel::close_all_udp_sessions`](crate::Tunnel::close_all_udp_sessions)
/// runs, the flow ends and closes its outbound conn, and the client's next
/// datagram opens a fresh flow with a fresh dial. A live watch is what the
/// flush counts as a listener-owned flow.
pub struct UdpFlushWatch(tokio::sync::watch::Receiver<u64>);

impl UdpFlushWatch {
    pub(crate) fn new(receiver: tokio::sync::watch::Receiver<u64>) -> Self {
        Self(receiver)
    }

    /// Resolve once a flush has been issued since this watch was taken —
    /// immediately if one landed while the flow was still dialling.
    /// Cancel-safe. Never resolves once the tunnel is gone.
    pub async fn flushed(&mut self) {
        if self.0.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Whether a flush has been issued since this watch was taken.
    pub fn is_flushed(&self) -> bool {
        self.0.has_changed().unwrap_or(false)
    }
}

/// Evict sessions idle for more than `idle` from `table`, returning the
/// eviction count. Split out of the sweeper loop so tests can exercise the
/// decision synchronously instead of racing a real-time ticker.
fn sweep_idle_sessions(table: &NatTable, idle: Duration) -> usize {
    let before = table.len();
    if before == 0 {
        return 0;
    }
    table.retain(|_key, session| session.idle_for() < idle);
    // A concurrent `handle_udp` insert can land between the `before`
    // snapshot and the post-retain `len()`, so saturating-sub is load
    // bearing — plain subtraction would panic in dev builds and kill the
    // detached sweeper task.
    let evicted = before.saturating_sub(table.len());
    if evicted > 0 {
        debug!(
            "UDP NAT sweeper: evicted {evicted} idle sessions (remaining {})",
            table.len()
        );
    }
    evicted
}

/// Spawn the background sweeper that evicts UDP NAT sessions idle for more
/// than `idle`. Scans every `interval`. The task exits when the caller drops
/// the returned `JoinHandle`'s aborter (or the last Arc to the table is
/// dropped and the weak upgrade fails).
pub fn spawn_nat_sweeper(
    nat_table: &NatTable,
    idle: Duration,
    interval: Duration,
) -> JoinHandle<()> {
    let weak = Arc::downgrade(nat_table);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // First tick fires immediately; skip it.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let Some(table) = weak.upgrade() else {
                debug!("UDP NAT sweeper: table dropped, exiting");
                return;
            };
            sweep_idle_sessions(&table, idle);
        }
    })
}

/// Handle a UDP packet: look up or create a NAT session.
pub async fn handle_udp(
    tunnel: &TunnelInner,
    data: &[u8],
    src: SocketAddr,
    mut metadata: Metadata,
) {
    // Fake-IP → host rewrite (no-op outside fake-IP mode aside from a
    // snooping-cache hostname fill-in). An unmapped fake-IP destination
    // is dropped — dialing it loops back into a fake-IP-routed inbound
    // (issue #618).
    if matches!(
        tunnel.pre_handle_metadata(&mut metadata),
        crate::tunnel::PreHandleVerdict::Drop
    ) {
        return;
    }

    // An established session forwards before anything that can demand the
    // flow's owner: per-packet metadata carries a fresh lookup memo, so
    // the NAT hit must precede `resolve_udp_dst`'s route probe and the
    // slow path's `resolve_proxy_flow`, or an established flow could pay
    // a socket-table walk per datagram (issue #974). Only possible when
    // the caller already resolved `dst_ip`; a hostname waits for the
    // key-forming resolution below.
    if let Some(dst_ip) = metadata.dst_ip {
        if forward_nat_hit(
            tunnel,
            (src, SocketAddr::new(dst_ip, metadata.dst_port)),
            data,
        )
        .await
        {
            return;
        }
    }

    // Watch before routing: a flush during resolution must also invalidate
    // the decision, even if the dial only starts after the flush.
    let flush = tunnel.udp_flush_watch();
    // Pre-resolve metadata (host -> real IP if rules need it). UDP keeps
    // the eager pre_resolve + resolve_proxy_flow pair (no lazy
    // enrichment): the NAT session key below requires a resolved dst_ip
    // regardless of what the rules demand.
    tunnel.pre_resolve(&mut metadata).await;

    // Rule-demand gating is only an optimization. UDP still requires a real
    // address for its NAT key and outbound packet API, including after a
    // fake-IP was rewritten back to a hostname under domain-only rules.
    // When the direct-nameserver probe ran it already produced the flow's
    // committed decision — use it verbatim; re-scanning after its dst_ip
    // fill could match a slot the probe legitimately skipped (issue #974).
    let probed = tunnel.resolve_udp_dst(&mut metadata).await;

    // Build destination SocketAddr for the NAT key.
    // pre_resolve() populates dst_ip for any hostname; if it is still None
    // after that (resolution failure or unresolvable host), we cannot track
    // the session and must discard the packet.
    let Some(dst_ip) = metadata.dst_ip else {
        warn!(
            "UDP {}: dst_ip not resolved after pre_resolve — dropping",
            metadata.remote_address()
        );
        return;
    };
    let dst_addr = SocketAddr::new(dst_ip, metadata.dst_port);
    let key = (src, dst_addr);

    // Fast path: existing session — forward and return.
    if forward_nat_hit(tunnel, key, data).await {
        return;
    }

    // Slow path: all client UDP, including port 53, follows routing policy.
    // `_route` pins this generation's dialer registry across the dial
    // (issue #533 review). The mutable flow entry point shares this
    // metadata's lookup memo with the `resolve_udp_dst` probe above —
    // one socket-table scan per flow at most (issue #974).
    let resolved = match probed {
        Some(target) => Some(target),
        None => tunnel.resolve_proxy_flow(&mut metadata).await,
    };
    let Some(ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route: _route,
    }) = resolved
    else {
        warn!("no matching rule for UDP {}", metadata.remote_address());
        return;
    };

    if flush.is_flushed() {
        debug!(
            "UDP {} -> {}: sessions flushed during routing; dropping datagram",
            src, dst_addr
        );
        return;
    }

    info!(
        "UDP {} --> {} match {} using {}",
        src,
        dst_addr,
        MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
        UsingProxy::new(proxy.as_ref(), &metadata)
    );

    // Bounded like mihomo's `C.DefaultUDPTimeout`. An unbounded dial here is
    // worse than on TCP: the key is still unclaimed (see below), so every
    // datagram of the flow starts its own stalled dial.
    match tunnel
        .dial_udp_tracked(proxy.as_ref(), &metadata, None, &rule_name, &rule_payload)
        .await
    {
        Ok((conn, _)) if flush.is_flushed() => {
            debug!(
                "UDP {} -> {}: sessions flushed during the dial; dropping datagram",
                src, dst_addr
            );
            let _ = conn.close();
        }
        Ok((conn, id)) => {
            let session = Arc::new(UdpSession::new(conn, Arc::from(proxy.name())));
            // Claim the key atomically before the first write. The dial above
            // is a long await with the key unclaimed, so two concurrent
            // handle_udp calls for the same brand-new (src, dst) can both
            // reach this point; a blind `insert` here made the second call
            // silently drop — and thereby close — the first session with the
            // reply to its datagram still in flight (issue #432).
            // Install the controller binding before publishing the winner.
            // A close that already removed the row cannot leave a cancelled
            // session for the next datagram. A later close observes the
            // binding and removes this exact session after insertion.
            use dashmap::mapref::entry::Entry;
            let winner = match tunnel.nat_table.entry(key) {
                Entry::Occupied(entry) => Arc::clone(entry.get()),
                Entry::Vacant(entry) => {
                    if let Some(id) = id {
                        let binding = NatBinding {
                            table: Arc::downgrade(&tunnel.nat_table),
                            key,
                            session: Arc::downgrade(&session),
                        };
                        if !tunnel.stats.bind_udp_session(id, binding) {
                            drop(entry);
                            let _ = session.conn.close();
                            return;
                        }
                    }
                    entry.insert(Arc::clone(&session));
                    Arc::clone(&session)
                }
            };
            if !Arc::ptr_eq(&winner, &session) {
                // Lost the claim: a concurrent call installed its session
                // first. Close the redundant conn and carry this datagram on
                // the winner, so exactly one upstream flow ever sees traffic.
                debug!(
                    "UDP concurrent session create for {} -> {}: folding into winner",
                    src, dst_addr
                );
                if let Err(e) = session.conn.close() {
                    debug!(
                        "UDP close of redundant conn for {} -> {}: {}",
                        src, dst_addr, e
                    );
                }
            } else if flush.is_flushed() {
                // `close_all_udp_sessions` bumped the generation before
                // draining `nat_table`, so a session installed right after that
                // drain observes `is_flushed()` here and evicts itself rather
                // than surviving on a stale outbound binding.
                tunnel
                    .nat_table
                    .remove_if(&key, |_, existing| Arc::ptr_eq(existing, &session));
                let _ = session.conn.close();
                debug!(
                    "UDP {} -> {}: sessions flushed during insert; evicted stale session",
                    src, dst_addr
                );
                return;
            }
            if let Err(e) = winner.conn.write_packet(data, &dst_addr).await {
                // Same per-packet rule as the fast path: the typed
                // payload-budget refusal is the datagram's problem, not
                // the fresh association's.
                if e.is_per_packet_payload_budget() {
                    debug!(
                        "UDP initial write per-packet rejection for {} -> {}: {}",
                        src, dst_addr, e
                    );
                } else {
                    warn!("UDP initial write error for {} -> {}: {}", src, dst_addr, e);
                    tunnel
                        .nat_table
                        .remove_if(&key, |_, s| Arc::ptr_eq(s, &winner));
                }
            }
        }
        Err((e, pick)) => {
            warn!(
                "UDP dial error for {} -> {} using {}: {}",
                src,
                dst_addr,
                crate::tcp::DialVia::new(proxy.as_ref(), pick, &metadata),
                e
            );
        }
    }
}

/// Write `data` into the NAT session `key` names, if one is live: `true`
/// on a hit (forwarded or the dead session evicted), `false` on a miss —
/// the caller then takes the dial slow path.
///
/// Clone the `Arc<UdpSession>` out and DROP the DashMap guard before the
/// `.await` below. `nat_table.get()` returns a `Ref` that holds a *read*
/// lock on the key's shard for as long as it is alive. Two ways the old
/// `if let Some(session) = nat_table.get(&key)` form deadlocked:
///   1. The guard was held across `write_packet().await`, so while this task
///      parked on the upstream round-trip the shard read-lock stayed held,
///      blocking every same-shard `insert`/`remove`/sweep.
///   2. On a write error it called `nat_table.remove(&key)` — a *write* lock
///      on the very shard whose read-lock the `session` guard still held.
///      A read+write on the same shard from one thread self-deadlocks the
///      shard's RwLock, parking the worker forever; on the 2-worker iOS
///      runtime both workers then wedge → total packet stall + dead control
///      API. Fires whenever an established session's upstream has died and
///      the app sends another datagram (common for QUIC / long-lived UDP).
///
/// Holding only the cloned `Arc` keeps the session alive with no lock held.
async fn forward_nat_hit(tunnel: &TunnelInner, key: (SocketAddr, SocketAddr), data: &[u8]) -> bool {
    let (src, dst_addr) = key;
    let existing = tunnel.nat_table.get(&key).map(|s| Arc::clone(s.value()));
    let Some(session) = existing else {
        return false;
    };
    if let Err(e) = session.conn.write_packet(data, &dst_addr).await {
        // The typed per-packet budget refusal — the MASQUE frozen-MTU
        // payload cap's oversize marker — condemns only the datagram that
        // produced it: the association is healthy, later legal packets
        // must keep using it. Every other write error is upstream death
        // and still evicts (compare-and-remove as before).
        if e.is_per_packet_payload_budget() {
            debug!(
                "UDP per-packet rejection for {} -> {}: {}",
                src, dst_addr, e
            );
            session.touch();
        } else {
            debug!("UDP write error for {} -> {}: {}", src, dst_addr, e);
            // Compare-and-remove: evict only the session that actually
            // failed. While this write was parked a concurrent slow
            // path may have replaced the entry with a fresh healthy
            // session; an unconditional `remove()` would tear that
            // replacement down and force the next packet to redial
            // (issue #432).
            tunnel
                .nat_table
                .remove_if(&key, |_, s| Arc::ptr_eq(s, &session));
        }
    } else {
        session.touch();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::Tunnel;
    use async_trait::async_trait;
    use meow_common::adapter::ProxyAdapter;
    use meow_common::error::Result as MeowResult;
    use meow_common::{
        AdapterType, DelayHistory, DnsMode, MeowError, Network, Proxy, ProxyConn, ProxyHealth,
        TunnelMode,
    };
    use smol_str::SmolStr;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::Mutex;

    fn mk_tunnel() -> Tunnel {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        Tunnel::new(resolver)
    }

    fn mk_metadata(src: SocketAddr, dst: SocketAddr) -> Metadata {
        Metadata {
            network: Network::Udp,
            src_ip: Some(src.ip()),
            src_port: src.port(),
            dst_ip: Some(dst.ip()),
            dst_port: dst.port(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn mode_retires_udp_associations() {
        let tunnel = mk_tunnel();
        tunnel.statistics().set_headless();
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(res.proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "REJECT",
        ))]);
        let src = "127.0.0.1:12345".parse().unwrap();
        let dst = "192.0.2.1:443".parse().unwrap();
        let inner = tunnel.inner();
        handle_udp(inner, b"first", src, mk_metadata(src, dst)).await;
        let old = Arc::clone(inner.nat_table.get(&(src, dst)).unwrap().value());
        let listener = inner.udp_flush_watch();
        let counts = tunnel.set_mode_and_retire_flows(TunnelMode::Rule);
        handle_udp(inner, b"next", src, mk_metadata(src, dst)).await;
        assert!(!Arc::ptr_eq(
            &old,
            inner.nat_table.get(&(src, dst)).unwrap().value()
        ));
        assert!(listener.is_flushed());
        assert_eq!(counts, (0, 2));
    }

    #[tokio::test]
    async fn handle_udp_skips_dial_when_flushed_during_routing() {
        struct FlushOnMatchRule {
            tunnel: Tunnel,
        }
        impl meow_common::Rule for FlushOnMatchRule {
            fn rule_type(&self) -> meow_common::RuleType {
                meow_common::RuleType::And
            }
            fn match_metadata(
                &self,
                _metadata: &Metadata,
                _helper: &meow_common::RuleMatchHelper,
            ) -> bool {
                self.tunnel.set_mode_and_retire_flows(TunnelMode::Direct);
                true
            }
            fn adapter(&self) -> &str {
                "STALE"
            }
            fn payload(&self) -> &str {
                ""
            }
        }

        let tunnel = mk_tunnel();
        tunnel.set_mode(TunnelMode::Rule);
        let stale = Arc::new(SlowDialProxy::new());
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::new_static("STALE"),
            Arc::clone(&stale) as Arc<dyn Proxy>,
        );
        tunnel.update_proxies(proxies, Default::default());
        tunnel.update_rules(vec![Box::new(FlushOnMatchRule {
            tunnel: Tunnel::from_inner(Arc::clone(tunnel.inner())),
        })]);

        let src = SocketAddr::from(([127, 0, 0, 1], 12346));
        let dst = SocketAddr::from(([198, 51, 100, 11], 443));
        handle_udp(tunnel.inner(), b"ping", src, mk_metadata(src, dst)).await;

        assert_eq!(tunnel.mode(), TunnelMode::Direct);
        assert_eq!(
            stale.dials.load(Ordering::SeqCst),
            0,
            "a route invalidated during resolution must not dial the stale proxy"
        );
        assert!(tunnel.inner().nat_table.is_empty());
    }

    #[tokio::test]
    async fn udp_port_53_obeys_reject_rule() {
        let tunnel = mk_tunnel();
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(res.proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
            "REJECT",
        ))]);
        let src = "127.0.0.1:12345".parse().unwrap();
        for port in [53, 5353] {
            let dst = SocketAddr::from(([127, 0, 0, 1], port));
            handle_udp(
                tunnel.inner(),
                b"not a DNS query",
                src,
                mk_metadata(src, dst),
            )
            .await;
            let session = tunnel.inner().nat_table.get(&(src, dst)).unwrap();
            assert_eq!(&*session.proxy_name, "REJECT");
            assert!(
                session.conn.local_addr().is_err(),
                "must not open a DIRECT socket"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn udp_port_53_obeys_proxy_rule_and_global_mode() {
        for mode in [TunnelMode::Rule, TunnelMode::Global] {
            let tunnel = mk_tunnel();
            tunnel.set_mode(mode);
            let proxy = Arc::new(SlowDialProxy::new());
            let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
            proxies.insert("GLOBAL".into(), Arc::clone(&proxy) as Arc<dyn Proxy>);
            tunnel.update_proxies(proxies, Default::default());
            tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
                "GLOBAL",
            ))]);
            let src = "127.0.0.1:12345".parse().unwrap();
            let dst = "127.0.0.1:53".parse().unwrap();
            handle_udp(tunnel.inner(), b"query", src, mk_metadata(src, dst)).await;
            assert_eq!(proxy.dials.load(Ordering::SeqCst), 1);
            assert_eq!(proxy.conns.lock().unwrap()[0].0.load(Ordering::SeqCst), 1);
        }
    }

    /// A UDP flow counts what it sends and what comes back toward the
    /// totals and the member its group dialled; a flow the group sends to
    /// REJECT counts nothing, though REJECT reports its writes sent.
    #[tokio::test]
    async fn udp_flows_count_toward_the_proxy_they_end_at() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((_, peer)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(b"pong!!", peer).await;
            }
        });
        let raw: meow_config::raw::RawConfig = serde_saphyr::from_str(
            "proxy-groups:\n  - {name: Proxy, type: select, proxies: [DIRECT, REJECT]}\n",
        )
        .unwrap();
        let proxies = meow_config::rebuild_from_raw(&raw).unwrap().proxies;
        let tunnel = mk_tunnel();
        tunnel.update_routing(
            proxies.clone(),
            vec![Box::new(meow_rules::final_rule::FinalRule::new("Proxy"))],
            Default::default(),
            Default::default(),
        );
        let stats = tunnel.statistics();

        let src: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        handle_udp(tunnel.inner(), b"ping", src, mk_metadata(src, dst)).await;
        let session = Arc::clone(tunnel.inner().nat_table.get(&(src, dst)).unwrap().value());
        let mut buf = [0u8; 64];
        let (n, _) =
            tokio::time::timeout(Duration::from_secs(5), session.conn.read_packet(&mut buf))
                .await
                .expect("a reply")
                .unwrap();
        assert_eq!(&buf[..n], b"pong!!");
        assert_eq!(stats.snapshot(), (4, 6));
        let by_proxy = stats.proxy_traffic();
        assert_eq!(by_proxy.len(), 1, "the group itself is not counted");
        assert_eq!(by_proxy.get("DIRECT"), Some(&(4, 6)));

        let selector = proxies["Proxy"].selection().unwrap();
        selector.set("REJECT").await.unwrap();
        let src: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        handle_udp(tunnel.inner(), b"dropped", src, mk_metadata(src, dst)).await;
        assert!(tunnel.inner().nat_table.contains_key(&(src, dst)));
        assert_eq!(stats.snapshot(), (4, 6));
        assert_eq!(stats.proxy_traffic(), by_proxy);
        let rows = stats.active_connections();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.metadata.network, meow_common::Network::Udp);
        assert_eq!(row.metadata.dst_port, dst.port());
        assert_eq!(row.chains[0].as_ref(), "DIRECT");
        assert_eq!(
            (row.counters.upload_bytes(), row.counters.download_bytes()),
            (4, 6)
        );
        assert_eq!(stats.close_connections_counted_where(|_| true), 0);
        stats.close_connection(row.id);
        assert!(stats.active_connections().is_empty());
        assert!(session.conn.write_packet(b"cancelled", &dst).await.is_err());
        assert!(session.conn.read_packet(&mut buf).await.is_err());
    }

    #[tokio::test]
    async fn udp_tracking_follows_socket_lifetime_and_headless_mode() {
        for headless in [false, true] {
            let tunnel = mk_tunnel();
            let stats = tunnel.statistics();
            if headless {
                stats.set_headless();
            }
            let proxy = UdpStubProxy {
                name: "test",
                conn: StubConnKind::Noop,
                health: ProxyHealth::default(),
            };
            let metadata = mk_metadata(
                "127.0.0.1:1234".parse().unwrap(),
                "192.0.2.1:443".parse().unwrap(),
            );
            let conn = tunnel.inner().dial_udp(&proxy, &metadata).await.unwrap();
            assert_eq!(stats.active_connection_count(), usize::from(!headless));
            drop(conn);
            assert_eq!(stats.active_connection_count(), 0);
        }
    }

    /// Conn behavior handed out by the UDP stub.
    #[derive(Clone, Copy)]
    enum StubConnKind {
        Noop,
        PayloadBudget,
        GenericInvalidInput,
    }

    /// An instant-dial UDP leaf for traffic-attribution tests.
    struct UdpStubProxy {
        name: &'static str,
        conn: StubConnKind,
        health: ProxyHealth,
    }

    #[async_trait]
    impl ProxyAdapter for UdpStubProxy {
        fn name(&self) -> &str {
            self.name
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            match self.conn {
                StubConnKind::Noop => Ok(Box::new(NoopPacketConn)),
                StubConnKind::PayloadBudget => Ok(Box::new(OversizeOncePacketConn {
                    writes: AtomicUsize::new(0),
                })),
                StubConnKind::GenericInvalidInput => Ok(Box::new(GenericInvalidInputPacketConn)),
            }
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for UdpStubProxy {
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

    fn rematch_member(name: &str) -> Arc<dyn Proxy> {
        let raw: meow_config::raw::RawConfig = serde_saphyr::from_str(&format!(
            "proxies:\n  - {{name: {name}, type: rematch, target-rematch-name: stage1}}\n"
        ))
        .unwrap();
        Arc::clone(&meow_config::rebuild_from_raw(&raw).unwrap().proxies[name])
    }

    /// A front that peeks like `inner` but whose dial lets a racing flow
    /// take the counter's current member first — the interleaving
    /// `watch_dial_pick`'s doc describes. The racing dial commits the
    /// rematch leaf, which fails closed, and this dial commits the next
    /// member.
    struct RacedDial {
        inner: meow_proxy::LoadBalanceGroup,
        health: ProxyHealth,
    }

    #[async_trait]
    impl ProxyAdapter for RacedDial {
        fn name(&self) -> &str {
            "raced"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::LoadBalance
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        async fn dial_udp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            let _ = self.inner.dial_udp(metadata).await;
            self.inner.dial_udp(metadata).await
        }
        fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
            self.inner.unwrap_proxy(metadata, touch)
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    /// This stub deliberately skips reporting its pick. The flow peeks
    /// the rematch leaf, then the stub dials the transport without telling
    /// the watcher that its selection changed.
    struct FlippedPick {
        leaves: [Arc<dyn Proxy>; 2],
        flipped: AtomicBool,
        health: ProxyHealth,
    }

    #[async_trait]
    impl ProxyAdapter for FlippedPick {
        fn name(&self) -> &str {
            "flipped"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Selector
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        async fn dial_udp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            self.flipped.store(true, Ordering::SeqCst);
            self.leaves[1].dial_udp(metadata).await
        }
        fn unwrap_proxy(&self, _metadata: &Metadata, _touch: bool) -> Option<Arc<dyn Proxy>> {
            Some(Arc::clone(
                &self.leaves[self.flipped.load(Ordering::SeqCst) as usize],
            ))
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    /// The pre-dial `udp_leaf` peek saw the round-robin slot a racing dial
    /// then committed — a rematch leaf — while this dial went through the
    /// next member. The conn must count toward the member it actually
    /// went through, not be dropped uncounted on the peeked leaf (issue
    /// #974: a rematch peek never means "no transport").
    #[tokio::test]
    async fn dial_udp_attributes_the_pick_the_dial_committed() {
        let tunnel = mk_tunnel();
        let rematch = rematch_member("inspect");
        let transport: Arc<dyn Proxy> = Arc::new(UdpStubProxy {
            name: "transport",
            conn: StubConnKind::Noop,
            health: ProxyHealth::default(),
        });
        let front = RacedDial {
            inner: meow_proxy::LoadBalanceGroup::new(
                "lb",
                vec![rematch, transport],
                meow_proxy::LbStrategy::RoundRobin,
            ),
            health: ProxyHealth::default(),
        };
        let src: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let conn = tunnel
            .inner()
            .dial_udp(&front, &mk_metadata(src, dst))
            .await
            .expect("the committed member is a real transport");
        let n = conn.write_packet(b"ping", &dst).await.unwrap();
        assert_eq!(n, 4);
        let by_proxy = tunnel.statistics().proxy_traffic();
        assert_eq!(
            by_proxy.iter().collect::<Vec<_>>(),
            vec![(&Arc::from("transport"), &(4, 0))],
            "counted under the committed member, nothing under the peeked rematch"
        );
    }

    /// The same flip behind a front the pick channel cannot reach keeps
    /// the peek's verdict: a rematch leaf at peek time means no transport
    /// attribution — a post-dial re-read would only name the selection
    /// *now*, which says nothing about the member the dial spent (issue
    /// #974 review). Nothing is guessed, so nothing is counted.
    #[tokio::test]
    async fn dial_udp_unreported_flip_counts_nothing() {
        let tunnel = mk_tunnel();
        let front = FlippedPick {
            leaves: [
                rematch_member("inspect"),
                Arc::new(UdpStubProxy {
                    name: "transport",
                    conn: StubConnKind::Noop,
                    health: ProxyHealth::default(),
                }),
            ],
            flipped: AtomicBool::new(false),
            health: ProxyHealth::default(),
        };
        let src: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let conn = tunnel
            .inner()
            .dial_udp(&front, &mk_metadata(src, dst))
            .await
            .expect("the committed member is a real transport");
        conn.write_packet(b"ping", &dst).await.unwrap();
        let by_proxy = tunnel.statistics().proxy_traffic();
        assert!(by_proxy.is_empty());
    }

    /// A selector member whose own dial flips the group's selection — the
    /// mid-dial window the in-band pick report closes: post-dial the
    /// group's `unwrap_proxy` names `other`; only the pick recorded at
    /// the member-dial point knows the conn went through `flip`.
    struct FlipOnDial {
        sel: std::sync::OnceLock<Arc<meow_proxy::SelectorGroup>>,
        inner: UdpStubProxy,
        health: ProxyHealth,
    }

    #[async_trait]
    impl ProxyAdapter for FlipOnDial {
        fn name(&self) -> &str {
            self.inner.name
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        async fn dial_udp(&self, metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            assert!(
                self.sel.get().unwrap().select("other"),
                "member flips the group's selection mid-dial"
            );
            self.inner.dial_udp(metadata).await
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for FlipOnDial {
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

    /// A selector's dial reports the member it committed, so the mid-dial
    /// flip above cannot rename the flow: `sel` dialled `flip`, `flip`'s
    /// own dial re-selected `other`, and the stats land on `flip` — what
    /// the conn went through — not `other`, what a post-dial peek reads.
    #[tokio::test]
    async fn dial_udp_attributes_the_member_the_selector_dialled() {
        let tunnel = mk_tunnel();
        let flip = Arc::new(FlipOnDial {
            sel: std::sync::OnceLock::new(),
            inner: UdpStubProxy {
                name: "flip",
                conn: StubConnKind::Noop,
                health: ProxyHealth::default(),
            },
            health: ProxyHealth::default(),
        });
        let sel = Arc::new(meow_proxy::SelectorGroup::new(
            "sel",
            vec![
                Arc::clone(&flip) as Arc<dyn Proxy>,
                Arc::new(UdpStubProxy {
                    name: "other",
                    conn: StubConnKind::Noop,
                    health: ProxyHealth::default(),
                }),
            ],
        ));
        assert!(flip.sel.set(Arc::clone(&sel)).is_ok());
        let src: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let conn = tunnel
            .inner()
            .dial_udp(sel.as_ref(), &mk_metadata(src, dst))
            .await
            .expect("the committed member is a real transport");
        conn.write_packet(b"ping", &dst).await.unwrap();
        let by_proxy = tunnel.statistics().proxy_traffic();
        let rows = tunnel.statistics().active_connections();
        assert_eq!(
            rows[0]
                .chains
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<&str>>(),
            ["flip", "sel"]
        );
        assert_eq!(
            by_proxy.iter().collect::<Vec<_>>(),
            vec![(&Arc::from("flip"), &(4, 0))],
            "counted under the member the dial went through, not the post-dial selection"
        );
    }

    struct NoopPacketConn;

    #[async_trait]
    impl ProxyPacketConn for NoopPacketConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            Ok((0, "0.0.0.0:0".parse().unwrap()))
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

    fn mk_session() -> Arc<UdpSession> {
        Arc::new(UdpSession::new(Box::new(NoopPacketConn), Arc::from("test")))
    }

    /// A packet conn whose `write_packet` always fails — models an established
    /// UDP session whose upstream relay has died. Used to drive the fast-path
    /// write-error branch in `handle_udp`.
    struct FailingPacketConn;

    #[async_trait]
    impl ProxyPacketConn for FailingPacketConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            Ok((0, "0.0.0.0:0".parse().unwrap()))
        }
        async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            Err(meow_common::MeowError::Other("upstream dead".into()))
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
    }

    /// Fails oversize writes with the per-packet `InvalidInput` the
    /// MASQUE frozen-MTU payload cap produces; everything else passes.
    struct OversizeOncePacketConn {
        writes: AtomicUsize,
    }

    #[async_trait]
    impl ProxyPacketConn for OversizeOncePacketConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            Ok((0, "0.0.0.0:0".parse().unwrap()))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if buf.len() > 100 {
                return Err(MeowError::Io(meow_common::per_packet_payload_budget_error(
                    "test",
                )));
            }
            Ok(buf.len())
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
    }

    /// Same `InvalidInput` kind but without the typed per-packet budget
    /// marker — the exemption must not cover the whole error class.
    struct GenericInvalidInputPacketConn;

    #[async_trait]
    impl ProxyPacketConn for GenericInvalidInputPacketConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            Ok((0, "0.0.0.0:0".parse().unwrap()))
        }
        async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            Err(MeowError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "generic invalid input",
            )))
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
    }

    fn mk_key(port: u16) -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::from(([127, 0, 0, 1], port)),
            SocketAddr::from(([8, 8, 8, 8], 53)),
        )
    }

    #[tokio::test(start_paused = false)]
    async fn sweeper_evicts_idle_sessions() {
        let table = new_nat_table();
        table.insert(mk_key(1), mk_session());
        table.insert(mk_key(2), mk_session());
        assert_eq!(table.len(), 2);

        let _handle =
            spawn_nat_sweeper(&table, Duration::from_millis(50), Duration::from_millis(20));

        // Poll instead of racing a fixed sleep: the sweep needs one tick
        // past the idle threshold (~70ms), but a loaded CI runner may
        // stall the ticker far longer than that.
        for _ in 0..100 {
            if table.is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("idle sessions should have been swept");
    }

    /// The sweep decision itself is deterministic once activity stamps are
    /// injected — exercise `sweep_idle_sessions` directly rather than racing
    /// `touch()` calls against a real-time ticker (a >55ms scheduler stall
    /// between touches used to evict the session mid-test).
    #[test]
    fn sweep_keeps_fresh_evicts_stale() {
        let table = new_nat_table();
        let fresh = mk_session();
        let stale = mk_session();
        // `idle_for` subtracts with wrapping arithmetic, so a wrapped-back
        // stamp reads as "60s ago" even when the process monotonic clock
        // is younger than that.
        stale.last_activity_ms.store(
            monotonic_ms().wrapping_sub(60_000) as meow_common::atomic::Uint,
            Ordering::Relaxed,
        );
        table.insert(mk_key(1), Arc::clone(&fresh));
        table.insert(mk_key(2), Arc::clone(&stale));
        table.insert(mk_key(3), mk_session());

        // A 5s horizon leaves the stale stamp (60s) safely evictable while
        // making the "fresh" side immune to any realistic test-thread
        // stall between stamping and retain.
        let evicted = sweep_idle_sessions(&table, Duration::from_secs(5));
        assert_eq!(evicted, 1);
        assert_eq!(table.len(), 2);
        assert!(table.contains_key(&mk_key(1)), "fresh session kept");
        assert!(table.contains_key(&mk_key(3)), "fresh session kept");

        // Even a previously-fresh entry goes once its activity ages past
        // `idle`, while the still-fresh key-3 session survives.
        fresh.last_activity_ms.store(
            monotonic_ms().wrapping_sub(60_000) as meow_common::atomic::Uint,
            Ordering::Relaxed,
        );
        assert_eq!(sweep_idle_sessions(&table, Duration::from_secs(5)), 1);
        assert_eq!(table.len(), 1);
        assert!(table.contains_key(&mk_key(3)));
    }

    /// `touch()` must refresh the same monotonic stamp the sweeper reads —
    /// pinned directly since the real-time `touch`-vs-ticker race it used
    /// to be covered by was flaky.
    #[test]
    fn touch_refreshes_the_sweep_clock() {
        let session = mk_session();
        session.last_activity_ms.store(
            monotonic_ms().wrapping_sub(60_000) as meow_common::atomic::Uint,
            Ordering::Relaxed,
        );
        session.touch();
        assert!(session.idle_for() < Duration::from_secs(1));
    }

    #[tokio::test(start_paused = false)]
    async fn sweeper_exits_when_table_dropped() {
        let table = new_nat_table();
        table.insert(mk_key(1), mk_session());
        let handle = spawn_nat_sweeper(&table, Duration::from_secs(60), Duration::from_millis(20));
        drop(table);
        // Allow the next tick to observe the dropped table.
        for _ in 0..100 {
            if handle.is_finished() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("sweeper should exit once the table is dropped");
    }

    /// Regression: a fast-path write failure on an existing session must evict
    /// the entry and return promptly. The previous code held the
    /// `nat_table.get()` shard read-guard across `write_packet().await` and then
    /// called `nat_table.remove()` (same-shard write lock) while the read-guard
    /// was still alive — a self-deadlock that hangs forever. The `timeout` here
    /// fails the test instead of hanging CI if that pattern is reintroduced.
    #[tokio::test(start_paused = false)]
    async fn fast_path_write_failure_evicts_without_deadlock() {
        let tunnel = mk_tunnel();

        // Literal-IP destination so pre_resolve is a no-op and the NAT key is
        // deterministic. Insert a session whose upstream write always fails.
        let src = SocketAddr::from(([127, 0, 0, 1], 5555));
        let dst = SocketAddr::from(([198, 51, 100, 7], 443));
        let key = (src, dst);
        tunnel.inner().nat_table.insert(
            key,
            Arc::new(UdpSession::new(
                Box::new(FailingPacketConn),
                Arc::from("test"),
            )),
        );

        tokio::time::timeout(
            Duration::from_secs(2),
            handle_udp(tunnel.inner(), b"ping", src, mk_metadata(src, dst)),
        )
        .await
        .expect("handle_udp must not deadlock on a fast-path write failure");

        assert!(
            tunnel.inner().nat_table.get(&key).is_none(),
            "a session with a dead upstream must be evicted"
        );
    }

    /// Packet conn that records every write and whether it has been closed,
    /// via handles shared with the test body.
    struct RecordingPacketConn {
        writes: Arc<AtomicUsize>,
        closed: Arc<AtomicBool>,
    }

    #[async_trait]
    impl ProxyPacketConn for RecordingPacketConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            Ok((0, "0.0.0.0:0".parse().unwrap()))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(buf.len())
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowResult<()> {
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    /// Mock proxy whose `dial_udp` sleeps before returning, widening the
    /// dial-then-insert window so two concurrent `handle_udp` calls for the
    /// same (src, dst) both reach the NAT insert. Hands out
    /// [`RecordingPacketConn`]s and keeps their (writes, closed) handles.
    struct SlowDialProxy {
        dials: AtomicUsize,
        conns: Mutex<Vec<(Arc<AtomicUsize>, Arc<AtomicBool>)>>,
        health: ProxyHealth,
    }

    impl SlowDialProxy {
        fn new() -> Self {
            Self {
                dials: AtomicUsize::new(0),
                conns: Mutex::new(Vec::new()),
                health: ProxyHealth::new(),
            }
        }
    }

    #[async_trait]
    impl ProxyAdapter for SlowDialProxy {
        fn name(&self) -> &str {
            "slow-mock"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("slow-mock: tcp".into()))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            let writes = Arc::new(AtomicUsize::new(0));
            let closed = Arc::new(AtomicBool::new(false));
            self.conns
                .lock()
                .unwrap()
                .push((Arc::clone(&writes), Arc::clone(&closed)));
            Ok(Box::new(RecordingPacketConn { writes, closed }))
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for SlowDialProxy {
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

    #[tokio::test(start_paused = true)]
    async fn controller_close_evicts_nat_and_the_next_datagram_redials() {
        for all in [false, true] {
            let tunnel = mk_tunnel();
            tunnel.set_mode(TunnelMode::Global);
            let proxy = Arc::new(SlowDialProxy::new());
            let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
            proxies.insert("GLOBAL".into(), Arc::clone(&proxy) as Arc<dyn Proxy>);
            tunnel.update_proxies(proxies, Default::default());
            let src = "127.0.0.1:12500".parse().unwrap();
            let dst = "192.0.2.1:443".parse().unwrap();
            let inner = tunnel.inner();
            handle_udp(inner, b"first", src, mk_metadata(src, dst)).await;
            let old = Arc::clone(inner.nat_table.get(&(src, dst)).unwrap().value());
            let id = inner.stats.active_connections()[0].id;
            if all {
                assert_eq!(inner.stats.close_all_connections_counted(), 1);
            } else {
                inner.stats.close_connection(id);
            }
            // No parked reader or sweeper needs to run. A retained session
            // handle must not keep the socket open or evict its replacement.
            assert!(inner.nat_table.is_empty());
            assert!(proxy.conns.lock().unwrap()[0].1.load(Ordering::SeqCst));
            assert!(old.conn.write_packet(b"closed", &dst).await.is_err());
            handle_udp(inner, b"next", src, mk_metadata(src, dst)).await;
            assert_eq!(proxy.dials.load(Ordering::SeqCst), 2);
            assert_eq!(proxy.conns.lock().unwrap()[1].0.load(Ordering::SeqCst), 1);
            assert_eq!(inner.stats.snapshot().0, 9);
            drop(old);
            assert_eq!(inner.nat_table.len(), 1);
            assert_ne!(inner.stats.active_connections()[0].id, id);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn controller_close_does_not_evict_a_replacement_at_the_same_tuple() {
        let tunnel = mk_tunnel();
        let inner = tunnel.inner();
        let src = "127.0.0.1:12500".parse().unwrap();
        let dst = "192.0.2.1:443".parse().unwrap();
        let proxy = Arc::new(SlowDialProxy::new());
        tunnel.set_mode(TunnelMode::Global);
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("GLOBAL".into(), Arc::clone(&proxy) as Arc<dyn Proxy>);
        tunnel.update_proxies(proxies, Default::default());
        handle_udp(inner, b"old", src, mk_metadata(src, dst)).await;
        let id = inner.stats.active_connections()[0].id;
        let (_, old) = inner.nat_table.remove(&(src, dst)).unwrap();
        handle_udp(inner, b"new", src, mk_metadata(src, dst)).await;
        inner.stats.close_connection(id);
        drop(old);
        handle_udp(inner, b"again", src, mk_metadata(src, dst)).await;
        let conns = proxy.conns.lock().unwrap();
        assert_eq!(conns.len(), 2);
        assert!(conns[0].1.load(Ordering::SeqCst));
        assert!(!conns[1].1.load(Ordering::SeqCst));
        assert_eq!(conns[1].0.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn udp_connection_reports_the_rule_and_nested_proxy_chain() {
        let tunnel = mk_tunnel();
        let proxy: Arc<dyn Proxy> = Arc::new(UdpStubProxy {
            name: "leaf",
            conn: StubConnKind::Noop,
            health: ProxyHealth::default(),
        });
        let child = Arc::new(meow_proxy::SelectorGroup::new("inner", vec![proxy]));
        let group = Arc::new(meow_proxy::SelectorGroup::new("outer", vec![child]));
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("outer".into(), group);
        tunnel.update_routing(
            proxies,
            vec![Box::new(meow_rules::domain::DomainRule::new(
                "udp.example",
                "outer",
            ))],
            Default::default(),
            Default::default(),
        );
        let src = "127.0.0.1:12345".parse().unwrap();
        let dst = "192.0.2.1:443".parse().unwrap();
        let mut metadata = mk_metadata(src, dst);
        metadata.host = "udp.example".into();
        handle_udp(tunnel.inner(), b"ping", src, metadata).await;
        let rows = tunnel.statistics().active_connections();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.rule, "Domain");
        assert_eq!(row.rule_payload, "udp.example");
        assert_eq!(
            row.chains.iter().map(AsRef::as_ref).collect::<Vec<&str>>(),
            ["leaf", "inner", "outer"]
        );
    }

    /// Regression for issue #432 (slow path): two concurrent `handle_udp`
    /// calls for the same brand-new (src, dst) both miss the NAT table and
    /// both dial (the check-then-act window), but the atomic claim must fold
    /// them into exactly one surviving session — the loser's conn is closed
    /// without ever carrying traffic, and the loser's datagram is re-sent on
    /// the winner. Before the fix the second blind `insert` silently dropped
    /// the first session with its datagram's reply in flight.
    #[tokio::test(start_paused = true)]
    async fn concurrent_first_packets_fold_into_single_session() {
        let tunnel = mk_tunnel();
        tunnel.set_mode(TunnelMode::Global);
        let proxy = Arc::new(SlowDialProxy::new());
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::new_static("GLOBAL"),
            Arc::clone(&proxy) as Arc<dyn Proxy>,
        );
        tunnel.update_proxies(proxies, Default::default());

        let src = SocketAddr::from(([127, 0, 0, 1], 6666));
        let dst = SocketAddr::from(([198, 51, 100, 8], 443));
        let key = (src, dst);

        tokio::join!(
            handle_udp(tunnel.inner(), b"ping-a", src, mk_metadata(src, dst)),
            handle_udp(tunnel.inner(), b"ping-b", src, mk_metadata(src, dst)),
        );

        // Both calls raced past the NAT-miss check before either inserted, so
        // both dialled — the claim must still leave exactly one session.
        assert_eq!(
            proxy.dials.load(Ordering::SeqCst),
            2,
            "test premise: both calls must overlap in the dial window"
        );
        assert_eq!(tunnel.inner().nat_table.len(), 1);
        assert!(tunnel.inner().nat_table.get(&key).is_some());

        let conns = proxy.conns.lock().unwrap();
        let (open, lost): (Vec<_>, Vec<_>) = conns
            .iter()
            .partition(|(_, closed)| !closed.load(Ordering::SeqCst));
        assert_eq!(open.len(), 1, "exactly one conn must survive");
        assert_eq!(lost.len(), 1, "the losing conn must be closed");
        assert_eq!(
            open[0].0.load(Ordering::SeqCst),
            2,
            "both datagrams must be carried on the winning conn"
        );
        assert_eq!(
            lost[0].0.load(Ordering::SeqCst),
            0,
            "the losing conn must never carry traffic"
        );
    }

    /// Conn that, when written to, first installs `replacement` at `key` —
    /// playing the part of a concurrent slow path that dialled a fresh
    /// session while this write was in flight — and then fails the write.
    struct SwapOnFailConn {
        table: NatTable,
        key: (SocketAddr, SocketAddr),
        replacement: Arc<UdpSession>,
    }

    #[async_trait]
    impl ProxyPacketConn for SwapOnFailConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            Ok((0, "0.0.0.0:0".parse().unwrap()))
        }
        async fn write_packet(&self, _buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            self.table.insert(self.key, Arc::clone(&self.replacement));
            Err(MeowError::Other("upstream dead".into()))
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
    }

    /// Regression for issue #432 (fast path): a write failure on an existing
    /// session must evict only the session that failed. If a concurrent slow
    /// path has already replaced the entry with a fresh healthy session, the
    /// old unconditional `remove(&key)` tore the replacement down and forced
    /// the next packet to redial.
    #[tokio::test]
    async fn fast_path_failure_keeps_concurrent_replacement_session() {
        let tunnel = mk_tunnel();

        let src = SocketAddr::from(([127, 0, 0, 1], 7777));
        let dst = SocketAddr::from(([198, 51, 100, 9], 443));
        let key = (src, dst);

        let replacement = mk_session();
        tunnel.inner().nat_table.insert(
            key,
            Arc::new(UdpSession::new(
                Box::new(SwapOnFailConn {
                    table: Arc::clone(&tunnel.inner().nat_table),
                    key,
                    replacement: Arc::clone(&replacement),
                }),
                Arc::from("test"),
            )),
        );

        handle_udp(tunnel.inner(), b"ping", src, mk_metadata(src, dst)).await;

        let current = tunnel
            .inner()
            .nat_table
            .get(&key)
            .map(|s| Arc::clone(s.value()));
        assert!(
            current.is_some_and(|s| Arc::ptr_eq(&s, &replacement)),
            "the fresh replacement session must survive the failed session's eviction"
        );
    }

    /// A proxy whose dial never resolves — a server that completes the TCP/QUIC
    /// handshake and then goes silent mid-protocol.
    struct StalledDialProxy {
        health: ProxyHealth,
    }

    #[async_trait]
    impl ProxyAdapter for StalledDialProxy {
        fn name(&self) -> &str {
            "stalled-mock"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            std::future::pending().await
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            std::future::pending().await
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for StalledDialProxy {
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

    /// A dial that never completes must not park the caller forever. Without
    /// the `DIAL_TIMEOUT` bound this test hangs: every datagram of the flow
    /// spawns another immortal task, since the NAT key is only claimed after
    /// the dial returns.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_dial_gives_up_instead_of_parking_the_flow() {
        let tunnel = mk_tunnel();
        tunnel.set_mode(TunnelMode::Global);
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::new_static("GLOBAL"),
            Arc::new(StalledDialProxy {
                health: ProxyHealth::new(),
            }) as Arc<dyn Proxy>,
        );
        tunnel.update_proxies(proxies, Default::default());

        let src = SocketAddr::from(([127, 0, 0, 1], 8888));
        let dst = SocketAddr::from(([198, 51, 100, 10], 443));

        let start = tokio::time::Instant::now();
        handle_udp(tunnel.inner(), b"ping", src, mk_metadata(src, dst)).await;

        assert_eq!(start.elapsed(), meow_common::DIAL_TIMEOUT);
        assert!(
            tunnel.inner().nat_table.is_empty(),
            "a dial that never completed must not leave a session behind"
        );
    }

    /// Spec §6 relay acceptance: a per-packet `InvalidInput` — the
    /// MASQUE payload cap's oversize refusal — must not evict the NAT
    /// entry: later legal datagrams keep the healthy association. Any
    /// other write error still evicts as before.
    #[tokio::test]
    async fn payload_budget_write_does_not_evict_nat_entry() {
        let tunnel = mk_tunnel();
        let inner = tunnel.inner();
        let key = mk_key(7);
        inner.nat_table.insert(
            key,
            Arc::new(UdpSession::new(
                Box::new(OversizeOncePacketConn {
                    writes: AtomicUsize::new(0),
                }),
                Arc::from("test"),
            )),
        );
        // Oversize datagram: per-packet InvalidInput.
        assert!(forward_nat_hit(inner, key, &[0u8; 101]).await);
        assert!(
            inner.nat_table.contains_key(&key),
            "typed payload-budget refusal must not evict the NAT entry"
        );
        // Legal datagram behind it still uses the same session.
        assert!(forward_nat_hit(inner, key, &[0u8; 50]).await);
        assert!(inner.nat_table.contains_key(&key));
        // A dead upstream (any other error) still evicts.
        let key2 = mk_key(8);
        inner.nat_table.insert(
            key2,
            Arc::new(UdpSession::new(
                Box::new(FailingPacketConn),
                Arc::from("test"),
            )),
        );
        assert!(forward_nat_hit(inner, key2, &[0u8; 50]).await);
        assert!(
            !inner.nat_table.contains_key(&key2),
            "upstream-death errors must still evict"
        );
    }

    /// Narrowing negative: an errno-less generic `InvalidInput` is not
    /// proof of a per-packet size refusal and still means upstream death.
    #[tokio::test]
    async fn generic_invalid_input_write_still_evicts_nat_entry() {
        let tunnel = mk_tunnel();
        let inner = tunnel.inner();
        let key = mk_key(9);
        inner.nat_table.insert(
            key,
            Arc::new(UdpSession::new(
                Box::new(GenericInvalidInputPacketConn),
                Arc::from("test"),
            )),
        );
        assert!(forward_nat_hit(inner, key, &[0u8; 101]).await);
        assert!(
            !inner.nat_table.contains_key(&key),
            "generic InvalidInput must keep the upstream-death eviction semantics"
        );
    }

    fn install_udp_stub(tunnel: &Tunnel, conn: StubConnKind) {
        tunnel.set_mode(TunnelMode::Global);
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::new_static("GLOBAL"),
            Arc::new(UdpStubProxy {
                name: "stub",
                conn,
                health: ProxyHealth::new(),
            }) as Arc<dyn Proxy>,
        );
        tunnel.update_proxies(proxies, Default::default());
    }

    /// Slow-path positive: the first datagram's typed budget refusal is
    /// still per-packet even though the association has just been inserted.
    #[tokio::test]
    async fn initial_payload_budget_write_does_not_evict_new_session() {
        let tunnel = mk_tunnel();
        install_udp_stub(&tunnel, StubConnKind::PayloadBudget);
        let src = SocketAddr::from(([127, 0, 0, 1], 41010));
        let dst = SocketAddr::from(([198, 51, 100, 10], 443));
        handle_udp(tunnel.inner(), &[0u8; 101], src, mk_metadata(src, dst)).await;
        assert!(
            tunnel.inner().nat_table.contains_key(&(src, dst)),
            "typed first-write budget refusal must keep the fresh association"
        );
    }

    /// Slow-path narrowing negative: generic `InvalidInput` on the first
    /// datagram is upstream failure, not a size refusal.
    #[tokio::test]
    async fn initial_generic_invalid_input_write_evicts_new_session() {
        let tunnel = mk_tunnel();
        install_udp_stub(&tunnel, StubConnKind::GenericInvalidInput);
        let src = SocketAddr::from(([127, 0, 0, 1], 41011));
        let dst = SocketAddr::from(([198, 51, 100, 11], 443));
        handle_udp(tunnel.inner(), &[0u8; 101], src, mk_metadata(src, dst)).await;
        assert!(
            !tunnel.inner().nat_table.contains_key(&(src, dst)),
            "generic first-write InvalidInput must evict the fresh association"
        );
    }

    fn recording_session() -> (Arc<UdpSession>, Arc<AtomicBool>) {
        let closed = Arc::new(AtomicBool::new(false));
        let conn = RecordingPacketConn {
            writes: Arc::new(AtomicUsize::new(0)),
            closed: Arc::clone(&closed),
        };
        (
            Arc::new(UdpSession::new(Box::new(conn), Arc::from("test"))),
            closed,
        )
    }

    /// Issue #695: `close_all_udp_sessions` closes and evicts every NAT
    /// session and signals every listener flow (or dial) holding a flush
    /// watch, counting both; watches taken after it see no flush.
    #[tokio::test]
    async fn close_all_udp_sessions_drains_nat_and_signals_listener_flows() {
        let tunnel = mk_tunnel();
        let (first, first_closed) = recording_session();
        let (second, second_closed) = recording_session();
        tunnel.inner().nat_table.insert(mk_key(1000), first);
        tunnel.inner().nat_table.insert(mk_key(1001), second);

        let mut established = tunnel.inner().udp_flush_watch();
        let flow = tokio::spawn(async move { established.flushed().await });
        let dialling = tunnel.inner().udp_flush_watch();
        assert!(!dialling.is_flushed());

        assert_eq!(tunnel.close_all_udp_sessions(), 4);
        assert!(tunnel.inner().nat_table.is_empty());
        assert!(first_closed.load(Ordering::SeqCst));
        assert!(second_closed.load(Ordering::SeqCst));
        tokio::time::timeout(Duration::from_secs(2), flow)
            .await
            .expect("a listener flow must observe the flush")
            .unwrap();
        assert!(dialling.is_flushed());
        assert!(!tunnel.inner().udp_flush_watch().is_flushed());

        drop(dialling);
        let _late = tunnel.inner().udp_flush_watch();
        assert_eq!(tunnel.close_all_udp_sessions(), 1);
    }

    /// Issue #695: a session whose dial straddles a flush may ride a socket
    /// created before the new outbound binding, so it is closed instead of
    /// cached; the next datagram dials afresh.
    #[tokio::test(start_paused = true)]
    async fn a_session_dialled_across_a_flush_is_not_cached() {
        let tunnel = mk_tunnel();
        tunnel.set_mode(TunnelMode::Global);
        let proxy = Arc::new(SlowDialProxy::new());
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::new_static("GLOBAL"),
            Arc::clone(&proxy) as Arc<dyn Proxy>,
        );
        tunnel.update_proxies(proxies, Default::default());

        let src = SocketAddr::from(([127, 0, 0, 1], 6667));
        let dst = SocketAddr::from(([198, 51, 100, 10], 443));
        let flush = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            tunnel.close_all_udp_sessions()
        };
        let ((), flushed) = tokio::join!(
            handle_udp(tunnel.inner(), b"ping", src, mk_metadata(src, dst)),
            flush,
        );
        assert_eq!(flushed, 1, "the in-flight dial holds a flush watch");
        assert!(tunnel.inner().nat_table.is_empty());
        {
            let conns = proxy.conns.lock().unwrap();
            assert_eq!(conns.len(), 1);
            assert!(conns[0].1.load(Ordering::SeqCst), "stale conn is closed");
            assert_eq!(conns[0].0.load(Ordering::SeqCst), 0, "and never written");
        }

        handle_udp(tunnel.inner(), b"ping", src, mk_metadata(src, dst)).await;
        assert_eq!(proxy.dials.load(Ordering::SeqCst), 2);
        assert_eq!(tunnel.inner().nat_table.len(), 1);
        let conns = proxy.conns.lock().unwrap();
        assert!(!conns[1].1.load(Ordering::SeqCst));
        assert_eq!(conns[1].0.load(Ordering::SeqCst), 1);
    }

    /// A write-counting packet conn for the established-session fixture.
    struct RecordingConn {
        writes: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl ProxyPacketConn for RecordingConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            Ok((0, "0.0.0.0:0".parse().unwrap()))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> MeowResult<usize> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(buf.len())
        }
        fn local_addr(&self) -> MeowResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowResult<()> {
            Ok(())
        }
    }

    /// An established NAT session must forward before anything that can
    /// demand the flow's owner: per-packet metadata carries a fresh
    /// lookup memo, so reaching a `strict` process slot on an established
    /// flow would scan once per datagram (issue #974).
    #[tokio::test]
    async fn nat_hit_skips_process_demand_for_established_flows() {
        use meow_common::{Rule, RuleMatchHelper, RuleType};

        // Deterministic process demand on every OS — the same stub shape
        // tunnel.rs's `DemandProcess` uses.
        struct DemandProcess;
        impl Rule for DemandProcess {
            fn rule_type(&self) -> RuleType {
                RuleType::ProcessName
            }
            fn match_metadata(&self, _: &Metadata, _: &RuleMatchHelper) -> bool {
                false
            }
            fn adapter(&self) -> &str {
                "DIRECT"
            }
            fn payload(&self) -> &str {
                ""
            }
            fn should_find_process(&self) -> bool {
                true
            }
        }

        let tunnel = mk_tunnel();
        let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_routing(
            res.proxies,
            vec![
                Box::new(DemandProcess),
                Box::new(meow_rules::final_rule::FinalRule::new("DIRECT")),
            ],
            Default::default(),
            res.dialer_registry,
        );
        tunnel.set_mode(TunnelMode::Rule);
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        tunnel.set_process_lookup_hook(Arc::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            None
        }));

        let src: SocketAddr = "127.0.0.1:45678".parse().unwrap();
        // Not 198.51.100.9: the ledger tests query that host and this
        // flow's counters would land in their install when they run
        // alongside this test.
        let dst: SocketAddr = "198.51.100.99:443".parse().unwrap();
        let key = (src, dst);
        let writes = Arc::new(AtomicUsize::new(0));
        tunnel.inner().nat_table.insert(
            key,
            Arc::new(UdpSession::new(
                Box::new(RecordingConn {
                    writes: Arc::clone(&writes),
                }),
                Arc::from("DIRECT"),
            )),
        );

        // Two datagrams on the established session: each carries a fresh
        // memo, so a single scan would prove per-packet owner work.
        for _ in 0..2 {
            handle_udp(tunnel.inner(), b"ping", src, mk_metadata(src, dst)).await;
        }
        assert_eq!(writes.load(Ordering::SeqCst), 2, "the session forwards");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "an established flow must never scan"
        );

        // A brand-new flow still pays the reached slot's one scan.
        let new_src: SocketAddr = "127.0.0.1:45679".parse().unwrap();
        handle_udp(tunnel.inner(), b"ping", new_src, mk_metadata(new_src, dst)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "a new flow scans once");
    }

    /// A packet conn whose first read fails with the matchable oversize
    /// variant (the shape a stream-framed conn produces after draining a
    /// datagram whole) and whose second read delivers a normal packet.
    struct OversizeThenOkConn {
        reads: AtomicUsize,
    }

    #[async_trait]
    impl ProxyPacketConn for OversizeThenOkConn {
        async fn read_packet(&self, buf: &mut [u8]) -> MeowResult<(usize, SocketAddr)> {
            if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(MeowError::UdpPacketTooLarge {
                    packet_len: 16 * 1024,
                    buffer_len: buf.len(),
                });
            }
            buf[..4].copy_from_slice(b"pong");
            Ok((4, "127.0.0.1:53".parse().unwrap()))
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

    struct OversizeStubProxy {
        health: ProxyHealth,
    }

    #[async_trait]
    impl ProxyAdapter for OversizeStubProxy {
        fn name(&self) -> &str {
            "oversize-stub"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyConn>> {
            Err(MeowError::NotSupported("stub".into()))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            Ok(Box::new(OversizeThenOkConn {
                reads: AtomicUsize::new(0),
            }))
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for OversizeStubProxy {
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

    /// The counted wrapper must forward the matchable oversize variant
    /// unharmed — a `Proxy`/stringification at this layer would make the
    /// XUDP reply loop retire flows it should keep — and must not count
    /// the dropped datagram as download bytes.
    #[tokio::test]
    async fn counted_conn_forwards_oversize_variant_uncounted() {
        let tunnel = mk_tunnel();
        let stats = tunnel.statistics();
        let proxy = OversizeStubProxy {
            health: ProxyHealth::new(),
        };
        let src: SocketAddr = "127.0.0.1:41100".parse().unwrap();
        let dst: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let conn = tunnel
            .inner()
            .dial_udp(&proxy, &mk_metadata(src, dst))
            .await
            .expect("dial");

        let mut buf = [0u8; 8192];
        let err = conn
            .read_packet(&mut buf)
            .await
            .expect_err("first read is the oversize drop");
        assert!(
            matches!(err, MeowError::UdpPacketTooLarge { packet_len, .. } if packet_len == 16 * 1024),
            "the variant must survive the counted wrapper matchable, got: {err}"
        );
        assert_eq!(
            stats.snapshot(),
            (0, 0),
            "a dropped oversize datagram counts no download bytes"
        );

        let (n, _) = conn
            .read_packet(&mut buf)
            .await
            .expect("second read delivers");
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(stats.snapshot(), (0, 4));
    }

    #[tokio::test]
    async fn counted_poll_packet_conn_wakes_immediately_on_controller_close() {
        struct PendingPollConn;
        #[async_trait::async_trait]
        impl ProxyPacketConn for PendingPollConn {
            async fn read_packet(
                &self,
                _buf: &mut [u8],
            ) -> meow_common::Result<(usize, SocketAddr)> {
                std::future::pending().await
            }
            async fn write_packet(
                &self,
                _buf: &[u8],
                _addr: &SocketAddr,
            ) -> meow_common::Result<usize> {
                std::future::pending().await
            }
            fn local_addr(&self) -> meow_common::Result<SocketAddr> {
                Ok("127.0.0.1:0".parse().unwrap())
            }
            fn close(&self) -> meow_common::Result<()> {
                Ok(())
            }
            fn poll_packet_conn(self: Arc<Self>) -> Option<Arc<dyn meow_common::PollPacketConn>> {
                Some(self)
            }
        }
        impl meow_common::PollPacketConn for PendingPollConn {
            fn poll_read_packet(
                &self,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut [u8],
            ) -> std::task::Poll<meow_common::Result<(usize, SocketAddr)>> {
                std::task::Poll::Pending
            }
            fn poll_write_packet(
                &self,
                _cx: &mut std::task::Context<'_>,
                _buf: &[u8],
                _addr: &SocketAddr,
            ) -> std::task::Poll<meow_common::Result<usize>> {
                std::task::Poll::Pending
            }
        }

        let stats = Arc::new(Statistics::new());
        let meta = Metadata {
            network: meow_common::Network::Udp,
            dst_port: 443,
            host: "example.com".into(),
            ..Default::default()
        };
        let (id, counters) =
            stats.begin_udp_flow("DIRECT", || None, &meta, ("MATCH", ""), std::iter::empty());
        let id = id.expect("tracked UDP flow id");
        let counted: Arc<dyn ProxyPacketConn> = Arc::new(CountedPacketConn::new(
            Box::new(PendingPollConn),
            Arc::clone(&stats),
            Some(id),
            counters,
        ));
        let fast = counted.poll_packet_conn().expect("forwards PollPacketConn");

        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            std::future::poll_fn(|cx| fast.poll_read_packet(cx, &mut buf)).await
        });
        tokio::task::yield_now().await;
        stats.close_connection(id);
        let err = tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("parked poll_read_packet must wake on controller close")
            .unwrap()
            .expect_err("closed flow must return ConnectionAborted");
        assert!(matches!(
            err,
            meow_common::MeowError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::ConnectionAborted
        ));
    }

    struct FailingUdpTestProxy {
        name: &'static str,
        health: meow_common::ProxyHealth,
        on_dial: Option<Box<dyn Fn() + Send + Sync>>,
    }

    impl FailingUdpTestProxy {
        fn arc(name: &'static str) -> Arc<dyn meow_common::Proxy> {
            Arc::new(Self {
                name,
                health: meow_common::ProxyHealth::new(),
                on_dial: None,
            })
        }

        fn with_hook(
            name: &'static str,
            hook: impl Fn() + Send + Sync + 'static,
        ) -> Arc<dyn meow_common::Proxy> {
            Arc::new(Self {
                name,
                health: meow_common::ProxyHealth::new(),
                on_dial: Some(Box::new(hook)),
            })
        }
    }

    #[async_trait]
    impl meow_common::ProxyAdapter for FailingUdpTestProxy {
        fn name(&self) -> &str {
            self.name
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Socks5
        }
        fn addr(&self) -> &str {
            "127.0.0.1:1"
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> MeowResult<Box<dyn meow_common::ProxyConn>> {
            Err(MeowError::Proxy("dial refused".into()))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            if let Some(hook) = &self.on_dial {
                hook();
            }
            Err(MeowError::Proxy("udp dial refused".into()))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for FailingUdpTestProxy {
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

    struct EmptyUdpGroupProxy {
        name: &'static str,
        health: meow_common::ProxyHealth,
    }

    #[async_trait]
    impl meow_common::ProxyAdapter for EmptyUdpGroupProxy {
        fn name(&self) -> &str {
            self.name
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::LoadBalance
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(
            &self,
            _metadata: &Metadata,
        ) -> MeowResult<Box<dyn meow_common::ProxyConn>> {
            Err(MeowError::NoProxyAvailable)
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> MeowResult<Box<dyn ProxyPacketConn>> {
            Err(MeowError::NoProxyAvailable)
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for EmptyUdpGroupProxy {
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

    #[test]
    fn handle_udp_dial_error_names_outbound_and_committed_group_member() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        for headless in [false, true] {
            let ((), logs) = crate::capture_warns(|| {
                rt.block_on(async {
                    let resolver = Arc::new(meow_dns::Resolver::new(
                        vec![],
                        vec![],
                        meow_common::DnsMode::Normal,
                        meow_trie::DomainTrie::new(),
                        false,
                        false,
                    ));
                    let tunnel = crate::Tunnel::new(resolver);
                    if headless {
                        tunnel.statistics().set_headless();
                    }

                    let hk = FailingUdpTestProxy::arc("HK-01");
                    let jp = FailingUdpTestProxy::arc("JP-01");
                    let auto: Arc<dyn meow_common::Proxy> =
                        Arc::new(meow_proxy::FallbackGroup::new(
                            "Auto",
                            vec![Arc::clone(&hk), Arc::clone(&jp)],
                        ));
                    let proxy_group: Arc<dyn meow_common::Proxy> =
                        Arc::new(meow_proxy::SelectorGroup::new(
                            "Proxy",
                            vec![Arc::clone(&auto), Arc::clone(&jp)],
                        ));

                    let flip_holder: Arc<std::sync::OnceLock<Arc<meow_proxy::SelectorGroup>>> =
                        Arc::new(std::sync::OnceLock::new());
                    let flip_holder_cb = Arc::clone(&flip_holder);
                    let flip_fail = FailingUdpTestProxy::with_hook("flip-fail", move || {
                        if let Some(group) = flip_holder_cb.get() {
                            assert!(group.select("JP-01"));
                        }
                    });
                    let flip_group = Arc::new(meow_proxy::SelectorGroup::new(
                        "FlipGroup",
                        vec![flip_fail, Arc::clone(&jp)],
                    ));
                    let _ = flip_holder.set(Arc::clone(&flip_group));
                    let flip_group_dyn: Arc<dyn meow_common::Proxy> = flip_group;

                    let empty_lb: Arc<dyn meow_common::Proxy> = Arc::new(EmptyUdpGroupProxy {
                        name: "EmptyLB",
                        health: meow_common::ProxyHealth::new(),
                    });

                    let mut proxies = std::collections::HashMap::new();
                    proxies.insert("HK-01".into(), hk);
                    proxies.insert("JP-01".into(), jp);
                    proxies.insert("Auto".into(), auto);
                    proxies.insert("Proxy".into(), proxy_group);
                    proxies.insert("FlipGroup".into(), flip_group_dyn);
                    proxies.insert("EmptyLB".into(), empty_lb);
                    tunnel.update_proxies(proxies, Default::default());
                    tunnel.update_rules(vec![
                        meow_rules::parse_rule(
                            "IP-CIDR,198.51.100.11/32,JP-01,no-resolve",
                            &Default::default(),
                        )
                        .unwrap(),
                        meow_rules::parse_rule(
                            "IP-CIDR,198.51.100.12/32,FlipGroup,no-resolve",
                            &Default::default(),
                        )
                        .unwrap(),
                        meow_rules::parse_rule(
                            "IP-CIDR,198.51.100.13/32,EmptyLB,no-resolve",
                            &Default::default(),
                        )
                        .unwrap(),
                        Box::new(meow_rules::final_rule::FinalRule::new("Proxy")),
                    ]);

                    let src: SocketAddr = "127.0.0.1:45678".parse().unwrap();
                    for ip in [
                        "198.51.100.10",
                        "198.51.100.11",
                        "198.51.100.12",
                        "198.51.100.13",
                    ] {
                        let dst: SocketAddr = format!("{ip}:5353").parse().unwrap();
                        let meta = Metadata {
                            network: meow_common::Network::Udp,
                            src_ip: Some(src.ip()),
                            src_port: src.port(),
                            dst_ip: Some(dst.ip()),
                            dst_port: dst.port(),
                            ..Default::default()
                        };
                        handle_udp(tunnel.inner(), b"ping", src, meta).await;
                    }
                });
            });

            assert!(
                logs.contains(
                    "UDP dial error for 127.0.0.1:45678 -> 198.51.100.10:5353 using Proxy → HK-01: Proxy error: udp dial refused"
                ),
                "headless={headless}: expected nested group pick in warn log, got: {logs}"
            );
            assert!(
                logs.contains(
                    "UDP dial error for 127.0.0.1:45678 -> 198.51.100.11:5353 using JP-01: Proxy error: udp dial refused"
                ),
                "headless={headless}: expected leaf name in warn log, got: {logs}"
            );
            assert!(
                logs.contains(
                    "UDP dial error for 127.0.0.1:45678 -> 198.51.100.12:5353 using FlipGroup → flip-fail: Proxy error: udp dial refused"
                ),
                "headless={headless}: expected committed pre-flip member in warn log, got: {logs}"
            );
            assert!(
                logs.contains(
                    "UDP dial error for 127.0.0.1:45678 -> 198.51.100.13:5353 using EmptyLB: no proxy available"
                ),
                "headless={headless}: expected bare group name when no member was picked, got: {logs}"
            );
        }
    }
}
