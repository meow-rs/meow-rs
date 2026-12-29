use crate::relay::{
    proxy_conn_bulk_size_view, proxy_conn_tcp_view, proxy_conn_write_bytes_view, RelayOptions,
    RELAY_BUF_SIZE,
};
use crate::statistics::Statistics;
use crate::tunnel::{MatchedRule, ResolvedTarget, TunnelInner, UsingProxy};
use meow_common::conn_note;
use meow_common::conn_notes::{self, ConnNotes};
use meow_common::traffic_ledger::Route;
use meow_common::{with_dial_timeout, Metadata, Proxy, ProxyAdapter, ProxyConn, WriteBytes};
use smallvec::{smallvec, SmallVec};
use smol_str::SmolStr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tracing::{debug, info, warn};

mod https;

/// RAII wrapper around `Statistics::track_connection` /
/// `close_connection`. The previous implementation called
/// `close_connection` on the last line of `handle_tcp`, which is
/// unreachable when the future is dropped mid-`.await` — that happens
/// every time an embedder cancels the task (iOS tun2socks idle sweeper,
/// `JoinHandle::abort()`, tunnel shutdown, panic-unwind, etc.). Each
/// aborted flow leaked one entry in `Statistics.connections`, and the
/// `/connections` REST endpoint reads that map directly, so abort-heavy
/// embedders see the count climb without bound until process restart.
///
/// `Drop` runs on every exit path including unwind, so the entry is
/// removed regardless of how the surrounding future ends. Holding an
/// `&Statistics` is sufficient — the caller already owns an
/// `Arc<Statistics>` (via `TunnelInner.stats`) that outlives the guard.
pub struct ConnectionGuard<'a> {
    stats: &'a Statistics,
    key: ConnectionKey,
    counters: Arc<crate::statistics::ConnCounters>,
}

#[derive(Clone, Copy)]
enum ConnectionKey {
    Api(uuid::Uuid),
    Headless,
}

/// Bound on the group hops [`connection_chain`] and `TunnelInner::dial_udp`
/// walk.
/// `reject_group_membership_cycles` keeps config-declared groups acyclic,
/// so this only guards hand-built registries (same bound as the match
/// loop's `RouteTargetProbe::unwraps_to`).
pub(crate) const MAX_CHAIN_HOPS: usize = 16;

/// The `/connections` `chains` entry for a flow routed to `adapter`: the
/// leaf the dial will use first, the rule's target last — upstream's order,
/// e.g. `["HK-01", "Auto", "Proxy"]` — so a dashboard can show which member
/// each group picked rather than only the rule's group name.
///
/// Upstream builds the chain on the dialed conn (each group appends its
/// name once its member's dial returns) and registers the flow afterwards.
/// meow registers before dialing, so an in-flight dial is listed and
/// cancellable; the walk therefore peeks `unwrap_proxy(metadata, false)`,
/// which reports the member the next dial takes (Selector, URLTest and
/// Fallback deterministically; round-robin while no other dial commits in
/// between) without advancing counters or recording group use.
fn connection_chain(adapter: &dyn ProxyAdapter, metadata: &Metadata) -> SmallVec<[Arc<str>; 1]> {
    let mut chain: SmallVec<[Arc<str>; 1]> = smallvec![Arc::from(adapter.name())];
    let mut next = adapter.unwrap_proxy(metadata, false);
    while let Some(hop) = next {
        if chain.len() > MAX_CHAIN_HOPS {
            debug!(
                "{}: unwrap chain exceeded {MAX_CHAIN_HOPS} hops recording connection chain",
                adapter.name()
            );
            break;
        }
        chain.push(Arc::from(hop.name()));
        next = hop.unwrap_proxy(metadata, false);
    }
    chain.reverse();
    chain
}

/// The leaf proxy `adapter` dials through for `metadata` — the
/// `chains[0]` [`connection_chain`] would record, without building it —
/// or `None` when `adapter` is no group and dials itself.
pub(crate) fn leaf_proxy(
    adapter: &dyn ProxyAdapter,
    metadata: &Metadata,
) -> Option<Arc<dyn meow_common::Proxy>> {
    let mut leaf = None;
    let mut next = adapter.unwrap_proxy(metadata, false);
    for _ in 0..MAX_CHAIN_HOPS {
        let Some(hop) = next else {
            break;
        };
        next = hop.unwrap_proxy(metadata, false);
        leaf = Some(hop);
    }
    leaf
}

/// The member that carries the `dialer-proxy` hop of the leaf `adapter`
/// dials through for `metadata` (see [`ProxyAdapter::dialer_hop`]).
pub(crate) fn dialer_hop(
    adapter: &dyn ProxyAdapter,
    metadata: &Metadata,
) -> Option<Arc<dyn meow_common::Proxy>> {
    match leaf_proxy(adapter, metadata) {
        Some(leaf) => leaf.dialer_hop(metadata),
        None => adapter.dialer_hop(metadata),
    }
}

/// A `chains` list read the way it was decided — rule target first, the
/// leaf that dials last: `Proxy → Auto → HK-01`.
struct PolicyPath<'a>(&'a [Arc<str>]);

impl std::fmt::Display for PolicyPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, hop) in self.0.iter().rev().enumerate() {
            if i > 0 {
                f.write_str(" → ")?;
            }
            f.write_str(hop)?;
        }
        Ok(())
    }
}

/// What a dial-error line names: the rule's target and, behind a group,
/// the node its dial went through (`Proxy → HK-01`), since the group's
/// name alone hides which member failed.
pub struct DialVia<'a> {
    target: &'a str,
    leaf: Option<Arc<dyn Proxy>>,
}

impl<'a> DialVia<'a> {
    /// `pick` is the member the dial's automatic group committed to
    /// ([`meow_proxy::group::watch_dial_pick`]); without one (a selector
    /// over a node, or no group at all) the leaf is read the way
    /// `connection_chain` reads it.
    pub fn new(
        adapter: &'a dyn ProxyAdapter,
        pick: Option<Arc<dyn Proxy>>,
        metadata: &Metadata,
    ) -> Self {
        let leaf = match pick {
            Some(pick) => leaf_proxy(pick.as_ref(), metadata).or(Some(pick)),
            None => leaf_proxy(adapter, metadata),
        };
        Self {
            target: adapter.name(),
            leaf,
        }
    }
}

impl std::fmt::Display for DialVia<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.target)?;
        if let Some(leaf) = &self.leaf {
            write!(f, " → {}", leaf.name())?;
        }
        Ok(())
    }
}

impl<'a> ConnectionGuard<'a> {
    fn track_named(
        stats: &'a Statistics,
        metadata: &Metadata,
        rule: SmolStr,
        rule_payload: SmolStr,
        adapter: &dyn ProxyAdapter,
    ) -> Self {
        let route = || {
            let leaf = leaf_proxy(adapter, metadata);
            let leaf: &dyn ProxyAdapter = match &leaf {
                Some(leaf) => leaf.as_ref(),
                None => adapter,
            };
            Some(stats.route(stats.proxy_name(leaf.name()), leaf.dialer_hop(metadata)))
        };
        if let Some(counters) = stats.begin_headless_connection(metadata, route) {
            return Self {
                stats,
                key: ConnectionKey::Headless,
                counters,
            };
        }
        let chains = connection_chain(adapter, metadata);
        if chains.len() > 1 {
            conn_note!(Rule, "Policy path: {}", PolicyPath(&chains));
        }
        let (id, counters) = stats.track_connection_with_counters(
            metadata.pure(),
            rule,
            rule_payload,
            chains,
            ConnNotes::current(),
            || dialer_hop(adapter, metadata),
        );
        Self {
            stats,
            key: ConnectionKey::Api(id),
            counters,
        }
    }

    /// Register a connection for cancellation and, when enabled, API details.
    /// Headless tracking discards the metadata, rule and chain arguments.
    pub fn track(
        stats: &'a Statistics,
        metadata: Metadata,
        rule: SmolStr,
        rule_payload: SmolStr,
        chains: SmallVec<[Arc<str>; 1]>,
    ) -> Self {
        // Obtain the handle before publishing the entry. A concurrent DELETE
        // must cancel this exact handle, even before its first poll.
        let headless = stats.begin_headless_connection(&metadata, || {
            Some(Route {
                policy: Arc::clone(chains.first()?),
                via: None,
            })
        });
        let (key, counters) = if let Some(counters) = headless {
            (ConnectionKey::Headless, counters)
        } else {
            let (id, counters) = stats.track_connection_with_counters(
                metadata,
                rule,
                rule_payload,
                chains,
                ConnNotes::current(),
                || None,
            );
            (ConnectionKey::Api(id), counters)
        };
        Self {
            stats,
            key,
            counters,
        }
    }

    /// Run the complete dial/write/relay lifetime until a close request,
    /// including an API deletion or a cold routing reload.
    /// Dropping the future releases its remote stream; callers then return to
    /// the listener so the owned inbound stream is dropped as well.
    pub async fn run_until_closed<F: std::future::Future>(&self, future: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            () = self.counters.closed() => None,
            output = future => Some(output),
        }
    }

    /// API-visible ID for a fully tracked connection, or `None` for a
    /// headless connection, which has no API details or UUID.
    pub fn id(&self) -> Option<uuid::Uuid> {
        match self.key {
            ConnectionKey::Api(id) => Some(id),
            ConnectionKey::Headless => None,
        }
    }

    /// Live byte counters shared with the statistics table. Clone the `Arc`
    /// into relay progress callbacks so the hot loop never touches the map.
    pub fn counters(&self) -> &Arc<crate::statistics::ConnCounters> {
        &self.counters
    }
}

impl Drop for ConnectionGuard<'_> {
    fn drop(&mut self) {
        match self.key {
            ConnectionKey::Api(id) => self.stats.close_connection(id),
            ConnectionKey::Headless => self.stats.close_headless_connection(&self.counters),
        }
    }
}

/// A TCP setup's admission generation, captured before reading routing state.
/// This is a value, not a held lock, so DNS enrichment may safely await.
#[must_use]
pub struct TcpAdmission<'a> {
    inner: &'a TunnelInner,
    generation: u64,
}

impl TunnelInner {
    /// Start TCP routing setup. Call before resolving the proxy, then register
    /// through the returned token so flow retirement cannot miss the connection.
    pub fn tcp_admission(&self) -> TcpAdmission<'_> {
        TcpAdmission {
            inner: self,
            generation: *self.tcp_generation.read(),
        }
    }
}

impl<'a> TcpAdmission<'a> {
    /// Register a connection routed to `adapter` without constructing
    /// API-only metadata or the group chain when the application has no
    /// external controller.
    /// The read lock covers generation validation and registry insertion,
    /// so retirement cannot drain between them and miss this connection.
    pub fn track_named(
        self,
        metadata: &Metadata,
        rule: SmolStr,
        rule_payload: SmolStr,
        adapter: &dyn ProxyAdapter,
    ) -> Option<ConnectionGuard<'a>> {
        let generation = self.inner.tcp_generation.read();
        if *generation != self.generation {
            debug!("TCP routing setup invalidated by flow retirement");
            return None;
        }
        let guard =
            ConnectionGuard::track_named(&self.inner.stats, metadata, rule, rule_payload, adapter);
        drop(generation);
        Some(guard)
    }

    /// Register only if no retirement has crossed this routing decision.
    /// The read lock covers both validation and insertion: a reload cannot
    /// close the table between these operations and leave an old flow alive.
    /// Headless tracking discards the metadata, rule and chain arguments.
    pub fn track(
        self,
        metadata: Metadata,
        rule: SmolStr,
        rule_payload: SmolStr,
        chains: SmallVec<[Arc<str>; 1]>,
    ) -> Option<ConnectionGuard<'a>> {
        let generation = self.inner.tcp_generation.read();
        if *generation != self.generation {
            debug!("TCP routing setup invalidated by flow retirement");
            return None;
        }
        let guard = ConnectionGuard::track(&self.inner.stats, metadata, rule, rule_payload, chains);
        drop(generation);
        Some(guard)
    }
}

/// Route a TCP stream accepted from a userspace netstack (the TUN listener,
/// meow-android's tun2socks) through the tunnel.
///
/// A flow whose destination the tunnel cannot name (an unmapped address in
/// our fake-IP range, another resolver's fake IP) first has its TLS SNI or
/// HTTP `Host` sniffed from the client's first bytes, which are then relayed
/// as the prefix. Every other flow is relayed untouched.
pub async fn handle_tcp(
    tunnel: &TunnelInner,
    mut conn: Box<dyn ProxyConn>,
    mut metadata: Metadata,
) {
    let prefix = crate::sniff::sniff_unnamed(tunnel, &mut conn, &mut metadata).await;
    route_inbound_tcp_conn(tunnel, conn, metadata, &prefix).await;
}

/// [`handle_tcp`] for an inbound that hands over a concrete netstack stream
/// (such as desktop TUN's `lwip::TcpStream`) plus an already-buffered
/// `prefix`. Runs [`crate::sniff::sniff_unnamed_with_prefix`] so stale or
/// unmapped FakeIP flows still recover their hostname even when the listener
/// sniffer is disabled, then routes directly on the concrete stream without
/// per-flow `Box`/`Mutex` wrapping (ADR-0008).
#[doc(hidden)]
pub async fn handle_tcp_stream<C>(
    tunnel: &TunnelInner,
    conn: &mut C,
    mut metadata: Metadata,
    prefix: &mut Vec<u8>,
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    crate::sniff::sniff_unnamed_with_prefix(tunnel, conn, &mut metadata, prefix).await;
    route_inbound_tcp(tunnel, conn, metadata, prefix).await;
}

/// [`handle_tcp`] for an inbound that hands over a kernel socket with a
/// known original destination (the TUN's system stack). The
/// name sniff peeks instead of reading, so no prefix is replayed and a
/// DIRECT relay splices in the kernel.
pub async fn handle_tcp_socket(
    tunnel: &TunnelInner,
    conn: tokio::net::TcpStream,
    mut metadata: Metadata,
) {
    crate::sniff::sniff_unnamed_peek(tunnel, &conn, &mut metadata).await;
    route_inbound_tcp_owned(tunnel, conn, metadata, &[]).await;
}

/// Route a decrypted inbound TCP connection through the rule engine and relay
/// it to the matched proxy.
///
/// Shared by blind-tunnel listeners including CONNECT, TUN and TProxy
/// after inbound-specific address recovery and sniffing.
///
/// 1. fake-IP / snooping rewrite (`pre_handle_metadata`),
/// 2. lazy rule match + connection tracking,
/// 3. dial the matched proxy,
/// 4. optional HTTPS processing or bidirectional relay with byte counters.
///
/// `prefix` carries any bytes the listener already buffered ahead of the
/// relay (e.g. HTTP CONNECT pipelined application data); they are written to
/// the remote before the copy loop and counted as upload. Pass `&[]` when the
/// listener hands over a clean stream.
///
/// Relay scratch buffers are stack-allocated in this frame — zero
/// per-relay-setup heap allocation (ADR-0008 HP-1/HP-2/HP-3). The generic
/// parameter keeps the relay monomorphised per concrete stream type so the
/// hot copy loop stays dispatch-free.
///
/// Listeners whose relay is *not* a blind tunnel (e.g. the plain-HTTP proxy
/// path that rewrites the request line and wraps the client in a bounded
/// `SingleRequestClient`) keep their own inline routing — this helper only targets the
/// `pre_handle_metadata` + `resolve_proxy_lazy` + blind-relay shape.
///
/// # Visibility
///
/// Exported as `pub` from `meow-tunnel` so that `meow-listener` can call it
/// directly from the SOCKS5/HTTP-CONNECT handlers. This is a workspace-internal
/// API contract: both crates are in the same workspace and share the
/// `TunnelInner` type, so the function is not intended for external consumers —
/// hence `#[doc(hidden)]`, which keeps it out of the public rustdoc surface
/// without restricting the workspace-internal call path (review low item).
///
/// The bound is the relay's actual needs (`AsyncRead + AsyncWrite + Unpin +
/// Send`) rather than `ProxyConn`: `ProxyConn` is defined in `meow-common`
/// and cannot be implemented for a foreign type like the `shadowsocks` crate's
/// `ProxyServerStream` from outside `meow-common` (orphan rule). `Sync` is not
/// required — the connection lives in a single spawned task. `handle_tcp`
/// still passes its `Box<dyn ProxyConn>`, which satisfies this bound via
/// tokio's `Box<?Sized + AsyncRead + Unpin>` impls.
///
/// When the tunnel records connection notes, the whole lifetime runs inside
/// the connection's [`ConnNotes`] scope, so the resolver and adapters note
/// into it too.
///
/// A bare `TcpStream` inbound relayed to a socket-backed remote (DIRECT, or a
/// plain-TCP framed proxy once its preface completes) upgrades to kernel splice
/// on Linux and Android (see [`crate::relay::relay_owned_tcp_conn`]).
enum InboundStream<'a, C> {
    Borrowed(&'a mut C),
    OwnedTcp(tokio::net::TcpStream),
    OwnedConn(Box<dyn ProxyConn>),
}

#[doc(hidden)]
pub async fn route_inbound_tcp<C>(
    inner: &TunnelInner,
    conn: &mut C,
    metadata: Metadata,
    prefix: &[u8],
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let notes = inner.connection_notes();
    ConnNotes::scope(
        notes,
        route_inbound_tcp_scoped(inner, InboundStream::Borrowed(conn), metadata, prefix),
    )
    .await;
}

#[doc(hidden)]
pub async fn route_inbound_tcp_owned(
    inner: &TunnelInner,
    conn: tokio::net::TcpStream,
    metadata: Metadata,
    prefix: &[u8],
) {
    let notes = inner.connection_notes();
    ConnNotes::scope(
        notes,
        route_inbound_tcp_scoped(
            inner,
            InboundStream::<tokio::net::TcpStream>::OwnedTcp(conn),
            metadata,
            prefix,
        ),
    )
    .await;
}

#[doc(hidden)]
pub async fn route_inbound_tcp_conn(
    inner: &TunnelInner,
    conn: Box<dyn ProxyConn>,
    metadata: Metadata,
    prefix: &[u8],
) {
    let notes = inner.connection_notes();
    ConnNotes::scope(
        notes,
        route_inbound_tcp_scoped(
            inner,
            InboundStream::<tokio::net::TcpStream>::OwnedConn(conn),
            metadata,
            prefix,
        ),
    )
    .await;
}

/// The inbound's socket when the listener hands over a bare `TcpStream`.
fn inbound_tcp_view<C: std::any::Any>(conn: &C) -> Option<&tokio::net::TcpStream> {
    (conn as &dyn std::any::Any).downcast_ref()
}

/// The inbound's owned-`Bytes` write path when the listener hands over a
/// boxed [`ProxyConn`] that has one — WireGuard's `WgStream`, boxed by the
/// WG listener (`meow-listener/src/wireguard/actor.rs`) — so the relay can
/// move its bulk buffer into the conn without `copy_from_slice`
/// (perf-7 P7-1). Anything else — bare sockets, the remote's `dyn
/// ProxyConn` — answers `None` and the direction stays on `poll_write`
/// or splice.
fn inbound_write_bytes_view<C: 'static>(conn: &mut C) -> Option<&mut dyn WriteBytes> {
    (conn as &mut dyn std::any::Any)
        .downcast_mut::<Box<dyn ProxyConn>>()
        .and_then(|c| c.write_bytes())
}

fn inbound_bulk_size_view<C: 'static>(conn: &C) -> Option<usize> {
    (conn as &dyn std::any::Any)
        .downcast_ref::<Box<dyn ProxyConn>>()
        .and_then(ProxyConn::preferred_bulk_write_size)
}

async fn route_inbound_tcp_scoped<C>(
    inner: &TunnelInner,
    mut conn: InboundStream<'_, C>,
    mut metadata: Metadata,
    prefix: &[u8],
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if conn_notes::recording() {
        note_inbound(&metadata);
    }

    // Fake-IP → host rewrite (no-op outside fake-IP mode aside from a
    // snooping-cache hostname fill-in). An unmapped fake-IP destination
    // is dropped — dialing it loops back into a fake-IP-routed inbound
    // (issue #618).
    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        crate::tunnel::PreHandleVerdict::Drop
    ) {
        return;
    }

    let admission = inner.tcp_admission();

    // Match rules with lazy enrichment: DNS pre-resolution and process
    // lookup run only if the scan reaches a rule that demands them.
    let Some(target) = inner.resolve_proxy_lazy(&mut metadata).await else {
        warn!(
            "{} no matching rule for {}",
            metadata.conn_type,
            metadata.remote_address()
        );
        return;
    };

    info!(
        "{} --> {} match {} using {}",
        metadata.source_address(),
        metadata.remote_address(),
        MatchedRule::new(
            &target.rule_name,
            &target.rule_payload,
            target.adapter.name()
        ),
        UsingProxy::new(target.adapter.as_ref(), &metadata)
    );

    // `route` pins this generation's dialer registry across the dial —
    // a mid-dial reload must not strand a chained `dialer-proxy` front hop
    // on a dead cell (issue #533 review). Held only until the dial
    // completes: a long-lived relay must not pin the whole generation.
    let ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route,
    } = target;
    let https = route
        .https
        .as_ref()
        .filter(|_| https::can_forward(proxy.adapter_type()))
        .filter(|handler| handler.matches(metadata.rule_host(), metadata.dst_port))
        .map(Arc::clone);
    let mut route = Some(route);

    // Track the connection — guard drops it on every exit path, including
    // the abort case where the manual close call below would never run.
    // API-only metadata and the proxy chain are built only when needed.
    let Some(guard) = admission.track_named(&metadata, rule_name, rule_payload, proxy.as_ref())
    else {
        return;
    };

    // Declare relay buffers on the future's stack frame — zero per-relay heap
    // allocation (ADR-0011 T6). Paid once at task-spawn, not at relay-call time.
    let mut buf_up = [0u8; RELAY_BUF_SIZE];
    let mut buf_dn = [0u8; RELAY_BUF_SIZE];

    // Dial the remote via proxy, bounded like mihomo's `C.DefaultTCPTimeout`:
    // a server that accepts and then stalls mid-handshake would otherwise pin
    // this task, its inbound socket and its stats entry forever.
    let outcome = guard
        .run_until_closed(async {
            conn_note!(
                Dial,
                "Dialing {} via {} ({})",
                metadata.remote_address(),
                proxy.name(),
                proxy.adapter_type()
            );
            let started = std::time::Instant::now();
            let (dial, pick) = meow_proxy::group::watch_dial_pick(with_dial_timeout(
                proxy.name(),
                proxy.dial_tcp(&metadata),
            ))
            .await;
            // All chained front hops resolved during the dial — release the
            // generation pin before entering the relay loop.
            drop(route.take());
            match dial {
                Ok(mut remote) => {
                    // A group can select a reject or in-process DNS adapter.
                    let https = https.filter(|_| {
                        pick.as_ref()
                            .is_none_or(|p| https::can_forward(p.adapter_type()))
                    });
                    drop(pick);
                    conn_note!(Dial, "Connected in {} ms", started.elapsed().as_millis());
                    let mut probe_buf = [0; 6];
                    let mut prefix = prefix;
                    if let Some(handler) = https {
                        let (buffered, tls) = match https::probe(
                            &mut conn,
                            &mut *remote,
                            prefix,
                            &mut probe_buf,
                            inner,
                            guard.counters(),
                        )
                        .await
                        {
                            Ok(result) => result,
                            Err(error) => {
                                conn_note!(Relay, "HTTPS probe failed: {error}");
                                return;
                            }
                        };
                        prefix = buffered;
                        if tls {
                            // Never replay a failed client TLS session to the origin.
                            let result = Box::pin(https::run(
                                handler.as_ref(),
                                conn,
                                prefix,
                                remote,
                                &metadata,
                                inner,
                                guard.counters(),
                            ))
                            .await;
                            if let Err(error) = result {
                                debug!(
                                    "{} HTTPS processing failed: {error}",
                                    metadata.remote_address()
                                );
                                conn_note!(Relay, "HTTPS processing failed: {error}");
                            }
                            return;
                        }
                    }
                    // Re-emit any bytes the listener already read past the handshake
                    // (e.g. pipelined TLS ClientHello after a CONNECT 200). Counted
                    // as upload so the connection stats stay accurate. A failure
                    // here kills the connection (the remote half is unusable), so it
                    // must be visible at `warn` — the pre-refactor code propagated
                    // it to the caller instead of swallowing it at `debug`
                    // (review M9).
                    let pending_remote_flush = !prefix.is_empty();
                    if pending_remote_flush {
                        if let Err(e) = remote.write_all(prefix).await {
                            warn!(
                                "{} {} prefix write error: {}",
                                metadata.conn_type,
                                metadata.remote_address(),
                                e
                            );
                            conn_note!(Relay, "Writing the buffered request failed: {e}");
                            return;
                        }
                        inner.stats.record_upload(
                            guard.counters(),
                            prefix.len() as meow_common::atomic::Int,
                        );
                    }
                    let relay_res = match conn {
                        InboundStream::OwnedTcp(inbound_tcp) => {
                            let up = Arc::clone(guard.counters());
                            let dn = Arc::clone(guard.counters());
                            let stats_up = Arc::clone(&inner.stats);
                            let stats_dn = Arc::clone(&inner.stats);
                            crate::relay::relay_owned_tcp_conn_with_flush(
                                inbound_tcp,
                                remote,
                                &mut buf_up,
                                &mut buf_dn,
                                move |n| {
                                    stats_up.record_upload(&up, n as meow_common::atomic::Int);
                                },
                                move |n| {
                                    stats_dn.record_download(&dn, n as meow_common::atomic::Int);
                                },
                                inner.tcp_idle_timeout(),
                                pending_remote_flush,
                            )
                            .await
                        }
                        InboundStream::OwnedConn(inbound_conn) => {
                            let up = Arc::clone(guard.counters());
                            let dn = Arc::clone(guard.counters());
                            let stats_up = Arc::clone(&inner.stats);
                            let stats_dn = Arc::clone(&inner.stats);
                            crate::relay::relay_owned_conn_with_flush(
                                inbound_conn,
                                remote,
                                &mut buf_up,
                                &mut buf_dn,
                                move |n| {
                                    stats_up.record_upload(&up, n as meow_common::atomic::Int);
                                },
                                move |n| {
                                    stats_dn.record_download(&dn, n as meow_common::atomic::Int);
                                },
                                inner.tcp_idle_timeout(),
                                pending_remote_flush,
                            )
                            .await
                        }
                        InboundStream::Borrowed(inbound_conn) => {
                            let counters = guard.counters();
                            RelayOptions::new()
                                .with_tcp_views(inbound_tcp_view, proxy_conn_tcp_view)
                                .with_write_bytes_views(
                                    inbound_write_bytes_view,
                                    proxy_conn_write_bytes_view,
                                )
                                .with_bulk_size_views(
                                    inbound_bulk_size_view,
                                    proxy_conn_bulk_size_view,
                                )
                                .with_pending_a_to_b_flush(pending_remote_flush)
                                .with_callbacks(
                                    |n| {
                                        inner
                                            .stats
                                            .record_upload(counters, n as meow_common::atomic::Int);
                                    },
                                    |n| {
                                        inner.stats.record_download(
                                            counters,
                                            n as meow_common::atomic::Int,
                                        );
                                    },
                                )
                                .with_idle_timeout(inner.tcp_idle_timeout())
                                .run(inbound_conn, &mut *remote, &mut buf_up, &mut buf_dn)
                                .await
                        }
                    };
                    match relay_res {
                        Ok((up, down)) => {
                            debug!(
                                "{} {} relay closed: up={} down={}",
                                metadata.conn_type,
                                metadata.remote_address(),
                                up,
                                down
                            );
                            conn_note!(Relay, "Closed: {up} B up, {down} B down");
                        }
                        Err(e) => {
                            debug!(
                                "{} {} relay error ({:?}): {} (up={} down={})",
                                metadata.conn_type,
                                metadata.remote_address(),
                                e.kind(),
                                e,
                                guard.counters().upload_bytes(),
                                guard.counters().download_bytes(),
                            );
                            conn_note!(Relay, "Ended with an error: {e}");
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "{} {} dial error using {}: {}",
                        metadata.conn_type,
                        metadata.remote_address(),
                        DialVia::new(proxy.as_ref(), pick, &metadata),
                        e
                    );
                    conn_note!(
                        Dial,
                        "Failed after {} ms: {e}",
                        started.elapsed().as_millis()
                    );
                }
            }
        })
        .await;
    if outcome.is_none() {
        conn_note!(Connection, "Closed by the API or a config reload");
    }
}

/// The first note of an inbound flow: what arrived, from where, and the app
/// that opened it when the inbound knows.
fn note_inbound(metadata: &Metadata) {
    if metadata.in_name.is_empty() {
        conn_note!(
            Connection,
            "TCP {} → {} via the {} inbound",
            metadata.source_address(),
            metadata.remote_address(),
            metadata.conn_type
        );
    } else {
        conn_note!(
            Connection,
            "TCP {} → {} via inbound {} ({})",
            metadata.source_address(),
            metadata.remote_address(),
            metadata.in_name,
            metadata.conn_type
        );
    }
    if !metadata.process.is_empty() {
        match metadata.uid {
            Some(uid) => conn_note!(Connection, "App: {} (uid {uid})", metadata.process),
            None => conn_note!(Connection, "App: {}", metadata.process),
        }
    } else if let Some(uid) = metadata.uid {
        conn_note!(Connection, "App: uid {uid}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::{ConnType, Network};
    use meow_proxy::DirectAdapter;

    fn metadata() -> Metadata {
        Metadata {
            network: Network::Tcp,
            conn_type: ConnType::Inner,
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        }
    }

    fn test_tunnel() -> crate::Tunnel {
        crate::Tunnel::new(Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            false,
        )))
    }

    struct TestHttps(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl meow_common::conn::HttpsHandler for TestHttps {
        fn matches(&self, _: &str, _: u16) -> bool {
            true
        }

        async fn serve(
            &self,
            _: &str,
            _: u16,
            client: &mut dyn meow_common::conn::ClientStream,
            _: Box<dyn ProxyConn>,
        ) -> std::io::Result<()> {
            use tokio::io::AsyncReadExt;
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut hello = [0; 8];
            client.read_exact(&mut hello).await?;
            assert_eq!(hello, [22, 3, 1, 0, 3, 1, 0, 0]);
            client.write_all(b"tls").await
        }
    }

    #[tokio::test]
    async fn https_probe_replays_split_prefixes_and_skips_non_forwarding_adapters() {
        use tokio::io::AsyncReadExt;
        let handler = Arc::new(TestHttps(Default::default()));
        let tunnel = test_tunnel();
        let raw = meow_config::parse_raw_yaml(
            r#"
proxies:
  - {name: Resolver, type: dns}
proxy-groups:
  - {name: Block, type: select, proxies: [REJECT]}
  - {name: Resolve, type: select, proxies: [Resolver]}
"#,
        )
        .unwrap();
        let proxies = meow_config::rebuild_from_raw(&raw).unwrap().proxies;
        let hello = [22, 3, 1, 0, 3, 1, 0, 0];
        let plain = b"GET / HTTP/1.1\r\n\r\n";
        for (route, request, split, expected) in [
            ("DIRECT", plain.as_slice(), 0, plain.as_slice()),
            ("DIRECT", plain.as_slice(), 3, plain.as_slice()),
            ("DIRECT", plain.as_slice(), plain.len(), plain.as_slice()),
            ("DIRECT", &hello, 2, b"tls"),
            ("DIRECT", &hello, hello.len(), b"tls"),
            ("REJECT", &hello, 8, b""),
            ("PASS-RULE", &hello, 8, b""),
            ("Block", &hello, 8, b""),
            ("Resolver", &hello, 8, b""),
            ("Resolve", &hello, 8, b""),
        ] {
            tunnel.update_routing_with_https(
                proxies.clone(),
                vec![rule(&format!("MATCH,{route}"))],
                Default::default(),
                Default::default(),
                Some(Arc::<TestHttps>::clone(&handler)),
            );
            let addr = echo_server().await;
            let meta = Metadata {
                conn_type: ConnType::Socks5,
                dst_ip: Some(addr.ip()),
                dst_port: addr.port(),
                ..metadata()
            };
            let (mut client, mut inbound) = tokio::io::duplex(128);
            client.write_all(&request[split..]).await.unwrap();
            client.shutdown().await.unwrap();
            tokio::time::timeout(
                std::time::Duration::from_secs(3),
                route_inbound_tcp(tunnel.inner(), &mut inbound, meta, &request[..split]),
            )
            .await
            .unwrap();
            drop(inbound);
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, expected, "{route}");
        }
        assert_eq!(handler.0.load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn https_probe_preserves_upload_after_server_fin() {
        check_server_first(&[]).await;
    }

    #[tokio::test]
    async fn https_probe_forwards_server_greeting_and_counts_each_byte_once() {
        check_server_first(b"hello").await;
    }

    async fn check_server_first(greeting: &[u8]) {
        use tokio::io::AsyncReadExt;
        let handler = Arc::new(TestHttps(Default::default()));
        let tunnel = test_tunnel();
        tunnel.update_routing_with_https(
            Default::default(),
            vec![rule("MATCH,DIRECT")],
            Default::default(),
            Default::default(),
            Some(Arc::<TestHttps>::clone(&handler)),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let meta = Metadata {
            dst_ip: Some(addr.ip()),
            dst_port: addr.port(),
            ..metadata()
        };
        let (mut client, mut inbound) = tokio::io::duplex(128);
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            if greeting.is_empty() {
                socket.shutdown().await.unwrap();
            } else {
                socket.write_all(greeting).await.unwrap();
            }
            let mut reply = Vec::new();
            socket.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"ok");
        };
        let user = async {
            if greeting.is_empty() {
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            } else {
                let mut bytes = vec![0; greeting.len()];
                client.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, greeting);
            }
            client.write_all(b"ok").await.unwrap();
            client.shutdown().await.unwrap();
        };
        let route = route_inbound_tcp(tunnel.inner(), &mut inbound, meta, &[]);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(route, server, user)
        })
        .await
        .unwrap();
        assert_eq!(handler.0.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(
            tunnel.inner().stats.snapshot(),
            (2, greeting.len() as meow_common::atomic::Int)
        );
    }

    #[tokio::test]
    async fn cold_reload_rejects_late_registration_and_cancels_earlier_registration() {
        let tunnel = test_tunnel();
        let inner = tunnel.inner();
        let late = inner.tcp_admission();
        let registered = inner
            .tcp_admission()
            .track(metadata(), "MATCH".into(), "".into(), smallvec![])
            .unwrap();

        assert_eq!(
            tunnel.reload_routing(
                Default::default(),
                vec![],
                Default::default(),
                None,
                Default::default()
            ),
            1
        );
        // Same configuration and mode across multiple reloads: a boolean
        // running flag (or config equality) must not admit the old decision.
        assert_eq!(
            tunnel.reload_routing(
                Default::default(),
                vec![],
                Default::default(),
                None,
                Default::default()
            ),
            0
        );
        assert!(late
            .track(metadata(), "MATCH".into(), "".into(), smallvec![])
            .is_none());
        assert!(registered
            .run_until_closed(async { "dial" })
            .await
            .is_none());

        let fresh = inner
            .tcp_admission()
            .track(metadata(), "MATCH".into(), "".into(), smallvec![])
            .unwrap();
        assert_eq!(fresh.run_until_closed(async { "dial" }).await, Some("dial"));
        assert_eq!(inner.stats.active_connection_count(), 1);
    }

    #[tokio::test]
    async fn headless_connections_skip_api_details_but_cold_reload_cancels_them() {
        let tunnel = test_tunnel();
        tunnel.statistics().set_headless();
        let inner = tunnel.inner();
        let guard = inner
            .tcp_admission()
            .track_named(
                &metadata(),
                "MATCH".into(),
                "".into(),
                &DirectAdapter::new(),
            )
            .unwrap();

        assert_eq!(tunnel.statistics().active_connection_count(), 0);
        assert_eq!(guard.id(), None);
        tunnel.statistics().record_upload(guard.counters(), 123);
        assert_eq!(tunnel.statistics().snapshot(), (123, 0));

        assert_eq!(
            tunnel.reload_routing(
                Default::default(),
                vec![],
                Default::default(),
                None,
                Default::default()
            ),
            1
        );
        assert!(guard
            .run_until_closed(async { panic!("closed headless flow started dialing") })
            .await
            .is_none());
        assert_eq!(
            tunnel.reload_routing(
                Default::default(),
                vec![],
                Default::default(),
                None,
                Default::default()
            ),
            0
        );
    }

    #[tokio::test]
    async fn headless_guard_drop_after_reload_keeps_new_connections_alive() {
        let tunnel = test_tunnel();
        let stats = tunnel.statistics();
        stats.set_headless();
        let old = tunnel
            .inner()
            .tcp_admission()
            .track_named(
                &metadata(),
                "MATCH".into(),
                "".into(),
                &DirectAdapter::new(),
            )
            .unwrap();
        assert_eq!(
            tunnel.reload_routing(
                Default::default(),
                vec![],
                Default::default(),
                None,
                Default::default()
            ),
            1
        );
        assert!(old.run_until_closed(async { "dial" }).await.is_none());

        // The old guard still owns the drained handle. A new registration
        // must remain independent until that guard finishes dropping.
        let fresh = tunnel
            .inner()
            .tcp_admission()
            .track_named(
                &metadata(),
                "MATCH".into(),
                "".into(),
                &DirectAdapter::new(),
            )
            .unwrap();
        let completed =
            ConnectionGuard::track(stats, metadata(), "MATCH".into(), "".into(), smallvec![]);
        assert_eq!(completed.id(), None);
        drop(completed);
        drop(old);

        assert_eq!(fresh.run_until_closed(async { "dial" }).await, Some("dial"));
        assert_eq!(stats.close_all_connections_counted(), 1);
        assert!(fresh.run_until_closed(async { "dial" }).await.is_none());
        drop(fresh);
        assert_eq!(stats.close_all_connections_counted(), 0);
    }

    /// Leaf stub for the route map: a name plus the `AdapterType` a
    /// built leaf would report — enough for `track_named`'s chain and the
    /// reload's dns-leaf filter.
    struct TypedLeaf {
        name: &'static str,
        ty: meow_common::AdapterType,
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for TypedLeaf {
        fn name(&self) -> &str {
            self.name
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            self.ty
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            Err(meow_common::MeowError::NotSupported("stub".to_string()))
        }
        async fn dial_udp(
            &self,
            _metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported("stub".to_string()))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            static H: std::sync::OnceLock<meow_common::ProxyHealth> = std::sync::OnceLock::new();
            H.get_or_init(meow_common::ProxyHealth::new)
        }
    }

    impl Proxy for TypedLeaf {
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

    #[tokio::test]
    async fn mode_retires_both_orders() {
        use meow_common::TunnelMode::{Direct, Rule};
        for headless in [false, true] {
            let tunnel = test_tunnel();
            if headless {
                tunnel.statistics().set_headless();
            }
            let inner = tunnel.inner();
            tunnel.set_mode(Direct);
            fn register(ticket: TcpAdmission<'_>) -> Option<ConnectionGuard<'_>> {
                ticket.track(metadata(), "MATCH".into(), "".into(), smallvec![])
            }
            let original = inner.tcp_admission();
            for mode in [Rule, Direct, Direct] {
                let early = register(inner.tcp_admission()).unwrap();
                let late = inner.tcp_admission();
                assert_eq!(tunnel.set_mode_and_retire_flows(mode), (1, 0));
                assert_eq!(tunnel.mode(), mode);
                assert!(early.run_until_closed(async {}).await.is_none());
                assert!(register(late).is_none(), "headless={headless}, mode={mode}");
            }
            assert!(register(original).is_none());
            assert!(register(inner.tcp_admission()).is_some());
        }
    }

    #[tokio::test]
    async fn outbound_flush_retires_both_orders_and_spares_dns() {
        use crate::tunnel::TrackedTcp;
        for headless in [false, true] {
            let tunnel = test_tunnel();
            if headless {
                tunnel.statistics().set_headless();
            }
            let dns = Arc::new(TypedLeaf {
                name: "dns-out",
                ty: meow_common::AdapterType::Dns,
            });
            tunnel.update_proxies(
                [(dns.name().into(), Arc::clone(&dns) as Arc<dyn Proxy>)].into(),
                Default::default(),
            );
            let inner = tunnel.inner();
            let pipe = inner
                .tcp_admission()
                .track_named(&metadata(), "MATCH".into(), "".into(), dns.as_ref())
                .unwrap();
            let early = inner
                .tcp_admission()
                .track(metadata(), "MATCH".into(), "".into(), smallvec![])
                .unwrap();
            let late = inner.tcp_admission();
            let flush = tunnel.flush_for_outbound_interface_change(TrackedTcp::Cancel, []);
            assert_eq!(flush.tcp, 1);
            assert!(early.run_until_closed(async {}).await.is_none());
            assert!(pipe.run_until_closed(async {}).await.is_some());
            assert!(late
                .track_named(
                    &metadata(),
                    "MATCH".into(),
                    "".into(),
                    inner.direct.as_ref()
                )
                .is_none());

            let fresh = inner.tcp_admission();
            tunnel.flush_for_outbound_interface_change(TrackedTcp::AlreadyCancelled, []);
            assert!(fresh
                .track(metadata(), "MATCH".into(), "".into(), smallvec![])
                .is_some());
        }
    }

    /// A flow committed to a `type: dns` leaf survives a cold reload on
    /// BOTH tracking paths: its conn is an in-process pipe that re-reads
    /// the shared resolver cell per query — the swap itself cannot
    /// strand it. An ordinary leaf's flow is still cancelled, and the
    /// dns-committed flow closes once the leaf is retyped or dropped from
    /// the new map (issue #974 review).
    #[tokio::test]
    async fn cold_reload_spares_dns_leaf_flows() {
        for headless in [false, true] {
            let tunnel = test_tunnel();
            if headless {
                tunnel.statistics().set_headless();
            }
            let inner = tunnel.inner();
            let dns_leaf = TypedLeaf {
                name: "dns-out",
                ty: meow_common::AdapterType::Dns,
            };
            let node = TypedLeaf {
                name: "node",
                ty: meow_common::AdapterType::Socks5,
            };
            let dns_flow = inner
                .tcp_admission()
                .track_named(&metadata(), "MATCH".into(), "".into(), &dns_leaf)
                .unwrap();
            let node_flow = inner
                .tcp_admission()
                .track_named(&metadata(), "MATCH".into(), "".into(), &node)
                .unwrap();

            let map: std::collections::HashMap<SmolStr, Arc<dyn Proxy>> =
                std::collections::HashMap::from([
                    (
                        "dns-out".into(),
                        Arc::new(TypedLeaf {
                            name: "dns-out",
                            ty: meow_common::AdapterType::Dns,
                        }) as Arc<dyn Proxy>,
                    ),
                    (
                        "node".into(),
                        Arc::new(TypedLeaf {
                            name: "node",
                            ty: meow_common::AdapterType::Socks5,
                        }) as Arc<dyn Proxy>,
                    ),
                ]);
            assert_eq!(
                tunnel.reload_routing(map, vec![], Default::default(), None, Default::default()),
                1,
                "headless={headless}: only the ordinary flow cancels"
            );
            assert!(node_flow.run_until_closed(async { "dial" }).await.is_none());
            assert_eq!(
                dns_flow.run_until_closed(async { "dial" }).await,
                Some("dial"),
                "headless={headless}: the dns-committed flow rides through"
            );

            // Same name retyped — it is no longer a dns leaf, so the
            // exemption ends and the flow closes like any other.
            let retyped: std::collections::HashMap<SmolStr, Arc<dyn Proxy>> =
                std::collections::HashMap::from([(
                    "dns-out".into(),
                    Arc::new(TypedLeaf {
                        name: "dns-out",
                        ty: meow_common::AdapterType::Socks5,
                    }) as Arc<dyn Proxy>,
                )]);
            assert_eq!(
                tunnel.reload_routing(
                    retyped,
                    vec![],
                    Default::default(),
                    None,
                    Default::default()
                ),
                1,
                "headless={headless}: a retyped leaf loses the exemption"
            );
            assert!(dns_flow
                .run_until_closed(async { panic!("closed flow must not dial") })
                .await
                .is_none());
        }
    }

    #[tokio::test]
    async fn concurrent_registration_cannot_escape_cold_reload() {
        for headless in [false, true] {
            let tunnel = test_tunnel();
            if headless {
                tunnel.statistics().set_headless();
            }
            for _ in 0..64 {
                let start = std::sync::Barrier::new(2);
                let admission = tunnel.inner().tcp_admission();
                // Race registration against closure on actual threads. Both
                // registries must reject the insert or close the exact handle.
                let guard = std::thread::scope(|scope| {
                    let registration = scope.spawn(|| {
                        start.wait();
                        admission.track_named(
                            &metadata(),
                            "MATCH".into(),
                            "".into(),
                            &DirectAdapter::new(),
                        )
                    });
                    start.wait();
                    tunnel.reload_routing(
                        Default::default(),
                        vec![],
                        Default::default(),
                        None,
                        Default::default(),
                    );
                    registration.join().unwrap()
                });
                if let Some(guard) = guard.as_ref() {
                    assert!(guard.run_until_closed(async { "dial" }).await.is_none());
                }
                // Check both maps before Drop could mask a missed drain.
                assert_eq!(tunnel.statistics().close_all_connections_counted(), 0);
                assert_eq!(tunnel.statistics().active_connection_count(), 0);
            }
        }
    }

    #[tokio::test]
    async fn close_before_first_poll_does_not_start_dial() {
        let stats = Statistics::new();
        let guard =
            ConnectionGuard::track(&stats, metadata(), "MATCH".into(), "".into(), smallvec![]);
        stats.close_connection(guard.id().expect("full tracking has an API ID"));
        assert!(guard
            .run_until_closed(async { panic!("closed connection started dialing") })
            .await
            .is_none());
    }

    #[tokio::test]
    async fn close_cancels_pending_future_and_drops_its_resources() {
        let stats = Statistics::new();
        let guard =
            ConnectionGuard::track(&stats, metadata(), "MATCH".into(), "".into(), smallvec![]);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let pending = guard.run_until_closed(async move {
            let _resource = tx;
            std::future::pending::<()>().await;
        });
        let close = async {
            tokio::task::yield_now().await;
            stats.close_connection(guard.id().expect("full tracking has an API ID"));
        };
        let (result, ()) = tokio::join!(pending, close);
        assert!(result.is_none());
        assert!(rx.await.is_err(), "cancelled future must release resources");
    }

    #[tokio::test]
    async fn close_all_counts_requests_and_cancels_each_connection() {
        let stats = Statistics::new();
        let first =
            ConnectionGuard::track(&stats, metadata(), "MATCH".into(), "".into(), smallvec![]);
        let second =
            ConnectionGuard::track(&stats, metadata(), "MATCH".into(), "".into(), smallvec![]);
        let completed =
            ConnectionGuard::track(&stats, metadata(), "MATCH".into(), "".into(), smallvec![]);
        drop(completed);

        assert_eq!(stats.close_all_connections_counted(), 2);
        assert_eq!(stats.active_connection_count(), 0);
        assert_eq!(stats.close_all_connections_counted(), 0);
        assert!(first
            .run_until_closed(async { panic!("first closed connection started dialing") })
            .await
            .is_none());
        assert!(second
            .run_until_closed(async { panic!("second closed connection started dialing") })
            .await
            .is_none());
    }

    #[test]
    fn guard_removes_entry_on_drop() {
        let stats = Statistics::new();
        {
            let _g = ConnectionGuard::track(
                &stats,
                metadata(),
                SmolStr::new_static("DOMAIN"),
                SmolStr::new_static("example.com"),
                smallvec![],
            );
            assert_eq!(stats.active_connection_count(), 1, "entry tracked");
        }
        assert_eq!(
            stats.active_connection_count(),
            0,
            "entry removed when guard goes out of scope"
        );
    }

    #[test]
    fn guard_removes_entry_on_unwind() {
        let stats = Statistics::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = ConnectionGuard::track(
                &stats,
                metadata(),
                SmolStr::new_static("DOMAIN"),
                SmolStr::new_static("example.com"),
                smallvec![],
            );
            assert_eq!(stats.active_connection_count(), 1);
            panic!("simulating mid-relay abort");
        }));
        assert!(result.is_err(), "panic must propagate");
        assert_eq!(
            stats.active_connection_count(),
            0,
            "entry removed even when the holding scope unwinds"
        );
    }

    #[test]
    fn multiple_guards_independent() {
        let stats = Statistics::new();
        let g1 = ConnectionGuard::track(
            &stats,
            metadata(),
            SmolStr::new_static("DOMAIN"),
            SmolStr::new_static("a"),
            smallvec![],
        );
        let g2 = ConnectionGuard::track(
            &stats,
            metadata(),
            SmolStr::new_static("DOMAIN"),
            SmolStr::new_static("b"),
            smallvec![],
        );
        assert_eq!(stats.active_connection_count(), 2);
        drop(g1);
        assert_eq!(stats.active_connection_count(), 1);
        drop(g2);
        assert_eq!(stats.active_connection_count(), 0);
    }

    /// `/connections` names the app that opened a flow when the inbound
    /// knows it (an Android VPN asks the system per flow): registering the
    /// flow must not drop it.
    #[tokio::test]
    async fn tracked_connection_keeps_the_inbound_supplied_owner() {
        let tunnel = test_tunnel();
        let meta = Metadata {
            process: "com.example.maps".into(),
            process_path: "/opt/maps/bin/maps".into(),
            uid: Some(10_123),
            ..metadata()
        };
        let guard = tunnel
            .inner()
            .tcp_admission()
            .track_named(
                &meta,
                "PROCESS-NAME".into(),
                "com.example.maps".into(),
                &DirectAdapter::new(),
            )
            .unwrap();
        let id = guard.id().unwrap();
        let tracked = tunnel
            .statistics()
            .active_connections()
            .into_iter()
            .find(|c| c.id == id)
            .unwrap();
        assert_eq!(tracked.metadata.process, "com.example.maps");
        assert_eq!(tracked.metadata.process_path, "/opt/maps/bin/maps");
        assert_eq!(tracked.metadata.uid, Some(10_123));
    }

    fn noted_tunnel(rules: Vec<Box<dyn meow_common::Rule>>) -> crate::Tunnel {
        let tunnel = test_tunnel();
        tunnel.update_routing(
            Default::default(),
            rules,
            Default::default(),
            Default::default(),
        );
        tunnel.set_connection_notes(true);
        tunnel
    }

    fn rule(line: &str) -> Box<dyn meow_common::Rule> {
        meow_rules::parse_rule(line, &meow_rules::ParserContext::default()).unwrap()
    }

    /// Drive one flow through `route_inbound_tcp`; the client half sends
    /// `ping`, half-closes and reads until EOF.
    async fn route_one(tunnel: &crate::Tunnel, meta: Metadata) {
        let (mut client, mut inbound) = tokio::io::duplex(1024);
        let client_task = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            // The tunnel drops the inbound at once when routing or the dial
            // fails, so these may see a broken pipe.
            let _ = client.write_all(b"ping").await;
            let _ = client.shutdown().await;
            let mut echoed = Vec::new();
            let _ = client.read_to_end(&mut echoed).await;
            echoed
        });
        route_inbound_tcp(tunnel.inner(), &mut inbound, meta, &[]).await;
        drop(inbound);
        client_task.await.unwrap();
    }

    /// A one-shot TCP echo server on loopback.
    async fn echo_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            socket.read_to_end(&mut buf).await.unwrap();
            socket.write_all(&buf).await.unwrap();
        });
        addr
    }

    /// A bare socket inbound relayed to DIRECT moves its bulk in the
    /// kernel: both directions open a splice pipe, and the echo comes back
    /// intact.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn socket_inbound_to_direct_is_spliced() {
        use crate::relay::splice::OPENED;
        use tokio::io::AsyncReadExt;
        const LEN: usize = 1 << 20;

        let tunnel = test_tunnel();
        tunnel.update_routing(
            Default::default(),
            vec![rule("MATCH,DIRECT")],
            Default::default(),
            Default::default(),
        );
        let server = echo_server().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, inbound) = tokio::join!(
            tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (mut client, mut inbound) = (client.unwrap(), inbound.unwrap().0);
        let before = OPENED.with(std::cell::Cell::get);

        let sent: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let client_side = async {
            let (mut rd, mut wr) = client.split();
            let send = async {
                wr.write_all(&sent).await.unwrap();
                wr.shutdown().await.unwrap();
            };
            let mut echoed = Vec::new();
            let ((), read) = tokio::join!(send, rd.read_to_end(&mut echoed));
            read.unwrap();
            echoed
        };
        let meta = Metadata {
            dst_ip: Some(server.ip()),
            dst_port: server.port(),
            ..metadata()
        };
        let ((), echoed) = tokio::join!(
            route_inbound_tcp(tunnel.inner(), &mut inbound, meta, &[]),
            client_side
        );

        assert!(echoed == sent, "echoed bytes differ");
        assert_eq!(OPENED.with(std::cell::Cell::get) - before, 2);
    }

    fn only_closed_notes(tunnel: &crate::Tunnel) -> Vec<String> {
        let closed = tunnel.statistics().recently_closed();
        assert_eq!(closed.len(), 1, "one closed connection expected");
        assert!(closed[0].closed);
        closed[0].notes.get().unwrap().texts()
    }

    #[tokio::test]
    async fn notes_trace_a_relayed_connection_from_accept_to_close() {
        let tunnel = noted_tunnel(vec![rule("MATCH,DIRECT")]);
        let server = echo_server().await;
        let meta = Metadata {
            network: meow_common::Network::Tcp,
            conn_type: ConnType::Inner,
            src_ip: Some("10.0.0.2".parse().unwrap()),
            src_port: 5555,
            dst_ip: Some(server.ip()),
            dst_port: server.port(),
            process: "com.example.app".into(),
            uid: Some(10_001),
            ..Default::default()
        };
        route_one(&tunnel, meta).await;

        let notes = only_closed_notes(&tunnel);
        assert_eq!(
            notes[0],
            format!("TCP 10.0.0.2:5555 → {server} via the Inner inbound")
        );
        assert_eq!(notes[1], "App: com.example.app (uid 10001)");
        assert_eq!(notes[2], "Matched rule #1 MATCH → DIRECT");
        assert_eq!(notes[3], format!("Dialing {server} via DIRECT (Direct)"));
        assert!(notes[4].starts_with("Connected in "), "{notes:?}");
        assert_eq!(notes[5], "Closed: 4 B up, 4 B down");
        assert_eq!(notes.len(), 6, "{notes:?}");
    }

    #[tokio::test]
    async fn notes_are_off_unless_enabled() {
        let tunnel = test_tunnel();
        tunnel.update_routing(
            Default::default(),
            vec![rule("MATCH,DIRECT")],
            Default::default(),
            Default::default(),
        );
        let server = echo_server().await;
        let meta = Metadata {
            dst_ip: Some(server.ip()),
            dst_port: server.port(),
            ..metadata()
        };
        route_one(&tunnel, meta).await;
        assert!(tunnel.statistics().recently_closed().is_empty());
    }

    fn assert_no_path_token_leak(text: &str) {
        const PATH_TOKEN: &str = "q7X9vB2mK8pR4tZ6nL3w";
        assert!(
            !text.contains(PATH_TOKEN),
            "the diagnostic leaks the full path query credential: {text}"
        );
        for window in PATH_TOKEN.as_bytes().windows(4) {
            let fragment = std::str::from_utf8(window).unwrap();
            assert!(
                !text.contains(fragment),
                "the diagnostic leaks fragment {fragment:?} of the path query credential: {text}"
            );
        }
    }

    /// A malformed GOST path becomes the dead placeholder's dial reason.
    /// Drive the real routing entry, not the adapter directly: both the
    /// tunnel's dial WARN and the connection's closing Dial note must carry
    /// the field failure without the query credential (codex r4).
    #[test]
    fn gost_path_dial_warn_and_note_never_carry_query_credential() {
        const PATH_TOKEN: &str = "q7X9vB2mK8pR4tZ6nL3w";
        let yaml = format!(
            "connection-notes: true\nproxies:\n  - name: gost-path\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: ordinary-password\n    plugin: gost-plugin\n    plugin-opts: \"mode=websocket;path=/ws?token={PATH_TOKEN}&label=bad value\"\nrules:\n  - MATCH,gost-path\n"
        );
        let logs = capture_info(async {
            let raw: meow_config::raw::RawConfig = serde_saphyr::from_str(&yaml).unwrap();
            let rebuilt = meow_config::rebuild_from_raw(&raw).unwrap();
            let tunnel = test_tunnel();
            tunnel.update_routing(
                rebuilt.proxies,
                rebuilt.rules,
                Default::default(),
                Default::default(),
            );
            tunnel.set_connection_notes(true);
            let meta = Metadata {
                host: "gost-target.test".into(),
                dst_port: 443,
                ..metadata()
            };
            route_one(&tunnel, meta).await;

            let notes = only_closed_notes(&tunnel).join("\n");
            assert!(
                notes.contains("Dialing gost-target.test:443 via gost-path"),
                "the routed flow must dial the dead node, not slide past it: {notes}"
            );
            let failure = notes
                .lines()
                .find(|line| line.starts_with("Failed after "))
                .unwrap_or_else(|| panic!("the failed dial must close with a Dial note: {notes}"));
            assert!(failure.contains("invalid configuration"), "{notes}");
            assert!(
                failure.contains("'path' contains an invalid character"),
                "{notes}"
            );
            assert_no_path_token_leak(&notes);
        });
        assert!(
            logs.contains("proxies: 'gost-path' failed to parse"),
            "the build warning must be present: {logs}"
        );
        assert!(
            logs.contains("dial error using gost-path"),
            "the routed dial warning must be present: {logs}"
        );
        assert_no_path_token_leak(&logs);
    }

    /// Run `f` on a current-thread runtime and return what it logged at
    /// INFO and above. `with_default` is thread-local, so parallel tests in
    /// this binary don't see each other's lines; see
    /// [`crate::install_capture_fallback`] for the process-wide part.
    fn capture_info(f: impl std::future::Future<Output = ()>) -> String {
        crate::install_capture_fallback();
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
            type Writer = Sink;
            fn make_writer(&'a self) -> Sink {
                self.clone()
            }
        }
        let sink = Sink(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(f);
        });
        let captured = sink.0.lock().unwrap();
        String::from_utf8_lossy(&captured).into_owned()
    }

    /// The per-connection `match` line puts a payload-less rule's target in
    /// the parentheses, the way `MATCH,DIRECT` reads in the config, rather
    /// than leaving them empty; a rule with a payload shows the payload.
    #[test]
    fn match_log_line_names_the_target_of_a_rule_without_payload() {
        let logs = capture_info(async {
            let tunnel = test_tunnel();
            tunnel.update_routing(
                Default::default(),
                vec![
                    rule("DOMAIN-SUFFIX,cats.invalid,DIRECT"),
                    rule("MATCH,DIRECT"),
                ],
                Default::default(),
                Default::default(),
            );
            for host in ["cats.invalid", "dogs.invalid"] {
                let meta = Metadata {
                    host: host.into(),
                    ..metadata()
                };
                route_one(&tunnel, meta).await;
            }
            // No rules at all: the tunnel's own fallback decision.
            let meta = Metadata {
                host: "birds.invalid".into(),
                ..metadata()
            };
            route_one(&test_tunnel(), meta).await;
        });
        for line in [
            "cats.invalid:443 match DomainSuffix(cats.invalid) using DIRECT",
            "dogs.invalid:443 match Match(DIRECT) using DIRECT",
            "birds.invalid:443 match Final(DIRECT) using DIRECT",
        ] {
            assert!(logs.contains(line), "no {line:?} in:\n{logs}");
        }
    }

    /// A group target names the member the flow dials through in brackets,
    /// as upstream's `Chain.String()` does: the outer group and the final
    /// member, so `Proxy → Auto → DIRECT` logs `Proxy[DIRECT]`. The rule
    /// part keeps the rule's own target.
    #[test]
    fn match_log_line_names_the_member_a_group_dials_through() {
        let logs = capture_info(async {
            let tunnel = test_tunnel();
            let mut proxies = meow_config::rebuild_from_raw(&Default::default())
                .unwrap()
                .proxies;
            let direct = Arc::clone(&proxies["DIRECT"]);
            let auto: Arc<dyn meow_common::Proxy> =
                Arc::new(meow_proxy::SelectorGroup::new("Auto", vec![direct]));
            proxies.insert("Auto".into(), Arc::clone(&auto));
            proxies.insert(
                "Proxy".into(),
                Arc::new(meow_proxy::SelectorGroup::new("Proxy", vec![auto])),
            );
            tunnel.update_routing(
                proxies,
                vec![rule("DOMAIN-SUFFIX,cats.invalid,Proxy"), rule("MATCH,Auto")],
                Default::default(),
                Default::default(),
            );
            for host in ["cats.invalid", "dogs.invalid"] {
                let meta = Metadata {
                    host: host.into(),
                    ..metadata()
                };
                route_one(&tunnel, meta).await;
            }
        });
        for line in [
            "cats.invalid:443 match DomainSuffix(cats.invalid) using Proxy[DIRECT]",
            "dogs.invalid:443 match Match(Auto) using Auto[DIRECT]",
        ] {
            assert!(logs.contains(line), "no {line:?} in:\n{logs}");
        }
    }

    /// The case that motivated notes: an IP rule needs the destination IP,
    /// the lookup finds nothing, and the flow falls through to MATCH.
    #[tokio::test]
    async fn notes_show_an_ip_rule_whose_lookup_found_nothing() {
        let tunnel = noted_tunnel(vec![
            rule("IP-CIDR,10.0.0.0/8,DIRECT"),
            rule("MATCH,DIRECT"),
        ]);
        let meta = Metadata {
            host: "notes.invalid".into(),
            ..metadata()
        };
        route_one(&tunnel, meta).await;

        let notes = only_closed_notes(&tunnel);
        let at = |prefix: &str| {
            notes
                .iter()
                .position(|note| note.starts_with(prefix))
                .unwrap_or_else(|| panic!("no note starting {prefix:?} in {notes:?}"))
        };
        let needs = at("Rule #1 IP-CIDR,10.0.0.0/8 needs the destination IP");
        let failed = at("No address for notes.invalid after ");
        let matched = at("Matched rule #2 MATCH → DIRECT");
        let dial_failed = at("Failed after ");
        assert!(needs < failed && failed < matched && matched < dial_failed);
    }

    #[tokio::test]
    async fn notes_name_the_host_behind_a_fake_ip() {
        use meow_dns::Resolver;
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::FakeIp,
            meow_trie::DomainTrie::new(),
            false,
            true,
        );
        let pool = meow_dns::Pool::new(
            "198.18.0.0/16".parse().unwrap(),
            Arc::new(meow_dns::MemoryStore::new(16)),
        )
        .unwrap();
        resolver.set_fakeip_v4(Arc::new(pool));
        let resolver = Arc::new(resolver);
        let fake = resolver.lookup_ipv4("notes.test").await.unwrap();
        let tunnel = crate::Tunnel::new(resolver);
        tunnel.update_routing(
            Default::default(),
            vec![rule("MATCH,DIRECT")],
            Default::default(),
            Default::default(),
        );
        tunnel.set_connection_notes(true);
        let meta = Metadata {
            host: SmolStr::default(),
            dst_ip: Some(fake),
            ..metadata()
        };
        route_one(&tunnel, meta).await;

        let notes = only_closed_notes(&tunnel);
        assert!(
            notes.contains(&format!("Fake IP {fake} maps to notes.test")),
            "{notes:?}"
        );
    }

    /// A failed dial names the node behind the rule's group, not only the
    /// group; a leaf target is named once.
    #[test]
    fn dial_error_names_the_node_a_group_dialed_through() {
        let logs = capture_info(async {
            let raw: meow_config::raw::RawConfig = serde_saphyr::from_str(
                "proxies:
  - {name: HK-01, type: socks5, server: 127.0.0.1, port: 1}
  - {name: JP-01, type: socks5, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: Auto, type: fallback, proxies: [HK-01, JP-01], url: 'http://probe.test/204', interval: 300}
  - {name: Proxy, type: select, proxies: [Auto, JP-01]}
",
            )
            .unwrap();
            let proxies = meow_config::rebuild_from_raw(&raw).unwrap().proxies;
            let tunnel = test_tunnel();
            tunnel.update_routing(
                proxies.clone(),
                vec![
                    rule("DOMAIN,leaf.invalid,JP-01"),
                    Box::new(meow_rules::final_rule::FinalRule::new("Proxy")),
                ],
                Default::default(),
                Default::default(),
            );
            for host in ["group.invalid", "leaf.invalid"] {
                let meta = Metadata {
                    host: host.into(),
                    ..metadata()
                };
                route_one(&tunnel, meta).await;
            }
        });
        assert!(
            logs.contains("group.invalid:443 dial error using Proxy → HK-01: "),
            "{logs}"
        );
        assert!(
            logs.contains("leaf.invalid:443 dial error using JP-01: "),
            "{logs}"
        );
    }

    /// Route through the tunnel and register the flow the way
    /// `route_inbound_tcp` does, returning the API-visible chain.
    async fn tracked_chain(tunnel: &crate::Tunnel) -> Vec<String> {
        let meta = metadata();
        let target = tunnel.inner().resolve_proxy(&meta).await.unwrap();
        let guard = tunnel
            .inner()
            .tcp_admission()
            .track_named(
                &meta,
                target.rule_name,
                target.rule_payload,
                target.adapter.as_ref(),
            )
            .unwrap();
        let id = guard.id().unwrap();
        tunnel
            .statistics()
            .active_connections()
            .into_iter()
            .find(|c| c.id == id)
            .unwrap()
            .chains
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// `/connections` `chains` names the member every group on the path
    /// picked, leaf first like upstream — not just the rule's group, which
    /// left a dashboard unable to tell which node a flow actually uses.
    #[tokio::test]
    async fn tracked_chain_names_each_group_selection_leaf_first() {
        let raw: meow_config::raw::RawConfig = serde_saphyr::from_str(
            "proxies:
  - {name: HK-01, type: socks5, server: 127.0.0.1, port: 1}
  - {name: JP-01, type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: Auto, type: fallback, proxies: [HK-01, JP-01], url: 'http://probe.test/204', interval: 300}
  - {name: RR, type: load-balance, strategy: round-robin, proxies: [HK-01, JP-01], url: 'http://probe.test/204', interval: 300}
  - {name: Proxy, type: select, proxies: [Auto, RR, DIRECT]}
",
        )
        .unwrap();
        let proxies = meow_config::rebuild_from_raw(&raw).unwrap().proxies;
        let tunnel = test_tunnel();
        tunnel.update_routing(
            proxies.clone(),
            vec![Box::new(meow_rules::final_rule::FinalRule::new("Proxy"))],
            Default::default(),
            Default::default(),
        );

        // Nested groups: Selector -> Fallback -> first alive leaf.
        assert_eq!(tracked_chain(&tunnel).await, ["HK-01", "Auto", "Proxy"]);
        proxies["HK-01"].health().set_alive(false);
        assert_eq!(tracked_chain(&tunnel).await, ["JP-01", "Auto", "Proxy"]);

        // Round-robin: recording peeks, so registering the flow does not
        // rotate the group, and the recorded member is the one the dial's
        // committing pick then takes.
        let selector = proxies["Proxy"].selection().unwrap();
        selector.set("RR").await.unwrap();
        let first = tracked_chain(&tunnel).await;
        assert_eq!(first[1..], ["RR", "Proxy"]);
        assert_eq!(tracked_chain(&tunnel).await, first, "peek must not rotate");
        let dialed = proxies["RR"].unwrap_proxy(&metadata(), true).unwrap();
        assert_eq!(dialed.name(), first[0]);

        // A leaf selection records just the leaf behind the group.
        selector.set("DIRECT").await.unwrap();
        assert_eq!(tracked_chain(&tunnel).await, ["DIRECT", "Proxy"]);
    }

    /// The traffic ledger asks the leaf a flow's groups pick for the
    /// member carrying its `dialer-proxy` hop, and that member follows the
    /// front's own pick.
    #[tokio::test]
    async fn the_dialer_hop_is_the_leafs_front_member() {
        let raw: meow_config::raw::RawConfig = serde_saphyr::from_str(
            "proxies:
  - {name: daniel, type: socks5, server: 192.0.2.1, port: 1080, dialer-proxy: fast}
  - {name: HK-01, type: socks5, server: 127.0.0.1, port: 1}
  - {name: HK-02, type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: fast, type: select, proxies: [HK-01, HK-02]}
  - {name: Proxy, type: select, proxies: [daniel, HK-01]}
",
        )
        .unwrap();
        let built = meow_config::rebuild_from_raw(&raw).unwrap();
        let proxies = built.proxies;
        let hop =
            || dialer_hop(proxies["Proxy"].as_ref(), &metadata()).map(|hop| hop.name().to_owned());
        assert_eq!(hop().as_deref(), Some("HK-01"));
        proxies["fast"]
            .selection()
            .unwrap()
            .set("HK-02")
            .await
            .unwrap();
        assert_eq!(hop().as_deref(), Some("HK-02"));
        proxies["Proxy"]
            .selection()
            .unwrap()
            .set("HK-01")
            .await
            .unwrap();
        assert_eq!(hop(), None);
        drop(built.dialer_registry);
    }
}
