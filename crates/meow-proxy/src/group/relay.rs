//! Relay proxy group (M1.C-2) — chains multiple outbounds in sequence.
//!
//! Traffic flow: `client → proxy[0] → proxy[1] → … → proxy[N-1] → target`.
//!
//! # Dial algorithm
//!
//! - `proxy[0]`: `dial_tcp(meta_for_proxy[1])` — real TCP connect targeting the
//!   next hop's address.
//! - `proxy[1..N-2]`: `connect_over(stream, meta_for_proxy[i+1])` — proxy-level
//!   CONNECT tunnel through the already-established stream.
//! - `proxy[N-1]`: `connect_over(stream, final_target)` — final hop connects to
//!   the actual target.
//!
//! Nested relay-of-relay works at any chain position: `flatten_hops` splices
//! a nested `RelayGroup`'s resolved members into the outer chain in place, so
//! the preceding hop dials the inner chain's entry point and each inner member
//! runs `connect_over` like any other hop.
//!
//! # UDP
//!
//! UDP does not chain yet. `ProxyAdapter` has no way to hand a hop a dialer
//! at dial time (upstream's `ListenPacketWithDialer`), so the relay cannot
//! run the exit's datagram protocol through the hops before it; only
//! `dialer-proxy` injects a dialer, and it does so when the config is
//! parsed. After flattening, DIRECT/COMPATIBLE hops are dropped as upstream
//! does — except a `dialer-proxy` wrapper at the *entry* position, which
//! `flatten_hops` preserves at hop 0 so TCP traverses its configured
//! front. Although its `adapter_type()` delegates to the inner and reads
//! `Direct` when the inner is transparent, it counts as a proxy hop for
//! UDP routing anyway to prevent split-path bypass: `relay:
//! [dialer-proxy, exit]` must fail closed rather than send the exit's
//! UDP past the front TCP traverses (issue #971). At any other
//! position the wrapper is a `connect_over` no-op and stays ignored. The
//! proxy hops that remain decide where UDP goes:
//!
//! - none: the chain is a direct path, and a DIRECT hop sends the UDP;
//! - one: that hop is the exit and sends the UDP itself, so
//!   `[DIRECT, ss]` exits at `ss` exactly like its TCP;
//! - two or more: `dial_udp` fails closed with `UdpNotSupported`. UDP must
//!   never leave through any hop other than the exit.
//!
//! `support_udp` gives the same answer from a non-touching peek, so the rule
//! engine skips a UDP rule that targets an unchainable relay, as upstream's
//! `SupportUDP` check does. Running the exit's datagrams through the hops
//! before it — upstream's `ListenPacketWithDialer` composition — remains
//! the follow-up. Until then, `dialer-proxy` on the exit node chains its
//! UDP: Shadowsocks and SOCKS5 open their association through the front's
//! own UDP relay, and Trojan, VLESS, Snell and mux sessions carry UDP
//! inside the chained TCP stream.
//!
//! upstream: adapter/outbound/relay.go

use super::dialer_proxy::DialerProxyAdapter;
use async_trait::async_trait;
use meow_common::traffic::ProxyTrafficSource;
use meow_common::{
    AdapterType, GroupDisplay, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use smol_str::SmolStr;
use std::sync::Arc;
use tracing::{debug, warn};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Build a `Metadata` that targets the given proxy's `server:port`.
///
/// `proxy.addr()` returns `"host:port"` for all adapter types; we parse it
/// here rather than adding a separate port accessor to the trait.
///
/// Note: `rfind(':')` is intentional — it correctly handles IPv6 literal
/// addresses (e.g. `[2001:db8::1]:1080`) by splitting at the *last* colon,
/// so the port is always the suffix after the rightmost colon.
fn metadata_for_proxy(proxy: &Arc<dyn Proxy>, internal: bool) -> Metadata {
    let addr = proxy.addr();
    // IP literals land in `dst_ip` so the preceding hop encodes a typed
    // address (ATYP 1/4, SocksAddr::Ip) rather than a domain name that
    // happens to look like one.  `conn_type` is explicit `Inner`:
    // `Metadata::default()` yields `ConnType::Http`, but this is an internal
    // chained dial — rules, /connections, and stats must not classify it as
    // an HTTP inbound.  Same rule `ProxyDialer::dial` applies (review B2).
    //
    // `internal` carries the connection's usage-accounting marker through
    // the rebuild — when hop N is itself `dialer-proxy`-chained to a lazy
    // front hop, a housekeeping relay (probe/fetch) must not count as use
    // of that group.
    let (host, port) = if let Some(colon) = addr.rfind(':') {
        (
            &addr[..colon],
            addr[colon + 1..].parse::<u16>().unwrap_or(0),
        )
    } else {
        // Addr with no port (e.g. DIRECT ""). Relay treats it as port 0;
        // DIRECT's connect_over ignores the metadata anyway.
        (addr, 0)
    };
    // `metadata_ip_literal` also folds the bracketed form so
    // `[2001:db8::1]` parses as an IpAddr too (issue #701).
    match meow_common::metadata_ip_literal(host) {
        Some(ip) => Metadata {
            network: meow_common::Network::Tcp,
            conn_type: meow_common::ConnType::Inner,
            dst_ip: Some(ip),
            dst_port: port,
            internal,
            ..Default::default()
        },
        None => Metadata {
            network: meow_common::Network::Tcp,
            conn_type: meow_common::ConnType::Inner,
            host: host.into(),
            dst_port: port,
            internal,
            ..Default::default()
        },
    }
}

/// DIRECT and COMPATIBLE hops add nothing to a chain: they pass the
/// preceding hop's stream through unchanged. Upstream `relay.go` drops
/// `C.Direct`/`C.Compatible` from the chain for the same reason.
fn is_transparent_hop(proxy: &Arc<dyn Proxy>) -> bool {
    matches!(
        proxy.adapter_type(),
        AdapterType::Direct | AdapterType::Compatible
    )
}

/// Resolve a group hop to the concrete proxy selected for this connection.
///
/// Groups may contain other groups, so keep unwrapping until a leaf (or an
/// adapter without an active member) is reached.  Resolve once before dialing
/// so stateful selectors such as load-balance use the same member for both the
/// preceding hop's target and their own `connect_over` call.
///
/// `touch` is passed to `unwrap_proxy`: `true` on the dial path, `false` for
/// the `support_udp` peek, which must not advance round-robin counters or
/// record usage.
fn resolve_proxy(mut proxy: Arc<dyn Proxy>, metadata: &Metadata, touch: bool) -> Arc<dyn Proxy> {
    const MAX_UNWRAP_HOPS: usize = 64;
    for _ in 0..MAX_UNWRAP_HOPS {
        let Some(selected) = proxy.unwrap_proxy(metadata, touch) else {
            break;
        };
        if Arc::ptr_eq(&proxy, &selected) {
            break;
        }
        proxy = selected;
    }
    proxy
}

/// Resolve every hop once and splice nested relay groups' resolved members
/// into the chain in place.
///
/// `resolve_proxy` cannot see through a nested `RelayGroup` (it is a leaf to
/// `unwrap_proxy`), and a group hop has no `addr()` of its own — the address
/// the preceding hop must dial is the *entry point* of the inner chain.  By
/// flattening, `outer = [X, inner[p, q], Y]` becomes `[X, p, q, Y]`: X dials
/// p's server, then each hop runs `connect_over` in order — exactly mihomo's
/// composed-dialer semantics.  Resolving members here (once) also keeps
/// stateful selectors coherent: the member the preceding hop dials is the
/// same member whose `connect_over` runs.
///
/// A `dialer-proxy` hop whose inner adapter is itself a `RelayGroup` is
/// flattened the same way at a non-first position — inside a chain the
/// per-outbound dialer is ignored by design
/// (`DialerProxyAdapter::connect_over` delegates to the inner adapter), so
/// the member effectively *is* the inner chain.  At the *global* first hop
/// the wrapper is kept: its own `dial_tcp` is what applies the configured
/// front dialer.
///
/// Flattening also fails the dial up front on terminal hops — members that
/// are not a transparent `DIRECT` and have no dialable address (`REJECT`,
/// an unresolvable group, …).  Their `connect_over` would error anyway, so
/// failing here is equivalent — except it happens *before* the preceding
/// hop is told to open a real connection to whatever comes after them.
///
/// `touch` is forwarded to [`resolve_proxy`]: dials pass `true`, and the
/// `support_udp` peek passes `false`.
fn flatten_hops(
    proxies: &[Arc<dyn Proxy>],
    metadata: &Metadata,
    touch: bool,
) -> Result<Vec<Arc<dyn Proxy>>> {
    let mut out = Vec::with_capacity(proxies.len());
    flatten_hops_at(proxies, metadata, touch, 0, &mut out)?;
    Ok(out)
}

/// Recursion bound for [`flatten_hops`]: expansion past this depth is a hard
/// error — far beyond any sane config (config resolution already guarantees
/// the group graph is a DAG; the bound stops pathological hand-built graphs).
const MAX_FLATTEN_DEPTH: usize = 16;

/// `RelayHopFailed` for a hop that can never act as a dial target, raised
/// during flattening — before any hop performs network I/O.
fn undialable_hop_error(hop: usize, proxy: &Arc<dyn Proxy>) -> MeowError {
    let name = proxy.name();
    MeowError::RelayHopFailed {
        hop,
        source: Box::new(MeowError::Proxy(format!(
            "relay: {name} has no dialable address"
        ))),
    }
}

/// `out` is threaded through the recursion (rather than collected per
/// level) so `out.is_empty()` means "no hop emitted anywhere yet" — i.e.
/// this member lands at the *global* first position, even when reached
/// through nested-relay splicing.
fn flatten_hops_at(
    proxies: &[Arc<dyn Proxy>],
    metadata: &Metadata,
    touch: bool,
    depth: usize,
    out: &mut Vec<Arc<dyn Proxy>>,
) -> Result<()> {
    for proxy in proxies {
        // A `DialerProxyAdapter` at the global first hop must keep its
        // wrapper, so do not run `resolve_proxy` on it: `unwrap_proxy`
        // delegates to the inner adapter and would strip the wrapper (and
        // its front dialer) whenever the inner is resolvable.
        //
        // Known limitation: this inspects the raw member only. A DPA
        // reached *through* a resolvable group (e.g. Selector whose member
        // is `DPA(group)`) is still unwrapped — parsed configs can only
        // wrap leaf outbounds, so that shape is hand-built-only.
        let resolved = if out.is_empty()
            && proxy
                .as_any()
                .and_then(|a| a.downcast_ref::<DialerProxyAdapter>())
                .is_some()
        {
            Arc::clone(proxy)
        } else {
            resolve_proxy(Arc::clone(proxy), metadata, touch)
        };
        if let Some(relay) = resolved
            .as_any()
            .and_then(|a| a.downcast_ref::<RelayGroup>())
        {
            if depth >= MAX_FLATTEN_DEPTH {
                return Err(MeowError::Proxy(format!(
                    "relay: group expansion exceeds depth {MAX_FLATTEN_DEPTH}"
                )));
            }
            flatten_hops_at(&relay.proxies, metadata, touch, depth + 1, out)?;
            continue;
        }
        if out.is_empty() {
            // Global first hop: it self-dials, so a preserved
            // `DialerProxyAdapter` is valid here.  Anything else that is
            // not a transparent DIRECT hop and has no dialable address is
            // terminal — fail now rather than letting its black-hole
            // `dial_tcp` (e.g. REJECT-DROP's sleep) burn the dial timeout.
            if !is_transparent_hop(&resolved)
                && resolved.addr().is_empty()
                && resolved
                    .as_any()
                    .and_then(|a| a.downcast_ref::<DialerProxyAdapter>())
                    .is_none()
            {
                return Err(undialable_hop_error(0, &resolved));
            }
            out.push(resolved);
            continue;
        }
        // Non-first hop: peel `DialerProxyAdapter` layers to reach an inner
        // `RelayGroup` (DPA(DPA(relay)) …).  Each `resolve_proxy` call
        // re-enters the unwrap chain because a DPA delegates `unwrap_proxy`
        // to its inner; a peel that lands on a leaf keeps the ORIGINAL
        // member below.  Not reachable from parsed configs — the
        // dialer-proxy pass always wraps a leaf — but keeps hand-built
        // graphs consistent.
        let mut peeled = Arc::clone(&resolved);
        while let Some(inner) = peeled
            .as_any()
            .and_then(|a| a.downcast_ref::<DialerProxyAdapter>())
            .map(|dpa| Arc::clone(dpa.inner()))
        {
            peeled = resolve_proxy(inner, metadata, touch);
        }
        if let Some(relay) = peeled.as_any().and_then(|a| a.downcast_ref::<RelayGroup>()) {
            if depth >= MAX_FLATTEN_DEPTH {
                return Err(MeowError::Proxy(format!(
                    "relay: group expansion exceeds depth {MAX_FLATTEN_DEPTH}"
                )));
            }
            flatten_hops_at(&relay.proxies, metadata, touch, depth + 1, out)?;
            continue;
        }
        // A non-DIRECT member with no dialable address (REJECT, an
        // unresolvable group, …) is terminal, but `metadata_for_next_hop`
        // would skip it and hand the preceding hop the *next* real target —
        // `[entry, REJECT]` would make `entry` connect to the final
        // destination before the reject fires.  Fail before any I/O.
        if !is_transparent_hop(&peeled) && peeled.addr().is_empty() {
            return Err(undialable_hop_error(out.len(), &peeled));
        }
        out.push(resolved);
    }
    Ok(())
}

/// Return the target for a hop, skipping later DIRECT/COMPATIBLE hops —
/// they are transparent no-ops inside an already-established relay stream
/// (upstream `relay.go` removes `C.Direct`/`C.Compatible` hops from the
/// target chain the same way).  Members with no dialable address
/// (`addr() == ""`, e.g. REJECT or an unresolvable group) can no longer
/// reach this point — `flatten_hops_at` rejects them before any hop
/// performs I/O; the `!addr().is_empty()` predicate stays as
/// defence-in-depth should the invariant ever break.
fn metadata_for_next_hop(
    proxies: &[Arc<dyn Proxy>],
    start: usize,
    final_target: &Metadata,
) -> Metadata {
    proxies[start..]
        .iter()
        .find(|proxy| !is_transparent_hop(proxy) && !proxy.addr().is_empty())
        .map_or_else(
            || final_target.clone(),
            |proxy| metadata_for_proxy(proxy, final_target.is_internal()),
        )
}

// ─── Core relay functions ─────────────────────────────────────────────────────

/// Establish a TCP relay chain.
///
/// `proxies` must have length ≥ 2 (validated at parse time; `debug_assert`
/// guards against test-harness mistakes).
///
/// `first_hop_traffic` counts the first hop's stream into the totals of the
/// member that `flatten_hops` actually committed at hop 0, avoiding pre-dial
/// peek races on round-robin fronts.
pub(crate) async fn relay_tcp(
    proxies: &[Arc<dyn Proxy>],
    final_target: &Metadata,
    first_hop_traffic: Option<&dyn ProxyTrafficSource>,
) -> Result<Box<dyn ProxyConn>> {
    relay_tcp_with_final_hop_flag(proxies, final_target, first_hop_traffic, None).await
}

/// Like [`relay_tcp`], optionally recording into `final_hop_unsupported` when
/// the final hop's `connect_over` itself refuses with a capability error —
/// never attributing hop-0 or intermediate-hop capability errors to the owner.
#[inline(never)]
pub(crate) async fn relay_tcp_with_final_hop_flag(
    proxies: &[Arc<dyn Proxy>],
    final_target: &Metadata,
    first_hop_traffic: Option<&dyn ProxyTrafficSource>,
    final_hop_unsupported: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Box<dyn ProxyConn>> {
    debug_assert!(
        proxies.len() >= 2,
        "relay chain must have at least 2 proxies"
    );

    let proxies = flatten_hops(proxies, final_target, true)?;
    if proxies.len() < 2 {
        return Err(MeowError::Proxy(format!(
            "relay: chain resolved to fewer than 2 hops ({})",
            proxies.len()
        )));
    }

    // proxy[0]: real TCP connect; target = the next non-DIRECT proxy's
    // server:port, or the final destination if only DIRECT hops remain.
    let meta = metadata_for_next_hop(&proxies, 1, final_target);
    debug!(
        relay.hop = 0,
        relay.proxy = proxies[0].name(),
        relay.target = %meta.remote_address(),
        "relay: dial_tcp hop 0"
    );
    let mut conn: Box<dyn ProxyConn> =
        proxies[0]
            .dial_tcp(&meta)
            .await
            .map_err(|e| MeowError::RelayHopFailed {
                hop: 0,
                source: Box::new(e),
            })?;
    let hop_counters = crate::dialer::hop_traffic_counters(&proxies[0], first_hop_traffic);
    conn = crate::dialer::count_hop(conn, hop_counters);

    // proxy[1..N-2]: connect_over through the previous hop's stream.
    for i in 1..proxies.len() - 1 {
        let meta = metadata_for_next_hop(&proxies, i + 1, final_target);
        debug!(
            relay.hop = i,
            relay.proxy = proxies[i].name(),
            relay.target = %meta.remote_address(),
            "relay: connect_over hop {i}"
        );
        conn =
            proxies[i]
                .connect_over(conn, &meta)
                .await
                .map_err(|e| MeowError::RelayHopFailed {
                    hop: i,
                    source: Box::new(e),
                })?;
    }

    // proxy[N-1]: final hop connects to the actual target.
    let last = proxies.len() - 1;
    debug!(
        relay.hop = last,
        relay.proxy = proxies[last].name(),
        relay.target = %final_target.remote_address(),
        "relay: connect_over final hop {last}"
    );
    conn = proxies[last]
        .connect_over(conn, final_target)
        .await
        .map_err(|e| {
            if let Some(flag) = final_hop_unsupported {
                if e.is_capability_error() {
                    flag.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
            MeowError::RelayHopFailed {
                hop: last,
                source: Box::new(e),
            }
        })?;

    Ok(conn)
}

/// Whether `hop` is a `DialerProxyAdapter` — the same downcast
/// `flatten_hops_at` performs to keep the wrapper at the global first
/// hop. The wrapper delegates `adapter_type()` to its inner, so a
/// transparent inner makes it read `Direct` — the one shape
/// `is_transparent_hop` cannot see through.
fn is_dialer_proxy(hop: &Arc<dyn Proxy>) -> bool {
    hop.as_any()
        .and_then(|a| a.downcast_ref::<DialerProxyAdapter>())
        .is_some()
}

/// The hop that sends a flattened chain's UDP, or `None` when UDP cannot be
/// sent without chaining it (see the module docs).
///
/// With no proxy hops the chain is a direct path, and its first DIRECT hop
/// sends the UDP. With one proxy hop, that hop is the exit. With two or
/// more, UDP would have to be chained, which no adapter supports yet.
/// Upstream `relay.go` makes the same split before `ListenPacketWithDialer`.
///
/// An entry-position `DialerProxyAdapter` counts even when its inner is
/// transparent and it reads `Direct`: `flatten_hops` keeps the wrapper at
/// hop 0 so TCP dials its configured front, and letting the exit split
/// skip it would send UDP out of a different path than TCP — a split-path
/// bypass of the declared chain (issue #971). Non-entry DPAs keep the
/// transparent treatment: `connect_over` delegates to the inner adapter,
/// so inside a chain the wrapper is a no-op.
fn udp_exit(hops: &[Arc<dyn Proxy>]) -> Option<&Arc<dyn Proxy>> {
    let mut proxied = hops
        .iter()
        .enumerate()
        .filter(|&(i, hop)| !is_transparent_hop(hop) || (i == 0 && is_dialer_proxy(hop)))
        .map(|(_, hop)| hop);
    match (proxied.next(), proxied.next()) {
        (None, _) => hops.first(),
        (Some(exit), None) => Some(exit),
        (Some(_), Some(_)) => None,
    }
}

/// Open a relay chain's UDP association on the chain's exit hop.
///
/// Fails closed with `UdpNotSupported` when two or more proxy hops remain
/// after flattening, or when the exit does not support UDP. No hop's
/// `dial_udp` runs in either case: any hop other than the exit would send
/// the datagrams out of the wrong place.
///
/// upstream: adapter/outbound/relay.go — `ListenPacketContext`
async fn relay_udp(
    proxies: &[Arc<dyn Proxy>],
    metadata: &Metadata,
) -> Result<Box<dyn ProxyPacketConn>> {
    let lease_base = super::udp_front_lease_order_len();
    let hops = flatten_hops(proxies, metadata, true)?;
    let Some(exit) = udp_exit(&hops) else {
        debug!(
            relay.hops = hops.len(),
            "relay: UDP across more than one proxy hop is not supported"
        );
        return Err(MeowError::UdpNotSupported);
    };
    if !exit.support_udp() {
        return Err(MeowError::UdpNotSupported);
    }
    super::replace_udp_front_lease_order_from(lease_base, exit);
    debug!(
        relay.proxy = exit.name(),
        relay.target = %metadata.remote_address(),
        "relay: dial_udp on the exit hop"
    );
    exit.dial_udp(metadata).await
}

// ─── RelayGroup ───────────────────────────────────────────────────────────────

/// A relay proxy group: chains ≥2 proxies in sequence.
///
/// upstream: adapter/outbound/relay.go — `Relay`
pub struct RelayGroup {
    name: SmolStr,
    proxies: Vec<Arc<dyn Proxy>>,
    health: ProxyHealth, // for API surface; relay has no self-health-check
    display: GroupDisplay,
}

impl RelayGroup {
    /// Prime the same flattened UDP exit path the real dial uses. Group
    /// member resolution lives in `flatten_hops`, not in the deliberately
    /// non-committing `unwrap_proxy` rematch probe.
    pub(crate) fn prime_udp_selection_shape(&self, metadata: &Metadata) -> Option<Arc<dyn Proxy>> {
        flatten_hops(&self.proxies, metadata, true)
            .ok()
            .and_then(|hops| udp_exit(&hops).cloned())
    }

    /// Create a new relay group.
    ///
    /// Panics in debug builds if `proxies.len() < 2` — parse-time hard-error
    /// must have been enforced before calling this.
    pub fn new(name: &str, proxies: Vec<Arc<dyn Proxy>>) -> Self {
        debug_assert!(
            proxies.len() >= 2,
            "relay group requires at least 2 proxies; got {}",
            proxies.len()
        );
        Self {
            name: SmolStr::from(name),
            proxies,
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
        }
    }

    /// Attach the group's `hidden:` / `icon:` keys, which `GET /proxies`
    /// reports on the group.
    #[must_use]
    pub fn with_display(mut self, display: GroupDisplay) -> Self {
        self.display = display;
        self
    }
}

#[async_trait]
impl ProxyAdapter for RelayGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Relay
    }

    /// Relay groups have no single address — they span a chain.
    fn addr(&self) -> &str {
        ""
    }

    /// Whether `dial_udp` would open an association: the exit hop's own
    /// answer, `false` when two or more proxy hops remain after flattening,
    /// and `true` for an all-DIRECT chain (see the module docs).
    ///
    /// The flattening here is a peek (`touch = false`), so it changes no
    /// usage counters. Groups resolve with no destination, so a
    /// destination-keyed pick (consistent-hashing load-balance) may differ
    /// from the one a dial makes. `dial_udp` checks again and fails closed.
    ///
    /// upstream: relay.go — `SupportUDP`, minus the dialer-chained branch
    /// meow cannot take yet.
    fn support_udp(&self) -> bool {
        let peek = Metadata {
            network: meow_common::Network::Udp,
            ..Default::default()
        };
        // A chain resolved to a `type: rematch` leaf is a control hop,
        // not a transport — the transition decides the flow's route, so
        // the capability bit must not filter it first (issue #974).
        // `flatten_hops` still rejects the hop as undialable, which stays
        // the dial path's correct verdict for a chain that skipped the
        // transition.
        if self
            .unwrap_proxy(&peek, false)
            .is_some_and(|leaf| leaf.rematch_action().is_some())
        {
            return true;
        }
        flatten_hops(&self.proxies, &peek, false)
            .is_ok_and(|hops| udp_exit(&hops).is_some_and(|exit| exit.support_udp()))
    }

    /// Probe of the chain's real terminal — the question `unwrap_proxy`
    /// cannot answer, because that API reports rematch leaves only.
    ///
    /// UDP: when the hops collapse onto a direct-class leaf (an
    /// all-transparent chain dials the first hop outright), that leaf
    /// locally re-resolves a retained hostname through the
    /// `dns.direct-nameserver` view. A genuinely proxied exit — or a
    /// multi-proxy-hop chain, whose UDP dial fails closed anyway — answers
    /// `false`: the host is forwarded upstream or the dial never happens.
    ///
    /// TCP: hop 0 dials the *next non-transparent hop's* server, or the
    /// final target verbatim when no non-transparent hop remains
    /// (`metadata_for_next_hop`). So a retained hostname is locally
    /// re-resolved exactly when the whole chain is transparent — the first
    /// DIRECT hop receives the final target with host and `dst_ip` both set
    /// and prefers re-resolution. Any non-transparent hop answers `false`:
    /// the host rides the chain to the proxy that resolves it remotely.
    /// An entry-position `DialerProxyAdapter` is never a transparent no-op,
    /// even when its inner reads `Direct`: flattening keeps the wrapper at
    /// hop 0 precisely because its `dial_tcp` traverses the configured
    /// front. Non-entry wrappers stay transparent — `connect_over`
    /// delegates to the inner adapter. (WireGuard counts as non-transparent
    /// here exactly as the leaf classification counts it as local: its
    /// tunnel needs only `dst_ip`, which the dialer always fills, so either
    /// answer is inert for it.)
    ///
    /// Peeked (`touch = false`) so the probe costs no usage counters, same
    /// as `support_udp`.
    fn terminal_is_local_resolution(&self, metadata: &Metadata) -> bool {
        let Ok(hops) = flatten_hops(&self.proxies, metadata, false) else {
            return false;
        };
        match metadata.network {
            meow_common::Network::Udp => {
                let Some(exit) = udp_exit(&hops) else {
                    return false;
                };
                // An entry-position transparent `dialer-proxy` exit: the
                // whole UDP path is the configured front's association, so
                // the front — not the borrowed `Direct` tag — answers the
                // resolution question. A direct-class front re-resolves a
                // retained host through the divergent direct-nameserver
                // view (local); a proxy front resolves server-side
                // (remote). The group-aware walk classifies group fronts
                // with this same metadata shape. An unresolvable front
                // fails the dial before the answer matters; the delegated
                // tag's match stands as the inert fallback.
                if let Some(front) = exit.transparent_dialer_front() {
                    return meow_common::terminal_is_local(
                        &(front as Arc<dyn ProxyAdapter>),
                        metadata,
                    );
                }
                // Delegate to the exit's own classification: `Direct`,
                // `Compatible`, and `Masque` keep the trait default (`true`),
                // while `WireGuard` overrides it to `false` when in-tunnel
                // `dns` is configured so the hostname survives for tunnel DNS.
                exit.terminal_is_local_resolution(metadata)
            }
            _ => {
                if hops.is_empty() || !hops.iter().all(is_transparent_hop) {
                    return false;
                }
                // Every hop is a transparent no-op — except an
                // entry-position `dialer-proxy`, whose `dial_tcp` traverses
                // the configured front with the final target verbatim. The
                // front is the chain's real terminal: classify it through
                // the same group-aware walk the tunnel applies, so a
                // direct-class front answers local (it re-resolves a
                // retained host divergently, defeating the pin/fence the
                // clearing exists for) while a proxy front keeps the host
                // for its remote server view. An unresolvable or
                // non-transparent front look-through keeps the conservative
                // non-local answer — the dial fails before it matters.
                if is_dialer_proxy(&hops[0]) {
                    return match hops[0].transparent_dialer_front() {
                        Some(front) => meow_common::terminal_is_local(
                            &(front as Arc<dyn ProxyAdapter>),
                            metadata,
                        ),
                        None => false,
                    };
                }
                true
            }
        }
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        relay_tcp(&self.proxies, metadata, None).await
    }

    /// Sends UDP from the chain's exit hop, or fails closed with
    /// `UdpNotSupported`; see `relay_udp`.
    ///
    /// upstream: relay.go — `ListenPacketContext`.
    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        relay_udp(&self.proxies, metadata).await
    }

    // No `connect_over` override: after `flatten_hops` no `RelayGroup` can
    // legitimately appear at a non-first hop (nested relays are spliced in
    // place and over-depth expansion is a hard error), so the trait's
    // default `NotSupported` is the correct failure for any group that
    // still reaches this point — loud, and attributed to its own hop index.

    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    /// A relay resolves its hops lazily per-dial (metadata may differ per
    /// connection), so there is no single member to report — upstream
    /// `Relay` likewise never overrode `Unwrap`, and a PASS hop deep in a
    /// chain still surfaces as a loud `RelayHopFailed` at dial rather
    /// than a silent rule skip.
    ///
    /// The one hop this walk must surface is a resolved `type: rematch`
    /// leaf: it can never act as a transport hop, and reporting it lets
    /// the match-time probe commit the transition instead of scanning
    /// the chain as a dialable target (issue #974). A re-pick of the
    /// same chain after the transition then trips the visited-name
    /// cycle guard — fail-closed, the same verdict the dial path's
    /// undialable-hop gate would reach.
    ///
    /// The walk is always a peek (`touch` ignored): `flatten_hops` owns
    /// member resolution on the real dial, and committing here would
    /// advance round-robin picks a second time when the splice later
    /// resolves the same members. Member picks are popped DFS in
    /// declared order so the answer is the *first* rematch hop; nested
    /// relays splice their members inline through the downcast, and the
    /// shared pop budget bounds hand-built cyclic graphs config already
    /// rejects (`resolve_proxy` carries the same assumption).
    fn prime_udp_selection_shape(&self, metadata: &Metadata) -> Option<Option<Arc<dyn Proxy>>> {
        Some(self.prime_udp_selection_shape(metadata))
    }

    fn unwrap_proxy(&self, metadata: &Metadata, _touch: bool) -> Option<Arc<dyn Proxy>> {
        const MAX_PROBE_POPS: usize = 256;
        let mut stack: Vec<Arc<dyn Proxy>> = self.proxies.iter().rev().cloned().collect();
        for _ in 0..MAX_PROBE_POPS {
            let cur = stack.pop()?;
            if cur.rematch_action().is_some() {
                return Some(cur);
            }
            if let Some(relay) = cur.as_any().and_then(|a| a.downcast_ref::<RelayGroup>()) {
                stack.extend(relay.proxies.iter().rev().cloned());
                continue;
            }
            if let Some(next) = cur.unwrap_proxy(metadata, false) {
                stack.push(next);
            } else if !is_transparent_hop(&cur) && cur.addr().is_empty() {
                // A resolved hop that can never dial (REJECT, an
                // unresolvable group) fails the whole chain at
                // `flatten_hops_at` — the walk must not skip it and
                // report a later rematch leaf the flow cannot reach.
                return None;
            }
        }
        // Ran out of pops with work outstanding — `None` reads as
        // "no rematch hop" to the probe, but it is the budget's answer,
        // not the chain's: say so loudly rather than let the dial meet
        // a leaf the probe pretended was absent (issue #974 review).
        warn!(
            "{}: relay probe truncated after {MAX_PROBE_POPS} pops; \
             reporting no rematch leaf",
            self.name
        );
        None
    }
}

impl Proxy for RelayGroup {
    fn alive(&self) -> bool {
        self.health.alive()
    }

    fn alive_for_url(&self, _url: &str) -> bool {
        self.health.alive()
    }

    fn last_delay(&self) -> u16 {
        self.health.last_delay()
    }

    fn last_delay_for_url(&self, _url: &str) -> u16 {
        self.health.last_delay()
    }

    fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
        self.health.delay_history()
    }

    /// Lets `flatten_hops` downcast a nested relay hop and splice this
    /// group's resolved members into the outer chain.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    /// The same peek `support_udp` makes — flatten without touching — so
    /// the verdict names the exit member a UDP flow would dial. No exit
    /// (two or more proxy hops, or a flatten error) leaves nothing the
    /// chain pinned for this flow, so `false` keeps the slide as the
    /// safe failure side (issue #969).
    ///
    /// The one no-exit case that still answers `true`: the count reached
    /// two only because the *entry-position* transparent `dialer-proxy`
    /// counted (issue #971) — the real proxy hops left over are at most
    /// one, so the chain would have an exit without the entry wrapper.
    /// That flow is pinned to a declared chain UDP cannot honour, the
    /// same `Unusable` a chained leaf reports. A no-exit on two or more
    /// *bare* proxy hops keeps `false` — generic multi-hop is the
    /// relay's own limitation, not a declared pin a slide would bypass.
    fn is_dialer_proxy_non_transparent(&self) -> bool {
        let peek = Metadata {
            network: meow_common::Network::Udp,
            ..Default::default()
        };
        flatten_hops(&self.proxies, &peek, false).is_ok_and(|hops| match udp_exit(&hops) {
            Some(exit) => exit.is_dialer_proxy_non_transparent(),
            None => {
                hops.first()
                    .is_some_and(|hop| is_transparent_hop(hop) && is_dialer_proxy(hop))
                    && hops.iter().filter(|hop| !is_transparent_hop(hop)).count() <= 1
            }
        })
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(self.proxies.iter().map(|p| p.name().to_string()).collect())
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(self.proxies.clone())
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        Some(&self.display)
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LbStrategy, LoadBalanceGroup, SelectorGroup};
    use meow_common::{
        DelayHistory, MeowError, ProxyConn, ProxyHealth, ProxyPacketConn, RematchAction,
    };
    use std::net::SocketAddr;
    use std::sync::Arc;

    // ── MockProxy ──────────────────────────────────────────────────────────

    /// A transparent mock hop.
    ///
    /// - `dial_tcp` opens a `NopConn` and records nothing (hop 0 never visits).
    /// - `connect_over` appends `self.marker` to `visits` and returns the
    ///   stream (or `fail_with` if set). Records `Metadata.host` to
    ///   `last_dial_host` for A5 assertions.
    struct MockProxy {
        proxy_name: String,
        adapter_type: AdapterType,
        /// Pre-formatted `"server:port"` string — avoids a fresh allocation
        /// (and a `Box::leak`) on every `addr()` call.
        addr_str: String,
        health: ProxyHealth,
        udp: bool,
        /// Each `connect_over` call appends `self.marker` here.
        visits: Arc<parking_lot::Mutex<Vec<u8>>>,
        marker: u8,
        /// Each dial call (dial_tcp or connect_over) records the target host.
        last_dial_host: Arc<parking_lot::Mutex<Option<String>>>,
        /// If `Some`, `connect_over` returns this error.
        fail_with: Arc<parking_lot::Mutex<Option<MeowError>>>,
        /// If `Some`, `dial_tcp` returns this error.
        dial_fail_with: Arc<parking_lot::Mutex<Option<MeowError>>>,
        /// Each `dial_udp` call records its target host here.
        udp_dials: Arc<parking_lot::Mutex<Vec<String>>>,
        /// `target-rematch-name` — set turns the mock into a rematch
        /// control leaf (`rematch_action` reports it). The real
        /// `RematchAdapter` implements `ProxyAdapter` only; config wraps
        /// it before it can sit in a member list, hence the flag here.
        rematch: Option<String>,
    }

    /// Recorded dial target: `host` for domains, `dst_ip` for IP literals —
    /// `metadata_for_proxy` types IP-literal servers as `dst_ip`.
    fn recorded_host(metadata: &Metadata) -> String {
        if metadata.host.is_empty() {
            metadata.dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
        } else {
            metadata.host.to_string()
        }
    }

    impl MockProxy {
        fn new(name: &str, server: &str, port: u16, marker: u8) -> Arc<Self> {
            Arc::new(Self {
                proxy_name: name.to_string(),
                adapter_type: AdapterType::Socks5,
                addr_str: format!("{server}:{port}"),
                health: ProxyHealth::new(),
                udp: false,
                visits: Arc::new(parking_lot::Mutex::new(Vec::new())),
                marker,
                last_dial_host: Arc::new(parking_lot::Mutex::new(None)),
                fail_with: Arc::new(parking_lot::Mutex::new(None)),
                dial_fail_with: Arc::new(parking_lot::Mutex::new(None)),
                udp_dials: Arc::new(parking_lot::Mutex::new(Vec::new())),
                rematch: None,
            })
        }

        fn new_udp(name: &str, server: &str, port: u16, marker: u8) -> Arc<Self> {
            let m = Self::new(name, server, port, marker);
            // SAFETY: only called at construction before sharing.
            let inner = Arc::try_unwrap(m).ok().unwrap();
            Arc::new(Self { udp: true, ..inner })
        }

        fn no_udp(name: &str, server: &str, port: u16, marker: u8) -> Arc<Self> {
            Self::new(name, server, port, marker) // udp defaults to false
        }

        /// UDP-capable like the real `DirectAdapter`.
        fn direct() -> Arc<Self> {
            let proxy = Self::new("DIRECT", "", 0, 0);
            let inner = Arc::try_unwrap(proxy).ok().unwrap();
            Arc::new(Self {
                adapter_type: AdapterType::Direct,
                addr_str: String::new(),
                udp: true,
                ..inner
            })
        }

        /// A rematch control leaf.
        fn rematch(name: &str) -> Arc<Self> {
            let proxy = Self::direct();
            let inner = Arc::try_unwrap(proxy).ok().unwrap();
            Arc::new(Self {
                proxy_name: name.to_string(),
                rematch: Some(name.to_string()),
                ..inner
            })
        }

        /// A terminal hop with no dialable address — the shape relay sees
        /// for a `RejectAdapter` member (`adapter_type != Direct`,
        /// `addr() == ""`; leaf adapters reach relay chains through the
        /// config's `Proxy` wrapper).
        fn reject(drop: bool) -> Arc<Self> {
            let proxy = Self::new(if drop { "REJECT-DROP" } else { "REJECT" }, "", 0, 0);
            let inner = Arc::try_unwrap(proxy).ok().unwrap();
            Arc::new(Self {
                adapter_type: if drop {
                    AdapterType::RejectDrop
                } else {
                    AdapterType::Reject
                },
                addr_str: String::new(),
                ..inner
            })
        }

        fn failing(name: &str, server: &str, port: u16, err: MeowError) -> Arc<Self> {
            let m = Self::new(name, server, port, 0);
            *m.fail_with.lock() = Some(err);
            m
        }

        fn dial_failing(name: &str, server: &str, port: u16, err: MeowError) -> Arc<Self> {
            let m = Self::new(name, server, port, 0);
            *m.dial_fail_with.lock() = Some(err);
            m
        }
    }

    // ── NopConn ────────────────────────────────────────────────────────────

    /// A `ProxyConn` that accepts all writes and returns EOF on reads.
    struct NopConn;

    impl tokio::io::AsyncRead for NopConn {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(())) // EOF
        }
    }

    impl tokio::io::AsyncWrite for NopConn {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl Unpin for NopConn {}
    impl ProxyConn for NopConn {}

    // ── NopPacketConn ──────────────────────────────────────────────────────

    struct NopPacketConn;

    #[async_trait]
    impl ProxyPacketConn for NopPacketConn {
        async fn read_packet(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            Err(MeowError::NotSupported("nop".into()))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
            Ok(buf.len())
        }
        fn local_addr(&self) -> Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    // ── MockProxy: ProxyAdapter impl ───────────────────────────────────────

    #[async_trait]
    impl ProxyAdapter for MockProxy {
        fn name(&self) -> &str {
            &self.proxy_name
        }
        fn adapter_type(&self) -> AdapterType {
            self.adapter_type
        }
        fn addr(&self) -> &str {
            &self.addr_str
        }
        fn support_udp(&self) -> bool {
            self.udp
        }

        async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
            *self.last_dial_host.lock() = Some(recorded_host(metadata));
            if let Some(err) = self.dial_fail_with.lock().take() {
                return Err(err);
            }
            Ok(Box::new(NopConn))
        }

        async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            self.udp_dials.lock().push(recorded_host(metadata));
            if self.udp {
                Ok(Box::new(NopPacketConn))
            } else {
                Err(MeowError::NotSupported("mock: no UDP".into()))
            }
        }

        async fn connect_over(
            &self,
            stream: Box<dyn ProxyConn>,
            metadata: &Metadata,
        ) -> Result<Box<dyn ProxyConn>> {
            *self.last_dial_host.lock() = Some(recorded_host(metadata));
            self.visits.lock().push(self.marker);
            if let Some(err) = self.fail_with.lock().take() {
                return Err(err);
            }
            Ok(stream)
        }

        fn health(&self) -> &ProxyHealth {
            &self.health
        }

        fn rematch_action(&self) -> Option<RematchAction<'_>> {
            self.rematch.as_deref().map(|rematch_name| RematchAction {
                rematch_name: Some(rematch_name),
                sub_rule: None,
            })
        }
    }

    impl Proxy for MockProxy {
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
            vec![]
        }
    }

    // ─── A. TCP relay chain — connect_over traversal ──────────────────────

    // A1: two-hop chain — A.dial_tcp, B.connect_over
    // upstream: adapter/outbound/relay.go::DialContext
    // NOT direct connection to target — A receives meta_for_B as its target.
    #[tokio::test]
    async fn relay_two_hop_tcp_roundtrip() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("B", "10.0.0.2", 1080, 2);
        let a_visits = Arc::clone(&a.visits);
        let b_visits = Arc::clone(&b.visits);

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b];
        let group = RelayGroup::new("two-hop", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        group.dial_tcp(&meta).await.expect("relay_two_hop");

        // A used dial_tcp, NOT connect_over — visits must be empty.
        assert!(
            a_visits.lock().is_empty(),
            "hop 0 must use dial_tcp, NOT connect_over; A.visits={:?}",
            a_visits.lock()
        );
        // B used connect_over exactly once.
        assert_eq!(
            *b_visits.lock(),
            vec![2],
            "hop 1 must call connect_over once; B.visits={:?}",
            b_visits.lock()
        );
    }

    // A2: three-hop chain — A.dial_tcp, B.connect_over, C.connect_over
    #[tokio::test]
    async fn relay_three_hop_tcp_roundtrip() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("B", "10.0.0.2", 1080, 2);
        let c = MockProxy::new("C", "10.0.0.3", 1080, 3);
        let a_visits = Arc::clone(&a.visits);
        let b_visits = Arc::clone(&b.visits);
        let c_visits = Arc::clone(&c.visits);

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let group = RelayGroup::new("three-hop", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        group.dial_tcp(&meta).await.expect("relay_three_hop");

        assert!(a_visits.lock().is_empty(), "A.visits must be empty");
        assert_eq!(*b_visits.lock(), vec![2], "B.visits == [2]");
        assert_eq!(*c_visits.lock(), vec![3], "C.visits == [3]");
    }

    // A3: guard-rail — first hop uses dial_tcp, NOT connect_over
    #[tokio::test]
    async fn relay_first_hop_uses_dial_tcp_not_connect_over() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("B", "10.0.0.2", 1080, 2);
        let a_visits = Arc::clone(&a.visits);

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b];
        let group = RelayGroup::new("guard-dial-tcp", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        group.dial_tcp(&meta).await.unwrap();

        assert!(
            a_visits.lock().is_empty(),
            "hop 0 MUST NOT call connect_over; found visits={:?}",
            a_visits.lock()
        );
    }

    // A4: guard-rail — intermediate hops use connect_over, not dial_tcp
    #[tokio::test]
    async fn relay_intermediate_hops_use_connect_over() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("B", "10.0.0.2", 1080, 2);
        let c = MockProxy::new("C", "10.0.0.3", 1080, 3);
        let a_visits = Arc::clone(&a.visits);
        let b_visits = Arc::clone(&b.visits);

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let group = RelayGroup::new("guard-connect-over", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        group.dial_tcp(&meta).await.unwrap();

        assert!(a_visits.lock().is_empty(), "A must NOT use connect_over");
        assert!(
            !b_visits.lock().is_empty(),
            "B (middle hop) MUST use connect_over"
        );
    }

    // A5: guard-rail — each hop receives the NEXT hop's address as its dial target
    // For chain [A→B→C→target]:
    //   A.dial_tcp receives meta with host="10.0.0.2" (B's server)
    //   B.connect_over receives meta with host="10.0.0.3" (C's server)
    //   C.connect_over receives meta with host="target.example"
    #[tokio::test]
    async fn relay_each_hop_receives_next_hop_address() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("B", "10.0.0.2", 1081, 2);
        let c = MockProxy::new("C", "10.0.0.3", 1082, 3);
        let a_host = Arc::clone(&a.last_dial_host);
        let b_host = Arc::clone(&b.last_dial_host);
        let c_host = Arc::clone(&c.last_dial_host);

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let group = RelayGroup::new("hop-address-check", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        group.dial_tcp(&meta).await.unwrap();

        // A must be called with B's server address.
        assert_eq!(
            *a_host.lock(),
            Some("10.0.0.2".into()),
            "A must receive B's host; got {:?}",
            a_host.lock()
        );
        // B must be called with C's server address.
        assert_eq!(
            *b_host.lock(),
            Some("10.0.0.3".into()),
            "B must receive C's host; got {:?}",
            b_host.lock()
        );
        // C (final hop) must receive the actual target.
        assert_eq!(
            *c_host.lock(),
            Some("target.example".into()),
            "C must receive final target; got {:?}",
            c_host.lock()
        );
    }

    #[tokio::test]
    async fn relay_resolves_group_at_later_hop() {
        let entry = MockProxy::new("entry", "10.0.0.1", 1080, 1);
        let exit = MockProxy::new("exit", "10.0.0.2", 1081, 2);
        let entry_host = Arc::clone(&entry.last_dial_host);
        let exit_host = Arc::clone(&exit.last_dial_host);
        let exit_visits = Arc::clone(&exit.visits);
        let exit_group: Arc<dyn Proxy> = Arc::new(SelectorGroup::new("exit-group", vec![exit]));

        let group = RelayGroup::new("group-hop", vec![entry, exit_group]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        group.dial_tcp(&target).await.expect("group relay hop");

        assert_eq!(*entry_host.lock(), Some("10.0.0.2".into()));
        assert_eq!(*exit_host.lock(), Some("target.example".into()));
        assert_eq!(*exit_visits.lock(), vec![2]);
    }

    /// `metadata_for_proxy` must type IP-literal server addrs as `dst_ip`
    /// (ATYP 1/4 / SocksAddr::Ip for the preceding hop's CONNECT) rather
    /// than stuffing them into `host` as pseudo-domains.
    #[test]
    fn metadata_for_proxy_types_ip_literals_as_dst_ip() {
        let p: Arc<dyn Proxy> = MockProxy::new("ip-hop", "203.0.113.7", 8443, 1);
        let m = metadata_for_proxy(&p, false);
        assert_eq!(m.dst_ip, Some("203.0.113.7".parse().expect("v4")));
        assert!(m.host.is_empty());
        assert_eq!(m.dst_port, 8443);
        assert_eq!(m.network, meow_common::Network::Tcp);
        // Internal chained dial, not an HTTP inbound.
        assert_eq!(m.conn_type, meow_common::ConnType::Inner);
    }

    #[test]
    fn metadata_for_proxy_strips_ipv6_brackets_into_dst_ip() {
        let p: Arc<dyn Proxy> = MockProxy::new("v6-hop", "[2001:db8::1]", 1080, 1);
        let m = metadata_for_proxy(&p, false);
        assert_eq!(m.dst_ip, Some("2001:db8::1".parse().expect("v6")));
        assert_eq!(m.dst_port, 1080);
    }

    /// `addr()` is always `format!("{server}:{port}")`, so even an
    /// unbracketed IPv6 server like `"2001:db8::1"` yields
    /// `"2001:db8::1:1080"` — `rfind(':')` still isolates the true port and
    /// the remainder parses as an `IpAddr`.  Pin that invariant.
    #[test]
    fn metadata_for_proxy_unbracketed_ipv6_server() {
        let p: Arc<dyn Proxy> = MockProxy::new("v6-bare", "2001:db8::1", 1080, 1);
        let m = metadata_for_proxy(&p, false);
        assert_eq!(m.dst_ip, Some("2001:db8::1".parse().expect("v6")));
        assert_eq!(m.dst_port, 1080);
        assert!(m.host.is_empty());
    }

    #[test]
    fn metadata_for_proxy_keeps_domains_in_host() {
        let p: Arc<dyn Proxy> = MockProxy::new("dns-hop", "example.com", 443, 1);
        let m = metadata_for_proxy(&p, false);
        assert_eq!(m.host.as_str(), "example.com");
        assert!(m.dst_ip.is_none());
        assert_eq!(m.dst_port, 443);
    }

    /// #555: the next-hop rebuild must carry the connection's `internal`
    /// marker — a relay hop that is itself `dialer-proxy`-chained to a lazy
    /// front hop must not count housekeeping relays as use.  Both arms of
    /// `metadata_for_next_hop` (rebuild and `final_target` clone) must agree.
    #[test]
    fn metadata_for_next_hop_carries_internal_marker() {
        let p: Arc<dyn Proxy> = MockProxy::new("hop", "example.com", 443, 1);
        let proxies = vec![p];
        let internal_target = Metadata {
            internal: true,
            ..Metadata::default()
        };
        let user_target = Metadata::default();

        let m = metadata_for_next_hop(&proxies, 0, &internal_target);
        assert!(m.is_internal(), "rebuilt next-hop meta keeps the marker");
        let m = metadata_for_next_hop(&proxies, 0, &user_target);
        assert!(!m.is_internal(), "user relay stays user-classed");

        // The `final_target.clone()` arm (no dialable next hop) preserves
        // the whole metadata — internal included — by construction.
        let undialable: Arc<dyn Proxy> = MockProxy::reject(false);
        // `find` skips empty addr → falls back to the clone arm.
        let m = metadata_for_next_hop(&[undialable], 0, &internal_target);
        assert!(m.is_internal());
    }

    /// A nested relay whose members include a selector must resolve that
    /// selector to its leaf before calling `connect_over`, and the nested
    /// group must be *flattened* into the outer chain: `outer = [a,
    /// inner[sel→b, c]]` runs as `[a, b, c]` so that `a` dials the inner
    /// chain's entry point (b's server) rather than the group's own empty
    /// `addr()`.
    #[tokio::test]
    async fn nested_connect_over_resolves_group_members() {
        let a = MockProxy::new("a", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("b", "10.0.0.2", 1081, 2);
        let c = MockProxy::new("c", "10.0.0.3", 1082, 3);
        let a_host = Arc::clone(&a.last_dial_host);
        let b_visits = Arc::clone(&b.visits);
        let b_host = Arc::clone(&b.last_dial_host);
        let c_visits = Arc::clone(&c.visits);
        let c_host = Arc::clone(&c.last_dial_host);
        let sel: Arc<dyn Proxy> = Arc::new(SelectorGroup::new("sel", vec![b]));
        let inner: Arc<dyn Proxy> = Arc::new(RelayGroup::new("inner", vec![sel, c]));
        let outer = RelayGroup::new("outer", vec![a, inner]);
        let target = Metadata {
            host: "t.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        outer.dial_tcp(&target).await.expect("nested relay");

        // `a` dials the inner chain's entry point — b's server, not the
        // relay group's empty addr().
        assert_eq!(*a_host.lock(), Some("10.0.0.2".into()));
        // Inner chain ran sel→b (resolved) as a connect_over hop aimed at
        // c's server, then c as the final hop aimed at the target.
        assert_eq!(*b_visits.lock(), vec![2]);
        assert_eq!(*b_host.lock(), Some("10.0.0.3".into()));
        assert_eq!(*c_visits.lock(), vec![3]);
        assert_eq!(*c_host.lock(), Some("t.example".into()));
    }

    /// A `dialer-proxy` member whose inner outbound is itself a relay group
    /// flattens the same way: `outer = [a, dpa[inner=[p,q]]]` runs as
    /// `[a, p, q]`, so `a` dials the inner chain's entry point (p's server)
    /// rather than the group's empty `addr()`.  The per-outbound dialer is
    /// deliberately unresolvable here — inside a relay chain it must never
    /// be consulted.
    #[tokio::test]
    async fn nested_dialer_proxy_relay_member_flattens_inner_chain() {
        let a = MockProxy::new("a", "10.0.0.1", 1080, 1);
        let p = MockProxy::new("p", "10.0.0.2", 1081, 2);
        let q = MockProxy::new("q", "10.0.0.3", 1082, 3);
        let a_host = Arc::clone(&a.last_dial_host);
        let p_visits = Arc::clone(&p.visits);
        let p_host = Arc::clone(&p.last_dial_host);
        let q_host = Arc::clone(&q.last_dial_host);

        let inner_relay: Arc<dyn Proxy> = Arc::new(RelayGroup::new("inner", vec![p, q]));
        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            inner_relay,
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));
        let outer = RelayGroup::new("outer", vec![a, dpa]);
        let target = Metadata {
            host: "t.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        outer
            .dial_tcp(&target)
            .await
            .expect("dpa-wrapped relay member");

        assert_eq!(*a_host.lock(), Some("10.0.0.2".into()));
        assert_eq!(*p_visits.lock(), vec![2]);
        assert_eq!(*p_host.lock(), Some("10.0.0.3".into()));
        assert_eq!(*q_host.lock(), Some("t.example".into()));
    }

    /// `DPA(DPA(relay))` must peel both wrapper layers — a single-level peel
    /// would retain the outer DPA (empty `addr()`), silently misrouting the
    /// preceding hop's dial to the *next* member's server.
    #[tokio::test]
    async fn nested_dialer_proxy_layers_all_peel_to_inner_relay() {
        let a = MockProxy::new("a", "10.0.0.1", 1080, 1);
        let p = MockProxy::new("p", "10.0.0.2", 1081, 2);
        let q = MockProxy::new("q", "10.0.0.3", 1082, 3);
        let a_host = Arc::clone(&a.last_dial_host);
        let p_visits = Arc::clone(&p.visits);
        let q_host = Arc::clone(&q.last_dial_host);

        let dead = || {
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            )
        };
        let relay: Arc<dyn Proxy> = Arc::new(RelayGroup::new("inner", vec![p, q]));
        let dpa_inner: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(relay, dead()));
        let dpa_outer: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(dpa_inner, dead()));
        let outer = RelayGroup::new("outer", vec![a, dpa_outer]);
        let target = Metadata {
            host: "t.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        outer
            .dial_tcp(&target)
            .await
            .expect("doubly-wrapped relay member");

        assert_eq!(*a_host.lock(), Some("10.0.0.2".into()));
        assert_eq!(*p_visits.lock(), vec![2]);
        assert_eq!(*q_host.lock(), Some("t.example".into()));
    }

    /// A `dialer-proxy` member at hop 0 must NOT be peeled — its `dial_tcp`
    /// preserves the configured front dialer. With an unresolvable dialer
    /// the dial must fail loudly, not silently splice the inner chain.
    #[tokio::test]
    async fn dialer_proxy_at_hop0_keeps_its_front_dialer() {
        let p = MockProxy::new("p", "10.0.0.2", 1081, 2);
        let q = MockProxy::new("q", "10.0.0.3", 1082, 3);
        let x = MockProxy::new("x", "10.0.0.4", 1083, 4);
        let p_visits = Arc::clone(&p.visits);

        let relay: Arc<dyn Proxy> = Arc::new(RelayGroup::new("inner", vec![p, q]));
        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            relay,
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));
        let outer = RelayGroup::new("outer", vec![dpa, x]);
        let target = Metadata {
            host: "t.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = outer
            .dial_tcp(&target)
            .await
            .err()
            .expect("hop-0 DPA must run its own dial_tcp and fail on the unresolvable dialer");
        assert!(
            err.to_string().contains("never-resolved") || err.to_string().contains("dialer"),
            "error must name the missing dialer, got: {err}"
        );
        // Peeling would have spliced the inner chain and run `p` — visits
        // must stay empty to prove no splice happened.
        assert!(p_visits.lock().is_empty(), "hop-0 DPA must not be peeled");
    }

    /// Expansion deeper than `MAX_FLATTEN_DEPTH` is a hard error — a
    /// hand-constructed cyclic or absurdly deep group graph must fail the
    /// dial outright, not silently retain an unexpanded relay mid-chain
    /// (which would misroute the preceding hop to the next member's server).
    #[tokio::test]
    async fn flatten_beyond_max_depth_is_a_hard_error() {
        fn leaf(name: &str) -> Arc<dyn Proxy> {
            MockProxy::new(name, "10.0.0.9", 1090, 9)
        }
        // 20-deep nesting exceeds MAX_FLATTEN_DEPTH (16).
        let mut inner: Arc<dyn Proxy> = leaf("leaf0");
        for i in 0..20 {
            inner = Arc::new(RelayGroup::new("r", vec![inner, leaf(&format!("leaf{i}"))]));
        }
        let outer = RelayGroup::new("outer", vec![leaf("a"), inner]);
        let target = Metadata {
            host: "t.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = outer
            .dial_tcp(&target)
            .await
            .err()
            .expect("over-depth expansion must fail");
        assert!(
            err.to_string().contains("depth"),
            "error must name the depth bound, got: {err}"
        );
    }

    #[tokio::test]
    async fn relay_skips_direct_when_choosing_next_hop_target() {
        let entry = MockProxy::new("entry", "10.0.0.1", 1080, 1);
        let exit = MockProxy::new("exit", "10.0.0.2", 1081, 2);
        let entry_host = Arc::clone(&entry.last_dial_host);
        let exit_host = Arc::clone(&exit.last_dial_host);
        let direct: Arc<dyn Proxy> = MockProxy::direct();

        let group = RelayGroup::new("direct-hop", vec![entry, direct, exit]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        group.dial_tcp(&target).await.expect("DIRECT relay hop");

        assert_eq!(*entry_host.lock(), Some("10.0.0.2".into()));
        assert_eq!(*exit_host.lock(), Some("target.example".into()));
    }

    #[tokio::test]
    async fn relay_targets_destination_when_direct_is_last_hop() {
        let entry = MockProxy::new("entry", "10.0.0.1", 1080, 1);
        let entry_host = Arc::clone(&entry.last_dial_host);
        let direct: Arc<dyn Proxy> = MockProxy::direct();

        let group = RelayGroup::new("direct-final-hop", vec![entry, direct]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        group
            .dial_tcp(&target)
            .await
            .expect("final DIRECT relay hop");

        assert_eq!(*entry_host.lock(), Some("target.example".into()));
    }

    // ─── B. Parse-time validation ─────────────────────────────────────────
    // These are tested via the config parser (proxy_parser.rs).
    // We add guard-rail variants here for the RelayGroup constructor itself.

    // B-guard: debug_assert fires when proxies.len() < 2 in debug builds
    // (parse-time hard-error handles production; debug_assert catches test mistakes)
    // Cannot be a regular #[test] in release builds — documented as spec guard.
    // See G2 for the grep-based guard-rail.

    // ─── C. UDP relay ─────────────────────────────────────────────────────
    //
    // UDP does not chain (see the module docs). It leaves from the one
    // proxy hop that remains after DIRECT hops are dropped, or fails closed.

    fn udp_target() -> Metadata {
        Metadata {
            network: meow_common::Network::Udp,
            host: "target.example".into(),
            dst_port: 53,
            ..Default::default()
        }
    }

    // C1: `[DIRECT, B]` exits at B, like its TCP. Hop 0 used to send the
    // UDP here, so it left straight from the host.
    #[tokio::test]
    async fn relay_udp_direct_then_proxy_exits_at_proxy() {
        let direct = MockProxy::direct();
        let b = MockProxy::new_udp("B", "10.0.0.2", 1080, 2);
        let direct_udp = Arc::clone(&direct.udp_dials);
        let b_udp = Arc::clone(&b.udp_dials);

        let group = RelayGroup::new("udp-direct-b", vec![direct, b]);

        assert!(group.support_udp(), "B is the exit and supports UDP");
        group.dial_udp(&udp_target()).await.expect("dial_udp via B");
        assert_eq!(*b_udp.lock(), vec!["target.example".to_string()]);
        assert!(direct_udp.lock().is_empty(), "DIRECT must not send the UDP");
    }

    // C1b: the lease proves the exit that actually sent the association.
    // Resolving a transparent selector tail is speculative convergence
    // evidence only; it must not displace Trojan as the dispatch fact.
    #[cfg(feature = "masque")]
    #[tokio::test]
    async fn relay_udp_lease_path_uses_exit_not_speculative_transparent_tail_pick() {
        use crate::dialer::TcpDialer;

        let trojan: Arc<dyn Proxy> = MockProxy::new_udp("Trojan", "10.0.0.2", 1080, 2);
        let selector = SelectorGroup::new("tail", vec![MockProxy::direct()]);
        assert!(selector.select("DIRECT"));
        let selector: Arc<dyn Proxy> = Arc::new(selector);
        let relay: Arc<dyn Proxy> = Arc::new(RelayGroup::new(
            "udp-path-relay",
            vec![Arc::clone(&trojan), selector],
        ));
        let dialer = crate::dialer::ProxyDialer::new(relay);
        let remote: std::net::SocketAddr = "203.0.113.8:53".parse().unwrap();

        let ((result,), path) = crate::group::with_udp_front_lease(async {
            (dialer
                .dial_udp_conn(crate::dialer::UdpTarget::Addr(remote), false)
                .await,)
        })
        .await;
        result.expect("the relay exits at Trojan");
        let names = path
            .path()
            .iter()
            .map(|proxy| proxy.name().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["udp-path-relay", "Trojan"]);
    }

    // C2: two proxy hops would need chained UDP, so the dial fails closed
    // before any hop runs. Hop 0 used to send the UDP here, so it left
    // from A instead of B.
    #[tokio::test]
    async fn relay_udp_two_proxy_hops_fail_closed() {
        let a = MockProxy::new_udp("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::new_udp("B", "10.0.0.2", 1080, 2);
        let a_udp = Arc::clone(&a.udp_dials);
        let b_udp = Arc::clone(&b.udp_dials);
        let a_host = Arc::clone(&a.last_dial_host);
        let b_visits = Arc::clone(&b.visits);

        let group = RelayGroup::new("udp-a-b", vec![a, b]);

        assert!(!group.support_udp());
        let err = group
            .dial_udp(&udp_target())
            .await
            .err()
            .expect("must fail closed");
        assert!(
            matches!(err, MeowError::UdpNotSupported),
            "must be UdpNotSupported; got {err:?}"
        );
        assert!(a_udp.lock().is_empty(), "A.dial_udp must not run");
        assert!(b_udp.lock().is_empty(), "B.dial_udp must not run");
        assert!(a_host.lock().is_none(), "A must not dial TCP either");
        assert!(b_visits.lock().is_empty(), "B must not connect_over either");
    }

    // C3: a DIRECT hop between two proxies does not reduce the count, and
    // once two proxy hops remain, their own UDP support does not matter.
    #[tokio::test]
    async fn relay_udp_multi_hop_fails_closed_for_every_shape() {
        fn hop(name: &str, udp: bool) -> Arc<MockProxy> {
            match (name, udp) {
                ("DIRECT", _) => MockProxy::direct(),
                (_, true) => MockProxy::new_udp(name, "10.0.0.1", 1080, 1),
                (_, false) => MockProxy::no_udp(name, "10.0.0.1", 1080, 1),
            }
        }
        let shapes: [&[(&str, bool)]; 4] = [
            &[("A", true), ("DIRECT", true), ("B", true)],
            &[("A", false), ("B", true)],
            &[("A", true), ("B", false)],
            &[("A", true), ("B", true), ("C", true)],
        ];
        for shape in shapes {
            let mocks: Vec<Arc<MockProxy>> = shape.iter().map(|&(n, u)| hop(n, u)).collect();
            let proxies: Vec<Arc<dyn Proxy>> = mocks
                .iter()
                .map(|m| Arc::clone(m) as Arc<dyn Proxy>)
                .collect();
            let group = RelayGroup::new("udp-multi", proxies);

            assert!(!group.support_udp(), "{shape:?}");
            let err = group
                .dial_udp(&udp_target())
                .await
                .err()
                .expect("must fail closed");
            assert!(
                matches!(err, MeowError::UdpNotSupported),
                "{shape:?}: got {err:?}"
            );
            for m in &mocks {
                assert!(
                    m.udp_dials.lock().is_empty(),
                    "{shape:?}: {} must not dial UDP",
                    m.name()
                );
            }
        }
    }

    // C4: an all-DIRECT chain is a direct path, and its first DIRECT hop
    // sends the UDP.
    #[tokio::test]
    async fn relay_udp_all_direct_sends_from_direct() {
        let d1 = MockProxy::direct();
        let d2 = MockProxy::direct();
        let d1_udp = Arc::clone(&d1.udp_dials);
        let d2_udp = Arc::clone(&d2.udp_dials);

        let group = RelayGroup::new("udp-direct-direct", vec![d1, d2]);

        assert!(group.support_udp());
        group.dial_udp(&udp_target()).await.expect("direct UDP");
        assert_eq!(*d1_udp.lock(), vec!["target.example".to_string()]);
        assert!(d2_udp.lock().is_empty());
    }

    // C5: the exit's own capability decides. An exit without UDP fails
    // closed with `UdpNotSupported`, not the exit's own error, and its
    // `dial_udp` never runs.
    #[tokio::test]
    async fn relay_udp_exit_without_udp_fails_closed() {
        for exit_first in [true, false] {
            let a = MockProxy::no_udp("A", "10.0.0.1", 1080, 1);
            let a_udp = Arc::clone(&a.udp_dials);
            let direct: Arc<dyn Proxy> = MockProxy::direct();
            let proxies: Vec<Arc<dyn Proxy>> = if exit_first {
                vec![a, direct]
            } else {
                vec![direct, a]
            };
            let group = RelayGroup::new("udp-no-udp-exit", proxies);

            assert!(!group.support_udp(), "exit_first={exit_first}");
            let err = group
                .dial_udp(&udp_target())
                .await
                .err()
                .expect("must fail closed");
            assert!(
                matches!(err, MeowError::UdpNotSupported),
                "exit_first={exit_first}: got {err:?}"
            );
            assert!(a_udp.lock().is_empty(), "exit_first={exit_first}");
        }
    }

    // C5b (issue #969): a chained, UDP-incapable *exit* makes the relay
    // answer the pair the match probe reads — `support_udp() == false`
    // plus `is_dialer_proxy_non_transparent() == true` — so the scan
    // stops on the matched rule instead of sliding to a later target.
    // The verdict names the same exit `support_udp`'s peek resolves.
    #[test]
    fn relay_udp_exit_chained_udp_incapable_fails_closed() {
        let chained: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            MockProxy::new("chained-exit", "10.0.0.9", 8443, 9),
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));
        let group = RelayGroup::new("udp-chained-exit", vec![MockProxy::direct(), chained]);

        assert!(
            !group.support_udp(),
            "the single proxy hop is the exit — a chained leaf that cannot carry UDP"
        );
        assert!(
            group.is_dialer_proxy_non_transparent(),
            "the fail-closed verdict must name the same exit support_udp peeks"
        );

        // The no-exit case answers `false`: two or more proxy hops leave
        // UDP unchainable — a limitation of the relay itself, not a
        // chained pin a slide could bypass — so `Missing` stays the safe
        // failure side.
        let two_hop = RelayGroup::new(
            "udp-two-hops",
            vec![
                MockProxy::new("a", "10.0.0.1", 1080, 1),
                MockProxy::new("b", "10.0.0.2", 1081, 2),
            ],
        );
        assert!(!two_hop.support_udp());
        assert!(!two_hop.is_dialer_proxy_non_transparent());
    }

    // C6: a group or nested relay member that resolves to one proxy hop
    // behaves like that leaf.
    #[tokio::test]
    async fn relay_udp_group_member_resolving_to_one_hop_acts_as_leaf() {
        // Selector hop.
        let b = MockProxy::new_udp("B", "10.0.0.2", 1080, 2);
        let b_udp = Arc::clone(&b.udp_dials);
        let sel: Arc<dyn Proxy> = Arc::new(SelectorGroup::new("sel", vec![b]));
        let group = RelayGroup::new("udp-sel", vec![MockProxy::direct(), sel]);
        assert!(group.support_udp());
        group.dial_udp(&udp_target()).await.expect("via selector");
        assert_eq!(*b_udp.lock(), vec!["target.example".to_string()]);

        // Selector hop whose selection has no UDP.
        let a = MockProxy::no_udp("A", "10.0.0.1", 1080, 1);
        let a_udp = Arc::clone(&a.udp_dials);
        let sel: Arc<dyn Proxy> = Arc::new(SelectorGroup::new("sel", vec![a]));
        let group = RelayGroup::new("udp-sel-no-udp", vec![MockProxy::direct(), sel]);
        assert!(!group.support_udp());
        let err = group.dial_udp(&udp_target()).await.err().expect("no UDP");
        assert!(matches!(err, MeowError::UdpNotSupported), "got {err:?}");
        assert!(a_udp.lock().is_empty());

        // Nested relay: `[DIRECT, inner[DIRECT, C]]` flattens to one proxy
        // hop.
        let c = MockProxy::new_udp("C", "10.0.0.3", 1080, 3);
        let c_udp = Arc::clone(&c.udp_dials);
        let inner: Arc<dyn Proxy> =
            Arc::new(RelayGroup::new("inner", vec![MockProxy::direct(), c]));
        let group = RelayGroup::new("udp-nested", vec![MockProxy::direct(), inner]);
        assert!(group.support_udp());
        group
            .dial_udp(&udp_target())
            .await
            .expect("via nested relay");
        assert_eq!(*c_udp.lock(), vec!["target.example".to_string()]);

        // Nested relay adding a second proxy hop: fail closed.
        let d = MockProxy::new_udp("D", "10.0.0.4", 1080, 4);
        let e = MockProxy::new_udp("E", "10.0.0.5", 1080, 5);
        let d_udp = Arc::clone(&d.udp_dials);
        let e_udp = Arc::clone(&e.udp_dials);
        let inner: Arc<dyn Proxy> =
            Arc::new(RelayGroup::new("inner", vec![MockProxy::direct(), e]));
        let group = RelayGroup::new("udp-nested-two", vec![d, inner]);
        assert!(!group.support_udp());
        let err = group.dial_udp(&udp_target()).await.err().expect("two hops");
        assert!(matches!(err, MeowError::UdpNotSupported), "got {err:?}");
        assert!(d_udp.lock().is_empty() && e_udp.lock().is_empty());
    }

    // C7: `support_udp` resolves groups with a peek. It must not count as
    // use of a lazy group or advance round-robin, or every UDP rule match
    // would move the next dial's pick.
    #[tokio::test]
    async fn relay_support_udp_peek_does_not_touch_groups() {
        let b1 = MockProxy::new_udp("B1", "10.0.0.2", 1080, 2);
        let b2 = MockProxy::new_udp("B2", "10.0.0.3", 1080, 3);
        let b1_udp = Arc::clone(&b1.udp_dials);
        let b2_udp = Arc::clone(&b2.udp_dials);
        let lb = Arc::new(LoadBalanceGroup::new(
            "lb",
            vec![b1, b2],
            LbStrategy::RoundRobin,
        ));
        let proxies: Vec<Arc<dyn Proxy>> = vec![MockProxy::direct(), Arc::clone(&lb) as _];
        let group = RelayGroup::new("udp-lb", proxies);

        for _ in 0..3 {
            assert!(group.support_udp());
        }
        assert_eq!(lb.usage_generation(), 0, "a peek is not a use");

        group
            .dial_udp(&udp_target())
            .await
            .expect("via load-balance");
        assert_eq!(lb.usage_generation(), 1, "the dial is a use");
        // The peeks left the round-robin counter alone, so the first dial
        // still gets B1.
        assert_eq!(b1_udp.lock().len(), 1);
        assert!(b2_udp.lock().is_empty());
    }

    // C8 (issue #971): an entry-position `dialer-proxy` reads `Direct`
    // when its inner is transparent, but the flattened chain keeps the
    // wrapper at hop 0 so TCP dials its configured front — so it counts
    // as a proxy hop for UDP too. `[DPA(direct→front), exit]` is two
    // effective hops: fail closed, and the exit's `dial_udp` never runs —
    // before the fix the exit sent the UDP straight out, a split-path
    // bypass of the declared front.
    #[tokio::test]
    async fn relay_udp_entry_dialer_proxy_counts_as_proxy_hop() {
        let exit = MockProxy::new_udp("exit", "10.0.0.2", 1081, 2);
        let exit_udp = Arc::clone(&exit.udp_dials);
        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            MockProxy::direct(),
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));

        let group = RelayGroup::new("udp-dpa-entry", vec![dpa, exit]);

        assert!(!group.support_udp());
        let err = group
            .dial_udp(&udp_target())
            .await
            .err()
            .expect("must fail closed");
        assert!(
            matches!(err, MeowError::UdpNotSupported),
            "must be UdpNotSupported; got {err:?}"
        );
        assert!(
            exit_udp.lock().is_empty(),
            "the exit must not send the UDP past the front TCP traverses"
        );
    }

    // C9 (issue #971): `[DPA(direct→front), DIRECT]` keeps the pre-fix
    // shape — the entry DPA is the chain's one proxy hop and the exit
    // itself, so UDP still rides the front's association. The new count
    // must not turn this chain unchainable.
    #[tokio::test]
    async fn relay_udp_entry_dialer_proxy_is_the_exit_for_a_direct_tail() {
        let front = MockProxy::new_udp("front", "10.0.9.9", 1090, 9);
        let front_udp = Arc::clone(&front.udp_dials);
        let registry = crate::dialer::ProxyRegistry::default();
        let mut proxies: std::collections::HashMap<SmolStr, Arc<dyn Proxy>> =
            std::collections::HashMap::new();
        proxies.insert(front.name().into(), front);
        registry.publish(Arc::new(proxies));

        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            MockProxy::direct(),
            crate::dialer::DialerTarget::new("front", &registry),
        ));
        let group = RelayGroup::new("udp-dpa-direct", vec![dpa, MockProxy::direct()]);

        assert!(group.support_udp());
        group
            .dial_udp(&udp_target())
            .await
            .expect("the entry DPA is the exit; UDP rides the front's association");
        assert_eq!(*front_udp.lock(), vec!["target.example".to_string()]);
    }

    // C10 (issue #971): a `dialer-proxy` at a NON-entry position stays
    // ignored — inside a chain the wrapper's `connect_over` delegates to
    // the inner adapter, so it is a no-op like TCP's. `[exit,
    // DPA(direct→front)]` still exits at the one real proxy hop and the
    // front is never consulted.
    #[tokio::test]
    async fn relay_udp_non_entry_dialer_proxy_stays_ignored() {
        let front = MockProxy::new_udp("front", "10.0.9.9", 1090, 9);
        let front_udp = Arc::clone(&front.udp_dials);
        let exit = MockProxy::new_udp("exit", "10.0.0.2", 1081, 2);
        let exit_udp = Arc::clone(&exit.udp_dials);
        let registry = crate::dialer::ProxyRegistry::default();
        let mut proxies: std::collections::HashMap<SmolStr, Arc<dyn Proxy>> =
            std::collections::HashMap::new();
        proxies.insert(front.name().into(), front);
        registry.publish(Arc::new(proxies));

        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            MockProxy::direct(),
            crate::dialer::DialerTarget::new("front", &registry),
        ));
        let group = RelayGroup::new("udp-exit-dpa", vec![exit, dpa]);

        assert!(group.support_udp());
        group
            .dial_udp(&udp_target())
            .await
            .expect("the real proxy hop is the exit");
        assert_eq!(*exit_udp.lock(), vec!["target.example".to_string()]);
        assert!(
            front_udp.lock().is_empty(),
            "a non-entry DPA's front must not be consulted"
        );
    }

    // C11 (issue #971): the no-exit verdict on `[DPA(direct→front), ss]`
    // is caused by the entry DPA's count — the hops behind it hold one
    // real proxy hop, so the flow is pinned to a declared chain and
    // reports the `Unusable` a chained leaf would, not `Missing`.
    #[test]
    fn relay_udp_entry_dialer_proxy_reports_unusable() {
        let dpa = || -> Arc<dyn Proxy> {
            Arc::new(DialerProxyAdapter::new(
                MockProxy::direct(),
                crate::dialer::DialerTarget::new(
                    "never-resolved",
                    &crate::dialer::ProxyRegistry::default(),
                ),
            ))
        };

        let group = RelayGroup::new(
            "udp-dpa-ss",
            vec![dpa(), MockProxy::new("ss", "10.0.0.9", 8443, 9)],
        );
        assert!(!group.support_udp());
        assert!(
            group.is_dialer_proxy_non_transparent(),
            "the entry DPA pushed the count to two — the flow is pinned \
             to the declared front chain, so the verdict is Unusable"
        );

        // When the hops behind the entry DPA already leave no exit on
        // their own, the verdict stays `Missing`: generic multi-hop is
        // the relay's own limitation, not a declared pin.
        let multi = RelayGroup::new(
            "udp-dpa-ss-ss",
            vec![
                dpa(),
                MockProxy::new("ss1", "10.0.0.8", 8443, 8),
                MockProxy::new("ss2", "10.0.0.9", 8443, 9),
            ],
        );
        assert!(!multi.support_udp());
        assert!(!multi.is_dialer_proxy_non_transparent());

        // And ≥2 *bare* proxy hops keep `Missing` — the slide stays the
        // safe failure side (the C5b precedent).
        let bare = RelayGroup::new(
            "udp-two-bare",
            vec![
                MockProxy::new("a", "10.0.0.1", 1080, 1),
                MockProxy::new("b", "10.0.0.2", 1081, 2),
            ],
        );
        assert!(!bare.support_udp());
        assert!(!bare.is_dialer_proxy_non_transparent());
    }

    // C12 (issue #971, review gap 1): `[DPA(socks5→front), ss]` — an
    // entry `dialer-proxy` over a NON-transparent inner. The wrapper's
    // `adapter_type()` delegates to the inner, so it already reads
    // non-transparent and counts via the regular `!is_transparent_hop`
    // disjunct — the entry-position forced count adds nothing. Two real
    // proxy hops → no exit → fail closed, exactly like bare
    // `[socks5, ss]`. The verdict stays `Missing`, not `Unusable`: the
    // no-exit `true` arm is scoped to a *transparent* entry DPA — the
    // one shape whose forced count alone manufactures the no-exit —
    // and the dialer declaration removed no UDP path here (a
    // `DPA(socks5)` cannot carry UDP even as a standalone target), so
    // the incapability is the relay's generic multi-hop limit, not a
    // declared pin a slide would bypass.
    #[tokio::test]
    async fn relay_udp_non_transparent_entry_dpa_is_generic_multihop() {
        let inner = MockProxy::new("ss-inner", "10.0.0.7", 8388, 7);
        let exit = MockProxy::new_udp("ss", "10.0.0.9", 8443, 9);
        let exit_udp = Arc::clone(&exit.udp_dials);
        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            inner,
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));

        let group = RelayGroup::new("udp-ntdpa-ss", vec![dpa, exit]);

        // Pin the mechanism: the flattened entry keeps the DPA wrapper
        // and counts as a regular proxy hop — `adapter_type()` delegates
        // to the non-transparent socks5 inner — so two counted hops
        // leave no exit.
        let peek = Metadata {
            network: meow_common::Network::Udp,
            ..Default::default()
        };
        let hops = flatten_hops(&group.proxies, &peek, false).expect("flatten");
        assert!(
            is_dialer_proxy(&hops[0]) && !is_transparent_hop(&hops[0]),
            "the entry DPA must read non-transparent through its inner"
        );
        assert!(udp_exit(&hops).is_none(), "two proxy hops → no UDP exit");

        assert!(!group.support_udp());
        let err = group
            .dial_udp(&udp_target())
            .await
            .err()
            .expect("must fail closed");
        assert!(
            matches!(err, MeowError::UdpNotSupported),
            "must be UdpNotSupported; got {err:?}"
        );
        assert!(exit_udp.lock().is_empty(), "no hop may send the UDP");

        // `false` is the intended verdict (see the C12 comment): the
        // no-exit is generic multi-hop, not the manufactured case the
        // `Unusable` arm exists for. The DPA's own standalone verdict is
        // `true` via `!transparent`, but it is not the UDP pick — this
        // chain has no pick at all.
        assert!(!group.is_dialer_proxy_non_transparent());
    }

    // C13 (issue #971, review gap 2): `[DPA(direct→front1),
    // DPA(socks5→front2)]` — a transparent-inner DPA at the entry *and*
    // a non-transparent-inner DPA as the exit member. The entry counts
    // via the #971 forced count, the exit member counts as a regular
    // proxy hop → two counted hops → no exit → fail closed. The verdict
    // is `Unusable`: the no-exit arm sees a transparent entry DPA with
    // ≤1 real proxy hop behind it — without the entry wrapper
    // `[DIRECT, DPA(socks5)]` would exit at the DPA itself, which
    // reports `true` via `!transparent` anyway. Note the exit DPA's own
    // verdict is never separately consulted here: `udp_exit` returns
    // `None`, so the `Some(exit)` delegation arm never runs — the `true`
    // comes entirely from the entry-side check and merely agrees with
    // what the exit would have answered.
    #[tokio::test]
    async fn relay_udp_exit_dpa_pair_reports_unusable() {
        let entry_dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            MockProxy::direct(),
            crate::dialer::DialerTarget::new(
                "front1-never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));
        let exit_inner = MockProxy::new("ss", "10.0.0.9", 8443, 9);
        let exit_udp = Arc::clone(&exit_inner.udp_dials);
        let exit_dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            exit_inner,
            crate::dialer::DialerTarget::new(
                "front2-never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));

        let group = RelayGroup::new("udp-dpa-dpa", vec![entry_dpa, exit_dpa]);

        // Pin the mechanism: both wrappers survive flattening — the
        // entry keeps its wrapper at hop 0, the exit member is pushed as
        // the DPA itself. Entry counts via the forced count, exit
        // member via regular non-transparency → no exit.
        let peek = Metadata {
            network: meow_common::Network::Udp,
            ..Default::default()
        };
        let hops = flatten_hops(&group.proxies, &peek, false).expect("flatten");
        assert!(is_dialer_proxy(&hops[0]) && is_transparent_hop(&hops[0]));
        assert!(is_dialer_proxy(&hops[1]) && !is_transparent_hop(&hops[1]));
        assert!(udp_exit(&hops).is_none(), "two counted hops → no UDP exit");
        // The exit member's own verdict is `true`, but `udp_exit` yields
        // no exit for the `Some(exit)` arm to consult it — the `true`
        // below comes from the entry-side no-exit check instead.
        assert!(hops[1].is_dialer_proxy_non_transparent());

        assert!(!group.support_udp());
        let err = group
            .dial_udp(&udp_target())
            .await
            .err()
            .expect("must fail closed");
        assert!(
            matches!(err, MeowError::UdpNotSupported),
            "must be UdpNotSupported; got {err:?}"
        );
        assert!(exit_udp.lock().is_empty(), "no hop may send the UDP");
        assert!(
            group.is_dialer_proxy_non_transparent(),
            "the entry DPA's forced count manufactured the no-exit — Unusable"
        );
    }

    /// The TCP terminal probe applies the same entry-position DPA carve-out
    /// as `udp_exit`: the wrapper reads `Direct` through its inner, but hop 0
    /// dials through its configured front rather than passing the chain
    /// through unchanged. A non-entry wrapper stays a transparent no-op.
    #[test]
    fn relay_tcp_entry_transparent_dpa_is_not_a_local_terminal() {
        let entry_dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            MockProxy::direct(),
            crate::dialer::DialerTarget::new(
                "front-never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));
        let chained = RelayGroup::new("tcp-dpa-direct", vec![entry_dpa, MockProxy::direct()]);
        let meta = Metadata {
            network: meow_common::Network::Tcp,
            host: "target.example".into(),
            dst_ip: Some("192.0.2.53".parse().unwrap()),
            ..Default::default()
        };
        assert!(
            !chained.terminal_is_local_resolution(&meta),
            "the entry DPA's front dial must not read as a direct collapse"
        );

        let plain = RelayGroup::new(
            "tcp-direct-direct",
            vec![MockProxy::direct(), MockProxy::direct()],
        );
        assert!(
            plain.terminal_is_local_resolution(&meta),
            "a bare all-direct chain remains the local-terminal control"
        );
    }

    /// Publish `front` in a registry of its own and build the entry-DPA
    /// chain `[DPA(direct→front), DIRECT]` against it — the shape whose
    /// terminal probe must classify through the wrapper's front.
    fn entry_dpa_chain(front: Arc<MockProxy>) -> (RelayGroup, crate::dialer::ProxyRegistry) {
        let registry = crate::dialer::ProxyRegistry::default();
        let mut proxies: std::collections::HashMap<SmolStr, Arc<dyn Proxy>> =
            std::collections::HashMap::new();
        proxies.insert(front.name().into(), front);
        registry.publish(Arc::new(proxies));
        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            MockProxy::direct(),
            crate::dialer::DialerTarget::new("front", &registry),
        ));
        (
            RelayGroup::new("tcp-dpa-front", vec![dpa, MockProxy::direct()]),
            registry,
        )
    }

    fn probe_meta(network: meow_common::Network) -> Metadata {
        Metadata {
            network,
            host: "target.example".into(),
            dst_ip: Some("192.0.2.53".parse().unwrap()),
            dst_port: 53,
            ..Default::default()
        }
    }

    /// The entry DPA's TCP terminal is its *front*: hop 0 dials the final
    /// target verbatim through it, so a direct-class front re-resolves a
    /// retained hostname through the divergent `dns.direct-nameserver`
    /// view exactly like a bare DIRECT collapse — the probe must answer
    /// local. A proxy front is the remote-resolution terminal the host
    /// rides to, so the probe must answer non-local. Before the fix the
    /// entry carve-out answered non-local for EVERY front, so the direct
    /// front kept a host it would re-resolve divergently (defeating the
    /// pin/fence the clearing exists for).
    #[test]
    fn relay_tcp_entry_dpa_probe_classifies_through_its_front() {
        let direct_front = {
            let proxy = MockProxy::new_udp("front", "10.0.9.9", 1090, 9);
            let inner = Arc::try_unwrap(proxy).ok().unwrap();
            Arc::new(MockProxy {
                adapter_type: AdapterType::Direct,
                ..inner
            })
        };
        let (chain, _registry) = entry_dpa_chain(direct_front);
        assert!(
            chain.terminal_is_local_resolution(&probe_meta(meow_common::Network::Tcp)),
            "a direct-class front locally re-resolves the host — the chain \
             must classify local so the bootstrap answer is dialed"
        );

        let socks5_front = MockProxy::new_udp("front", "10.0.9.9", 1090, 9);
        let (chain, _registry) = entry_dpa_chain(socks5_front);
        assert!(
            !chain.terminal_is_local_resolution(&probe_meta(meow_common::Network::Tcp)),
            "a socks5 front is the remote-resolution terminal — the host must ride to it"
        );
    }

    /// The UDP arm of the same probe: `[DPA(direct→front), DIRECT]` exits
    /// at the entry wrapper, whose whole path is the front's association —
    /// the borrowed `Direct` type tag must not answer the question. A
    /// direct front re-resolves locally (clear the host); a socks5 front
    /// resolves with its own server view (retain it). Before the fix the
    /// exit's delegated type read `Direct` either way, so the socks5
    /// front's host was cleared and the domain never reached the wire.
    #[test]
    fn relay_udp_entry_dpa_probe_classifies_through_its_front() {
        let direct_front = {
            let proxy = MockProxy::new_udp("front", "10.0.9.9", 1090, 9);
            let inner = Arc::try_unwrap(proxy).ok().unwrap();
            Arc::new(MockProxy {
                adapter_type: AdapterType::Direct,
                ..inner
            })
        };
        let (chain, _registry) = entry_dpa_chain(direct_front);
        assert!(
            chain.terminal_is_local_resolution(&probe_meta(meow_common::Network::Udp)),
            "a direct-class front re-resolves locally — classify local"
        );

        let socks5_front = MockProxy::new_udp("front", "10.0.9.9", 1090, 9);
        let (chain, _registry) = entry_dpa_chain(socks5_front);
        assert!(
            !chain.terminal_is_local_resolution(&probe_meta(meow_common::Network::Udp)),
            "a socks5 front resolves remotely — the host must survive"
        );
    }

    /// MASQUE resolves its UDP targets locally — `dst_ip` wins, domains are
    /// resolved in-process, nothing is ever delegated to an upstream
    /// resolver view — the same local-resolution class as WireGuard in the
    /// leaf default. A chain collapsing onto a MASQUE exit must classify
    /// the same way, or a leaf and the relay around it would disagree.
    #[test]
    fn relay_udp_exit_masque_is_a_local_terminal() {
        let masque_leaf = {
            let proxy = MockProxy::new("masque", "10.0.0.9", 8443, 9);
            let inner = Arc::try_unwrap(proxy).ok().unwrap();
            Arc::new(MockProxy {
                adapter_type: AdapterType::Masque,
                ..inner
            }) as Arc<dyn Proxy>
        };
        let group = RelayGroup::new("masque-chain", vec![masque_leaf, MockProxy::direct()]);
        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "target.example".into(),
            dst_ip: Some("192.0.2.53".parse().unwrap()),
            ..Default::default()
        };
        assert!(
            group.terminal_is_local_resolution(&meta),
            "a relay whose UDP exit is MASQUE must classify local-resolution"
        );
    }

    /// Regression: `RelayGroup::terminal_is_local_resolution` on UDP must
    /// delegate to `exit.terminal_is_local_resolution(metadata)` instead of
    /// hardcoding `AdapterType::WireGuard => true`, so a WireGuard exit with
    /// in-tunnel DNS keeps `metadata.host` intact.
    #[test]
    fn relay_udp_exit_wireguard_honors_tunnel_dns_override() {
        struct WgStub {
            local_resolution: bool,
            health: ProxyHealth,
        }
        #[async_trait]
        impl ProxyAdapter for WgStub {
            fn name(&self) -> &str {
                "wg"
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::WireGuard
            }
            fn addr(&self) -> &str {
                "198.51.100.1:51820"
            }
            fn support_udp(&self) -> bool {
                true
            }
            fn terminal_is_local_resolution(&self, _metadata: &Metadata) -> bool {
                self.local_resolution
            }
            async fn dial_tcp(&self, _m: &Metadata) -> Result<Box<dyn ProxyConn>> {
                unreachable!()
            }
            async fn dial_udp(&self, _m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                unreachable!()
            }
            fn health(&self) -> &ProxyHealth {
                &self.health
            }
        }
        impl Proxy for WgStub {
            fn alive(&self) -> bool {
                true
            }
            fn alive_for_url(&self, _: &str) -> bool {
                true
            }
            fn last_delay(&self) -> u16 {
                0
            }
            fn last_delay_for_url(&self, _: &str) -> u16 {
                0
            }
            fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
                Vec::new()
            }
        }

        let meta = Metadata {
            network: meow_common::Network::Udp,
            host: "internal.corp".into(),
            dst_ip: Some("192.0.2.53".parse().unwrap()),
            ..Default::default()
        };
        let with_dns: Arc<dyn Proxy> = Arc::new(WgStub {
            local_resolution: false,
            health: ProxyHealth::new(),
        });
        let chain_with_dns = RelayGroup::new("wg-dns-chain", vec![MockProxy::direct(), with_dns]);
        assert!(
            !chain_with_dns.terminal_is_local_resolution(&meta),
            "WireGuard exit with tunnel DNS must preserve host"
        );

        let without_dns: Arc<dyn Proxy> = Arc::new(WgStub {
            local_resolution: true,
            health: ProxyHealth::new(),
        });
        let chain_without_dns =
            RelayGroup::new("wg-nodns-chain", vec![MockProxy::direct(), without_dns]);
        assert!(
            chain_without_dns.terminal_is_local_resolution(&meta),
            "WireGuard exit without tunnel DNS stays local-resolution"
        );
    }

    /// Regression: `resolve_proxy` must terminate cleanly even on a hand-built
    /// multi-node group cycle (`A -> B -> A`).
    #[test]
    fn resolve_proxy_terminates_on_two_node_cycle() {
        struct CycleGroup {
            name: &'static str,
            next: std::sync::Mutex<Option<Arc<dyn Proxy>>>,
            health: ProxyHealth,
        }
        #[async_trait]
        impl ProxyAdapter for CycleGroup {
            fn name(&self) -> &str {
                self.name
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::Selector
            }
            fn addr(&self) -> &str {
                ""
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, _m: &Metadata) -> Result<Box<dyn ProxyConn>> {
                unreachable!()
            }
            async fn dial_udp(&self, _m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                unreachable!()
            }
            fn unwrap_proxy(&self, _m: &Metadata, _t: bool) -> Option<Arc<dyn Proxy>> {
                self.next.lock().unwrap().clone()
            }
            fn health(&self) -> &ProxyHealth {
                &self.health
            }
        }
        impl Proxy for CycleGroup {
            fn alive(&self) -> bool {
                true
            }
            fn alive_for_url(&self, _: &str) -> bool {
                true
            }
            fn last_delay(&self) -> u16 {
                0
            }
            fn last_delay_for_url(&self, _: &str) -> u16 {
                0
            }
            fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
                Vec::new()
            }
        }

        let a = Arc::new(CycleGroup {
            name: "A",
            next: std::sync::Mutex::new(None),
            health: ProxyHealth::new(),
        });
        let b = Arc::new(CycleGroup {
            name: "B",
            next: std::sync::Mutex::new(Some(Arc::clone(&a) as Arc<dyn Proxy>)),
            health: ProxyHealth::new(),
        });
        *a.next.lock().unwrap() = Some(Arc::clone(&b) as Arc<dyn Proxy>);

        let resolved = resolve_proxy(
            Arc::clone(&a) as Arc<dyn Proxy>,
            &Metadata::default(),
            false,
        );
        assert!(matches!(resolved.name(), "A" | "B"));

        // Break cycle so test doesn't leak.
        a.next.lock().unwrap().take();
    }

    // ─── D. Error handling — RelayHopFailed ───────────────────────────────

    // D1: proxy[1] fails → RelayHopFailed { hop: 1, .. }
    // NOT a raw inner error. NOT anyhow::Error.
    #[tokio::test]
    async fn relay_hop_failure_includes_hop_index() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::failing("B", "10.0.0.2", 1080, MeowError::Proxy("inner".into()));

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b];
        let group = RelayGroup::new("hop1-fail", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&meta).await.err().expect("must error");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 1, .. }),
            "error must be RelayHopFailed at hop 1; got {err:?}"
        );
    }

    // D2: proxy[0] dial_tcp fails → RelayHopFailed { hop: 0, .. }
    #[tokio::test]
    async fn relay_first_hop_failure_includes_hop_0() {
        let a = MockProxy::dial_failing(
            "A",
            "10.0.0.1",
            1080,
            MeowError::Proxy("conn refused".into()),
        );
        let b = MockProxy::new("B", "10.0.0.2", 1080, 2);

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b];
        let group = RelayGroup::new("hop0-fail", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&meta).await.err().expect("must error");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 0, .. }),
            "error must be RelayHopFailed at hop 0; got {err:?}"
        );
    }

    // D3: proxy[2] (last) fails in 3-hop chain → RelayHopFailed { hop: 2, .. }
    #[tokio::test]
    async fn relay_last_hop_failure_includes_correct_index() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("B", "10.0.0.2", 1080, 2);
        let c = MockProxy::failing("C", "10.0.0.3", 1080, MeowError::Proxy("timeout".into()));

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let group = RelayGroup::new("hop2-fail", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&meta).await.err().expect("must error");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 2, .. }),
            "error must be RelayHopFailed at hop 2; got {err:?}"
        );
    }

    // D4: RelayHopFailed.source contains the original inner error
    #[tokio::test]
    async fn relay_hop_failure_source_is_inner_error() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::failing("B", "10.0.0.2", 1080, MeowError::Proxy("inner-msg".into()));

        let proxies: Vec<Arc<dyn Proxy>> = vec![a, b];
        let group = RelayGroup::new("source-check", proxies);
        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&meta).await.err().expect("must error");
        match err {
            MeowError::RelayHopFailed { hop: 1, source } => {
                assert!(
                    matches!(*source, MeowError::Proxy(_)),
                    "source must be inner Proxy error; got {source:?}"
                );
                let msg = source.to_string();
                assert!(
                    msg.contains("inner-msg"),
                    "source message must contain 'inner-msg'; got {msg:?}"
                );
            }
            other => panic!("expected RelayHopFailed {{ hop: 1, .. }}; got {other:?}"),
        }
    }

    // D5: guard-rail — no anyhow at public boundary
    // (verified by the absence of anyhow::Context / .context( in relay.rs;
    // cannot be a #[test] but documented here per test plan G1/D5)
    //
    // grep "anyhow::Context\|\.context(" crates/meow-proxy/src/group/relay.rs
    // must return zero matches.

    // ─── E. Nested relay (relay-of-relay) ─────────────────────────────────

    // E1: outer 2-hop relay where proxy[0] is itself a 2-hop RelayGroup.
    // Effective sequence: A.dial_tcp → B.connect_over → C.connect_over → D.connect_over.
    // MockProxy implements connect_over today; unignored per architect R-M2 review.
    #[tokio::test]
    async fn relay_nested_relay_group() {
        let a = MockProxy::new("A", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("B", "10.0.0.2", 1080, 2);
        let c = MockProxy::new("C", "10.0.0.3", 1080, 3);
        let d = MockProxy::new("D", "10.0.0.4", 1080, 4);
        let b_visits = Arc::clone(&b.visits);
        let c_visits = Arc::clone(&c.visits);
        let d_visits = Arc::clone(&d.visits);

        let inner_proxies: Vec<Arc<dyn Proxy>> = vec![a, b, c];
        let inner_relay: Arc<dyn Proxy> = Arc::new(RelayGroup::new("inner", inner_proxies));

        let outer_proxies: Vec<Arc<dyn Proxy>> = vec![inner_relay, d];
        let outer_group = RelayGroup::new("outer", outer_proxies);

        let meta = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };
        outer_group.dial_tcp(&meta).await.expect("nested relay");

        assert_eq!(*b_visits.lock(), vec![2]);
        assert_eq!(*c_visits.lock(), vec![3]);
        assert_eq!(*d_visits.lock(), vec![4]);
    }

    // ─── H. Fail-closed hops & first-hop dialer-proxy ─────────────────────

    /// A non-DIRECT member with no dialable address (REJECT, an
    /// unresolvable group, …) is terminal — its `connect_over` errors — so
    /// the chain must fail during flattening, before the preceding hop is
    /// told to open a real connection to whatever comes after it.  The old
    /// behaviour skipped the member when choosing the next hop's target,
    /// which made `[entry, REJECT]` dial the *final target* first: the
    /// reject fired, but only after the destination had been contacted.
    #[tokio::test]
    async fn reject_final_hop_fails_before_preceding_hop_dials() {
        let entry = MockProxy::new("entry", "10.0.0.1", 1080, 1);
        let entry_host = Arc::clone(&entry.last_dial_host);
        let reject: Arc<dyn Proxy> = MockProxy::reject(false);

        let group = RelayGroup::new("reject-final", vec![entry, reject]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&target).await.err().expect("must fail");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 1, .. }),
            "failure must be attributed to the REJECT hop; got {err:?}"
        );
        assert!(
            err.to_string().contains("REJECT"),
            "error must name the offending member; got: {err}"
        );
        assert!(
            entry_host.lock().is_none(),
            "preceding hop must not dial the final target: {:?}",
            entry_host.lock()
        );
    }

    /// Same for a middle position: nothing may touch the network.
    #[tokio::test]
    async fn reject_middle_hop_fails_before_any_dial() {
        let entry = MockProxy::new("entry", "10.0.0.1", 1080, 1);
        let exit = MockProxy::new("exit", "10.0.0.2", 1081, 2);
        let entry_host = Arc::clone(&entry.last_dial_host);
        let exit_visits = Arc::clone(&exit.visits);
        let reject: Arc<dyn Proxy> = MockProxy::reject(false);

        let group = RelayGroup::new("reject-mid", vec![entry, reject, exit]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&target).await.err().expect("must fail");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 1, .. }),
            "failure must be attributed to the REJECT hop; got {err:?}"
        );
        assert!(entry_host.lock().is_none(), "no hop may perform I/O");
        assert!(exit_visits.lock().is_empty());
    }

    /// REJECT-DROP at hop 0 must not burn the dial timeout inside its
    /// black-hole sleep: flattening flags it before any hop runs.
    #[tokio::test]
    async fn reject_drop_first_hop_fails_fast() {
        let reject: Arc<dyn Proxy> = MockProxy::reject(true);
        let exit = MockProxy::new("exit", "10.0.0.2", 1081, 2);
        let exit_visits = Arc::clone(&exit.visits);

        let group = RelayGroup::new("reject-first", vec![reject, exit]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&target).await.err().expect("must fail");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 0, .. }),
            "failure must be attributed to hop 0; got {err:?}"
        );
        assert!(exit_visits.lock().is_empty());
    }

    /// `[DIRECT, REJECT]`: the DIRECT exemption lets hop 0 pass the check
    /// (empty addr is legal for a transparent hop), but the chain still
    /// fails closed at hop 1 — before DIRECT opens a real socket.
    #[tokio::test]
    async fn direct_entry_reject_fails_before_direct_dials() {
        let direct = MockProxy::direct();
        let direct_host = Arc::clone(&direct.last_dial_host);
        let reject: Arc<dyn Proxy> = MockProxy::reject(false);

        let group = RelayGroup::new("direct-reject", vec![direct, reject]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&target).await.err().expect("must fail");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 1, .. }),
            "failure must be attributed to the REJECT hop; got {err:?}"
        );
        assert!(direct_host.lock().is_none(), "DIRECT must not dial");
    }

    /// The fail-closed check covers every member that resolves to nothing
    /// dialable — an empty Selector stays a group (`adapter_type !=
    /// Direct`, `addr() == ""`), so it is terminal mid-chain like REJECT.
    #[tokio::test]
    async fn unresolvable_group_middle_hop_fails_before_any_dial() {
        let entry = MockProxy::new("entry", "10.0.0.1", 1080, 1);
        let exit = MockProxy::new("exit", "10.0.0.2", 1081, 2);
        let entry_host = Arc::clone(&entry.last_dial_host);
        let sel: Arc<dyn Proxy> = Arc::new(SelectorGroup::new("sel", vec![]));

        let group = RelayGroup::new("sel-mid", vec![entry, sel, exit]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = group.dial_tcp(&target).await.err().expect("must fail");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 1, .. }),
            "failure must be attributed to the group hop; got {err:?}"
        );
        assert!(
            err.to_string().contains("sel"),
            "error must name the offending member; got: {err}"
        );
        assert!(entry_host.lock().is_none(), "no hop may perform I/O");
    }

    /// Error hop indices are flattened positions: a REJECT spliced in from
    /// a nested relay is reported at its global index.
    #[tokio::test]
    async fn reject_inside_nested_relay_reports_flattened_index() {
        let a = MockProxy::new("a", "10.0.0.1", 1080, 1);
        let b = MockProxy::new("b", "10.0.0.3", 1082, 3);
        let a_host = Arc::clone(&a.last_dial_host);
        let reject: Arc<dyn Proxy> = MockProxy::reject(false);

        let inner: Arc<dyn Proxy> = Arc::new(RelayGroup::new("inner", vec![reject, b]));
        let outer = RelayGroup::new("outer", vec![a, inner]);
        let target = Metadata {
            host: "target.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = outer.dial_tcp(&target).await.err().expect("must fail");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 1, .. }),
            "REJECT sits at flattened index 1 ([a, REJECT, b]); got {err:?}"
        );
        assert!(a_host.lock().is_none(), "no hop may perform I/O");
    }

    /// Regression: a `dialer-proxy` member that lands at the *global* first
    /// hop through nested-relay splicing must keep its wrapper — the
    /// configured front dialer has to fire.  The old guard tested a
    /// per-call `depth == 0 && out.is_empty()`, but each recursion level
    /// had a fresh `out`, so a nested relay's first member was peeled even
    /// when it was the chain's true hop 0 — silently bypassing the dialer.
    #[tokio::test]
    async fn nested_relay_first_member_keeps_dialer_proxy() {
        let p = MockProxy::new("p", "10.0.0.2", 1081, 2);
        let q = MockProxy::new("q", "10.0.0.3", 1082, 3);
        let r = MockProxy::new("r", "10.0.0.4", 1083, 4);
        let s = MockProxy::new("s", "10.0.0.5", 1084, 5);
        let p_visits = Arc::clone(&p.visits);
        let r_visits = Arc::clone(&r.visits);
        let s_visits = Arc::clone(&s.visits);

        let inner: Arc<dyn Proxy> = Arc::new(RelayGroup::new("inner", vec![p, q]));
        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            inner,
            crate::dialer::DialerTarget::new(
                "never-resolved",
                &crate::dialer::ProxyRegistry::default(),
            ),
        ));
        let mid: Arc<dyn Proxy> = Arc::new(RelayGroup::new("mid", vec![dpa, r]));
        let outer = RelayGroup::new("outer", vec![mid, s]);
        let target = Metadata {
            host: "t.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        let err = outer
            .dial_tcp(&target)
            .await
            .err()
            .expect("global hop 0 must run the DPA's dial_tcp and fail on the missing dialer");
        assert!(
            matches!(err, MeowError::RelayHopFailed { hop: 0, .. }),
            "failure must be attributed to hop 0; got {err:?}"
        );
        assert!(
            err.to_string().contains("never-resolved"),
            "error must name the missing dialer, got: {err}"
        );
        // Peeling would have spliced the inner chain and run `p` directly —
        // prove nothing ran.
        assert!(p_visits.lock().is_empty());
        assert!(r_visits.lock().is_empty());
        assert!(s_visits.lock().is_empty());
    }

    /// The same nested shape with a *resolvable* front dialer must run the
    /// whole chain through it: `outer = [mid[DPA(inner[p, q]), r], s]`
    /// dials `front → p → q → r → s → target`.
    #[tokio::test]
    async fn nested_relay_first_member_dialer_proxy_dials_through_front() {
        let front = MockProxy::new("front", "10.0.9.9", 1090, 9);
        let p = MockProxy::new("p", "10.0.0.2", 1081, 2);
        let q = MockProxy::new("q", "10.0.0.3", 1082, 3);
        let r = MockProxy::new("r", "10.0.0.4", 1083, 4);
        let s = MockProxy::new("s", "10.0.0.5", 1084, 5);
        let front_host = Arc::clone(&front.last_dial_host);
        let p_host = Arc::clone(&p.last_dial_host);
        let q_host = Arc::clone(&q.last_dial_host);
        let r_host = Arc::clone(&r.last_dial_host);
        let s_host = Arc::clone(&s.last_dial_host);
        let p_visits = Arc::clone(&p.visits);
        let q_visits = Arc::clone(&q.visits);

        let registry = crate::dialer::ProxyRegistry::default();
        let mut proxies: std::collections::HashMap<SmolStr, Arc<dyn Proxy>> =
            std::collections::HashMap::new();
        proxies.insert(front.name().into(), front);
        registry.publish(Arc::new(proxies));

        let inner: Arc<dyn Proxy> = Arc::new(RelayGroup::new("inner", vec![p, q]));
        let dpa: Arc<dyn Proxy> = Arc::new(DialerProxyAdapter::new(
            inner,
            crate::dialer::DialerTarget::new("front", &registry),
        ));
        let mid: Arc<dyn Proxy> = Arc::new(RelayGroup::new("mid", vec![dpa, r]));
        let outer = RelayGroup::new("outer", vec![mid, s]);
        let target = Metadata {
            host: "t.example".into(),
            dst_port: 443,
            ..Default::default()
        };

        outer.dial_tcp(&target).await.expect("nested DPA chain");

        // The front dialer reaches the inner chain's entry point; each hop
        // then gets the next hop's server; the last hop gets the target.
        assert_eq!(*front_host.lock(), Some("10.0.0.2".into()));
        assert_eq!(*p_host.lock(), Some("10.0.0.3".into()));
        assert_eq!(*q_host.lock(), Some("10.0.0.4".into()));
        assert_eq!(*r_host.lock(), Some("10.0.0.5".into()));
        assert_eq!(*s_host.lock(), Some("t.example".into()));
        assert_eq!(*p_visits.lock(), vec![2]);
        assert_eq!(*q_visits.lock(), vec![3]);
    }

    // ─── F. AdapterType and ProxyAdapter trait methods ────────────────────

    // F1: adapter_type() == AdapterType::Relay
    #[test]
    fn adapter_type_is_relay() {
        let proxies: Vec<Arc<dyn Proxy>> = vec![
            MockProxy::new("A", "10.0.0.1", 1080, 1),
            MockProxy::new("B", "10.0.0.2", 1080, 2),
        ];
        let group = RelayGroup::new("f1", proxies);
        assert_eq!(group.adapter_type(), AdapterType::Relay);
    }

    // F2: AdapterType::Relay serialises to "Relay" in JSON
    #[test]
    fn adapter_type_serialises_to_relay() {
        let json = serde_json::to_string(&AdapterType::Relay).unwrap();
        assert_eq!(json, r#""Relay""#);
    }

    // F3: group.name() returns the config name
    #[test]
    fn group_name_returns_config_name() {
        let proxies: Vec<Arc<dyn Proxy>> = vec![
            MockProxy::new("A", "10.0.0.1", 1080, 1),
            MockProxy::new("B", "10.0.0.2", 1080, 2),
        ];
        let group = RelayGroup::new("my-relay", proxies);
        assert_eq!(group.name(), "my-relay");
    }

    // F4: group.addr() returns ""
    #[test]
    fn group_addr_returns_empty() {
        let proxies: Vec<Arc<dyn Proxy>> = vec![
            MockProxy::new("A", "10.0.0.1", 1080, 1),
            MockProxy::new("B", "10.0.0.2", 1080, 2),
        ];
        let group = RelayGroup::new("f4", proxies);
        assert_eq!(group.addr(), "");
    }

    // F5: group.health() is accessible (does not panic)
    #[test]
    fn group_health_accessible() {
        let proxies: Vec<Arc<dyn Proxy>> = vec![
            MockProxy::new("A", "10.0.0.1", 1080, 1),
            MockProxy::new("B", "10.0.0.2", 1080, 2),
        ];
        let group = RelayGroup::new("f5", proxies);
        let _ = group.health(); // must not panic
    }

    // ─── G. Structural invariants ─────────────────────────────────────────

    // G2: debug_assert is present in relay.rs (grep guard-rail)
    // "grep debug_assert crates/meow-proxy/src/group/relay.rs" → non-empty.
    // The parse-time hard-error prevents production use; debug_assert catches
    // test-harness mistakes. Verified: relay_tcp() and RelayGroup::new() both
    // contain debug_assert!(proxies.len() >= 2).

    // G3: connect_over is not defaulted on ProxyAdapter trait — any MockProxy
    // without it would fail to compile. The above MockProxy impl demonstrates
    // that connect_over must be provided explicitly. If omitted, the compiler
    // surfaces a default impl (Err(NotSupported)) — which is intentionally
    // permissive (trait has a default body). The guard-rail is enforced by code
    // review: relay tests MUST use connect_over on every hop and will observe
    // wrong visit counts if connect_over is not called.

    // ─── Probe truncation ─────────────────────────────────────────────────

    fn capture_warns<R>(f: impl FnOnce() -> R) -> (R, String) {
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
            .with_max_level(tracing::Level::WARN)
            .finish();
        let out = tracing::subscriber::with_default(subscriber, f);
        let captured = sink.0.lock().unwrap();
        (out, String::from_utf8_lossy(&captured).into_owned())
    }

    /// Running out of DFS pops must not read as "no rematch hop": 256
    /// transparent members consume the budget before the rematch leaf at
    /// position 257 is ever popped, so `None` is the budget's answer, not
    /// the chain's — the walk warns instead of letting the dial meet a
    /// leaf the probe pretended was absent (issue #974 review).
    #[test]
    fn probe_pop_budget_exhaustion_warns() {
        let mut members: Vec<Arc<dyn Proxy>> = (0..256)
            .map(|_| MockProxy::direct() as Arc<dyn Proxy>)
            .collect();
        members.push(MockProxy::rematch("late-rematch"));
        let group = RelayGroup::new("deep-relay", members);
        let (leaf, warns) = capture_warns(|| group.unwrap_proxy(&Metadata::default(), false));
        assert!(leaf.is_none(), "the leaf sits past the pop budget");
        assert!(
            warns.contains("probe truncated"),
            "truncation must say so loudly: {warns}"
        );
    }

    /// Within the budget the walk still terminates quietly: a rematch leaf
    /// two members deep surfaces with no warning.
    #[test]
    fn probe_within_budget_finds_rematch_quietly() {
        let members: Vec<Arc<dyn Proxy>> =
            vec![MockProxy::direct(), MockProxy::rematch("early-rematch")];
        let group = RelayGroup::new("shallow-relay", members);
        let (leaf, warns) = capture_warns(|| group.unwrap_proxy(&Metadata::default(), false));
        assert_eq!(
            leaf.map(|p| p.name().to_string()).as_deref(),
            Some("early-rematch")
        );
        assert!(warns.is_empty(), "a terminated walk is silent: {warns}");
    }
}
