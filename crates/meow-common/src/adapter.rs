use crate::adapter_type::AdapterType;
use crate::conn::{ProxyConn, ProxyPacketConn};
use crate::error::Result;
use crate::metadata::Metadata;
use crate::network::Network;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

/// The per-`proxies:`-entry dialer fields mihomo supports on a leaf node
/// (issue #974): `routing-mark`, `interface-name`, `ip-version`, `tfo`,
/// `mptcp`. The config parser builds one per leaf and stores it on the
/// node's `WrappedProxy`, which resolves it over
/// [`crate::GlobalDialerOpts`] at dial time and installs the result as the
/// task-local scope (`crate::dialer_opts_scope`) around the adapter call —
/// so `connect_tcp`, `bind_udp_for_peer` and `resolve_addrs` see the
/// node's own options wherever its dial leads, WireGuard's endpoint
/// socket included. Proxy groups carry none: mihomo v1.19 removed
/// group-level dialer fields, so a member's own opts govern its hop.
///
/// An unset field means "inherit the global": `routing-mark: 0` and a
/// missing `interface-name` both normalize to `None` at parse, before
/// this record is built.
#[derive(Debug, Clone, Default)]
pub struct NodeDialerOpts {
    /// `SO_MARK` override (`0` already normalized to unset). Linux only;
    /// skipped with a warning elsewhere.
    pub routing_mark: Option<u32>,
    /// Interface to bind this node's sockets to — resolved name→index at
    /// dial time, no cache. Beats the global `interface-name` and the TUN
    /// owner binding; loopback peers stay exempt.
    pub interface_name: Option<Arc<str>>,
    /// Address-family selection for this node's hostname resolution.
    pub ip_version: crate::socket_protect::IpVersion,
    /// `TCP_FASTOPEN_CONNECT` on this node's TCP sockets. Linux only.
    pub tfo: bool,
    /// Build this node's TCP sockets as MPTCP (`IPPROTO_MPTCP`). Linux only.
    pub mptcp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelayHistory {
    #[serde(with = "rfc3339_system_time")]
    pub time: SystemTime,
    pub delay: u16,
}

/// Wire format for [`DelayHistory::time`]: an RFC 3339 string, matching
/// upstream Go mihomo where `history[].time` marshals via `time.Time`
/// (`"2024-01-15T10:30:45Z"`). serde's default `SystemTime` representation
/// is a `{secs_since_epoch, nanos_since_epoch}` object, which breaks API
/// clients and dashboards that decode the upstream string shape — a probe
/// recording history made `GET /proxies` undecodable for them.
mod rfc3339_system_time {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::SystemTime;
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;

    pub fn serialize<S: Serializer>(t: &SystemTime, serializer: S) -> Result<S::Ok, S::Error> {
        let formatted = OffsetDateTime::from(*t)
            .format(&Rfc3339)
            .map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&formatted)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SystemTime, D::Error> {
        let s = String::deserialize(deserializer)?;
        OffsetDateTime::parse(&s, &Rfc3339)
            .map(SystemTime::from)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyState {
    pub alive: bool,
    pub history: Vec<DelayHistory>,
}

/// The re-entry a `type: rematch` control outbound applies when a routing
/// scan selects it (issue #974, mihomo's `RematchParams`): which fields it
/// overwrites on the flow before the rule scan restarts. `None` leaves the
/// field unchanged; `Some("")` is the explicit-empty form that *clears* it
/// (mihomo serializes an empty `target-rematch-name` as a clear).
#[derive(Debug, Clone, Copy, Default)]
pub struct RematchAction<'a> {
    /// `target-rematch-name` — stamps `Metadata.rematch_name`.
    pub rematch_name: Option<&'a str>,
    /// `target-sub-rule` — replaces the active rule list (`""` returns
    /// the scan to the top-level rules).
    pub sub_rule: Option<&'a str>,
}

/// Per-adapter liveness + rolling delay history. Owned by every concrete
/// adapter and accessed via [`ProxyAdapter::health`]. Writers use interior
/// mutability so the trait method can return `&ProxyHealth`.
pub struct ProxyHealth {
    alive: AtomicBool,
    history: RwLock<VecDeque<DelayHistory>>,
    max_history: usize,
}

impl ProxyHealth {
    pub fn new() -> Self {
        Self {
            alive: AtomicBool::new(true),
            history: RwLock::new(VecDeque::new()),
            max_history: 10,
        }
    }

    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub fn set_alive(&self, alive: bool) {
        self.alive.store(alive, Ordering::Relaxed);
    }

    pub fn last_delay(&self) -> u16 {
        self.history
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .back()
            .map_or(0, |h| h.delay)
    }

    pub fn delay_history(&self) -> Vec<DelayHistory> {
        self.history
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    pub fn record_delay(&self, delay: u16) {
        let mut history = self
            .history
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.push_back(DelayHistory {
            time: SystemTime::now(),
            delay,
        });
        if history.len() > self.max_history {
            history.pop_front();
        }
        self.alive.store(delay > 0, Ordering::Relaxed);
    }

    pub fn state(&self) -> ProxyState {
        ProxyState {
            alive: self.alive(),
            history: self.delay_history(),
        }
    }
}

impl Default for ProxyHealth {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
pub trait ProxyAdapter: Send + Sync {
    fn name(&self) -> &str;
    fn adapter_type(&self) -> AdapterType;
    fn addr(&self) -> &str;
    fn support_udp(&self) -> bool;
    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>>;
    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>>;
    /// Run this adapter's complete post-connect pipeline over `stream`.
    ///
    /// Used by relay groups (M1.C-2) to chain proxy hops without dialling a
    /// new TCP connection.  Equivalent to mihomo's `DialContextWithDialer`
    /// where the injected dialer yields the existing stream: the adapter runs
    /// its full configured transport stack (TLS / WebSocket / obfs **to its
    /// own server**) and then the protocol handshake targeting `metadata`.
    /// The relay chain guarantees `stream` already terminates at this
    /// adapter's server.
    ///
    /// Single-use resources don't apply here: mux/`reuse` pooling is skipped
    /// (the stream cannot be re-dialled), and adapters whose protocol needs a
    /// dedicated socket (hysteria2's QUIC/UDP) or a subprocess-owned leg (SS
    /// external SIP003 plugins) keep the default.
    ///
    /// Default implementation returns `Err(NotSupported)`.  Override in
    /// adapters that support relay chaining (HTTP CONNECT, SOCKS5, …).
    ///
    /// upstream: `adapter/outbound/<proto>.go` — `DialContextWithDialer`
    async fn connect_over(
        &self,
        _stream: Box<dyn ProxyConn>,
        _metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        Err(crate::error::MeowError::NotSupported(format!(
            "{}: connect_over not supported",
            self.name()
        )))
    }
    /// Resolve one selection layer — for groups, the member a dial would
    /// use. `touch` mirrors upstream `Unwrap(metadata, touch)`: `false` is
    /// a peek for match-time probing (round-robin counters do not advance,
    /// usage stats are not recorded); `true` is the real dial path. The
    /// permitted peek-time writes are upstream's: Fallback may drop a
    /// `fixed` selection whose member went dead (as `findAliveProxy` does
    /// regardless of `touch`), and UrlTest may refresh its `fastest` pick
    /// (as `fast(touch)` does) so the probe can never disagree with the
    /// next dial.
    fn unwrap_proxy(&self, _metadata: &Metadata, _touch: bool) -> Option<Arc<dyn Proxy>> {
        None
    }

    /// Prime UDP group member picks using this adapter's real dial path.
    /// Returns `Some(next)` when the adapter handled the walk itself (relay
    /// chain flattening or transparent dialer-proxy front resolution),
    /// yielding an optional next proxy to continue priming iteratively.
    /// Returns `None` for ordinary adapters, which fall back to `unwrap_proxy`.
    fn prime_udp_selection_shape(&self, _metadata: &Metadata) -> Option<Option<Arc<dyn Proxy>>> {
        None
    }
    /// Whether a dial through this adapter terminates at a hop that
    /// *locally* re-resolves a hostname instead of using the metadata's
    /// `dst_ip` or forwarding the host upstream — in practice the
    /// direct-class leaves (`Direct`/`Compatible`, whose
    /// `dns.direct-nameserver` view can diverge from the answer a caller
    /// already resolved) and, classified with them for consistency,
    /// userspace `WireGuard` (an L3 tunnel whose wire packet carries the
    /// address anyway, so the answer is inert either way). Remote-resolution
    /// adapters answer `false`: VLESS/VMess bind the UDP association target
    /// host-first and their writers ignore per-write addresses, mux streams
    /// carry the stream-open destination chosen host-first — for those the
    /// retained hostname IS the on-wire target. The network comes from
    /// `metadata.network`: the leaf answer is network-independent, but
    /// `RelayGroup` overrides this with a probe of its actual terminal —
    /// for UDP the exit an all-transparent chain collapses onto, for TCP
    /// the first hop, which dials the final target verbatim when no
    /// non-transparent hop remains in the chain. Other groups are walked
    /// by the caller through [`Self::unwrap_proxy`]. A TCP caller probing
    /// whether an already-resolved host may be cleared must supply the
    /// post-clearing metadata shape: destination-keyed groups (consistent-hashing
    /// load-balance) otherwise select with a key the dial will not use.
    fn terminal_is_local_resolution(&self, _metadata: &Metadata) -> bool {
        matches!(
            self.adapter_type(),
            AdapterType::Direct
                | AdapterType::Compatible
                | AdapterType::WireGuard
                | AdapterType::Masque
        )
    }
    /// For a *transparent* `dialer-proxy` wrapper — one whose inner is a
    /// direct-class leaf owning no server transport, so the flow's whole
    /// path is the configured front's association (UDP) or the front's
    /// verbatim dial of the final target (an all-transparent TCP collapse)
    /// — the front proxy as the registry resolves it this generation.
    /// `None` for every other adapter: a non-transparent wrapper terminates
    /// the flow at its own inner, a self-dialing outbound has no front, and
    /// an unresolvable front fails the dial before the answer matters.
    ///
    /// The answer is the *raw* resolution, not a pick: the caller walks the
    /// front's groups with the same metadata it is classifying, so a
    /// destination-keyed front group selects for the shape under test.
    /// `DialerProxyAdapter` is always the outermost entry when it is used,
    /// so no wrapper needs to forward this (the `dialer_hop` contract); any
    /// future wrapper that can sit above one must.
    fn transparent_dialer_front(&self) -> Option<Arc<dyn Proxy>> {
        None
    }
    /// For an outbound that reaches its server through a `dialer-proxy`,
    /// the member that carries that hop on the next dial for `metadata`:
    /// the front's pick, peeked as [`Self::unwrap_proxy`] peeks, or the
    /// front when it is no group. `None` for an outbound that dials its
    /// server itself, and for a group: its leaf answers. Transparent
    /// wrappers (the config layer's `WrappedProxy`) must forward it.
    fn dialer_hop(&self, _metadata: &Metadata) -> Option<Arc<dyn Proxy>> {
        None
    }
    /// `true` for an outbound configured with a `dialer-proxy` chain,
    /// regardless of the chain's current live state: a relay-based wrapper
    /// answers `true` even when its front group's pick is REJECT/PASS and
    /// [`Self::dialer_hop`] probes nothing. The DNS bootstrap validator
    /// reads this so reselecting a group cannot waive a declared
    /// dependency. `false` for a self-dialing outbound and for groups —
    /// their members answer for themselves.
    fn has_configured_dialer(&self) -> bool {
        false
    }
    /// For an outbound configured with a `dialer-proxy`, the immediate front
    /// proxy or group as the live registry resolves it (`None` for unchained
    /// outbounds, groups, or an unresolvable front).
    fn dialer_front(&self) -> Option<Arc<dyn Proxy>> {
        None
    }
    /// The network an injected dialer's hop to the server takes for a
    /// flow over `flow`, which a group front may pick for differently (a
    /// load-balance front picks a UDP hop among its UDP-capable members).
    /// TCP, the default, for an outbound that carries every flow over its
    /// own connection to the server (UDP over TCP, a mux session); UDP for
    /// one whose datagrams, or whose whole transport (kcptun), go to the
    /// server as datagrams.
    fn dialer_hop_network(&self, _flow: Network) -> Network {
        Network::Tcp
    }
    /// Drop every transport session this adapter caches across dials (mux
    /// session pools, a hysteria2 QUIC connection, pooled Snell/anytls
    /// sessions, a kcptun KCP session, …) so the next dial opens fresh
    /// sockets.
    ///
    /// Called when the outbound-interface binding changes
    /// (`meow_common::outbound_iface`, issue #695): a socket created before
    /// the binding was installed stays unbound for life and, under
    /// `tun.auto-route: global`, loops back into the TUN device. Idle
    /// sessions close immediately; sessions still carrying streams are
    /// closed too (their in-flight streams fail) or at least never handed
    /// out again — the caller cancels the TCP relays and UDP sessions that
    /// ride on them in the same operation. A session whose dial is still in
    /// flight when this runs must not be cached once it completes.
    ///
    /// Must be cheap, non-blocking, and safe to call concurrently with
    /// dials. Groups do not forward this to their members — the caller
    /// visits every adapter reachable through
    /// [`Proxy::member_proxies`] itself, so a group cycle cannot recurse.
    /// Transparent wrappers whose inner adapter is not a member (the config
    /// layer's `WrappedProxy`, the `dialer-proxy` wrapper) must forward it,
    /// or the inner adapter's default no-op runs instead.
    ///
    /// upstream: mihomo has no per-adapter equivalent — `ApplyConfig` swaps
    /// in freshly built adapters and calls `resolver.ResetConnection()`.
    fn reset_sessions(&self) {}
    /// Per-adapter health handle — owned, infallible. Writers: dashboards
    /// and delay endpoints record probe results through
    /// `health().record_delay`; `DialFailureTracker` escalation dead-marks
    /// failed group members via `health().set_alive(false)` and probe
    /// sweeps revive them via `record_delay`. For group adapters those
    /// writes must stay observable — each group's `alive()` reads this bit
    /// alongside its delegated member check (issue #681).
    fn health(&self) -> &ProxyHealth;
    /// The uTLS `client-fingerprint` profile baked at parse (issue #974)
    /// — node value or the `global-client-fingerprint` it inherited —
    /// `None` for outbounds whose handshake is unshaped or not
    /// uTLS-driven (H3 QUIC, restls/jls, hysteria2's pinned-hello QUIC).
    /// Observational: parsers and wrappers forward the leaf's answer.
    #[doc(hidden)]
    fn client_fingerprint(&self) -> Option<&str> {
        None
    }
    /// The re-entry this adapter applies when a routing scan selects it:
    /// `Some` only for `type: rematch` control outbounds (issue #974);
    /// every transport answers `None`. The tunnel's match probe reads it
    /// off the *unwrapped* leaf so a group pick of a rematch member
    /// reports the same action as a direct rule target.
    fn rematch_action(&self) -> Option<RematchAction<'_>> {
        None
    }
}

/// The `hidden:` and `icon:` keys of a proxy-group. Only GUIs read them —
/// they come back on the group in `GET /proxies` — so routing never looks
/// at either.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupDisplay {
    /// `hidden: true` asks GUIs to leave the group out of their group list.
    pub hidden: bool,
    /// `icon:`, an image URL, path or inline SVG a GUI shows for the group.
    /// Empty when the group sets none.
    pub icon: Box<str>,
}

/// Shared live proxy list owned by a `ProxyProvider`.
/// Groups hold `Vec<ProviderSlot>` and walk statics then slot contents under
/// a read guard at pick time — the provider swaps the `Vec` on refresh and
/// the group sees the new membership on its next dial without caching.
pub type ProviderSlot = std::sync::Arc<parking_lot::RwLock<Vec<std::sync::Arc<dyn Proxy>>>>;

/// Runtime selection capability implemented by mihomo-compatible outbound
/// groups. `Selector`, `URLTest`, and `Fallback` are selectable; leaf
/// adapters and non-selectable groups return `None` from [`Proxy::selection`].
#[async_trait]
pub trait ProxySelection: Send + Sync {
    /// Validate and select a member by name.
    async fn set(&self, name: &str) -> Result<()>;

    /// Set or clear a selection without validation. This mirrors mihomo's
    /// `SelectAble.ForceSet` and is used to unfix automatic groups before a
    /// group health check.
    fn force_set(&self, name: Option<&str>);

    /// Value exposed as the mihomo `fixed` field. Automatic groups return
    /// `Some("")` while unfixed; selectors return `None` because upstream
    /// does not expose `fixed` for them.
    fn fixed(&self) -> Option<String>;

    /// Only automatic groups can be returned to automatic mode through
    /// `DELETE /proxies/{name}`.
    fn can_unfix(&self) -> bool;
}

/// User TCP evidence for a supervised automatic selection. The loop owns
/// this callback and its interval budget, groups keep a weak reference.
pub type SoftProbe = dyn Fn(&Arc<dyn Proxy>, u64, &crate::conn::OpenOutcome) + Send + Sync;

pub trait Proxy: ProxyAdapter {
    fn set_soft_probe(&self, _probe: std::sync::Weak<SoftProbe>) {}

    /// The live automatic incumbent, without changing selection or pins.
    fn automatic_member(&self) -> Option<Arc<dyn Proxy>> {
        None
    }

    fn alive(&self) -> bool;
    fn alive_for_url(&self, url: &str) -> bool;
    fn last_delay(&self) -> u16;
    fn last_delay_for_url(&self, url: &str) -> u16;
    fn delay_history(&self) -> Vec<DelayHistory>;
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
    /// `true` only for a `dialer-proxy` wrapper over a non-transparent
    /// inner — the one UDP-incapable target a matched rule must stop on
    /// (`TargetCheck::Unusable`, issue #969): the operator chained every
    /// flow through the named node, so sliding to a later rule would
    /// silently reroute what the config pinned. Every other UDP-incapable
    /// adapter keeps mihomo's `continue` — an `udp: false` node is a
    /// routing preference, not a chain the flow must die inside.
    ///
    /// Two registry shapes answer this: the relay-based
    /// `DialerProxyAdapter` over a non-transparent inner (`true`), and the
    /// config layer's `ChainedProxy` marker on a `dialer-proxy` leaf whose
    /// chain was applied by *injection* (no `DialerProxyAdapter` exists
    /// there to answer — it reports `!inner.support_udp()`, so an
    /// injected leaf whose chain still carries UDP, e.g. anytls
    /// `udp: true`, correctly answers `false`). `DialerProxyAdapter` is
    /// always the outermost entry when it is used, so this default stays
    /// unreachable for it; any future wrapper that can sit above one must
    /// forward it (same contract as `dialer_hop`).
    ///
    /// Group adapters forward the verdict to the same member their UDP
    /// flow would pick — the pick `support_udp` answers for: the
    /// selector's selected member, the url-test/fallback pick, the
    /// relay's UDP exit hop, or the load-balance live member set. A
    /// chained pick pins the flow inside the declared chain just as a
    /// chained leaf target does, so a group must not answer `false` for
    /// one. The pick-at-check vs pick-at-dial race is the same one
    /// `support_udp` already accepts, and a group with no pick answers
    /// `false` — `Missing`, the slide, is the safe failure side.
    fn is_dialer_proxy_non_transparent(&self) -> bool {
        false
    }
    /// For group adapters: the ordered list of member proxy names.
    /// Leaf adapters return `None`.
    fn members(&self) -> Option<Vec<String>> {
        None
    }
    /// For group adapters: the member proxies themselves, in the same
    /// order as [`members`](Self::members). Includes members sourced from
    /// `use:` / `include-all` provider slots, which are not keys of the
    /// route table — anything that needs to probe or inspect *every*
    /// member must resolve through this rather than look the names up in
    /// the proxies map (issue #543 item 1). Leaf adapters return `None`.
    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        None
    }
    /// For group adapters: the name of the currently active member
    /// (selected/fastest/first-alive depending on group kind).
    fn current(&self) -> Option<String> {
        None
    }

    /// Optional runtime selection capability for outbound groups.
    fn selection(&self) -> Option<&dyn ProxySelection> {
        None
    }

    /// Group health-check URL exposed by the mihomo API.
    fn test_url(&self) -> Option<&str> {
        None
    }

    /// Group chain-probe URL override (`proxy-groups[].chain-url`).
    fn chain_url(&self) -> Option<&str> {
        None
    }

    /// Group expected-status expression exposed by the mihomo API.
    fn expected_status(&self) -> Option<&str> {
        None
    }

    /// For group adapters: the group's `hidden:` / `icon:` config keys.
    /// Leaf adapters return `None`.
    fn group_display(&self) -> Option<&GroupDisplay> {
        None
    }

    /// Monotonic traffic-use generation for genuinely lazy health checks.
    /// Leaf adapters return zero; automatic groups increment on every dial.
    fn usage_generation(&self) -> u64 {
        0
    }

    /// Whether real user traffic reached this group in the last interval.
    fn used_within(&self, _interval: std::time::Duration) -> bool {
        false
    }

    /// For automatic groups: which members cannot carry a `dialer-proxy`
    /// chain to which server. Leaf adapters and manual groups return
    /// `None`. See [`crate::chain_health`].
    fn chain_health(&self) -> Option<&Arc<crate::chain_health::ChainHealth>> {
        None
    }

    /// Optional wake handle signaled by an automatic group when dial failures
    /// escalate, hit an all-dead member, or an armed lazy wake fires on real
    /// user traffic so the health-check supervisor can probe without sleeping
    /// the full `interval`.
    fn probe_wake(&self) -> Option<&Arc<tokio::sync::Notify>> {
        None
    }

    /// Enables or clears the one-shot wake on [`Self::probe_wake`] for the next
    /// real user dial. Lazy health-check loops arm this while waiting for
    /// initial traffic or after skipping a scheduled tick for idleness, and
    /// clear it before running a probe sweep.
    fn set_lazy_wake(&self, _armed: bool) {}
}

/// Call [`ProxyAdapter::reset_sessions`] once on every distinct adapter
/// reachable from `roots` — the roots themselves plus, transitively, every
/// group member including provider-sourced ones
/// ([`Proxy::member_proxies`]). Adapters are deduplicated by `Arc` identity,
/// so a member shared by several groups is reset once and a group cycle
/// terminates. Returns the number of distinct adapters visited.
///
/// Groups are visited too (their default `reset_sessions` is a no-op) so a
/// group type that does cache sessions can opt in without changing callers.
pub fn reset_sessions_reachable<I>(roots: I) -> usize
where
    I: IntoIterator<Item = Arc<dyn Proxy>>,
{
    let mut seen: std::collections::HashSet<*const ()> = std::collections::HashSet::new();
    let mut stack: Vec<Arc<dyn Proxy>> = roots.into_iter().collect();
    while let Some(proxy) = stack.pop() {
        // Thin data pointer: the same object reached through differently
        // typed `Arc<dyn Proxy>` handles must still dedupe.
        if !seen.insert(Arc::as_ptr(&proxy).cast::<()>()) {
            continue;
        }
        proxy.reset_sessions();
        if let Some(members) = proxy.member_proxies() {
            stack.extend(members);
        }
    }
    seen.len()
}

/// mihomo's `IsL3Protocol` for the adapter that would terminate this dial:
/// a userspace-WireGuard or direct adapter has no use for a hostname — it
/// can only dial an address — so a caller holding a pre-resolved `dst_ip`
/// must not let the terminal re-resolve the host through a divergent view.
/// The question is network-aware through the metadata
/// ([`ProxyAdapter::terminal_is_local_resolution`]): leaf adapters answer
/// from their type; a relay answers for its real terminal — the UDP exit
/// an all-transparent chain collapses onto, or the TCP first hop that
/// dials the final target verbatim when no non-transparent hop remains —
/// neither of which any `unwrap_proxy` walk could see, because that API
/// reports rematch leaves only. Other groups forward the question to the
/// member they would select for this metadata (`touch = false`: a
/// housekeeping probe must not count as use); a chain is walked to its
/// end, looking through transparent `dialer-proxy` wrappers to the
/// configured front the flow actually terminates at.
///
/// Group graphs are acyclic by config validation, but a dialer-proxy
/// front resolves through the live registry — a provider-supplied member
/// can route one back into itself (the shape `scoped_chain_dial` guards
/// at dial time). Two bounds apply: the iterative walk covers group
/// unwraps and front look-throughs in one budget, and a thread-local
/// nesting budget covers re-entry — `RelayGroup`'s terminal probe
/// classifies an entry dialer-proxy's front through this same walk, so a
/// front cycling back into that relay would otherwise recurse without
/// bound. Exhausting either answers `false` (conservative retention): the
/// dial itself fails closed through the chain-depth guard.
pub fn terminal_is_local(adapter: &Arc<dyn ProxyAdapter>, metadata: &Metadata) -> bool {
    const MAX_WALK_STEPS: usize = 64;
    const MAX_NESTED_WALKS: usize = 8;
    std::thread_local! {
        static WALK_NESTING: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    struct NestingGuard;
    impl Drop for NestingGuard {
        fn drop(&mut self) {
            WALK_NESTING.with(|n| n.set(n.get().saturating_sub(1)));
        }
    }
    if WALK_NESTING.with(std::cell::Cell::get) >= MAX_NESTED_WALKS {
        return false;
    }
    WALK_NESTING.with(|n| n.set(n.get() + 1));
    let _nesting = NestingGuard;

    let mut current = Arc::clone(adapter);
    for _ in 0..MAX_WALK_STEPS {
        // A transparent dialer-proxy wrapper borrows its inner's type tag —
        // `Direct` would end the walk here with the wrong answer. Its flow
        // terminates at the configured front, so classify through to it;
        // the loop's ordinary unwrap logic walks the front's own groups.
        if let Some(front) = current.transparent_dialer_front() {
            current = front as Arc<dyn ProxyAdapter>;
            continue;
        }
        if matches!(
            current.adapter_type(),
            AdapterType::Direct
                | AdapterType::Compatible
                | AdapterType::WireGuard
                | AdapterType::Masque
                | AdapterType::Relay
        ) {
            return current.terminal_is_local_resolution(metadata);
        }
        let Some(inner) = current.unwrap_proxy(metadata, false) else {
            return false;
        };
        // `unwrap_proxy` returns the group itself when nothing is selected
        // yet on some implementations — a self-step would spin forever.
        if Arc::ptr_eq(&(Arc::clone(&inner) as Arc<dyn ProxyAdapter>), &current) {
            return false;
        }
        current = inner;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    /// Minimal leaf/group: counts `reset_sessions` calls; a group's members
    /// are set after construction so tests can build cycles.
    struct CountingProxy {
        resets: std::sync::atomic::AtomicUsize,
        members: std::sync::Mutex<Option<Vec<Arc<dyn Proxy>>>>,
        health: ProxyHealth,
    }

    impl CountingProxy {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                resets: std::sync::atomic::AtomicUsize::new(0),
                members: std::sync::Mutex::new(None),
                health: ProxyHealth::new(),
            })
        }

        fn resets(&self) -> usize {
            self.resets.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl ProxyAdapter for CountingProxy {
        fn name(&self) -> &str {
            "counting"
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
        async fn dial_tcp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
            unreachable!("never dialed")
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            unreachable!("never dialed")
        }
        fn reset_sessions(&self) {
            self.resets.fetch_add(1, Ordering::SeqCst);
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for CountingProxy {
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
        fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
            self.members.lock().unwrap().clone()
        }
    }

    #[test]
    fn reset_sessions_reachable_visits_each_adapter_once_across_cycles() {
        let leaf_a = CountingProxy::new();
        let leaf_b = CountingProxy::new();
        let group_x = CountingProxy::new();
        let group_y = CountingProxy::new();
        // x → {a, b, y}; y → {a, x}: `a` is shared, x ↔ y is a cycle.
        *group_x.members.lock().unwrap() = Some(vec![
            Arc::clone(&leaf_a) as Arc<dyn Proxy>,
            Arc::clone(&leaf_b) as Arc<dyn Proxy>,
            Arc::clone(&group_y) as Arc<dyn Proxy>,
        ]);
        *group_y.members.lock().unwrap() = Some(vec![
            Arc::clone(&leaf_a) as Arc<dyn Proxy>,
            Arc::clone(&group_x) as Arc<dyn Proxy>,
        ]);

        // `a` is also a root in its own right (a route-table entry).
        let visited = reset_sessions_reachable([
            Arc::clone(&group_x) as Arc<dyn Proxy>,
            Arc::clone(&leaf_a) as Arc<dyn Proxy>,
        ]);

        assert_eq!(visited, 4);
        for proxy in [&leaf_a, &leaf_b, &group_x, &group_y] {
            assert_eq!(proxy.resets(), 1);
        }
        // Break the cycle so the test does not leak the pair.
        group_x.members.lock().unwrap().take();
    }

    #[test]
    fn delay_history_time_serializes_as_rfc3339_string() {
        let entry = DelayHistory {
            time: UNIX_EPOCH + Duration::from_secs(1_751_527_000),
            delay: 76,
        };
        let json = serde_json::to_value(&entry).expect("serialize");
        assert_eq!(
            json,
            serde_json::json!({"time": "2025-07-03T07:16:40Z", "delay": 76}),
        );
    }

    #[test]
    fn delay_history_round_trips_through_json() {
        let entry = DelayHistory {
            time: UNIX_EPOCH + Duration::from_secs(1_751_527_000),
            delay: 321,
        };
        let json = serde_json::to_string(&entry).expect("serialize");
        let back: DelayHistory = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.time, entry.time);
        assert_eq!(back.delay, entry.delay);
    }
}
