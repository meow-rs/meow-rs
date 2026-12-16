use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, GroupDisplay, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
#[cfg(feature = "masque")]
use meow_proxy::MasqueAdapter;
#[cfg(feature = "ss")]
use meow_proxy::ShadowsocksAdapter;
#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
use meow_proxy::TransportChain;
use meow_proxy::{
    DirectAdapter, FallbackGroup, HttpAdapter, LbStrategy, LoadBalanceGroup, RelayGroup,
    SelectorGroup, Socks5Adapter, UrlTestGroup,
};
#[cfg(feature = "trojan")]
use meow_proxy::{TrojanAdapter, TrojanTransportMode};
#[cfg(feature = "vless")]
use meow_proxy::{VlessAdapter, VlessFlow};
#[cfg(feature = "wireguard")]
use meow_proxy::{WireGuardAdapter, WireGuardConfig};
use smol_str::SmolStr;
use std::collections::HashMap;
use std::sync::Arc;

/// Shape-only description of a JSON value for error messages — never the
/// content. A misfiled mapping can nest the node's credential fields
/// wholesale (a YAML indentation slip, an anchor merge, a generator bug),
/// and parse errors are repeated in dial logs and `-t` output, so error
/// text may name shapes but never echo values.
#[cfg_attr(not(feature = "mux"), allow(dead_code))]
fn json_shape(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "a list",
        serde_json::Value::Object(_) => "a mapping",
    }
}

/// Accept the integer and quoted decimal spellings used by Clash subscriptions.
/// Quoted forms must be canonical decimal: a leading zero is ambiguous with
/// mihomo's base-zero integer parsing, so reject it rather than guessing.
fn parse_endpoint_port(
    value: &serde_json::Value,
    context: &str,
) -> std::result::Result<u16, String> {
    let invalid = || format!("{context}: port must be an unsigned integer or a decimal string");
    let raw = match value {
        serde_json::Value::String(text)
            if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            if text.len() > 1 && text.as_bytes()[0] == b'0' {
                return Err(format!(
                    "{context}: port has a leading zero; write the decimal port without leading zeros"
                ));
            }
            text.parse::<u64>()
                .map_err(|_| format!("{context}: port exceeds 65535"))?
        }
        _ => value.as_u64().ok_or_else(invalid)?,
    };
    u16::try_from(raw).map_err(|_| format!("{context}: port {raw} exceeds 65535"))
}

fn required_port(
    config: &HashMap<String, serde_json::Value>,
    context: &str,
) -> std::result::Result<u16, String> {
    let value = config
        .get("port")
        .ok_or_else(|| format!("{context}: missing port"))?;
    let port = parse_endpoint_port(value, context)?;
    if port == 0 {
        return Err(format!("{context}: port must be non-zero"));
    }
    Ok(port)
}

/// Wraps a ProxyAdapter to implement the full Proxy trait
pub struct WrappedProxy {
    adapter: Box<dyn ProxyAdapter>,
    /// The `dialer-proxy` the adapter dials its server through.
    hop: Option<DialerHop>,
    /// The `proxies:` entry's per-node dialer fields (issue #974):
    /// `routing-mark`, `interface-name`, `ip-version`, `tfo`, `mptcp`.
    /// Resolved over [`meow_common::global_dialer_opts`] at dial time and
    /// installed as the task-local [`meow_common::dialer_opts_scope`]
    /// around every adapter dial — so the socket helpers see the node's
    /// own options wherever the dial leads, including the WireGuard
    /// endpoint socket bound inside `ensure_pump`.
    node_opts: meow_common::NodeDialerOpts,
}

/// An outbound's injected `dialer-proxy` dialer, and the server it dials
/// through it.
struct DialerHop {
    dialer: Arc<dyn meow_proxy::dialer::TcpDialer>,
    host: SmolStr,
    port: u16,
}

impl WrappedProxy {
    pub fn new(adapter: Box<dyn ProxyAdapter>) -> Self {
        Self {
            adapter,
            hop: None,
            node_opts: meow_common::NodeDialerOpts::default(),
        }
    }

    /// Attach the dialer fields the leaf's `proxies:` block declared
    /// (issue #974). Every leaf parse path calls this; the built-in
    /// DIRECT/REJECT wrappers keep the default — no config block exists
    /// to parse them from.
    pub fn with_node_dialer_opts(mut self, opts: meow_common::NodeDialerOpts) -> Self {
        self.node_opts = opts;
        self
    }

    /// The node's fields resolved over the *live* globals — read per
    /// dial, so a `PATCH /configs` `interface-name`/`routing-mark` lands
    /// on the next dial rather than the next reload.
    fn effective_dialer_opts(&self) -> meow_common::DialerOpts {
        meow_common::DialerOpts::resolve(&self.node_opts, &meow_common::global_dialer_opts())
    }

    /// `self`, whose adapter the block `config` built with `dialer`
    /// injected, so [`ProxyAdapter::dialer_hop`] can name the member a
    /// `dialer-proxy` front takes.
    fn dialing_through(
        mut self,
        config: &HashMap<String, serde_json::Value>,
        dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
    ) -> Self {
        let host = config.get("server").and_then(serde_json::Value::as_str);
        let port = config
            .get("port")
            .and_then(|value| parse_endpoint_port(value, "proxy").ok())
            .filter(|&port| port > 0)
            .or_else(|| {
                // A `ports`-only node (hysteria2's hopping range, which may
                // carry `port: 0` or none at all) still dials one concrete
                // endpoint: the range's first port, same as the adapter.
                config
                    .get("ports")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|ports| ports.split([',', '-']).next())
                    .and_then(|first| first.trim().parse::<u16>().ok())
                    .filter(|&port| port > 0)
            });
        if let (true, Some(host), Some(port)) = (dialer.is_proxy(), host, port) {
            self.hop = Some(DialerHop {
                dialer: Arc::clone(dialer),
                host: host.into(),
                port,
            });
        }
        self
    }
}

#[async_trait]
impl ProxyAdapter for WrappedProxy {
    fn name(&self) -> &str {
        self.adapter.name()
    }
    fn adapter_type(&self) -> AdapterType {
        self.adapter.adapter_type()
    }
    fn addr(&self) -> &str {
        self.adapter.addr()
    }
    fn support_udp(&self) -> bool {
        self.adapter.support_udp()
    }
    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        // The node's resolved dialer opts scope the whole adapter call:
        // server/target resolution, the TCP socket, and — for WireGuard —
        // the endpoint UDP socket bound lazily inside `ensure_pump`
        // (issue #974; `dialer_opts_scope` REPLACES on nesting, so a
        // chained front hop installs its own opts for the socket it
        // opens rather than inheriting this node's).
        meow_common::dialer_opts_scope(
            self.effective_dialer_opts(),
            self.adapter.dial_tcp(metadata),
        )
        .await
    }
    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        meow_common::dialer_opts_scope(
            self.effective_dialer_opts(),
            self.adapter.dial_udp(metadata),
        )
        .await
    }
    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        meow_common::dialer_opts_scope(
            self.effective_dialer_opts(),
            self.adapter.connect_over(stream, metadata),
        )
        .await
    }

    /// Forward the peek/commit walk — a wrapped group-typed adapter would
    /// otherwise hide PASS/PASS-RULE members from the match-time probe.
    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        self.adapter.unwrap_proxy(metadata, touch)
    }

    /// The pick of the front the injected dialer dials the server through,
    /// over the network the adapter takes there for this flow.
    fn dialer_hop(&self, metadata: &Metadata) -> Option<Arc<dyn Proxy>> {
        match &self.hop {
            Some(hop) => hop.dialer.front_hop(
                &hop.host,
                hop.port,
                self.adapter.dialer_hop_network(metadata.network),
            ),
            None => self.adapter.dialer_hop(metadata),
        }
    }

    /// Configured dependency, independent of the front group's current pick.
    fn has_configured_dialer(&self) -> bool {
        self.hop.is_some()
    }

    /// Transparent like every other leaf signal here — a wrapped
    /// `type: rematch` leaf must still report its action to the
    /// match-time probe or it reads as an ordinary dialable target
    /// (issue #974).
    fn rematch_action(&self) -> Option<meow_common::RematchAction<'_>> {
        self.adapter.rematch_action()
    }

    fn dialer_hop_network(&self, flow: meow_common::Network) -> meow_common::Network {
        self.adapter.dialer_hop_network(flow)
    }

    /// Forward the session flush (issue #695) — every parsed leaf sits behind
    /// this wrapper, so the default no-op here would hide all their pools.
    fn reset_sessions(&self) {
        self.adapter.reset_sessions();
    }

    fn health(&self) -> &ProxyHealth {
        self.adapter.health()
    }

    /// Transparent wrapper — the baked fingerprint is the leaf's.
    fn client_fingerprint(&self) -> Option<&str> {
        self.adapter.client_fingerprint()
    }
}

impl Proxy for WrappedProxy {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn alive(&self) -> bool {
        self.adapter.health().alive()
    }
    fn alive_for_url(&self, _url: &str) -> bool {
        self.adapter.health().alive()
    }
    fn last_delay(&self) -> u16 {
        self.adapter.health().last_delay()
    }
    fn last_delay_for_url(&self, _url: &str) -> u16 {
        self.adapter.health().last_delay()
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.adapter.health().delay_history()
    }
}

/// Marks a `proxies:` leaf whose `dialer-proxy` was applied by *injection* —
/// its adapter threads every dial through the chained front hop itself, so
/// no `DialerProxyAdapter` wrapper exists to carry the chain signal the UDP
/// probe reads (issue #969).
///
/// Every `Proxy` / `ProxyAdapter` method delegates to `inner` verbatim — the
/// marker is observational only: `support_udp` still propagates the inner
/// advertisement (an `http` node reports `false`; a `ss`/`socks5` node folds
/// the front's live capability), `as_any` still resolves the inner concrete
/// type so existing downcasts land exactly as they did on the bare entry,
/// and the health/delay/member views are untouched.
///
/// The one override is `is_dialer_proxy_non_transparent` →
/// `!inner.support_udp()`: the #969 fail-closed verdict is exactly the
/// `support_udp` condition, matching `DialerProxyAdapter`'s
/// `!transparent`. An injected leaf whose chained transport carries UDP
/// — hysteria2 over the front's UDP association, WireGuard, or anytls
/// `udp: true` (UoT rides the chained TCP session) — is *not*
/// non-transparent: its UDP flow rides the declared chain, so there is
/// nothing to fail closed on. `type: direct` rejects the injected dialer
/// inside [`parse_proxy_with_dialer`] (`reject_unthreaded_dialer`), and
/// `ss` with an external SIP003 plugin bails on its own inline check —
/// either way the leaf lands in the relay-based
/// `DialerProxyAdapter` fallback instead, which computes its own
/// transparency — so reaching this wrapper already proves the inner owns a
/// server transport. A UDP flow matched to a rule targeting a
/// UDP-incapable chained node then fails closed on the match instead of
/// sliding to a later rule the way a plain `udp: false` node does.
pub struct ChainedProxy {
    inner: Arc<dyn Proxy>,
}

impl ChainedProxy {
    pub fn new(inner: Arc<dyn Proxy>) -> Self {
        Self { inner }
    }
}

#[async_trait]
impl ProxyAdapter for ChainedProxy {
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
        self.inner.support_udp()
    }
    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.inner.dial_tcp(metadata).await
    }
    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        self.inner.dial_udp(metadata).await
    }
    async fn connect_over(
        &self,
        stream: Box<dyn ProxyConn>,
        metadata: &Metadata,
    ) -> Result<Box<dyn ProxyConn>> {
        self.inner.connect_over(stream, metadata).await
    }

    /// Forward the peek/commit walk like `WrappedProxy` — a chained entry
    /// whose inner resolved (theoretical today: injected entries are leaves)
    /// must not hide PASS/PASS-RULE members from the match-time probe.
    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        self.inner.unwrap_proxy(metadata, touch)
    }

    /// Transparent — a chained rematch leaf keeps reporting its action
    /// to the match-time probe (issue #974).
    fn rematch_action(&self) -> Option<meow_common::RematchAction<'_>> {
        self.inner.rematch_action()
    }

    /// The injected leaf answers the front hop itself; forward so the
    /// answer keeps reaching the probe through this wrapper.
    fn dialer_hop(&self, metadata: &Metadata) -> Option<Arc<dyn Proxy>> {
        self.inner.dialer_hop(metadata)
    }

    /// The injected leaf already reports the configured chain; forward.
    fn has_configured_dialer(&self) -> bool {
        self.inner.has_configured_dialer()
    }

    fn dialer_hop_network(&self, flow: meow_common::Network) -> meow_common::Network {
        self.inner.dialer_hop_network(flow)
    }

    /// Forward the session flush (issue #695) — a marker that hid it would
    /// strand the inner adapter's pooled transport sessions.
    fn reset_sessions(&self) {
        self.inner.reset_sessions();
    }

    fn health(&self) -> &ProxyHealth {
        self.inner.health()
    }

    /// Transparent marker — the baked fingerprint is the leaf's.
    fn client_fingerprint(&self) -> Option<&str> {
        self.inner.client_fingerprint()
    }
}

impl Proxy for ChainedProxy {
    fn alive(&self) -> bool {
        self.inner.alive()
    }
    fn alive_for_url(&self, url: &str) -> bool {
        self.inner.alive_for_url(url)
    }
    fn last_delay(&self) -> u16 {
        self.inner.last_delay()
    }
    fn last_delay_for_url(&self, url: &str) -> u16 {
        self.inner.last_delay_for_url(url)
    }
    fn delay_history(&self) -> Vec<DelayHistory> {
        self.inner.delay_history()
    }

    /// Transparent to concrete-type downcasts: callers still reach the
    /// injected leaf (`WrappedProxy`, the group types) — the registry entry
    /// answers `as_any` exactly as the bare inner did before marking.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        self.inner.as_any()
    }

    /// The marker's single verdict (issue #969): an injected leaf is the
    /// non-transparent chain shape only when the chain cannot carry UDP
    /// — `!inner.support_udp()`, the same condition
    /// `DialerProxyAdapter` answers with `!transparent` and the only case
    /// the route probe consults this marker for. A leaf whose chained
    /// transport does carry UDP (injected hysteria2/WireGuard, anytls
    /// `udp: true`) answers `false` so a group pick forwarding this
    /// verdict stays truthful.
    fn is_dialer_proxy_non_transparent(&self) -> bool {
        !self.inner.support_udp()
    }

    fn members(&self) -> Option<Vec<String>> {
        self.inner.members()
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        self.inner.member_proxies()
    }

    fn current(&self) -> Option<String> {
        self.inner.current()
    }

    fn selection(&self) -> Option<&dyn meow_common::ProxySelection> {
        self.inner.selection()
    }

    fn test_url(&self) -> Option<&str> {
        self.inner.test_url()
    }

    fn expected_status(&self) -> Option<&str> {
        self.inner.expected_status()
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        self.inner.group_display()
    }

    fn usage_generation(&self) -> u64 {
        self.inner.usage_generation()
    }

    fn chain_health(&self) -> Option<&Arc<meow_common::chain_health::ChainHealth>> {
        self.inner.chain_health()
    }
}

/// The mihomo per-node dialer fields shared by every leaf `type:`
/// (issue #974): `routing-mark`, `interface-name`, `ip-version`, `tfo`,
/// `mptcp`. Parsed once from the `proxies:` map and carried on the leaf's
/// [`WrappedProxy`]; `proxy-groups:` entries never reach here, so a group
/// cannot carry dialer fields at all — matching mihomo v1.19, which
/// removed group-level dialer options.
///
/// Normalization lands here, before [`meow_common::NodeDialerOpts`] sees
/// it: `routing-mark: 0` and an empty/`null` `interface-name` mean
/// "unset" (inherit the global); a non-string field or an unknown
/// `ip-version` is a hard parse error — mihomo fails the node the same
/// way rather than defaulting.
fn parse_node_dialer_opts(
    config: &HashMap<String, serde_json::Value>,
    name: &str,
) -> std::result::Result<meow_common::NodeDialerOpts, String> {
    let routing_mark = match config.get("routing-mark") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => {
            let raw = value
                .as_u64()
                .ok_or_else(|| format!("{name}: `routing-mark` must be a non-negative integer"))?;
            let mark = u32::try_from(raw)
                .map_err(|_| format!("{name}: `routing-mark` {raw} exceeds u32::MAX"))?;
            (mark != 0).then_some(mark)
        }
    };
    let interface_name = match config.get("interface-name") {
        None | Some(serde_json::Value::Null) => None,
        Some(value) => {
            let raw = value
                .as_str()
                .ok_or_else(|| format!("{name}: `interface-name` must be a string"))?;
            let trimmed = raw.trim();
            // A NUL is a hard error, not normalization: Linux
            // `SO_BINDTODEVICE` would silently truncate the name at it
            // and bind the wrong interface (spec §1.2).
            if trimmed.contains('\0') {
                return Err(format!(
                    "{name}: `interface-name` must not contain NUL bytes"
                ));
            }
            (!trimmed.is_empty()).then(|| std::sync::Arc::from(trimmed))
        }
    };
    let ip_version = match config.get("ip-version") {
        None | Some(serde_json::Value::Null) => meow_common::IpVersion::Dual,
        Some(value) => {
            let raw = value
                .as_str()
                .ok_or_else(|| format!("{name}: `ip-version` must be a string"))?;
            meow_common::IpVersion::from_name(raw).ok_or_else(|| {
                format!(
                    "{name}: unknown `ip-version` '{raw}' — expected \
                     dual|ipv4|ipv6|ipv4-prefer|ipv6-prefer"
                )
            })?
        }
    };
    let tfo = match config.get("tfo") {
        None | Some(serde_json::Value::Null) => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("{name}: `tfo` must be a boolean"))?,
    };
    let mptcp = match config.get("mptcp") {
        None | Some(serde_json::Value::Null) => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("{name}: `mptcp` must be a boolean"))?,
    };
    Ok(meow_common::NodeDialerOpts {
        routing_mark,
        interface_name,
        ip_version,
        tfo,
        mptcp,
    })
}

/// Normalize a raw `global-client-fingerprint` or per-node
/// `client-fingerprint` value: trim whitespace and ASCII-lowercase.
/// Empty or `"none"` returns `None` (issue #974, mihomo's `len == 0`).
pub fn normalize_client_fingerprint(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("none") {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

/// Resolve a node's `client-fingerprint` against the top-level
/// `global-client-fingerprint` (issue #974, mihomo's per-constructor
/// `option.ClientFingerprint == ""` fallback — applied at parse time):
/// absent / `null` / `""` / whitespace-only inherits the (normalized)
/// global; an explicit `none` opts out — except under `keep_none_literal`
/// (vless+REALITY, where no uTLS hello exists to send unshaped) which
/// passes `"none"` through so `HelloProfile::resolve` warns and uses
/// Chrome. Non-string values are a hard error, as `trusttunnel`/`anytls`
/// already did.
// Every consumer arm is feature-gated; a `default-features = false`
// downstream (meow-api) compiles them all out.
#[cfg_attr(
    not(any(
        feature = "ss",
        feature = "trusttunnel",
        feature = "vless",
        feature = "anytls",
        feature = "vmess"
    )),
    allow(dead_code)
)]
fn resolve_node_client_fingerprint(
    config: &HashMap<String, serde_json::Value>,
    context: &str,
    global_client_fingerprint: Option<&str>,
    keep_none_literal: bool,
) -> std::result::Result<Option<String>, String> {
    match config.get("client-fingerprint") {
        None | Some(serde_json::Value::Null) => {
            Ok(normalize_client_fingerprint(global_client_fingerprint))
        }
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(normalize_client_fingerprint(global_client_fingerprint))
            } else if trimmed.eq_ignore_ascii_case("none") {
                if keep_none_literal {
                    Ok(Some("none".to_string()))
                } else {
                    Ok(None)
                }
            } else {
                Ok(Some(trimmed.to_ascii_lowercase()))
            }
        }
        Some(_) => Err(format!("{context}: client-fingerprint must be a string")),
    }
}

pub fn parse_proxy(
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    let dialer: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer);
    parse_proxy_with_dialer_and_fp(config, &dialer, ipv6, None, None)
}

/// [`parse_proxy`] for a static `proxies:` entry. A `type: direct` entry
/// without its own `dns:` also follows `resolver`'s
/// `dns.direct-nameserver`, like the built-in DIRECT
/// ([`DirectAdapter::with_direct_resolver_slot`]).
/// `global_client_fingerprint` is the config's top-level
/// `global-client-fingerprint` (issue #974).
pub(crate) fn parse_static_proxy(
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    resolver: Option<&meow_dns::ResolverSlot>,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<Arc<dyn Proxy>, StaticProxyError> {
    match (config.get("type").and_then(|v| v.as_str()), resolver) {
        (Some("direct"), Some(slot)) => {
            let name = config
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("missing proxy name")?;
            let adapter = parse_direct(name, config, ipv6, Some(slot))?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(parse_node_dialer_opts(config, name)?),
            ))
        }
        _ => {
            let dialer: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
                std::sync::Arc::new(meow_proxy::dialer::DirectDialer);
            parse_proxy_with_dialer_and_fp_typed(
                config,
                &dialer,
                ipv6,
                global_client_fingerprint,
                dns_cell,
            )
        }
    }
}

/// A TT node that fails to parse must stay *bound* even in lenient mode —
/// to a dead placeholder, never dropped. Dropping the requested transport
/// can make a group select DIRECT, i.e. send the flow out in plaintext.
/// This check deliberately remains available when the feature is disabled.
pub(crate) fn node_is_trusttunnel(config: &HashMap<String, serde_json::Value>) -> bool {
    config
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("trusttunnel"))
}

/// Whether `config` describes an `ss` node whose reserved built-in `plugin:`
/// names a cargo feature this build lacks — same class of failure as
/// [`node_is_trusttunnel`]: the node can never parse, but dropping it would
/// let a `select` group or an explicit `MATCH`/`dialer-proxy` reference
/// shift that traffic to a sibling or DIRECT, so callers keep it bound to a
/// dead placeholder instead (liveness-checked groups skip the dead entry
/// like any unavailable member). The adapter's "not compiled into this
/// build" error becomes the placeholder's reason. This check
/// deliberately remains available when the feature is disabled — it reads
/// the raw node, so it needs no error identity across the `String` boundary.
pub(crate) fn node_needs_missing_plugin(config: &HashMap<String, serde_json::Value>) -> bool {
    #[cfg(feature = "ss")]
    {
        // `type` is lenient like `node_is_trusttunnel`'s — the dispatch is
        // exact, so a `"Ss "`/`"SS"` node fails parsing anyway; keeping the
        // classifier forgiving lets the placeholder still cover the group
        // fallback hole instead of warn-dropping the node.
        config
            .get("type")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("ss"))
            && config
                .get("plugin")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|plugin| {
                    meow_proxy::shadowsocks_adapter::missing_plugin_feature(plugin).is_some()
                })
    }
    #[cfg(not(feature = "ss"))]
    {
        let _ = config;
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StaticFailureClass {
    BuildGap,
    InvalidConfiguration,
}

/// Terminal static-node parse failure with the class assigned by the branch
/// that rejected the node. Ordinary field/constructor failures default to
/// [`StaticFailureClass::InvalidConfiguration`]; only the compiled-out
/// dispatch arms and the reserved-plugin pre-check opt into `BuildGap`.
#[derive(Debug)]
pub(crate) struct StaticProxyError {
    class: StaticFailureClass,
    message: String,
}

impl StaticProxyError {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            class: StaticFailureClass::InvalidConfiguration,
            message: message.into(),
        }
    }

    fn build_gap(message: impl Into<String>) -> Self {
        Self {
            class: StaticFailureClass::BuildGap,
            message: message.into(),
        }
    }

    pub(crate) fn class(&self) -> StaticFailureClass {
        self.class
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    fn into_message(self) -> String {
        self.message
    }
}

impl std::fmt::Display for StaticProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StaticProxyError {}

impl From<String> for StaticProxyError {
    fn from(message: String) -> Self {
        Self::invalid(message)
    }
}

impl From<&str> for StaticProxyError {
    fn from(message: &str) -> Self {
        Self::invalid(message)
    }
}

/// The [`AdapterType`] a failed node's dead placeholder must keep, when
/// dropping the node would silently reroute its group's traffic: trusttunnel
/// nodes ([`node_is_trusttunnel`]) and `ss` nodes whose built-in plugin's
/// cargo feature is compiled out ([`node_needs_missing_plugin`]). `None`
/// for ordinary parse failures, which stay warn-and-drop.
pub(crate) fn placeholder_adapter_type(
    config: &HashMap<String, serde_json::Value>,
) -> Option<AdapterType> {
    if node_is_trusttunnel(config) {
        Some(AdapterType::TrustTunnel)
    } else if node_needs_missing_plugin(config) {
        Some(AdapterType::Shadowsocks)
    } else if config
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("masque"))
    {
        // Same failure class as trusttunnel: a dropped masque node
        // silently reroutes its group's traffic to a sibling or
        // DIRECT — the privacy-carrying transport must fail closed.
        // Available with the feature off: the classifier reads the raw
        // node and needs no error identity across the String boundary.
        Some(AdapterType::Masque)
    } else {
        None
    }
}

/// Type tag for a failed *static* leaf. Unlike provider content, a static
/// `proxies:` entry is operator-authored: every bindable parse failure keeps
/// its name, so the tag is derived for every failure rather than only the
/// provider fail-closed subset above. Unknown or missing types use the
/// neutral [`AdapterType::Unavailable`]; so does a broken `direct` node,
/// because tagging it `Direct` would make relay treat the dead hop as
/// transparent. `rematch`/`dns` structural defects are rejected before leaf
/// parsing, but keep their own tags here for completeness.
pub(crate) fn static_placeholder_adapter_type(
    config: &HashMap<String, serde_json::Value>,
) -> AdapterType {
    let Some(kind) = config.get("type").and_then(serde_json::Value::as_str) else {
        return AdapterType::Unavailable;
    };
    if kind.trim().eq_ignore_ascii_case("trusttunnel") {
        return AdapterType::TrustTunnel;
    }
    match kind {
        "ss" => AdapterType::Shadowsocks,
        "trojan" => AdapterType::Trojan,
        "vless" => AdapterType::Vless,
        "http" => AdapterType::Http,
        "socks5" => AdapterType::Socks5,
        "anytls" => AdapterType::Anytls,
        "hysteria2" => AdapterType::Hysteria2,
        "vmess" => AdapterType::Vmess,
        "snell" => AdapterType::Snell,
        "wireguard" | "WireGuard" => AdapterType::WireGuard,
        "masque" => AdapterType::Masque,
        "rematch" => AdapterType::Rematch,
        "dns" => AdapterType::Dns,
        // Everything else — unknown types and a failed `direct` node alike —
        // takes the neutral tag: `AdapterType::Direct` would make relay treat
        // the dead hop as transparent and dial past it.
        _ => AdapterType::Unavailable,
    }
}

/// Whether `config` describes an `ss` node whose `plugin:` names an external
/// SIP003 executable — i.e. one that would reach `Command::new` during
/// adapter construction. Gates untrusted node sources (proxy-providers,
/// subscriptions) before the trusted local path (issue #513).
pub fn node_selects_external_plugin(config: &HashMap<String, serde_json::Value>) -> bool {
    #[cfg(feature = "ss")]
    {
        config.get("type").and_then(|v| v.as_str()) == Some("ss")
            && is_external_sip003_plugin(config.get("plugin").and_then(|v| v.as_str()))
    }
    #[cfg(not(feature = "ss"))]
    {
        let _ = config;
        false
    }
}

/// [`parse_proxy`] for remote-controlled input (proxy-provider payloads).
///
/// Without `allow_external_plugin`, an `ss` node whose `plugin:` names an
/// external SIP003 executable is rejected: that name reaches `Command::new`
/// during adapter construction, so provider content would select a local
/// binary (issue #513). Built-in/in-process plugins (`obfs`,
/// `simple-obfs`, `v2ray-plugin`, `gost-plugin`, `shadow-tls`, `restls`, `jls`,
/// `kcptun`, `ech-tls-tunnel`) stay allowed — mihomo
/// implements those in-process too, so gating them would diverge.  A built-in
/// name whose cargo feature is compiled out still counts as built-in here
/// (reserved name): the adapter then fails construction with a clean
/// "not compiled into this build" error instead of spawning an executable.
///
/// `dialer` is the pluggable TCP dialer the node's adapter dials its server
/// through — [`meow_proxy::dialer::DirectDialer`] for an unchained node, or a
/// [`meow_proxy::dialer::NamedProxyDialer`] when the node declares
/// `dialer-proxy` (issue #489).
pub fn parse_proxy_provider_node(
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    allow_external_plugin: bool,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_provider_node_with_fp(config, ipv6, allow_external_plugin, dialer, None, None)
}

/// [`parse_proxy_provider_node`] honoring the config's top-level
/// `global-client-fingerprint` (issue #974): the provider snapshot is
/// parsed under the fingerprint committed for that config load, so a
/// fingerprint change forces the provider adapters to rebuild.
/// `dns_cell` is the provider's live-resolver indirection — provider
/// `type: dns` leaves bind it so the commit's populated slot reaches
/// conns parsed before DNS existed (issue #974).
pub(crate) fn parse_proxy_provider_node_with_fp_typed(
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    allow_external_plugin: bool,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<Arc<dyn Proxy>, StaticProxyError> {
    if !allow_external_plugin && node_selects_external_plugin(config) {
        let name = config.get("name").and_then(|v| v.as_str()).unwrap_or("?");
        let plugin = config.get("plugin").and_then(|v| v.as_str()).unwrap_or("");
        return Err(StaticProxyError::invalid(format!(
            "ss[{name}]: external SIP003 plugin '{plugin}' is not allowed on \
             provider-sourced nodes — it spawns a local executable selected by \
             remote content (issue #513); set the provider's \
             `allow-external-plugin: true` to opt in"
        )));
    }
    let _ = allow_external_plugin;
    parse_proxy_with_dialer_and_fp_typed(config, dialer, ipv6, global_client_fingerprint, dns_cell)
}

/// String-error form of the typed provider-node parser, kept for callers
/// that do not render fail-closed placeholder classes.
pub fn parse_proxy_provider_node_with_fp(
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    allow_external_plugin: bool,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_provider_node_with_fp_typed(
        config,
        ipv6,
        allow_external_plugin,
        dialer,
        global_client_fingerprint,
        dns_cell,
    )
    .map_err(StaticProxyError::into_message)
}

/// Like [parse_proxy] but injects a custom [meow_proxy::dialer::TcpDialer]
/// into every adapter. Used by the `dialer-proxy` single-parse path in
/// `insert_parsed_leaves` — and by provider node parsing (issue #489) — to
/// inject a [meow_proxy::dialer::NamedProxyDialer] so that dialer-proxy
/// chaining works for all protocols without requiring connect_over.
pub fn parse_proxy_with_dialer(
    config: &HashMap<String, serde_json::Value>,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    ipv6: bool,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_with_dialer_and_fp(config, dialer, ipv6, None, None)
}

/// [`parse_proxy_with_dialer`] honoring the config's top-level
/// `global-client-fingerprint` (issue #974). The fingerprint is baked
/// into the adapters this call constructs — there is no runtime global.
pub(crate) fn parse_proxy_with_dialer_and_fp_typed(
    config: &HashMap<String, serde_json::Value>,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    ipv6: bool,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<Arc<dyn Proxy>, StaticProxyError> {
    let name = config
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or("missing proxy name")?;
    let proxy_type = config
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or("missing proxy type")?;
    // `type: rematch` — a control outbound consumed by the rule
    // scanner, not a transport (issue #974). Dispatch before the
    // transport-only option parse: a rematch node owns no
    // `routing-mark`/`interface-name`/`tfo` semantics, so a malformed
    // value there is warn-ignored by `parse_rematch`'s ignored-key
    // warnings — not a hard node error that drops the flow's routing
    // decision on a relaxed build. No server/port, no node dialer opts,
    // no chain wrapper: `collect_dialer_edges` already rejects a
    // `dialer-proxy` on it structurally, and `parse_rematch` re-rejects
    // the key for the provider paths this dispatch also serves.
    if proxy_type == "rematch" {
        reject_unthreaded_dialer(name, "rematch", dialer)?;
        let adapter = parse_rematch(name, config)?;
        return Ok(Arc::new(WrappedProxy::new(Box::new(adapter))));
    }
    // `type: dns` — an in-process resolver leaf, not a transport (issue
    // #974). Same dispatch position as rematch: a dns node owns no
    // `server`/`port`/socket semantics, so its endpoint and dialer
    // fields must not reach the transport-only option parse — the
    // warn-ignored verdict lives in `parse_dns_node` instead. No chain
    // wrapper: `collect_dialer_edges` skips `type: dns` like rematch,
    // and a provider-level `dialer-proxy` is peeled off before this
    // parse runs.
    if proxy_type == "dns" {
        reject_unthreaded_dialer(name, "dns", dialer)?;
        let adapter = parse_dns_node(name, config, dns_cell)?;
        return Ok(Arc::new(WrappedProxy::new(Box::new(adapter))));
    }
    // The shared per-node dialer fields (issue #974) — protocol-agnostic,
    // so they parse once before the type dispatch and attach to whichever
    // wrapper the leaf produces. Provider nodes reach the same fields
    // through this single parse path.
    let node_opts = parse_node_dialer_opts(config, name)?;
    // Every consumer arm below is feature-gated; a build with none of the
    // uTLS-aware protocols compiled in would otherwise warn it unused.
    let _ = global_client_fingerprint;

    match proxy_type {
        #[cfg(feature = "trusttunnel")]
        "trusttunnel" => {
            parse_trusttunnel(name, config, dialer, node_opts, global_client_fingerprint)
        }
        #[cfg(feature = "ss")]
        "ss" => {
            // A reserved built-in plugin whose cargo feature is compiled out
            // fails before any field validation: the typed build-gap verdict
            // must not depend on which other fields happen to be deficient.
            // Same error text the adapter constructor would produce.
            if let Some(plugin_name) = config.get("plugin").and_then(|v| v.as_str()) {
                if let Some(feature) =
                    meow_proxy::shadowsocks_adapter::missing_plugin_feature(plugin_name)
                {
                    return Err(StaticProxyError::build_gap(format!(
                        "plugin '{plugin_name}' is not compiled into this build; rebuild with `--features {feature}`"
                    )));
                }
            }
            let server = config
                .get("server")
                .and_then(|v| v.as_str())
                .ok_or("missing server")?;
            let port = required_port(config, "ss")?;
            let password = config
                .get("password")
                .and_then(|v| v.as_str())
                .ok_or("missing password")?;
            let cipher = config
                .get("cipher")
                .and_then(|v| v.as_str())
                .ok_or("missing cipher")?;
            let udp = config
                .get("udp")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            // A present-but-non-string `plugin:` is a malformed node, not
            // "no plugin": silently treating it as absent would dial a
            // plain SS while the operator asked for a transport plugin.
            // `null` is the exception — Go's `Plugin string` field
            // unmarshals null to the zero value, so `plugin: null` means
            // unset exactly like an absent key (mihomo parity).
            let plugin = match config.get("plugin") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => Some(value.as_str().ok_or("ss: `plugin` must be a string")?),
            };
            let plugin_opts_str = config.get("plugin-opts").and_then(serialize_plugin_opts);
            let client_fingerprint =
                resolve_node_client_fingerprint(config, "ss", global_client_fingerprint, false)?;

            // A SIP003 *external* plugin is a local subprocess spawned by
            // `ShadowsocksAdapter::new`, and the adapter deliberately dials it
            // over loopback without the pluggable dialer.  Bail out *before*
            // constructing so the chained parse never spawns a copy of the
            // plugin process the direct re-parse then spawns again, and so
            // the user learns their `dialer-proxy` has no effect here.
            if dialer.is_proxy() && is_external_sip003_plugin(plugin) {
                return Err(StaticProxyError::invalid(format!(
                    "ss[{name}]: `dialer-proxy` is not supported with the external \
                     SIP003 plugin '{}' — the plugin runs as a local subprocess and \
                     is always reached over loopback",
                    plugin.unwrap_or_default()
                )));
            }

            if is_external_sip003_plugin(plugin) && !crate::external_plugins_allowed() {
                return Err(StaticProxyError::invalid(format!(
                    "ss[{name}]: external plugins are disabled by process policy"
                )));
            }
            // Validation constructs adapters, but must never execute a plugin —
            // a dry-run mirror parse suppresses the same spawn
            // (`plugin_spawn_suppressed`) for its verdict-only needs.
            let plugin = if (crate::is_offline_validate() || plugin_spawn_suppressed())
                && is_external_sip003_plugin(plugin)
            {
                None
            } else {
                plugin
            };

            #[cfg_attr(not(feature = "mux"), allow(unused_mut))]
            let mut adapter = ShadowsocksAdapter::new(
                name,
                server,
                port,
                password,
                cipher,
                udp,
                plugin,
                plugin_opts_str.as_deref(),
                client_fingerprint.as_deref(),
                Arc::clone(dialer),
            )
            .map_err(|e| format!("ss: {e}"))?;
            #[cfg(feature = "mux")]
            if let Some(mux_options) = parse_mux_options(name, config)? {
                // muxcool rides VLESS CommandMux; shadowsocks has no
                // equivalent signaling — reject loudly instead of speaking
                // garbage frames to the server.
                if mux_options.protocol == meow_proxy::mux::Protocol::MuxCool {
                    return Err(StaticProxyError::invalid(format!(
                        "{name}: mux protocol 'muxcool' is VLESS/VMess-only; \
                         use smux/yamux/h2mux for shadowsocks nodes"
                    )));
                }
                adapter = adapter.with_mux(mux_options);
            }
            #[cfg(not(feature = "mux"))]
            parse_mux_options(name, config)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        #[cfg(feature = "trojan")]
        "trojan" => {
            let server = config
                .get("server")
                .and_then(|v| v.as_str())
                .ok_or("missing server")?;
            let port = required_port(config, "trojan")?;
            let password = config
                .get("password")
                .and_then(|v| v.as_str())
                .ok_or("missing password")?;
            let sni = config.get("sni").and_then(|v| v.as_str()).unwrap_or("");
            let skip_verify = config
                .get("skip-cert-verify")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let udp = config
                .get("udp")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let network = match config.get("network") {
                None => "tcp",
                Some(serde_json::Value::String(value)) if value.is_empty() || value == "tcp" => {
                    "tcp"
                }
                Some(serde_json::Value::String(value)) if value == "ws" => "ws",
                Some(_) => {
                    return Err(StaticProxyError::invalid(
                        "trojan: network must be `tcp`, `ws`, or an explicit empty string",
                    ));
                }
            };
            let ws_opts = config.get("ws-opts");
            validate_trojan_network_and_ws_opts_shape(network, ws_opts)?;

            let effective_sni = if sni.is_empty() { server } else { sni };
            let mut tls_cfg = meow_transport::tls::TlsConfig::new(effective_sni);
            tls_cfg.skip_cert_verify = skip_verify;
            tls_cfg.alpn = default_transport_alpn(network, vec![]);
            let ech = read_ech_request("trojan", config)?;
            let has_ech = ech.required || ech.config.is_some();
            apply_ech_request(&mut tls_cfg, ech);
            let tls_layer = meow_transport::tls::TlsLayer::new(&tls_cfg)
                .map_err(|e| format!("trojan: TLS layer error: {e}"))?;
            let mut chain = TransportChain::empty();
            push_tls_fragment_layer("trojan", config, false, has_ech, &mut chain)?;
            chain.push(Box::new(tls_layer));
            let transport_mode = match network {
                "tcp" => TrojanTransportMode::Tcp,
                "ws" => {
                    use meow_transport::ws::WsLayer;
                    let ws_config = parse_trojan_ws_options(name, ws_opts, server, sni)?;
                    let ws_layer = WsLayer::new(ws_config)
                        .map_err(|e| format!("trojan: ws-opts invalid: {e}"))?;
                    chain.push(Box::new(ws_layer));
                    TrojanTransportMode::WebSocket
                }
                _ => unreachable!("trojan network is exhaustively validated"),
            };

            #[cfg_attr(not(feature = "mux"), allow(unused_mut))]
            let mut adapter = TrojanAdapter::with_transport_chain(
                name,
                server,
                port,
                password,
                udp,
                chain,
                transport_mode,
                Arc::clone(dialer),
            );
            #[cfg(feature = "mux")]
            if let Some(mux_options) = parse_mux_options(name, config)? {
                // muxcool rides VLESS CommandMux; trojan has no equivalent
                // signaling (its CommandMux=0x7f is smux) — reject loudly
                // instead of speaking garbage frames to the server.
                if mux_options.protocol == meow_proxy::mux::Protocol::MuxCool {
                    return Err(StaticProxyError::invalid(format!(
                        "{name}: mux protocol 'muxcool' is VLESS/VMess-only; \
                         use smux/yamux/h2mux for trojan nodes"
                    )));
                }
                adapter = adapter.with_mux(mux_options);
            }
            #[cfg(not(feature = "mux"))]
            parse_mux_options(name, config)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        #[cfg(feature = "vless")]
        "vless" => {
            let adapter = parse_vless(name, config, dialer, global_client_fingerprint)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        "http" => {
            let adapter = parse_http(name, config, dialer)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        "socks5" => {
            let adapter = parse_socks5(name, config, dialer)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        "direct" => {
            reject_unthreaded_dialer(name, "direct", dialer)?;
            let adapter = parse_direct(name, config, ipv6, None)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter)).with_node_dialer_opts(node_opts),
            ))
        }
        // `type: rematch` dispatched above `parse_node_dialer_opts` — a
        // control outbound owns no transport-only options to validate.
        #[cfg(feature = "anytls")]
        "anytls" => {
            let adapter = parse_anytls(name, config, global_client_fingerprint)?;
            // WireGuard-shaped injection: a proxy dialer becomes the
            // client's per-session transport dialer — the raw chained
            // stream the client layers its own TLS + session pool on — so
            // injected sessions pool like direct ones and `udp: true` UoT
            // rides the chain. The no-op `DirectDialer` keeps the built-in
            // connect path.
            let adapter = if dialer.is_proxy() {
                adapter.with_dialer(Arc::clone(dialer))
            } else {
                adapter
            };
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        #[cfg(feature = "hysteria2")]
        "hysteria2" => {
            // A `dialer-proxy` chain carries the QUIC endpoint's UDP
            // transport through the front hop's UDP association (issue
            // #899 follow-up, the WireGuard precedent). Any proxy dialer
            // is accepted here — no `supports_udp` gate: that flag
            // answers `false` for an unresolved group target, which would
            // kill legal group fronts at parse time. A UDP-less front
            // fails `dial_udp_conn` at runtime, closed like any other
            // endpoint bind error.
            let adapter = parse_hysteria2(name, config, dialer)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        #[cfg(feature = "vmess")]
        "vmess" => {
            let adapter = parse_vmess(name, config, dialer, global_client_fingerprint)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        #[cfg(feature = "snell")]
        "snell" => {
            let adapter = parse_snell(name, config, dialer)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        // WireGuard accepts the mihomo spellings "wireguard" and
        // "WireGuard" (docs/wireguard.md field table).
        #[cfg(feature = "wireguard")]
        "wireguard" | "WireGuard" => {
            let adapter = parse_wireguard(name, config)?;
            // A `dialer-proxy` chain carries the WG endpoint's UDP
            // transport through the front hop's UDP association (issue
            // #899). Any proxy dialer is accepted here — no
            // `supports_udp` gate: that flag answers `false` for an
            // unresolved group target, which would kill legal group
            // fronts at parse time. A UDP-less front fails
            // `dial_udp_conn` at runtime, closed like any other
            // endpoint bind error. `dialing_through` attaches the
            // DialerHop so `front_hop` metrics name the member.
            let adapter = if dialer.is_proxy() {
                adapter.with_dialer(Arc::clone(dialer))
            } else {
                adapter
            };
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        #[cfg(not(feature = "trusttunnel"))]
        "trusttunnel" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "trusttunnel",
        ))),
        #[cfg(not(feature = "ss"))]
        "ss" => Err(StaticProxyError::build_gap(feature_gated_proxy_type("ss"))),
        #[cfg(not(feature = "trojan"))]
        "trojan" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "trojan",
        ))),
        #[cfg(not(feature = "vless"))]
        "vless" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "vless",
        ))),
        #[cfg(not(feature = "anytls"))]
        "anytls" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "anytls",
        ))),
        #[cfg(not(feature = "hysteria2"))]
        "hysteria2" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "hysteria2",
        ))),
        #[cfg(not(feature = "vmess"))]
        "vmess" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "vmess",
        ))),
        #[cfg(not(feature = "snell"))]
        "snell" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "snell",
        ))),
        #[cfg(not(feature = "wireguard"))]
        "wireguard" | "WireGuard" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "wireguard",
        ))),
        // MASQUE (Cloudflare WARP cf-connect-ip, issue #1043) — same
        // `dialer-proxy` injection shape as WireGuard: the endpoint's
        // QUIC/UDP transport rides the front hop's UDP association.
        #[cfg(feature = "masque")]
        "masque" => {
            let adapter = parse_masque_with_destination(name, config, dns_cell)?;
            let adapter = if dialer.is_proxy() {
                adapter.with_dialer(Arc::clone(dialer))
            } else {
                adapter
            };
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter))
                    .with_node_dialer_opts(node_opts)
                    .dialing_through(config, dialer),
            ))
        }
        #[cfg(not(feature = "masque"))]
        "masque" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "masque",
        ))),
        // `node_is_trusttunnel` trims and ignores case; this dispatch is
        // exact, like mihomo's. Without this arm a ` trusttunnel ` or
        // `TrustTunnel` node reports a generic "unsupported proxy type"
        // while still being *treated* as a TT node by that gate — name the
        // actual defect instead of leaving two strings to diff by eye.
        _ if proxy_type != "trusttunnel"
            && proxy_type.trim().eq_ignore_ascii_case("trusttunnel") =>
        {
            Err(StaticProxyError::invalid(format!(
                "proxy type {proxy_type:?} must be spelled exactly \"trusttunnel\" \
                 — lowercase, with no surrounding whitespace"
            )))
        }
        other => Err(StaticProxyError::invalid(format!(
            "unsupported proxy type: {other}"
        ))),
    }
}

/// [`parse_proxy_with_dialer`] honoring the config's top-level
/// `global-client-fingerprint` (issue #974). The fingerprint is baked
/// into the adapters this call constructs — there is no runtime global.
///
/// This public compatibility wrapper intentionally erases the terminal
/// failure class. Static-leaf and provider construction use the typed
/// internal parser so fail-closed placeholders render the class assigned by
/// the exact rejecting branch; the public string API keeps its old shape.
pub fn parse_proxy_with_dialer_and_fp(
    config: &HashMap<String, serde_json::Value>,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    ipv6: bool,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_with_dialer_and_fp_typed(config, dialer, ipv6, global_client_fingerprint, dns_cell)
        .map_err(StaticProxyError::into_message)
}

// Depth-counted suppression of the external SIP003 subprocess spawn —
// set by a dry-run parse that needs `ShadowsocksAdapter::new`'s verdict
// without a plugin process the candidate may never use (the NTP
// dialer-target mirror parses every declared leaf; Codex review).
// Thread-local because the mirror is synchronous code a `spawn_blocking`
// owns outright; a counter, not a bool, so nested scopes compose.
#[cfg(feature = "ss")]
thread_local! {
    static PLUGIN_SPAWN_DRY_RUN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Enter a scope where the `ss` arm skips the external `Plugin::start`
/// subprocess — every other check (the `dialer-proxy` bail, process
/// policy, field validation, built-in plugin construction) still runs,
/// so the parse keeps its verdict modulo the spawn itself. The returned
/// guard resets on drop. Compiled only with `ss`: without the feature
/// there is no spawn to suppress, and callers gate the call the same way.
#[cfg(feature = "ss")]
pub(crate) fn plugin_spawn_dry_run() -> impl Drop {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            PLUGIN_SPAWN_DRY_RUN.with(|c| c.set(c.get() - 1));
        }
    }
    PLUGIN_SPAWN_DRY_RUN.with(|c| c.set(c.get() + 1));
    Guard
}

#[cfg(feature = "ss")]
fn plugin_spawn_suppressed() -> bool {
    PLUGIN_SPAWN_DRY_RUN.with(|c| c.get() > 0)
}

/// Whether `plugin` names a SIP003 plugin that runs as an external subprocess
/// (as opposed to one of the built-in, in-process plugin implementations).
///
/// Mirrors the dispatch in `ShadowsocksAdapter::new`: anything not recognised
/// as built-in is handed to `Plugin::start`, which spawns a child process.
/// A name that is feature-reserved but compiled out (`obfs-local` under an
/// `ss`-only build, see `FEATURE_GATED_PLUGINS`) is *not* external here: it
/// can never reach `Plugin::start` — the adapter's "not compiled" Config
/// error fires first — so the spawn-suppression, process-policy and
/// provider gates must not mask that verdict.
#[cfg(feature = "ss")]
fn is_external_sip003_plugin(plugin: Option<&str>) -> bool {
    plugin.filter(|p| !p.is_empty()).is_some_and(|p| {
        !meow_proxy::shadowsocks_adapter::is_builtin_sip003_plugin(p)
            && meow_proxy::shadowsocks_adapter::missing_plugin_feature(p).is_none()
    })
}

/// The structural verdict on one `type: rematch` node (issue #974):
/// `name` present, at least one `target-*` field supplied, both fields
/// strings-or-null, and no `dialer-proxy`. `build_proxy_layer` runs this
/// ahead of the per-node parse so a malformed rematch action fails the
/// whole load instead of warn-dropping the node, and `parse_rematch`
/// re-checks it so provider payloads get the same verdict node-by-node.
pub fn check_rematch_node(
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<(), String> {
    let name = config
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or("rematch node requires a `name`")?;
    // A `dialer-proxy` on a rematch node has no hop to carry — reject the
    // key itself so every parse surface agrees.
    match config.get("dialer-proxy") {
        None | Some(serde_json::Value::Null) => {}
        Some(v) if v.as_str().is_some_and(|s| s.trim().is_empty()) => {}
        Some(_) => {
            return Err(format!(
                "rematch[{name}]: `dialer-proxy` is not supported — a rematch \
                 node is a routing control, not a transport the chain can ride"
            ));
        }
    }
    let rematch_name = rematch_opt_str(config, "target-rematch-name", name)?;
    let sub_rule = rematch_opt_str(config, "target-sub-rule", name)?;
    if rematch_name.is_none() && sub_rule.is_none() {
        return Err(format!(
            "rematch[{name}]: set `target-rematch-name` and/or `target-sub-rule` — \
             a rematch node with neither changes nothing"
        ));
    }
    Ok(())
}

/// The structural verdict on one `type: dns` node (issue #974): `name`
/// present. Everything else is tolerated — a dns leaf carries no
/// endpoint/protocol parameters, so `server`/`port`/`udp` and the
/// transport family are ignored with warnings rather than rejected,
/// even ill-typed (mihomo `C.Dns` reads no node options at all).
/// `parse_dns_node` re-runs this so provider payloads get the same
/// verdict node-by-node.
pub fn check_dns_node(
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<(), String> {
    config
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|_| ())
        .ok_or_else(|| "dns node requires a `name`".to_string())
}

/// `type: dns` — `name` is the whole node (issue #974). The leaf binds
/// `dns_cell`, the config-scoped live-resolver indirection the commit
/// populates with the tunnel's shared slot: provider-sourced nodes are
/// parsed before DNS exists and persist across rebuilds, so they cannot
/// capture a slot directly. `None` — a standalone parse with no build
/// context — leaves the leaf unbound, i.e. SERVFAIL, never a fallback
/// upstream.
fn parse_dns_node(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<meow_proxy::DnsAdapter, String> {
    check_dns_node(config)?;
    // Keys that would claim an effect the leaf never has — warn rather
    // than silently honor them. `server`/`port`/`udp` and the
    // TLS/mux/plugin family already warn through the unknown-key
    // inventory (`DNS_NODE_KEYS` is empty); these are the common keys
    // that inventory accepts for real transports.
    for key in [
        "dialer-proxy",
        "routing-mark",
        "interface-name",
        "ip-version",
        "tfo",
        "mptcp",
    ] {
        if config.get(key).is_some_and(|v| !v.is_null()) {
            tracing::warn!(
                "proxy '{name}': `{key}` is ignored on type: dns — the leaf \
                 answers locally and owns no transport"
            );
        }
    }
    let cell = dns_cell
        .cloned()
        .unwrap_or_else(meow_dns::new_dns_outbound_cell);
    Ok(meow_proxy::DnsAdapter::new(name, cell))
}

/// `type: rematch` — the two `target-*` fields are the whole node
/// (issue #974). [`check_rematch_node`] already ran the structural gate;
/// this parse adds the ignored-option warnings and builds the adapter.
fn parse_rematch(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<meow_proxy::RematchAdapter, String> {
    check_rematch_node(config)?;
    // Recognized socket options would claim an effect a control node can
    // never have — warn rather than silently honoring them (issue #974).
    for key in [
        "routing-mark",
        "interface-name",
        "ip-version",
        "tfo",
        "mptcp",
    ] {
        if config.get(key).is_some_and(|v| !v.is_null()) {
            tracing::warn!(
                "proxy '{name}': `{key}` is ignored on type: rematch — it opens no sockets"
            );
        }
    }
    let rematch_name = rematch_opt_str(config, "target-rematch-name", name)?;
    let sub_rule = rematch_opt_str(config, "target-sub-rule", name)?;
    Ok(meow_proxy::RematchAdapter::new(
        name,
        rematch_name,
        sub_rule,
    ))
}

/// One `target-*` field of a rematch node: absent/`null` → `None` (leave
/// the flow's field untouched); a string keeps its exact bytes — `""` is
/// the explicit clear form and nothing is trimmed, folded or split;
/// anything else is a type error — quote numeric identifiers (issue #974).
fn rematch_opt_str<'a>(
    config: &'a HashMap<String, serde_json::Value>,
    key: &str,
    name: &str,
) -> std::result::Result<Option<&'a str>, String> {
    match config.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| format!("rematch[{name}]: `{key}` must be a string")),
    }
}

/// Reject a `ProxyDialer` for adapter types that do not thread it through.
///
/// `direct` is a raw egress by definition — a resolver-threaded dial
/// belongs on the real source path — so accepting an injected dialer here
/// would silently drop the user's `dialer-proxy` and egress from the real
/// source path — a Class A silent divergence (ADR-0002).  Returning `Err`
/// instead lets the `dialer-proxy` leaf parse fall back to the
/// relay-based `DialerProxyAdapter` wrapper, which fails loudly at dial
/// time rather than pretending the chain was applied or dialing direct.
///
/// A `DirectDialer` is always accepted: it is the no-op default, so nothing
/// is lost by ignoring it.
fn reject_unthreaded_dialer(
    name: &str,
    proxy_type: &str,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<(), String> {
    if dialer.is_proxy() {
        return Err(format!(
            "{proxy_type}[{name}]: `dialer-proxy` is not supported for this \
             proxy type (its underlying connection is not established through \
             the pluggable TCP dialer)"
        ));
    }
    Ok(())
}

/// Error for a proxy type this codebase implements but which was compiled out
/// of the running binary. The generic "unsupported proxy type" message made
/// users think the protocol was missing entirely, when the actual fix is to
/// use a full-featured build (issue #390).
#[cfg(not(all(
    feature = "ss",
    feature = "trojan",
    feature = "vless",
    feature = "anytls",
    feature = "hysteria2",
    feature = "vmess",
    feature = "snell",
    feature = "trusttunnel",
    feature = "wireguard"
)))]
fn feature_gated_proxy_type(proxy_type: &str) -> String {
    if proxy_type == "trusttunnel" {
        return "proxy type 'trusttunnel' is not compiled into this build; rebuild with `--features trusttunnel` (the protocol is opt-in and excluded from full)".into();
    }
    format!(
        "proxy type '{proxy_type}' is not compiled into this build; \
         use an official release binary or rebuild with `--features full` \
         (or `--features {proxy_type}`)"
    )
}

/// Parse a `type: snell` proxy block.
///
/// Mihomo-compatible Snell outbound. v3 uses the legacy Snell AEAD stream;
/// v4/v5 use the newer Snell v4 TCP wire (v5 is client-side compatible).
///
/// YAML schema (mihomo-compatible):
///
/// ```yaml
/// - name: my-snell
///   type: snell
///   server: 1.2.3.4
///   port: 443
///   psk: shared-secret
///   version: 4         # optional; default 4. Accepts 3–6, "v3" … "v6".
///   udp: true          # optional; UDP-over-TCP relay.
///   reuse: true        # optional; CommandConnectV2 + connection pool.
///   mode: default      # v6 only; must match the server: default | unshaped | unsafe-raw
///   obfs-opts:         # optional, v3–v5 only
///     mode: http       # off (default) | http | tls
///     host: bing.com   # falls back to server when missing
/// ```
///
/// # Hard errors (Class A per ADR-0002)
///
/// - missing `server`, `port`, or `psk` — required by the protocol.
/// - `port == 0` — never a valid endpoint.
/// - empty `psk` — caught by [`meow_proxy::SnellAdapter::new`].
/// - `version` ∈ {1, 2} — this adapter does not implement those wires.
/// - `obfs-opts.mode` is not one of off / http / tls.
/// - `mode` on a version other than 6, or not one of default / unshaped /
///   unsafe-raw.
/// - an obfs mode other than off with version 6 (v6 servers have none).
#[cfg(feature = "snell")]
fn parse_snell(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<meow_proxy::SnellAdapter, String> {
    use meow_proxy::{SnellAdapter, SnellObfs, SnellV6Mode, SnellVersion};

    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("snell[{name}]: missing server"))?;
    let port = required_port(config, &format!("snell[{name}]"))?;
    let psk = config
        .get("psk")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("snell[{name}]: missing psk"))?;

    let udp = config
        .get("udp")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let reuse = config
        .get("reuse")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    // ── Version parsing ──────────────────────────────────────────────────
    let version = match config.get("version") {
        None => SnellVersion::V4,
        Some(v) => {
            // Accept ints (1..=6) or strings ("v4", "5", ...).
            let label = if let Some(n) = v.as_u64() {
                n.to_string()
            } else if let Some(s) = v.as_str() {
                s.to_string()
            } else {
                return Err(format!(
                    "snell[{name}]: version must be an integer or string (3, 4, 5 or 6)"
                ));
            };
            match label.trim().to_ascii_lowercase().as_str() {
                "3" | "v3" => SnellVersion::V3,
                "" | "4" | "v4" => SnellVersion::V4,
                "5" | "v5" => SnellVersion::V5,
                "6" | "v6" => SnellVersion::V6,
                "1" | "2" | "v1" | "v2" => {
                    return Err(format!(
                        "snell[{name}]: version '{label}' is not supported; \
                         this adapter implements Snell v3 / v4 / v5 / v6 only"
                    ));
                }
                _other => {
                    return Err(format!("snell[{name}]: unknown version; valid: 3, 4, 5, 6"));
                }
            }
        }
    };

    // ── Obfs opts ────────────────────────────────────────────────────────
    let obfs = if let Some(opts) = config.get("obfs-opts") {
        let mode = opts
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("off")
            .to_ascii_lowercase();
        // Trim for parity with the SS `plugin-opts` path (which trims each
        // `k=v` value) — `host: " bing.com "` should not hard-error.
        let host = opts
            .get("host")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| server.to_string(), std::string::ToString::to_string);
        match mode.as_str() {
            "off" | "none" | "" => SnellObfs::None,
            "http" | "tls" => {
                // `host` lands verbatim in the emitted `Host:` header
                // (http) or SNI (tls) — reject injectable bytes up front
                // (issue #648). `HttpObfs::new` re-checks at wrap time.
                if !meow_transport::simple_obfs::client::is_valid_obfs_host(&host) {
                    return Err(format!(
                        "snell[{name}]: obfs-opts.host is empty, over 253 bytes, or contains whitespace/control bytes"
                    ));
                }
                match mode.as_str() {
                    "http" => SnellObfs::Http { host },
                    _ => SnellObfs::Tls { server: host },
                }
            }
            _other => {
                return Err(format!(
                    "snell[{name}]: obfs-opts.mode invalid; expected one of off, http, tls"
                ));
            }
        }
    } else {
        SnellObfs::None
    };

    // ── v6 options ───────────────────────────────────────────────────────
    let v6 = version == SnellVersion::V6;
    if v6 && !matches!(obfs, SnellObfs::None) {
        return Err(format!(
            "snell[{name}]: obfs-opts is not supported by snell v6"
        ));
    }
    let mode = match config.get("mode") {
        None => None,
        Some(_) if !v6 => {
            return Err(format!(
                "snell[{name}]: mode is a snell v6 option; set version: 6"
            ));
        }
        Some(v) => {
            let label = v
                .as_str()
                .ok_or_else(|| format!("snell[{name}]: mode must be a string"))?;
            Some(
                SnellV6Mode::parse(&label.trim().to_ascii_lowercase()).ok_or_else(|| {
                    format!(
                        "snell[{name}]: mode '{label}' invalid; expected one of default, unshaped, unsafe-raw"
                    )
                })?,
            )
        }
    };

    let adapter = SnellAdapter::new(
        name,
        server,
        port,
        psk,
        obfs,
        version,
        udp,
        reuse,
        Arc::clone(dialer),
    )
    .map_err(|e| format!("snell[{name}]: {e}"))?;
    match mode {
        Some(mode) => adapter
            .with_v6_mode(mode)
            .map_err(|e| format!("snell[{name}]: {e}")),
        None => Ok(adapter),
    }
}

/// Parse a `type: http` proxy config block into an `HttpAdapter`.
///
/// # Hard errors (Class A per ADR-0002)
///
/// - `username` set without `password` (or vice versa) — orphaned credential.
///
/// # Notes
///
/// `headers:` entries are injected into the CONNECT request only.
///
/// upstream: `adapter/outbound/http.go`
fn parse_http(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<HttpAdapter, String> {
    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .ok_or("http: missing server")?;
    let port = required_port(config, "http")?;
    let tls = config
        .get("tls")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let skip_cert_verify = config
        .get("skip-cert-verify")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    // Both username and password must be set, or neither (Class A).
    let username = config.get("username").and_then(|v| v.as_str());
    let password = config.get("password").and_then(|v| v.as_str());
    let auth = match (username, password) {
        (Some(u), Some(p)) => Some((u.to_string(), p.to_string())),
        (None, None) => None,
        _ => {
            return Err("http: both 'username' and 'password' must be set, or neither".to_string());
        }
    };

    // Parse optional headers map. The entries are re-serialized into every
    // CONNECT request, so a giant provider-supplied map is attacker-chosen
    // process memory — same bound as xhttp/http-upgrade (issue #648).
    let extra_headers: Vec<(String, String)> =
        match config.get("headers").and_then(|v| v.as_object()) {
            Some(m) => {
                if m.len() > meow_transport::MAX_EXTRA_HEADERS {
                    return Err(format!(
                        "http[{name}]: headers has {} entries (max {})",
                        m.len(),
                        meow_transport::MAX_EXTRA_HEADERS
                    ));
                }
                m.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .collect()
            }
            None => Vec::new(),
        };

    let ech = read_ech_request("http", config)?;
    if ech.required && !tls {
        return Err(
            "http: ech-opts.enable requires tls: true; refusing to dial without Encrypted Client Hello"
                .into(),
        );
    }
    let mut adapter = HttpAdapter::new(
        name,
        server,
        port,
        auth,
        false,
        skip_cert_verify,
        extra_headers,
        Arc::clone(dialer),
    );
    if tls {
        let mut tls_cfg = meow_transport::tls::TlsConfig {
            skip_cert_verify,
            ..meow_transport::tls::TlsConfig::new(server)
        };
        apply_ech_request(&mut tls_cfg, ech);
        adapter = adapter
            .with_tls_config(&tls_cfg)
            .map_err(|e| format!("http: TLS layer error: {e}"))?;
    }
    Ok(adapter)
}

/// Parse a `type: socks5` proxy config block into a `Socks5Adapter`.
///
/// # Hard errors (Class A per ADR-0002)
///
/// - `username` set without `password` (or vice versa) — orphaned credential.
///
/// `udp: true` enables SOCKS5 UDP ASSOCIATE (HTTP/3 / QUIC relay).
///
/// upstream: `adapter/outbound/socks5.go`
fn parse_socks5(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<Socks5Adapter, String> {
    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .ok_or("socks5: missing server")?;
    let port = required_port(config, "socks5")?;
    let tls = config
        .get("tls")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let skip_cert_verify = config
        .get("skip-cert-verify")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    // Both username and password must be set, or neither (Class A).
    let username = config.get("username").and_then(|v| v.as_str());
    let password = config.get("password").and_then(|v| v.as_str());
    let auth = match (username, password) {
        (Some(u), Some(p)) => Some((u.to_string(), p.to_string())),
        (None, None) => None,
        _ => {
            return Err(
                "socks5: both 'username' and 'password' must be set, or neither".to_string(),
            );
        }
    };

    let udp = config
        .get("udp")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let ech = read_ech_request("socks5", config)?;
    if ech.required && !tls {
        return Err(
            "socks5: ech-opts.enable requires tls: true; refusing to dial without Encrypted Client Hello"
                .into(),
        );
    }
    let mut adapter = Socks5Adapter::new(
        name,
        server,
        port,
        auth,
        false,
        skip_cert_verify,
        Arc::clone(dialer),
    )
    .with_udp(udp);
    if tls {
        let mut tls_cfg = meow_transport::tls::TlsConfig {
            skip_cert_verify,
            ..meow_transport::tls::TlsConfig::new(server)
        };
        apply_ech_request(&mut tls_cfg, ech);
        adapter = adapter
            .with_tls_config(&tls_cfg)
            .map_err(|e| format!("socks5: TLS layer error: {e}"))?;
    }
    Ok(adapter)
}

/// Parse a `type: direct` proxy block into a [`DirectAdapter`].
///
/// Accepts an optional `dns:` field — a single `host:port` string or a list
/// of them — that scopes hostname resolution for this proxy to the given DNS
/// servers (plain UDP). Closes #67: lets users route a subset of direct
/// traffic through a different DNS than the global resolver (e.g. a LAN
/// resolver for `*.local` while the global resolver handles WAN).
///
/// `dns:` entries must include an explicit port (`:53` is conventional).
/// Hard error (Class A per ADR-0002) on an unparseable address — silently
/// falling back to the global resolver would surprise the user by leaking
/// queries.
fn parse_direct(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    direct_slot: Option<&meow_dns::ResolverSlot>,
) -> std::result::Result<DirectAdapter, String> {
    use meow_common::DnsMode;
    use meow_dns::Resolver;
    use meow_trie::DomainTrie;
    use std::net::{IpAddr, SocketAddr};

    let mut adapter = DirectAdapter::new();

    // Optional `connect-timeout:` (seconds) — per-proxy counterpart of the
    // global `tcp-connect-timeout:` that covers the built-in DIRECT. Hard
    // error on a non-integer (Class A per ADR-0002): silently ignoring it
    // would leave the connect unbounded when the user asked for a bound.
    if let Some(v) = config.get("connect-timeout") {
        let secs = v.as_u64().ok_or_else(|| {
            format!("direct[{name}]: connect-timeout must be a non-negative integer (seconds)")
        })?;
        // The value reaches `tokio::time::timeout` — an absurd u64 overflows
        // `Instant + Duration` and, under `panic = "abort"`, crashes the
        // process on every dial (issue #648).
        if secs > meow_common::MAX_DURATION_SECS {
            return Err(format!(
                "direct[{name}]: connect-timeout {secs}s exceeds the {}s ceiling",
                meow_common::MAX_DURATION_SECS
            ));
        }
        adapter = adapter.with_connect_timeout(std::time::Duration::from_secs(secs));
    }

    if let Some(v) = config.get("dns") {
        let entries: Vec<String> = match v {
            serde_json::Value::String(s) => vec![s.clone()],
            serde_json::Value::Array(seq) => seq
                .iter()
                .map(|e| {
                    e.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| format!("direct[{name}]: dns entries must be strings"))
                })
                .collect::<std::result::Result<_, _>>()?,
            _ => {
                return Err(format!(
                    "direct[{name}]: dns must be a string or list of strings"
                ));
            }
        };

        let mut servers: Vec<SocketAddr> = Vec::with_capacity(entries.len());
        for entry in &entries {
            // Accept `IP` (default port 53), `IP:53`, or bracketed IPv6.
            let parsed = if let Ok(sa) = entry.parse::<SocketAddr>() {
                sa
            } else if let Ok(ip) = entry.parse::<IpAddr>() {
                SocketAddr::new(ip, 53)
            } else {
                return Err(format!(
                    "direct[{name}]: dns entry is not a valid IP or host:port"
                ));
            };
            servers.push(parsed);
        }

        if servers.is_empty() {
            return Err(format!("direct[{name}]: dns list is empty"));
        }

        let resolver = Arc::new(Resolver::new(
            servers,
            Vec::new(),
            DnsMode::Normal,
            DomainTrie::new(),
            false,
            ipv6,
        ));
        adapter = adapter.with_resolver(resolver);
    } else if let Some(slot) = direct_slot {
        // No per-proxy `dns:` override — follow `dns.direct-nameserver`.
        adapter = adapter.with_direct_resolver_slot(Arc::clone(slot));
    }

    adapter = apply_direct_tls_fragment(&format!("direct[{name}]"), config, adapter)?;

    Ok(adapter)
}

/// Maximum single TLS fragment length in bytes (RFC 8446 §5.1 TLSPlaintext
/// limit; mirrors `meow_transport::tls_fragment::MAX_FRAGMENT_LENGTH` so
/// builds without `--features tls-fragment` enforce identical bounds).
const TLS_FRAGMENT_MAX_LENGTH: usize = 16 * 1024;
/// Maximum inter-chunk delay in milliseconds (mirrors
/// `meow_transport::tls_fragment::MAX_FRAGMENT_INTERVAL_MS`).
const TLS_FRAGMENT_MAX_INTERVAL_MS: u64 = 5_000;
const TLS_FRAGMENT_DEFAULT_LENGTH_MIN: usize = 10;
const TLS_FRAGMENT_DEFAULT_LENGTH_MAX: usize = 50;
const TLS_FRAGMENT_DEFAULT_TCP_INTERVAL_MIN_MS: u64 = 5;
const TLS_FRAGMENT_DEFAULT_TCP_INTERVAL_MAX_MS: u64 = 20;

/// Feature-independent parsed representation of `tls-fragment` /
/// `tls-record-fragment` so `minimal` and `full` builds apply identical schema
/// and bounds validation even when `enable: false`.
#[derive(Debug, Clone, Copy)]
struct ParsedTlsFragmentSpec {
    #[cfg(feature = "tls-fragment")]
    record_mode: bool,
    length_min: usize,
    length_max: usize,
    interval_min_ms: u64,
    interval_max_ms: u64,
}

#[cfg(feature = "tls-fragment")]
impl ParsedTlsFragmentSpec {
    fn into_transport_config(self) -> meow_transport::tls_fragment::TlsFragmentConfig {
        use meow_transport::tls_fragment::{FragmentMode, TlsFragmentConfig};
        use std::time::Duration;
        TlsFragmentConfig {
            mode: if self.record_mode {
                FragmentMode::TlsRecord
            } else {
                FragmentMode::TcpSegment
            },
            length_min: self.length_min,
            length_max: self.length_max,
            interval_min: Duration::from_millis(self.interval_min_ms),
            interval_max: Duration::from_millis(self.interval_max_ms),
        }
    }
}

/// Parse a `u64` or `"min-max"` range string used by `tls-fragment.length` and
/// `tls-fragment.interval`.
fn parse_u64_range(
    proto: &str,
    field: &str,
    value: &serde_json::Value,
) -> std::result::Result<(u64, u64), String> {
    match value {
        serde_json::Value::Number(n) => {
            let v = n.as_u64().ok_or_else(|| {
                format!("{proto}: tls-fragment.{field} must be a non-negative integer or \"min-max\" range")
            })?;
            Ok((v, v))
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if let Some((a, b)) = trimmed.split_once('-') {
                let min = a.trim().parse::<u64>().map_err(|_| {
                    format!("{proto}: tls-fragment.{field} invalid range '{trimmed}'")
                })?;
                let max = b.trim().parse::<u64>().map_err(|_| {
                    format!("{proto}: tls-fragment.{field} invalid range '{trimmed}'")
                })?;
                Ok((min, max))
            } else {
                let v = trimmed.parse::<u64>().map_err(|_| {
                    format!("{proto}: tls-fragment.{field} invalid integer or range '{trimmed}'")
                })?;
                Ok((v, v))
            }
        }
        _ => Err(format!(
            "{proto}: tls-fragment.{field} must be a non-negative integer or \"min-max\" range"
        )),
    }
}

/// Parse and validate `tls-fragment` and `tls-record-fragment` keys from a
/// proxy node map.
///
/// Supported forms (`meow-rs` extension):
/// - `tls-fragment: true | false`
/// - `tls-fragment: { enable?: bool, length?: "10-50" | 20, interval?: "5-20" | 10 }`
/// - `tls-record-fragment: true | false`
///
/// When both `tls-record-fragment: true` and `tls-fragment: { ... }` are
/// present, TLS record fragmentation is selected and inherits the configured
/// `length`/`interval` bounds. Malformed keys and out-of-range bounds fail
/// identically across `full` and `minimal` builds even when `enable: false`.
fn parse_tls_fragment_spec(
    proto: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<Option<ParsedTlsFragmentSpec>, String> {
    let record_flag = match config.get("tls-record-fragment") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(_) => {
            return Err(format!("{proto}: tls-record-fragment must be a boolean"));
        }
    };

    let mut enabled = record_flag;
    let mut spec = ParsedTlsFragmentSpec {
        #[cfg(feature = "tls-fragment")]
        record_mode: record_flag,
        length_min: TLS_FRAGMENT_DEFAULT_LENGTH_MIN,
        length_max: TLS_FRAGMENT_DEFAULT_LENGTH_MAX,
        interval_min_ms: if record_flag {
            0
        } else {
            TLS_FRAGMENT_DEFAULT_TCP_INTERVAL_MIN_MS
        },
        interval_max_ms: if record_flag {
            0
        } else {
            TLS_FRAGMENT_DEFAULT_TCP_INTERVAL_MAX_MS
        },
    };

    match config.get("tls-fragment") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Bool(b)) => {
            if *b {
                enabled = true;
            }
        }
        Some(serde_json::Value::Object(map)) => {
            let mut obj_enabled = true;
            for (k, v) in map {
                match k.as_str() {
                    "enable" => {
                        obj_enabled = v.as_bool().ok_or_else(|| {
                            format!("{proto}: tls-fragment.enable must be a boolean")
                        })?;
                    }
                    "length" => {
                        let (min, max) = parse_u64_range(proto, "length", v)?;
                        spec.length_min = usize::try_from(min).map_err(|_| {
                            format!("{proto}: tls-fragment.length min exceeds platform usize")
                        })?;
                        spec.length_max = usize::try_from(max).map_err(|_| {
                            format!("{proto}: tls-fragment.length max exceeds platform usize")
                        })?;
                    }
                    "interval" => {
                        let (min, max) = parse_u64_range(proto, "interval", v)?;
                        spec.interval_min_ms = min;
                        spec.interval_max_ms = max;
                    }
                    other => {
                        return Err(format!(
                            "{proto}: unknown key '{other}' in tls-fragment (expected enable, length, interval)"
                        ));
                    }
                }
            }
            if obj_enabled {
                enabled = true;
            }
        }
        Some(_) => {
            return Err(format!(
                "{proto}: tls-fragment must be a boolean or mapping"
            ));
        }
    }

    // Validate parsed bounds even when `enable: false`, matching how
    // `health-check` rejects malformed specs regardless of `enable` and keeping
    // `minimal` and `full` builds in strict parity.
    if spec.length_min == 0 {
        return Err(format!("{proto}: tls-fragment length minimum must be >= 1"));
    }
    if spec.length_min > spec.length_max {
        return Err(format!(
            "{proto}: tls-fragment length min ({}) exceeds max ({})",
            spec.length_min, spec.length_max
        ));
    }
    if spec.length_max > TLS_FRAGMENT_MAX_LENGTH {
        return Err(format!(
            "{proto}: tls-fragment length max ({}) exceeds {TLS_FRAGMENT_MAX_LENGTH}-byte TLS record cap",
            spec.length_max
        ));
    }
    if spec.interval_min_ms > spec.interval_max_ms {
        return Err(format!(
            "{proto}: tls-fragment interval min ({}ms) exceeds max ({}ms)",
            spec.interval_min_ms, spec.interval_max_ms
        ));
    }
    if spec.interval_max_ms > TLS_FRAGMENT_MAX_INTERVAL_MS {
        return Err(format!(
            "{proto}: tls-fragment interval max ({}ms) exceeds {TLS_FRAGMENT_MAX_INTERVAL_MS}ms cap",
            spec.interval_max_ms
        ));
    }

    if !enabled {
        return Ok(None);
    }
    Ok(Some(spec))
}

fn apply_direct_tls_fragment(
    proto: &str,
    config: &HashMap<String, serde_json::Value>,
    adapter: DirectAdapter,
) -> std::result::Result<DirectAdapter, String> {
    let Some(spec) = parse_tls_fragment_spec(proto, config)? else {
        return Ok(adapter);
    };
    #[cfg(feature = "tls-fragment")]
    {
        let cfg = spec.into_transport_config();
        cfg.validate().map_err(|e| format!("{proto}: {e}"))?;
        Ok(adapter.with_tls_fragment(cfg))
    }
    #[cfg(not(feature = "tls-fragment"))]
    {
        let _ = (spec, adapter);
        Err(format!(
            "{proto}: tls-fragment / tls-record-fragment is not compiled into this build \
             (rebuild with `--features tls-fragment`)"
        ))
    }
}

#[cfg(any(feature = "vless", feature = "trojan", feature = "vmess"))]
fn push_tls_fragment_layer(
    proto: &str,
    config: &HashMap<String, serde_json::Value>,
    has_reality: bool,
    has_ech: bool,
    chain: &mut TransportChain,
) -> std::result::Result<(), String> {
    let Some(spec) = parse_tls_fragment_spec(proto, config)? else {
        return Ok(());
    };
    if has_reality {
        return Err(format!(
            "{proto}: tls-fragment / tls-record-fragment cannot be combined with reality-opts \
             (fragmenting a REALITY handshake breaks browser fingerprint impersonation)"
        ));
    }
    if has_ech {
        return Err(format!(
            "{proto}: tls-fragment / tls-record-fragment cannot be combined with ech-opts \
             (ECH already encrypts the real SNI)"
        ));
    }
    #[cfg(feature = "tls-fragment")]
    {
        let layer =
            meow_transport::tls_fragment::TlsFragmentLayer::new(spec.into_transport_config())
                .map_err(|e| format!("{proto}: {e}"))?;
        chain.push(Box::new(layer));
        Ok(())
    }
    #[cfg(not(feature = "tls-fragment"))]
    {
        let _ = (spec, chain);
        Err(format!(
            "{proto}: tls-fragment / tls-record-fragment is not compiled into this build \
             (rebuild with `--features tls-fragment`)"
        ))
    }
}

#[cfg(any(feature = "vless", feature = "vmess"))]
fn reject_tls_fragment_without_tls(
    proto: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<(), String> {
    if parse_tls_fragment_spec(proto, config)?.is_some() {
        #[cfg(not(feature = "tls-fragment"))]
        {
            return Err(format!(
                "{proto}: tls-fragment / tls-record-fragment is not compiled into this build \
                 (rebuild with `--features tls-fragment`)"
            ));
        }
        #[cfg(feature = "tls-fragment")]
        {
            return Err(format!(
                "{proto}: tls-fragment / tls-record-fragment requires tls: true"
            ));
        }
    }
    Ok(())
}

/// Parse the TrustTunnel schema shared by static and provider nodes.
/// Unsupported transport and TLS policies fail before adapter construction.
/// `quic: true` selects HTTP/3 and needs the `trusttunnel-h3` feature.
#[cfg(feature = "trusttunnel")]
fn parse_trusttunnel(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
    node_opts: meow_common::NodeDialerOpts,
    global_client_fingerprint: Option<&str>,
) -> std::result::Result<Arc<dyn Proxy>, StaticProxyError> {
    fn invalid<T>(message: impl Into<String>) -> std::result::Result<T, StaticProxyError> {
        Err(StaticProxyError::invalid(message))
    }
    let required = |key: &str| {
        config
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("trusttunnel: missing {key}"))
    };
    let boolean = |key: &str, default: bool| -> std::result::Result<bool, String> {
        match config.get(key) {
            None | Some(serde_json::Value::Null) => Ok(default),
            Some(value) => value
                .as_bool()
                .ok_or_else(|| format!("trusttunnel: {key} must be boolean")),
        }
    };
    let quic = boolean("quic", false)?;
    #[cfg(not(feature = "trusttunnel-h3"))]
    if quic {
        return Err(StaticProxyError::build_gap(
            "trusttunnel: `quic: true` selects the HTTP/3 transport, which is not compiled into this build; rebuild with `--features trusttunnel-h3`",
        ));
    }
    // A `quic: true` node's `dialer-proxy` chain carries the QUIC
    // endpoint's UDP transport through the front hop's UDP association
    // (issue #899 follow-up — `TrustTunnelAdapter` hands the dialer to
    // `QuicConnector::with_dialer`); H2 keeps its TCP dialer path. No
    // `supports_udp` gate: that flag answers `false` for an unresolved
    // group target, and a UDP-less front fails `dial_udp_conn` at dial,
    // closed.
    let nonempty = |field: &str| {
        config.get(field).is_some_and(|value| match value {
            serde_json::Value::Null => false,
            serde_json::Value::String(text) => !text.is_empty(),
            serde_json::Value::Array(list) => !list.is_empty(),
            serde_json::Value::Object(map) => !map.is_empty(),
            _ => true,
        })
    };
    // These TLS declarations are not wired into this adapter. Reject
    // them before construction instead of silently weakening policy.
    for field in [
        "certificate",
        "private-key",
        "fingerprint",
        "cert-fingerprint",
        "reality-opts",
        "ech-opts",
        "curve-preferences",
        "ca",
        "ca-str",
    ] {
        if nonempty(field) {
            return invalid(format!(
                "trusttunnel: this client does not implement the {field} policy"
            ));
        }
    }
    for field in ["bbr-profile", "bbr-opts", "congestion-controller", "cwnd"] {
        if nonempty(field) {
            return invalid(format!(
                "trusttunnel: this client does not implement the QUIC option {field}"
            ));
        }
    }
    if quic {
        // Both are TLS policies the QUIC path structurally cannot honor:
        // there is no uTLS ClientHello shaping over quiche, and quiche
        // installs one name as *both* the SNI and the certificate's verify
        // hostname, so they cannot differ. Refusing beats silently dropping
        // a policy the operator asked for.
        for field in ["client-fingerprint", "name-cert-verify"] {
            if nonempty(field) {
                return invalid(format!(
                    "trusttunnel: the HTTP/3 transport cannot honor {field}"
                ));
            }
        }
    }
    let expected_alpn = if quic { "h3" } else { "h2" };
    if let Some(alpn) = config.get("alpn").filter(|value| !value.is_null()) {
        if !alpn.as_array().is_some_and(|list| {
            list.is_empty() || (list.len() == 1 && list[0].as_str() == Some(expected_alpn))
        }) {
            return invalid(format!(
                "trusttunnel: selected transport requires alpn: [{expected_alpn}]"
            ));
        }
    }
    let text = |key: &str| -> std::result::Result<Option<&str>, String> {
        match config.get(key) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => value
                .as_str()
                .map(Some)
                .ok_or_else(|| format!("trusttunnel: {key} must be a string")),
        }
    };
    let server = required("server")?;
    let mut tls = meow_transport::tls::TlsConfig::new(
        text("sni")?.filter(|s| !s.is_empty()).unwrap_or(server),
    );
    tls.skip_cert_verify = boolean("skip-cert-verify", false)?;
    tls.verify_name = text("name-cert-verify")?
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    // `quic: true` already rejected a per-node `client-fingerprint` above;
    // the global fallback is TCP uTLS-only and does not apply to H3 either.
    tls.fingerprint = if quic {
        None
    } else {
        resolve_node_client_fingerprint(config, "trusttunnel", global_client_fingerprint, false)?
    };
    let mut options = meow_proxy::trusttunnel::Options::new(
        required("username")?.into(),
        required("password")?.into(),
    );
    let number = |key: &str, default: usize| -> std::result::Result<usize, String> {
        match config.get(key) {
            None | Some(serde_json::Value::Null) => Ok(default),
            Some(v) => v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| format!("trusttunnel: invalid {key}")),
        }
    };
    let max_connections = number("max-connections", 0)?;
    let min_streams = number("min-streams", 0)?;
    let max_streams = number("max-streams", 0)?;
    // Each field is independently optional: an absent or zero one keeps its
    // `Options::new` default (8 connections / 5 active streams / 128 hard
    // per-session ceiling) instead of zeroing it. A `min_streams` of 0 means
    // "only ever reuse a fully idle session", i.e. one physical TLS + H2
    // handshake per concurrent dial — so writing a field explicitly must
    // never perform worse than leaving it out.
    if max_connections != 0 {
        options.max_connections = max_connections;
    }
    if min_streams != 0 {
        options.min_streams = min_streams;
    }
    if max_streams != 0 {
        if max_connections == 0 && min_streams == 0 {
            // Mihomo's legacy mode: `max-streams` is the count past which it
            // opens another connection, and the pool then grows without a
            // cap. Map it onto the reuse threshold and bound the pool
            // explicitly, warning rather than pretending the policies match.
            options.max_connections = 16;
            options.min_streams = max_streams;
            tracing::warn!(
                name,
                max_connections = options.max_connections,
                min_streams = options.min_streams,
                "trusttunnel: legacy pool is unbounded upstream; using bounded pool"
            );
        } else {
            // Beside the modern fields there is no upstream meaning to
            // mirror, so honor it as this client's hard per-session ceiling
            // rather than dropping it on the floor.
            options.max_streams = max_streams;
        }
    }
    options.max_streams = options.max_streams.max(options.min_streams);
    // `platform` / `app-name` are the two fields of the spec's per-stream
    // `user-agent`; `headers` can replace it outright, and anything else it
    // declares rides along on every CONNECT. Values may carry
    // `<random-string(N)>` / `<random-string(MIN-MAX)>`, re-rolled per
    // request — the padding idiom Surge spells the same way.
    if let Some(platform) = text("platform")? {
        options.platform = platform.to_owned();
    }
    if let Some(app_name) = text("app-name")? {
        options.app_name = app_name.to_owned();
    }
    let declared: Vec<(String, String)> = match config.get("headers") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(value) => value
            .as_object()
            .ok_or("trusttunnel: headers must be a map of name to value")?
            .iter()
            .map(|(key, value)| {
                // serde_json::Map keys are always strings — a YAML map key
                // that isn't a string already failed deserialization.
                let name = key.as_str();
                let text = value
                    .as_str()
                    .ok_or_else(|| format!("trusttunnel: header '{name}' must be a string"))?;
                Ok((name.to_owned(), text.to_owned()))
            })
            .collect::<std::result::Result<_, String>>()?,
    };
    options.headers =
        meow_proxy::trusttunnel::ExtraHeaders::new(&declared, meow_transport::MAX_EXTRA_HEADERS)
            .map_err(|e| format!("trusttunnel: {e}"))?;
    options.health_check = boolean("health-check", false)?;
    if options.health_check {
        tracing::warn!(
            name,
            "trusttunnel: mihomo performs idle health checks; this client currently checks only new sessions"
        );
    }
    #[cfg(feature = "trusttunnel-h3")]
    let transport = if quic {
        meow_proxy::trusttunnel::Transport::H3
    } else {
        meow_proxy::trusttunnel::Transport::H2
    };
    #[cfg(not(feature = "trusttunnel-h3"))]
    let transport = meow_proxy::trusttunnel::Transport::H2;
    let adapter = meow_proxy::trusttunnel::TrustTunnelAdapter::new(
        name,
        server,
        required_port(config, "trusttunnel")?,
        tls,
        options,
        boolean("udp", false)?,
        transport,
        Arc::clone(dialer),
    )
    .map_err(|error| error.to_string())?;
    Ok(Arc::new(
        WrappedProxy::new(Box::new(adapter))
            .with_node_dialer_opts(node_opts)
            .dialing_through(config, dialer),
    ))
}

/// Parse a `type: anytls` proxy block into an [`AnytlsAdapter`].
///
/// Required fields: `server`, `port`, `password`. Optional: `sni`,
/// `skip-cert-verify`, `fingerprint`, `name-cert-verify`, `client-fingerprint`,
/// `alpn`, `udp`. The wire protocol itself is
/// provided by the `anytls-rs` crate.
///
/// `udp` defaults to `false`, matching mihomo's `AnyTLSOption.UDP` (the
/// adapter then relays datagrams over udp-over-tcp v2).
///
/// # Hard errors (Class A per ADR-0002)
///
/// - missing `server`, `port`, or `password` — required by the protocol.
/// - `port == 0` — never a valid endpoint.
///
/// upstream: `adapter/outbound/anytls.go`
#[cfg(feature = "anytls")]
fn parse_anytls(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    global_client_fingerprint: Option<&str>,
) -> std::result::Result<meow_proxy::AnytlsAdapter, String> {
    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("anytls[{name}]: missing server"))?;
    let port = required_port(config, &format!("anytls[{name}]"))?;
    let password = config
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("anytls[{name}]: missing password"))?;
    let sni = config.get("sni").and_then(|v| v.as_str());
    let skip_cert_verify = config
        .get("skip-cert-verify")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let udp = config
        .get("udp")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    reject_unsupported_anytls_options(name, config)?;

    let optional_string = |field: &str| match config.get(field) {
        Some(serde_json::Value::String(value)) => Ok(Some(value.clone())),
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(_) => Err(format!("anytls[{name}]: {field} must be a string")),
    };
    let alpn = match config.get("alpn") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("anytls[{name}]: alpn entries must be strings"))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?,
        Some(_) => return Err(format!("anytls[{name}]: alpn must be a string list")),
    };
    let options = meow_proxy::AnytlsTlsOptions {
        sni: sni.map(str::to_string),
        skip_cert_verify,
        fingerprint: optional_string("fingerprint")?,
        name_cert_verify: optional_string("name-cert-verify")?,
        client_fingerprint: resolve_node_client_fingerprint(
            config,
            &format!("anytls[{name}]"),
            global_client_fingerprint,
            false,
        )?,
        alpn,
    };
    meow_proxy::AnytlsAdapter::new_with_tls(name, server, port, password, &options, udp)
}

/// Refuse the AnyTLS options that change security properties and that the
/// Rust backend cannot honour (issue #870), and warn once about the purely
/// behavioural mihomo fields it ignores. Mirrors hysteria2: an enabled
/// `ech-opts` or any `certificate`/`private-key` is a load error (silently
/// dropping them would leak the SNI / send no client certificate).
#[cfg(feature = "anytls")]
fn reject_unsupported_anytls_options(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<(), String> {
    if let Some(value) = config.get("ech-opts") {
        let enabled = value
            .as_object()
            .and_then(|map| map.get("enable"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        if enabled {
            return Err(format!(
                "anytls[{name}]: 'ech-opts' is not supported by the Rust backend \
                 (the SNI would be sent in the clear)"
            ));
        }
    }
    for key in ["certificate", "private-key"] {
        if config.contains_key(key) {
            return Err(format!(
                "anytls[{name}]: '{key}' is not supported by the Rust backend"
            ));
        }
    }
    let ignored: Vec<&str> = [
        "shadow-tls-opts",
        "restls-opts",
        "jls-opts",
        "client-metadata",
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
        "disable-reuse",
    ]
    .into_iter()
    .filter(|key| config.get(*key).is_some_and(|v| !v.is_null()))
    .collect();
    if !ignored.is_empty() {
        tracing::warn!(
            name,
            ignored = %ignored.join(", "),
            "anytls: ignoring options not supported by the Rust backend"
        );
    }
    Ok(())
}

/// Parse the `strategy` field for a `load-balance` group.
///
/// Hard error on unknown values (Class A per ADR-0002): unknown strategy means
/// the user may get different distribution behaviour than intended.
/// Upstream also rejects (`errStrategy` in adapter/outboundgroup/loadbalance.go).
pub(crate) fn parse_lb_strategy(strategy: Option<&str>) -> std::result::Result<LbStrategy, String> {
    match strategy.unwrap_or("round-robin") {
        "round-robin" => Ok(LbStrategy::RoundRobin),
        // Upstream maps "" to consistent-hashing (`case "",
        // "consistent-hashing"` in NewLoadBalance — the same arm an
        // absent strategy falls into upstream). Our absent default stays
        // round-robin via the unwrap_or — deliberate divergence, spec
        // row 10.
        "" | "consistent-hashing" => Ok(LbStrategy::ConsistentHashing),
        other => Err(format!(
            "load-balance: unknown strategy '{other}'; valid values: \
             'round-robin' (default), 'consistent-hashing'. \
             (upstream also rejects via errStrategy — Class A ADR-0002)"
        )),
    }
}

// ─── Trojan WebSocket options (issue #1034) ─────────────────────────────────

#[cfg(feature = "trojan")]
fn trojan_ws_invalid<T>(field: &str, reason: &str) -> std::result::Result<T, StaticProxyError> {
    Err(StaticProxyError::invalid(format!(
        "trojan: {field} {reason}"
    )))
}

#[cfg(feature = "trojan")]
fn valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

#[cfg(feature = "trojan")]
fn valid_http_header_value(value: &str) -> bool {
    value.chars().all(|ch| ch == '\t' || !ch.is_control())
}

#[cfg(feature = "trojan")]
fn valid_percent_escapes(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes[pos] == b'%' {
            if pos + 2 >= bytes.len()
                || !bytes[pos + 1].is_ascii_hexdigit()
                || !bytes[pos + 2].is_ascii_hexdigit()
            {
                return false;
            }
            pos += 3;
        } else {
            pos += 1;
        }
    }
    true
}

#[cfg(feature = "trojan")]
fn validate_trojan_ws_path(path: &str) -> std::result::Result<(), StaticProxyError> {
    const FIELD: &str = "ws-opts.path";
    if path.is_empty() || !path.starts_with('/') || path.starts_with("//") {
        return trojan_ws_invalid(
            FIELD,
            "must be an origin-form request target starting with `/`",
        );
    }
    if path.contains('#') {
        return trojan_ws_invalid(FIELD, "must not contain a URI fragment");
    }
    if !path.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
                    | b'?'
                    | b'%'
            )
    }) {
        return trojan_ws_invalid(FIELD, "must contain only valid HTTP URI characters");
    }
    if !valid_percent_escapes(path) {
        return trojan_ws_invalid(FIELD, "contains an invalid percent escape");
    }

    // Validate with a throwaway absolute base only after the origin-form
    // lexical checks above; never echo the request target into diagnostics.
    let base = url::Url::parse("http://ws.invalid").expect("static base URL");
    let parsed = base.join(path).map_err(|_| {
        StaticProxyError::invalid("trojan: ws-opts.path is not a valid HTTP request target")
    })?;
    if parsed.host_str() != Some("ws.invalid") {
        return trojan_ws_invalid(FIELD, "must stay in origin form");
    }
    if let Some(query) = parsed.query() {
        let has_ed_key = url::form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key == "ed");
        if has_ed_key {
            return trojan_ws_invalid(
                FIELD,
                "uses the deferred `ed` URL shorthand; configure ws-opts.max-early-data instead",
            );
        }
    }
    Ok(())
}

#[cfg(feature = "trojan")]
fn valid_reg_name(host: &str) -> bool {
    !host.is_empty()
        && valid_percent_escapes(host)
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b'%'
                )
        })
}

#[cfg(feature = "trojan")]
fn valid_authority_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

#[cfg(feature = "trojan")]
fn valid_http_authority(authority: &str) -> bool {
    if authority.is_empty()
        || authority
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || !ch.is_ascii())
        || authority.contains(['/', '?', '#', '@'])
    {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        if rest[..end].parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let tail = &rest[end + 1..];
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_authority_port);
    }
    if authority.contains(['[', ']']) {
        return false;
    }
    if authority.matches(':').count() > 1 {
        return false;
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    valid_reg_name(host) && port.is_none_or(valid_authority_port)
}

#[cfg(feature = "trojan")]
fn bracketed_host_if_ipv6(host: &str) -> String {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{unbracketed}]")
    } else {
        host.to_owned()
    }
}

#[cfg(feature = "trojan")]
fn reserved_ws_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "upgrade"
            | "sec-websocket-key"
            | "sec-websocket-version"
            | "sec-websocket-extensions"
            | "sec-websocket-protocol"
            | "content-length"
            | "transfer-encoding"
    )
}

#[cfg(feature = "trojan")]
fn parse_trojan_ws_options(
    name: &str,
    ws_opts: Option<&serde_json::Value>,
    server: &str,
    sni: &str,
) -> std::result::Result<meow_transport::ws::WsConfig, StaticProxyError> {
    let empty;
    let opts = match ws_opts {
        None => {
            empty = serde_json::Map::new();
            &empty
        }
        Some(serde_json::Value::Object(map)) => map,
        Some(_) => return trojan_ws_invalid("ws-opts", "must be a mapping"),
    };

    const KNOWN: &[&str] = &[
        "path",
        "headers",
        "max-early-data",
        "early-data-header-name",
        "v2ray-http-upgrade",
        "v2ray-http-upgrade-fast-open",
    ];
    for key in opts.keys() {
        if !KNOWN.contains(&key.as_str()) {
            tracing::warn!(
                proxy = %name,
                key = %format_args!("ws-opts.{key}"),
                "unknown Trojan ws-opts key ignored"
            );
        }
    }

    let path = match opts.get("path") {
        None => "/".to_owned(),
        Some(serde_json::Value::String(path)) => path.clone(),
        Some(_) => return trojan_ws_invalid("ws-opts.path", "must be a string"),
    };
    validate_trojan_ws_path(&path)?;

    let mut host_header = None;
    let mut extra_headers = Vec::new();
    let mut seen_headers = std::collections::HashSet::new();
    if let Some(headers_value) = opts.get("headers") {
        let serde_json::Value::Object(headers) = headers_value else {
            return trojan_ws_invalid("ws-opts.headers", "must be a string-to-string mapping");
        };
        for (header_name, header_value) in headers {
            if !valid_http_header_name(header_name) {
                return trojan_ws_invalid(
                    "ws-opts.headers",
                    "contains an invalid HTTP header name",
                );
            }
            let lower = header_name.to_ascii_lowercase();
            if !seen_headers.insert(lower.clone()) {
                return trojan_ws_invalid(
                    "ws-opts.headers",
                    "contains case-insensitive duplicate header names",
                );
            }
            let serde_json::Value::String(value) = header_value else {
                return trojan_ws_invalid("ws-opts.headers", "values must be strings");
            };
            if !valid_http_header_value(value) {
                return trojan_ws_invalid(
                    "ws-opts.headers",
                    "contains an invalid HTTP header value",
                );
            }
            if lower == "host" {
                host_header = Some(value.clone());
            } else {
                if reserved_ws_header(&lower) {
                    return trojan_ws_invalid(
                        "ws-opts.headers",
                        "must not override a reserved WebSocket or message-framing header",
                    );
                }
                extra_headers.push((header_name.clone(), value.clone()));
            }
        }
    }

    let max_early_data = match opts.get("max-early-data") {
        None => 0,
        Some(value @ serde_json::Value::Number(_)) => {
            if value.as_u64().is_none() {
                return trojan_ws_invalid(
                    "ws-opts.max-early-data",
                    "must be a non-negative integer",
                );
            }
            ws_max_early_data(Some(
                &serde_json::json!({ "max-early-data": value.clone() }),
            ))
        }
        Some(_) => {
            return trojan_ws_invalid("ws-opts.max-early-data", "must be a non-negative integer")
        }
    };

    let early_data_header_name = match opts.get("early-data-header-name") {
        None => "Sec-WebSocket-Protocol".to_owned(),
        Some(serde_json::Value::String(header)) => header.clone(),
        Some(_) => return trojan_ws_invalid("ws-opts.early-data-header-name", "must be a string"),
    };
    let early_lower = early_data_header_name.to_ascii_lowercase();
    if !valid_http_header_name(&early_data_header_name) {
        return trojan_ws_invalid(
            "ws-opts.early-data-header-name",
            "must be a valid non-empty HTTP header name",
        );
    }
    if early_lower == "host"
        || (reserved_ws_header(&early_lower) && early_lower != "sec-websocket-protocol")
    {
        return trojan_ws_invalid(
            "ws-opts.early-data-header-name",
            "must not use Host, a reserved WebSocket header, or a message-framing header",
        );
    }
    if seen_headers.contains(&early_lower) {
        return trojan_ws_invalid(
            "ws-opts.early-data-header-name",
            "conflicts with a user-supplied header of the same name",
        );
    }

    for key in ["v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"] {
        if let Some(value) = opts.get(key) {
            let field = format!("ws-opts.{key}");
            let Some(enabled) = value.as_bool() else {
                return trojan_ws_invalid(&field, "must be boolean");
            };
            if enabled {
                return trojan_ws_invalid(
                    &field,
                    "selects a deferred HTTPUpgrade wire mode that is not implemented",
                );
            }
        }
    }

    // Authority-check the *final* Host exactly once, no matter where it
    // came from: an explicit `headers.Host` is user-controlled, but the
    // derived fallback is just as attacker-influenceable — a subscription
    // `sni: front.example/path` would otherwise interpolate into the
    // upgrade URI as `ws://front.example/path/ws`, rewriting the request
    // target and emitting an invalid `Host` header.
    let default_host_source = if sni.is_empty() { server } else { sni };
    let (host_header, host_field) = match host_header {
        Some(host) => (host, "ws-opts.headers.Host"),
        None => (
            bracketed_host_if_ipv6(default_host_source),
            if sni.is_empty() { "server" } else { "sni" },
        ),
    };
    if !valid_http_authority(&host_header) {
        return trojan_ws_invalid(
            host_field,
            "is not a valid non-empty HTTP authority for the WebSocket Host header",
        );
    }
    Ok(meow_transport::ws::WsConfig {
        path,
        host_header: Some(host_header),
        extra_headers,
        max_early_data,
        early_data_header_name: Some(early_data_header_name),
    })
}

#[cfg(feature = "trojan")]
fn validate_trojan_network_and_ws_opts_shape(
    network: &str,
    ws_opts: Option<&serde_json::Value>,
) -> std::result::Result<(), StaticProxyError> {
    match ws_opts {
        None => Ok(()),
        Some(serde_json::Value::Object(map)) if network == "ws" || map.is_empty() => Ok(()),
        Some(serde_json::Value::Object(_)) => Err(StaticProxyError::invalid(
            "trojan: ws-opts is only valid with network: ws (use network: ws or remove ws-opts)",
        )),
        Some(_) => trojan_ws_invalid("ws-opts", "must be a mapping"),
    }
}

/// Parse `ws-opts.max-early-data`: absent → `0` (disabled); a value above
/// the ceiling clamps with a warning (`meow-transport` re-clamps at
/// connect for programmatic configs — issue #648).
#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
fn ws_max_early_data(ws_opts: Option<&serde_json::Value>) -> usize {
    ws_opts
        .and_then(|o| o.get("max-early-data"))
        .and_then(serde_json::Value::as_u64)
        .map_or(0, |n| {
            let v = usize::try_from(n).unwrap_or(usize::MAX);
            if v > meow_transport::ws::MAX_WS_EARLY_DATA {
                tracing::warn!(
                    "ws-opts.max-early-data {v} exceeds the {}-byte ceiling; clamped",
                    meow_transport::ws::MAX_WS_EARLY_DATA
                );
            }
            v
        })
        .min(meow_transport::ws::MAX_WS_EARLY_DATA)
}

/// Parse a `type: vless` proxy config block into a `VlessAdapter`.
///
/// # Hard errors (Class A per ADR-0002)
///
/// - `flow: xtls-rprx-direct` / `xtls-rprx-splice` — deprecated and insecure
/// - Unknown `flow` values — may skip expected security processing
/// - `reality-opts` malformed, used without TLS, or missing `client-fingerprint`
/// - `flow: xtls-rprx-vision` + any `network` other than raw `tcp`, or
///   without `tls: true` (REALITY included) — Vision's DIRECT mode needs
///   the TLS record layer right on the socket.  With VLESS `encryption`
///   the older rule applies: `tls: true` or a grpc/h2 network
/// - `encryption: <non-empty non-"none">` — unsupported cipher
/// - `uuid` invalid
/// - `server` domain > 255 bytes
/// - `vless-vision` feature absent + `flow: xtls-rprx-vision`
/// - `flow: xtls-rprx-vision` + a `smux`/`mux` block using sing-mux
///   (`protocol: smux`/`yamux`/`h2mux`) — sing-box and Xray reject XTLS +
///   sing-mux (`protocol: muxcool` is fine)
/// - a `smux`/`mux` block with `padding: true` + `protocol: muxcool` —
///   Mux.Cool has no padding layer, so the node would go out unpadded
///
/// # Warn-once (Class B per ADR-0002)
///
/// - `tls: false` with plain VLESS — plaintext, but correct destination
/// - `mux: { enabled: true }` — sing-mux multiplexing (server must be sing-box/mihomo)
/// - `flow: xtls-rprx-vision` + `udp: true` — Vision is TCP-only; UDP rides
///   a Mux.Cool substream with the flow addon (or reports unsupported
///   without the `mux` feature)
/// - `reality-opts.short-id` given as a bare YAML number (e.g. `0x1f`) —
///   coerced to its decimal digits before hex-decoding (matching mihomo),
///   which can silently reinterpret the value; quote it to preserve the
///   literal digits
#[cfg(feature = "vless")]
fn parse_vless(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
    global_client_fingerprint: Option<&str>,
) -> std::result::Result<VlessAdapter, StaticProxyError> {
    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .ok_or("vless: missing server")?;
    let port = required_port(config, "vless")?;
    let uuid_str = config
        .get("uuid")
        .and_then(|v| v.as_str())
        .ok_or("vless: missing uuid")?;
    let uuid_bytes = parse_uuid(uuid_str).map_err(|e| format!("vless: {e}"))?;

    // Validate server domain length (Class A — wrong destination with no diagnostic).
    if server.len() > 255 {
        return Err(format!(
            "vless: server '{}…' domain is {} bytes; max 255 \
             (would be silently truncated — wrong destination, no diagnostic)",
            &server[..server.len().min(20)],
            server.len()
        )
        .into());
    }

    let udp = config
        .get("udp")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let tls = config
        .get("tls")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let skip_cert_verify = config
        .get("skip-cert-verify")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let servername = config
        .get("servername")
        .and_then(|v| v.as_str())
        .unwrap_or(server)
        .to_string();
    let alpn: Vec<String> = config
        .get("alpn")
        .and_then(|v| v.as_array())
        .unwrap_or(&vec![])
        .iter()
        .filter_map(|v| v.as_str().map(std::string::ToString::to_string))
        .collect();
    let network = config
        .get("network")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");

    // ── Reality opts ──────────────────────────────────────────────────────
    let reality = parse_vless_reality_opts(name, config)?;
    // `global-client-fingerprint` (issue #974) fills an omitted node
    // fingerprint; under REALITY an explicit `none` stays the literal
    // "none" so `HelloProfile::resolve` warns and falls back to Chrome —
    // mihomo's behavior, since no unshaped hello exists to send there.
    let client_fingerprint = resolve_node_client_fingerprint(
        config,
        "vless",
        global_client_fingerprint,
        reality.is_some(),
    )?;
    if reality.is_some() {
        if !tls {
            return Err("vless: reality-opts requires `tls: true`".into());
        }
        if client_fingerprint.is_none() {
            return Err("vless: REALITY is based on uTLS, please set a client-fingerprint".into());
        }
    }

    // ── VLESS Encryption (`mlkem768x25519plus…`) ──────────────────────────
    // "" / "none" → plain VLESS. The post-quantum Encryption layer is parsed
    // when the `vless-encryption` feature is compiled in; anything else (a real
    // cipher name, or the ML-KEM string on a build without the feature) is a
    // hard error (Class A — silently ignoring it would send unprotected bytes).
    let encryption = config
        .get("encryption")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    #[cfg(feature = "vless-encryption")]
    let vless_encryption = parse_vless_encryption(encryption)?;
    #[cfg(not(feature = "vless-encryption"))]
    parse_vless_encryption(encryption)?;

    // ── Flow parsing ──────────────────────────────────────────────────────
    let flow_str = config.get("flow").and_then(|v| v.as_str()).unwrap_or("");

    let flow: Option<VlessFlow> = match flow_str {
        "" => None,

        "xtls-rprx-vision" => {
            // Hard error if vless-vision feature is not compiled in (Class A).
            #[cfg(not(feature = "vless-vision"))]
            {
                return Err(StaticProxyError::build_gap(
                    "vless: flow xtls-rprx-vision requires the `vless-vision` Cargo feature; \
                     rebuild with --features vless-vision",
                ));
            }
            #[cfg(feature = "vless-vision")]
            Some(VlessFlow::XtlsRprxVision)
        }

        "xtls-rprx-direct" | "xtls-rprx-splice" => {
            // Class A: upstream accepts these as deprecated aliases; we reject them.
            // upstream: adapter/outbound/vless.go — accepts deprecated flows.
            // NOT warn-ignore — security regression vs Vision if user assumes Vision protection.
            return Err(format!(
                "vless: flow '{flow_str}' is deprecated and insecure; \
                 use `flow: xtls-rprx-vision` instead. \
                 (upstream: adapter/outbound/vless.go accepts this; we reject — Class A ADR-0002)"
            )
            .into());
        }

        other => {
            // Class A: unknown flow may skip expected security processing.
            // upstream: adapter/outbound/vless.go ignores unknown flows.
            // NOT warn-ignore — unknown flow value may silently degrade security.
            return Err(format!(
                "vless: unknown flow '{other}'; valid values: '' or 'xtls-rprx-vision'. \
                 (upstream: ignores unknown flows; we reject — Class A ADR-0002)"
            )
            .into());
        }
    };

    // ── Gating: Vision requires raw TCP under TLS / REALITY (Class A) ─────
    // Vision ends by switching both directions to the socket under the
    // outer TLS (DIRECT); Xray's inbound refuses anything but TLS / REALITY
    // right on the connection, and mihomo's client refuses the same.  The
    // VLESS Encryption layer keeps its earlier gate (issue #495 item 5).
    if flow == Some(VlessFlow::XtlsRprxVision) {
        #[cfg(feature = "vless-encryption")]
        let encrypted = vless_encryption.is_some();
        #[cfg(not(feature = "vless-encryption"))]
        let encrypted = false;
        if encrypted {
            let tls_transport = network == "grpc" || network == "h2";
            if !tls && !tls_transport {
                return Err(
                    "vless: flow xtls-rprx-vision requires an encrypting transport; \
                     set `tls: true` or use a TLS-enforcing network (grpc, h2). \
                     Without outer TLS, Vision splice is a no-op and the user has no protection."
                        .into(),
                );
            }
        } else if network != "tcp" {
            return Err(format!(
                "vless: flow xtls-rprx-vision only works over `network: tcp` (got \
                 '{network}'); Vision hands the connection to the raw TLS socket, which \
                 a {network} transport does not expose, and Xray servers reject it too. \
                 Remove `flow` or `network`."
            )
            .into());
        } else if !tls {
            return Err(
                "vless: flow xtls-rprx-vision requires `tls: true` (or REALITY); \
                 without outer TLS, Vision splice is a no-op and the user has no protection."
                    .into(),
            );
        }
    }

    // ── Warn: tls: false with plain VLESS (Class B) ───────────────────────
    if !tls && flow.is_none() && network != "grpc" && network != "h2" {
        tracing::warn!(
            proxy = %name,
            "vless: tls is false and no TLS-enforcing transport is set; \
             traffic will be plaintext (correct destination, absent crypto). \
             Set `tls: true` to encrypt. (Class B divergence — upstream is silent)"
        );
    }

    // ── mux: sing-mux compatible connection multiplexing ─────────────────
    // Parsed after adapter construction below — see the `with_mux` call.

    // ── Warn: Vision + UDP (Class B) ─────────────────────────────────────
    if flow == Some(VlessFlow::XtlsRprxVision) && udp {
        tracing::warn!(
            proxy = %name,
            "flow: xtls-rprx-vision applies to TCP only; UDP relays on \
             this proxy ride a per-association Mux.Cool substream carrying \
             the flow addon (as upstream clients do — strict servers reject \
             a bare Cmd::Udp on vision accounts). Without the `mux` feature \
             this node reports `udp: false`. (Class B divergence)"
        );
    }

    // ── Build transport chain ──────────────────────────────────────────────
    let ech = read_ech_request("vless", config)?;
    if ech.required && !tls {
        return Err(
            "vless: ech-opts.enable requires tls: true; refusing to dial without Encrypted Client Hello"
                .into(),
        );
    }
    let mut chain = TransportChain::empty();

    if tls {
        let has_reality = reality.is_some();
        let has_ech = !has_reality && (ech.required || ech.config.is_some());
        push_tls_fragment_layer("vless", config, has_reality, has_ech, &mut chain)?;
        use meow_transport::tls::{TlsConfig, TlsLayer};
        let sni = if servername.is_empty() {
            server
        } else {
            servername.as_str()
        };
        let mut tls_cfg = TlsConfig::new(sni);
        tls_cfg.skip_cert_verify = skip_cert_verify;
        tls_cfg.alpn = default_transport_alpn(network, alpn);
        tls_cfg.fingerprint = client_fingerprint;
        tls_cfg.reality = reality;

        // DNS-sourced ECH is written back into `ech-opts.config` before
        // this parser runs. `enable: true` with no usable list stays
        // required, so the dial fails closed instead of sending the real SNI.
        // REALITY uses a public cover SNI, so ECH does not apply (mihomo
        // takes the REALITY path before checking ECH).
        if tls_cfg.reality.is_some() {
            if ech.required {
                tracing::warn!(proxy = %name, "ech-opts is ignored because reality-opts is set");
            }
        } else {
            apply_ech_request(&mut tls_cfg, ech);
        }

        let tls_layer =
            TlsLayer::new(&tls_cfg).map_err(|e| format!("vless: TLS layer error: {e}"))?;
        chain.push(Box::new(tls_layer));
    } else {
        reject_tls_fragment_without_tls("vless", config)?;
    }

    match network {
        "tcp" => {} // no extra layer
        "ws" => {
            use meow_transport::ws::{WsConfig, WsLayer};
            let ws_opts = config.get("ws-opts");
            let path = ws_opts
                .and_then(|o| o.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("/")
                .to_string();
            // host_header: user-supplied Host, or fall back to server address.
            // WsLayer::new requires Some; normalization is the config layer's job
            // (ADR-0001 §1 — transport never infers values from context).
            let host_header = ws_opts
                .and_then(|o| o.get("headers"))
                .and_then(|h| h.get("Host"))
                .and_then(|v| v.as_str())
                .map_or_else(|| server.to_string(), std::string::ToString::to_string);
            // `max-early-data` buffers caller writes until the upgrade
            // completes — clamped to the 2048-byte ceiling (the transport
            // layer re-clamps programmatic configs at connect; #648).
            let max_early_data = ws_max_early_data(ws_opts);
            let early_data_header_name = ws_opts
                .and_then(|o| o.get("early-data-header-name"))
                .and_then(|v| v.as_str())
                .map(std::string::ToString::to_string);
            let ws_cfg = WsConfig {
                path,
                host_header: Some(host_header),
                extra_headers: vec![],
                max_early_data,
                early_data_header_name,
            };
            let ws_layer =
                WsLayer::new(ws_cfg).map_err(|e| format!("vless: ws layer error: {e}"))?;
            chain.push(Box::new(ws_layer));
        }
        "grpc" => {
            use meow_transport::grpc::{GrpcConfig, GrpcLayer};
            let grpc_opts = config.get("grpc-opts");
            let service_name = grpc_opts
                .and_then(|o| o.get("grpc-service-name"))
                .and_then(|v| v.as_str())
                .unwrap_or("GunService")
                .to_string();
            // Authority: mihomo's gun transport sets `Host` to `servername`
            // and only falls back to the dial host when `servername` is empty
            // (adapter/outbound/vless.go). Front-ends that route gRPC by
            // `:authority` are provisioned against that value, so match it
            // rather than always sending the dial host (issue #377). Resolved
            // here per ADR-0001 §1 — the transport never infers it.
            let authority = config
                .get("servername")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(server)
                .to_string();
            let grpc_cfg = GrpcConfig {
                service_name,
                authority,
            };
            chain.push(Box::new(GrpcLayer::new(grpc_cfg)));
        }
        "h2" => {
            use meow_transport::h2::{H2Config, H2Layer};
            let h2_opts = config.get("h2-opts");
            let path = h2_opts
                .and_then(|o| o.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("/")
                .to_string();
            // `h2-opts.host` is a list; default to server when absent.
            // Class A: empty host list is rejected — H2Layer asserts non-empty
            // (debug) and upstream requires at least one authority value.
            let hosts: Vec<String> = h2_opts
                .and_then(|o| o.get("host"))
                .and_then(|v| v.as_array())
                .map_or_else(
                    || vec![server.to_string()],
                    |seq| {
                        seq.iter()
                            .filter_map(|v| v.as_str().map(std::string::ToString::to_string))
                            .collect()
                    },
                );
            if hosts.is_empty() {
                return Err(format!(
                    "vless: h2-opts.host must not be empty for proxy '{name}' \
                     (H2 requires at least one authority value)"
                )
                .into());
            }
            let h2_cfg = H2Config { path, hosts };
            chain.push(Box::new(H2Layer::new(h2_cfg)));
        }
        "httpupgrade" => {
            use meow_transport::httpupgrade::{
                HttpUpgradeConfig, HttpUpgradeLayer, MAX_EXTRA_HEADERS,
            };
            let hu_opts = config.get("http-upgrade-opts");
            let path = hu_opts
                .and_then(|o| o.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("/")
                .to_string();
            let host_header = hu_opts
                .and_then(|o| o.get("host"))
                .and_then(|v| v.as_str())
                .map(std::string::ToString::to_string)
                .or_else(|| Some(server.to_string()));
            let extra_headers: Vec<(String, String)> = match hu_opts
                .and_then(|o| o.get("headers"))
                .and_then(|h| h.as_object())
            {
                Some(m) => {
                    // Same remotely-supplied header-list bound as xhttp
                    // (issue #648); `connect()` re-checks it.
                    if m.len() > MAX_EXTRA_HEADERS {
                        return Err(format!(
                            "vless: http-upgrade-opts.headers has {} entries (max {MAX_EXTRA_HEADERS})",
                            m.len()
                        )
                        .into());
                    }
                    m.iter()
                        .filter_map(|(k, v)| {
                            let key = k.clone();
                            let val = v.as_str()?.to_string();
                            Some((key, val))
                        })
                        .collect()
                }
                None => Vec::new(),
            };
            let hu_cfg = HttpUpgradeConfig {
                path,
                host_header,
                extra_headers,
            };
            chain.push(Box::new(HttpUpgradeLayer::new(hu_cfg)));
        }
        "xhttp" => {
            let xhttp_cfg = parse_vless_xhttp_config(config, server, &servername, tls)?;
            chain.push(Box::new(meow_transport::xhttp::XhttpLayer::new(xhttp_cfg)));
        }
        _other => {
            return Err(
                "vless: unsupported network; valid values: tcp, ws, grpc, h2, httpupgrade, xhttp"
                    .into(),
            );
        }
    }

    #[cfg_attr(not(feature = "vless-encryption"), allow(unused_mut))]
    let mut adapter = VlessAdapter::new(
        name,
        server,
        port,
        uuid_bytes,
        flow,
        udp,
        chain,
        Arc::clone(dialer),
    );
    #[cfg(feature = "vless-encryption")]
    adapter.set_encryption(vless_encryption);

    #[cfg(feature = "mux")]
    if let Some(mux_options) = parse_mux_options(name, config)? {
        // Vision + sing-mux (smux/yamux/h2mux) is rejected by both sing-box
        // and Xray servers: the mux session dials the reserved mux
        // destination and the server tears the Vision-wrapped connection
        // down with no diagnostic — hard error at config time rather than a
        // silent dial failure. Vision + Mux.Cool (`protocol: muxcool`) is
        // the opposite case: Xray's own Mux.Cool signaling rides inside the
        // VLESS request that Vision splices, and this has been live-tested
        // against a real Xray node (see docs/specs/proxy-mux.md "Test Plan"
        // items 2-3, issue #424) — so only the sing-mux protocols are gated
        // here.
        #[cfg(feature = "vless-vision")]
        if flow == Some(VlessFlow::XtlsRprxVision)
            && mux_options.protocol != meow_proxy::mux::Protocol::MuxCool
        {
            return Err(
                "vless: flow xtls-rprx-vision is incompatible with sing-mux \
                 (smux/yamux/h2mux); sing-box and Xray reject XTLS + sing-mux. \
                 Use `protocol: muxcool` for Vision + multiplexing instead."
                    .into(),
            );
        }
        adapter = adapter.with_mux(mux_options);
    }
    #[cfg(not(feature = "mux"))]
    parse_mux_options(name, config)?;

    Ok(adapter)
}

/// Parse the optional mihomo `smux:` block shared by
/// VLESS/Trojan/Shadowsocks/VMess.  `mux:` remains accepted as a legacy alias.
///
/// Two wire protocols are available, picked by `protocol`:
///
/// * sing-mux (smux/yamux/h2mux, default h2mux) — the first proxy request
///   targets the reserved mux destination and streams carry a sing-encoded
///   Socksaddr prefix.  Server must be sing-box / mihomo based.
/// * muxcool — Xray's Mux.Cool (CommandMux 0x03 in the VLESS/VMess request
///   header, frame mux).  Server must be Xray / sing-box based; VLESS and
///   VMess support it (Trojan/Shadowsocks reject it).
///
/// `padding: true` is sing-mux session padding and is rejected with
/// `protocol: muxcool`.
///
/// Returns `None` when the block is absent or disabled; `Err` for
/// malformed values.  Only compiled when one of its call sites
/// (trojan / vless / ss / vmess parsing) exists.
#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
fn parse_mux_options(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<Option<meow_proxy::mux::MuxOptions>, String> {
    parse_mux_options_impl(name, config, false)
}

/// [`parse_mux_options`] with the advisory warnings silenced — used by
/// the early shape gate (`check_mux_shape`) so they only emit once, from
/// the real parse below.
#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
fn parse_mux_options_impl(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    quiet: bool,
) -> std::result::Result<Option<meow_proxy::mux::MuxOptions>, String> {
    let Some(mux_cfg) = mux_config_block(name, config, quiet)? else {
        return Ok(None);
    };
    let enabled = mux_bool_field(name, mux_cfg, "enabled", false)?;
    // `brutal-opts` shape-decodes eagerly — upstream mapstructure walks
    // the whole `smux` map even when `smux.enabled` is false, so a
    // malformed block is a node defect either way (verified upstream:
    // garbage under `enabled: false` still errors).
    let brutal = parse_brutal_opts(name, mux_cfg)?;
    if !enabled {
        return Ok(None);
    }
    // Empty protocol maps to h2mux, matching mihomo's default.
    let protocol_str = match mux_cfg.get("protocol") {
        None => "h2mux",
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(other) => {
            return Err(format!(
                "{name}: mux option 'protocol' must be a string, got {}",
                json_shape(other)
            ));
        }
    };
    let Some(protocol) = meow_proxy::mux::Protocol::parse(protocol_str) else {
        // mihomo hard-errors on unknown protocols; do the same so a typo
        // cannot silently speak the wrong wire protocol to the server.
        return Err(format!(
            "{name}: unknown mux protocol; valid values: smux, yamux, h2mux, muxcool"
        ));
    };
    // The shipped 4/4/4 defaults live on `MuxOptions::default` — the parse
    // fallbacks read it so the two sources can never drift apart.
    let defaults = meow_proxy::mux::MuxOptions::default();
    let max_connections =
        mux_usize_field(name, mux_cfg, "max-connections", defaults.max_connections)?;
    let min_streams = mux_usize_field(name, mux_cfg, "min-streams", defaults.min_streams)?;
    let max_streams = mux_usize_field(name, mux_cfg, "max-streams", defaults.max_streams)?;
    // All three at 0 turns off pooling across busy carriers: an idle
    // session is still reused, but one already carrying a stream is never
    // shared, so every *concurrent* stream dials its own carrier — almost
    // never what an operator wants, so say so.
    if !quiet && max_connections == 0 && min_streams == 0 && max_streams == 0 {
        tracing::warn!(
            proxy = %name,
            "mux: max-connections, min-streams and max-streams are all 0 — a carrier that \
             already holds a stream is never shared, so concurrent streams each dial their \
             own connection; consider the 4/4/4 defaults"
        );
    }
    // `statistic` opts into mihomo's per-carrier traffic attribution, which
    // meow does not model — the logical-flow APIs (`GET /connections`,
    // `GET /traffic`, `GET /statistics`) already report the same totals.
    // Validate the flag so a malformed value is a node defect like every
    // other mux bool, but warn rather than fail when set: the node still
    // works, just without carrier-level accounting.
    if mux_bool_field(name, mux_cfg, "statistic", false)? && !quiet {
        tracing::warn!(
            proxy = %name,
            "mux option 'statistic' is not supported in meow-rs (carrier-level traffic \
             accounting is not modeled); use GET /connections or GET /statistics for \
             per-flow counters"
        );
    }
    // Padding is a sing-mux session layer; Mux.Cool has none, so honouring
    // the flag is impossible and ignoring it would send the unpadded traffic
    // shape the operator opted out of (Class A per ADR-0002).
    let padding = mux_bool_field(name, mux_cfg, "padding", false)?;
    if padding && protocol == meow_proxy::mux::Protocol::MuxCool {
        return Err(format!(
            "{name}: mux option 'padding' is sing-mux only (smux/yamux/h2mux); \
             Mux.Cool (`protocol: muxcool`) has no padding layer — remove `padding` \
             or pick a sing-mux protocol"
        ));
    }
    // The bandwidth exchange lives on a sing-mux control stream
    // (`_BrutalBwExchange`); Mux.Cool's frame layer has no such stream,
    // so the combination can never negotiate — a node defect, same class
    // as padding+above rather than a silent no-op.
    if brutal.is_some() && protocol == meow_proxy::mux::Protocol::MuxCool {
        return Err(format!(
            "{name}: mux option 'brutal-opts' is sing-mux only (smux/yamux/h2mux); \
             Mux.Cool (`protocol: muxcool`) has no bandwidth exchange"
        ));
    }
    // The exchange itself runs on every platform (the server caps its own
    // send side) — only the client socket's rate cap needs Linux's
    // tcp-brutal module. Say so once per enabled node rather than
    // silently applying half the feature.
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    if !quiet && brutal.is_some() {
        tracing::warn!(
            proxy = %name,
            "mux option 'brutal-opts': the TCP Brutal rate cap applies only on Linux — \
             the _BrutalBwExchange negotiation still runs, but this platform skips the \
             carrier socket's rate cap"
        );
    }
    Ok(Some(meow_proxy::mux::MuxOptions {
        protocol,
        padding,
        max_connections,
        min_streams,
        max_streams,
        only_tcp: mux_bool_field(name, mux_cfg, "only-tcp", false)?,
        brutal,
    }))
}

/// No-mux builds: warn loudly instead of silently ignoring an enabled
/// `smux:`/`mux:` block (operators would otherwise think the node is multiplexed).
/// Only compiled when one of its call sites (trojan / vless / ss / vmess
/// parsing) exists.
#[cfg(all(
    not(feature = "mux"),
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
fn parse_mux_options(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<(), String> {
    parse_mux_options_impl(name, config, false)
}

/// [`parse_mux_options`] with the not-compiled warning silenced for the
/// early shape gate (`check_mux_shape`).
#[cfg(all(
    not(feature = "mux"),
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
fn parse_mux_options_impl(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    quiet: bool,
) -> std::result::Result<(), String> {
    if let Some(mux_cfg) = mux_config_block(name, config, quiet)? {
        let enabled = mux_bool_field(name, mux_cfg, "enabled", false)?;
        if enabled && !quiet {
            tracing::warn!(
                proxy = %name,
                "mux is enabled in config but this build was compiled without the `mux` feature; the option is ignored"
            );
        }
    }
    Ok(())
}

#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "ss",
    feature = "vmess"
))]
fn mux_config_block<'a>(
    name: &str,
    config: &'a HashMap<String, serde_json::Value>,
    quiet: bool,
) -> std::result::Result<Option<&'a serde_json::Value>, String> {
    let block = match (config.get("smux"), config.get("mux")) {
        (Some(_), Some(_)) => {
            // Migration-friendly: prefer the canonical key and say so,
            // instead of rejecting the node for a likely leftover.
            if !quiet {
                tracing::warn!(
                    proxy = %name,
                    "both `smux` and legacy alias `mux` are configured; using the canonical `smux` key"
                );
            }
            config.get("smux")
        }
        (Some(config), None) | (None, Some(config)) => Some(config),
        (None, None) => None,
    };
    let Some(block) = block else {
        return Ok(None);
    };
    // A scalar like `smux: true` must not be treated as "disabled" —
    // the operator clearly tried to enable multiplexing.
    if !block.is_object() {
        return Err(format!(
            "{name}: `smux`/`mux` must be a mapping, got {}",
            json_shape(block)
        ));
    }
    Ok(Some(block))
}

#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "ss",
    feature = "vmess"
))]
fn mux_bool_field(
    name: &str,
    mux_cfg: &serde_json::Value,
    key: &str,
    default: bool,
) -> std::result::Result<bool, String> {
    match mux_cfg.get(key) {
        None => Ok(default),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(other) => Err(format!(
            "{name}: mux option '{key}' must be a boolean, got {}",
            json_shape(other)
        )),
    }
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
fn mux_usize_field(
    name: &str,
    mux_cfg: &serde_json::Value,
    key: &str,
    default: usize,
) -> std::result::Result<usize, String> {
    match mux_cfg.get(key) {
        None => Ok(default),
        Some(serde_json::Value::Number(n)) if n.is_u64() => usize::try_from(n.as_u64().unwrap())
            .map_err(|_| format!("{name}: mux option '{key}' is too large")),
        Some(other) => Err(format!(
            "{name}: mux option '{key}' must be a non-negative integer, got {}",
            json_shape(other)
        )),
    }
}

/// mihomo `smux.brutal-opts` — `SingMuxOption.BrutalOpts BrutalOption`
/// (`{enabled, up, down}`), decoded with upstream's eager-shape contract:
/// a scalar/list `brutal-opts` and a non-stringable `up`/`down` are hard
/// errors **even under `smux.enabled: false`** — the caller runs this
/// before its `!enabled` early return for exactly that reason. `null`
/// and absent decode to defaults; unknown sub-keys (`debug:`) are
/// tolerated.
///
/// Returns `Some(MuxBrutal)` whenever `enabled` is set — including
/// `enabled: true` with zero/unparseable rates, where the negotiation
/// still runs (the kernel just gets rate 0, upstream parity).
#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
fn parse_brutal_opts(
    name: &str,
    mux_cfg: &serde_json::Value,
) -> std::result::Result<Option<meow_proxy::mux::MuxBrutal>, String> {
    let Some(raw) = mux_cfg.get("brutal-opts") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let Some(map) = raw.as_object() else {
        return Err(format!(
            "{name}: mux option 'brutal-opts' expected a map, got {}",
            json_shape(raw)
        ));
    };
    // `enabled` weak-decodes a bool or a number — upstream's
    // WeaklyTypedInput treats any nonzero as true; a string `enabled`
    // is a hard error there, so it is one here.
    let enabled = match map.get("enabled") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(other) => {
            return Err(format!(
                "{name}: mux option 'brutal-opts.enabled' must be a boolean or number, got {}",
                json_shape(other)
            ));
        }
    };
    let up = brutal_weak_string(name, map.get("up"), "brutal-opts.up")?;
    let down = brutal_weak_string(name, map.get("down"), "brutal-opts.down")?;
    if !enabled {
        return Ok(None);
    }
    Ok(Some(meow_proxy::mux::MuxBrutal {
        send_bps: meow_proxy::mux::brutal::string_to_bps(&up),
        receive_bps: meow_proxy::mux::brutal::string_to_bps(&down),
    }))
}

/// One `brutal-opts` rate field under mihomo's weak string decoder
/// (`up`/`down` are Go `string` fields): string verbatim, `null`/absent
/// → `""`, number → its rendered value (`50`→`"50"`, `50.5`→`"50.5"`,
/// integral `50.0`→`"50"`); bool/list/map hard-error like upstream's
/// "expected type 'string'" failure. What the rendered text means —
/// Mbps, Bps, garbage — is `string_to_bps`'s call, not this layer's.
#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
fn brutal_weak_string(
    name: &str,
    value: Option<&serde_json::Value>,
    key: &str,
) -> std::result::Result<String, String> {
    let Some(value) = value else {
        return Ok(String::new());
    };
    match value {
        serde_json::Value::Null => Ok(String::new()),
        serde_json::Value::String(s) => Ok(s.clone()),
        serde_json::Value::Number(n) => {
            let rendered = match n.as_f64() {
                // Go renders the weak-decoded float without a fraction —
                // `50.0` decodes to "50". Only normalize inside the
                // exactly-representable integer range (|f| ≤ 2^53): a
                // larger float's raw repr stands, and the rate parser's
                // verdict on it is identical either way.
                Some(f) if n.is_f64() && f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_992.0 => {
                    format!("{}", f as i64)
                }
                _ => n.to_string(),
            };
            Ok(rendered)
        }
        other => Err(format!(
            "{name}: mux option '{key}' must be a string or number, got {}",
            json_shape(other)
        )),
    }
}

/// Cheap `smux:`/`mux:` shape gate over the static `proxies:` list, run
/// before ECH pre-resolution so a malformed block rejects the document
/// without the network fetches ever opening a socket (issue #974
/// review — local shape/range checks precede candidate network work).
/// Only the mux-capable leaf types are checked — the same arms that
/// parse the block at build time. The gate runs quiet: advisory
/// warnings belong to the real parse below, which re-runs the same
/// validation.
///
/// `strict` mirrors the real parse's strictness: a malformed block is a
/// *node-level* defect, which only `strict` promotes to a document
/// error — the rejection this gate exists to order before ECH I/O.
/// Lenient mode warn-drops the node in the real parse and the document
/// succeeds, so the gate skips the scan entirely.
#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "ss",
    feature = "vmess"
))]
pub fn check_mux_shape(
    raw: &crate::raw::RawConfig,
    strict: bool,
) -> std::result::Result<(), String> {
    if !strict {
        return Ok(());
    }
    let Some(proxies) = raw.proxies.as_deref() else {
        return Ok(());
    };
    for node in proxies {
        let Some(kind) = node.get("type").and_then(serde_json::Value::as_str) else {
            continue;
        };
        // Exactly the types whose parse arms consume the block — other
        // protocols never reach it, so their `smux:` key is not ours to
        // reject here.
        let capable = (kind == "ss" && cfg!(feature = "ss"))
            || (kind == "trojan" && cfg!(feature = "trojan"))
            || (kind == "vless" && cfg!(feature = "vless"))
            || (kind == "vmess" && cfg!(feature = "vmess"));
        if !capable {
            continue;
        }
        let name = node
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("?");
        parse_mux_options_impl(name, node, true)?;
    }
    Ok(())
}

/// [`check_mux_shape`] when no mux-capable protocol is compiled in.
#[cfg(not(any(
    feature = "trojan",
    feature = "vless",
    feature = "ss",
    feature = "vmess"
)))]
pub fn check_mux_shape(
    _raw: &crate::raw::RawConfig,
    _strict: bool,
) -> std::result::Result<(), String> {
    Ok(())
}

#[cfg(feature = "vless")]
fn parse_vless_xhttp_config(
    config: &HashMap<String, serde_json::Value>,
    server: &str,
    servername: &str,
    tls: bool,
) -> std::result::Result<meow_transport::xhttp::XhttpConfig, String> {
    use meow_transport::xhttp::{XhttpConfig, MAX_EXTRA_HEADERS, MAX_X_PADDING_BYTES};

    let xhttp_opts = config.get("xhttp-opts");
    let path = xhttp_opts
        .and_then(|o| o.get("path"))
        .and_then(|v| v.as_str())
        .unwrap_or("/")
        .to_string();
    let fallback_host = if servername.is_empty() {
        server
    } else {
        servername
    };
    let hosts: Vec<String> = match xhttp_opts.and_then(|o| o.get("host")) {
        None => vec![fallback_host.to_string()],
        Some(value) if value.is_string() => {
            vec![value.as_str().expect("checked string").to_string()]
        }
        Some(value) if value.is_array() => value
            .as_array()
            .expect("checked array")
            .iter()
            .map(|item| {
                item.as_str()
                    .map(std::string::ToString::to_string)
                    .ok_or_else(|| "vless: xhttp-opts.host entries must be strings".to_string())
            })
            .collect::<std::result::Result<Vec<_>, _>>()?,
        Some(_) => {
            return Err("vless: xhttp-opts.host must be a string or string array".into());
        }
    };
    if hosts.is_empty() {
        return Err("vless: xhttp-opts.host must not be empty".into());
    }
    // An absent `mode` keeps meow's historical stream-one default — most
    // existing xhttp nodes (non-REALITY included) carry no mode key.
    let mut mode: &str = xhttp_opts
        .and_then(|o| o.get("mode"))
        .and_then(|v| v.as_str())
        .unwrap_or("stream-one");
    // Xray treats an empty mode as auto, so an explicit `mode: ''`
    // resolves like `auto` below — deliberately unlike an absent mode.
    if mode.is_empty() || mode.eq_ignore_ascii_case("auto") {
        // `mode` is reassigned to the resolved value below; `requested`
        // keeps the user's spelling so `mode: ''` is not reported as 'auto'.
        let requested = mode;
        // Xray's client resolution (splithttp/dialer.go): REALITY without
        // `download-settings` is stream-one; with them stream-up, and
        // without REALITY packet-up — neither of which meow implements.
        //
        // Caller contract: parse_vless already ran parse_vless_reality_opts
        // upstream, so a present `reality-opts` key here is usable REALITY.
        let reality = config.contains_key("reality-opts");
        // `null` is no download-settings; Xray's JSON spells it camelCase.
        let split = xhttp_opts.is_some_and(|o| {
            ["download-settings", "downloadSettings"]
                .into_iter()
                .any(|k| o.get(k).is_some_and(|v| !v.is_null()))
        });
        mode = match (reality, split) {
            (true, false) => "stream-one",
            (true, true) => "stream-up",
            (false, _) => "packet-up",
        };
        if mode != "stream-one" {
            let requested = if requested.is_empty() {
                "'' (treated as 'auto')".to_string()
            } else {
                format!("'{requested}'")
            };
            return Err(format!(
                "vless: xhttp mode {requested} resolves to '{mode}' here (as in Xray); \
                 only 'stream-one' is implemented"
            ));
        }
    }
    if !mode.eq_ignore_ascii_case("stream-one") {
        return Err("vless: unsupported xhttp mode; only 'stream-one' is implemented".to_string());
    }
    let extra_headers: Vec<(String, String)> = match xhttp_opts
        .and_then(|o| o.get("headers"))
        .and_then(|h| h.as_object())
    {
        Some(m) => {
            // Bound remotely-supplied header lists — the padding cap below
            // covers the worst case, but a giant `headers` map is still
            // attacker-chosen process memory (issue #648).
            if m.len() > MAX_EXTRA_HEADERS {
                return Err(format!(
                    "vless: xhttp-opts.headers has {} entries (max {MAX_EXTRA_HEADERS})",
                    m.len()
                ));
            }
            m.iter()
                .filter_map(|(k, v)| {
                    let key = k.clone();
                    let val = v.as_str()?.to_string();
                    Some((key, val))
                })
                .collect()
        }
        None => Vec::new(),
    };
    let no_grpc_header = xhttp_opts
        .and_then(|o| o.get("no-grpc-header"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let x_padding_bytes = if let Some(padding_val) =
        xhttp_opts.and_then(|o| o.get("x-padding-bytes"))
    {
        if let Some(s) = padding_val.as_str() {
            let parts: Vec<&str> = s.split('-').collect();
            if parts.len() != 2 {
                return Err("vless: invalid x-padding-bytes range, expected 'min-max'".to_string());
            }
            let min = parts[0]
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("vless: invalid min in x-padding-bytes: {e}"))?;
            let max = parts[1]
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("vless: invalid max in x-padding-bytes: {e}"))?;
            if min > max {
                return Err(format!(
                    "vless: x-padding-bytes min ({min}) exceeds max ({max})"
                ));
            }
            Some((min, max))
        } else if let Some(seq) = padding_val.as_array() {
            if seq.len() != 2 {
                return Err("vless: x-padding-bytes array must have 2 elements".into());
            }
            // `try_from`, not `as usize` — on 32-bit targets a u64 that
            // exceeds usize::MAX would wrap under the cap check.
            let min = usize::try_from(
                seq[0]
                    .as_u64()
                    .ok_or_else(|| "vless: invalid min in x-padding-bytes".to_string())?,
            )
            .map_err(|_| "vless: x-padding-bytes min out of range".to_string())?;
            let max = usize::try_from(
                seq[1]
                    .as_u64()
                    .ok_or_else(|| "vless: invalid max in x-padding-bytes".to_string())?,
            )
            .map_err(|_| "vless: x-padding-bytes max out of range".to_string())?;
            if min > max {
                return Err(format!(
                    "vless: x-padding-bytes min ({min}) exceeds max ({max})"
                ));
            }
            Some((min, max))
        } else {
            return Err(
                "vless: x-padding-bytes must be a 'min-max' string or 2-element integer array"
                    .to_string(),
            );
        }
    } else {
        Some((100, 1000))
    };
    // The padding becomes a `String` of `pad_len` bytes on every connect —
    // unbounded, a provider/subscription node could abort the process via a
    // remote health check or any routed dial (issue #648).
    if let Some((_, max)) = x_padding_bytes {
        if max > MAX_X_PADDING_BYTES {
            return Err(format!(
                "vless: x-padding-bytes max ({max}) exceeds {MAX_X_PADDING_BYTES}"
            ));
        }
    }

    Ok(XhttpConfig {
        path,
        hosts,
        scheme: if tls { "https" } else { "http" }.to_string(),
        extra_headers,
        mode: mode.to_string(),
        no_grpc_header,
        x_padding_bytes,
    })
}

/// Parse the VLESS `encryption` field.
///
/// With the `vless-encryption` feature: `""`/`"none"` → `None`, a
/// `mlkem768x25519plus…` string → a shared [`VlessEncryptionClient`], anything
/// else → error.
#[cfg(all(feature = "vless", feature = "vless-encryption"))]
fn parse_vless_encryption(
    encryption: &str,
) -> std::result::Result<Option<std::sync::Arc<meow_proxy::VlessEncryptionClient>>, String> {
    meow_proxy::parse_client_encryption(encryption)
        .map(|opt| opt.map(std::sync::Arc::new))
        .map_err(|e| format!("vless: {e}"))
}

/// Without the feature: accept only `""`/`"none"`; reject everything else with a
/// diagnostic that points at the missing feature for the ML-KEM string.
#[cfg(all(feature = "vless", not(feature = "vless-encryption")))]
fn parse_vless_encryption(encryption: &str) -> std::result::Result<(), StaticProxyError> {
    match meow_proxy::validate_vless_client_encryption_format(encryption) {
        Ok(false) => Ok(()),
        // A well-formed Encryption declaration on a build that lacks it — the
        // operator cannot repair this by editing the document.
        Ok(true) => Err(StaticProxyError::build_gap(format!(
            "vless: encryption '{encryption}' (VLESS post-quantum Encryption) requires the \
             `vless-encryption` Cargo feature; rebuild with --features vless-encryption"
        ))),
        Err(e) => Err(StaticProxyError::invalid(format!("vless: {e}"))),
    }
}

/// Decode a base64 raw-url string the way Go's `base64.RawURLEncoding` does:
/// no padding, and (unlike the crate's strict `URL_SAFE_NO_PAD`) tolerant of a
/// final symbol's non-canonical trailing bits. 3x-ui / Xray configs in the wild
/// carry such keys (see issue #301), so strict decoding would wrongly reject
/// otherwise-valid 32-byte X25519 keys.
#[cfg(feature = "vless")]
fn decode_raw_url_base64_lenient(s: &str) -> Option<Vec<u8>> {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    use base64::{alphabet, Engine};
    let engine = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    engine.decode(s).ok()
}

/// ML-DSA-65 public keys arrive as unpadded base64url (`pqv`, the same
/// family as `pbk`) and sometimes as standard base64. Either alphabet is
/// accepted; the length check is what decides the key is ML-DSA-65.
#[cfg(feature = "vless")]
fn decode_mldsa65_public_key(s: &str) -> Option<Vec<u8>> {
    decode_raw_url_base64_lenient(s).or_else(|| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(s)
            .ok()
            .or_else(|| {
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(s)
                    .ok()
            })
    })
}

/// Default the TLS ALPN by transport when the user configures none:
/// WebSocket CDNs (notably Cloudflare) route on `http/1.1`; gRPC and h2 run
/// on HTTP/2 and many servers — xray REALITY in particular — reject a client
/// that does not offer `h2` (issue #377). An explicit `alpn:` always wins.
/// upstream: mihomo forces `h2` in its gun (gRPC) transport TLS config.
#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
fn default_transport_alpn(network: &str, alpn: Vec<String>) -> Vec<String> {
    if !alpn.is_empty() {
        return alpn;
    }
    match network {
        "ws" => vec!["http/1.1".to_string()],
        "grpc" | "h2" | "xhttp" => vec!["h2".to_string()],
        _ => alpn,
    }
}

struct EchRequest {
    required: bool,
    config: Option<meow_transport::tls::EchOpts>,
}

/// `ech-opts.enable: true` is a promise that the real SNI stays encrypted.
/// An inline list is decoded here; a missing list stays required so the
/// dial fails closed after a DNS miss. `enable` absent or false leaves
/// the connection on ordinary TLS.
fn read_ech_request(
    kind: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<EchRequest, String> {
    let Some(ech_opts) = config.get("ech-opts") else {
        return Ok(EchRequest {
            required: false,
            config: None,
        });
    };
    let enabled = ech_opts
        .get("enable")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !enabled {
        return Ok(EchRequest {
            required: false,
            config: None,
        });
    }
    match ech_opts.get("config") {
        None | Some(serde_json::Value::Null) => Ok(EchRequest {
            required: true,
            config: None,
        }),
        Some(value) => {
            let Some(inline) = value.as_str() else {
                return Err(format!("{kind}: ech-opts.config must be a base64 string"));
            };
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(inline)
                .map_err(|_| format!("{kind}: ech-opts.config must be valid base64"))?;
            if bytes.is_empty() {
                return Err(format!("{kind}: ech-opts.config is empty"));
            }
            Ok(EchRequest {
                required: true,
                config: Some(meow_transport::tls::EchOpts::Config(bytes)),
            })
        }
    }
}

fn apply_ech_request(tls: &mut meow_transport::tls::TlsConfig, ech: EchRequest) {
    tls.ech_required = ech.required;
    tls.ech = ech.config;
}

/// Parse VLESS `reality-opts` into transport-layer REALITY parameters.
///
/// Matches mihomo's wire-facing fields: `public-key` is base64 RawURL X25519,
/// `short-id` is hex-decoded and zero-padded to eight bytes,
/// `mldsa65-verify` is the optional ML-DSA-65 public key, and
/// `support-x25519mlkem768` offers an X25519MLKEM768 key share ahead of
/// X25519. Omitted or null defaults to on: Xray REALITY servers >= 26.9.8
/// divert a hello without the share, and an older server that understands
/// the group still selects X25519. Explicit `false` opts out. A non-boolean
/// value stays off.
#[cfg(feature = "vless")]
fn parse_vless_reality_opts(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<Option<meow_transport::tls::RealityConfig>, String> {
    let Some(opts) = config.get("reality-opts") else {
        return Ok(None);
    };

    let public_key_str = opts
        .get("public-key")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "vless: reality-opts.public-key is required".to_string())?;

    let public_key_bytes = decode_raw_url_base64_lenient(public_key_str)
        .ok_or_else(|| "vless: invalid REALITY public key".to_string())?;
    if public_key_bytes.len() != 32 {
        return Err("vless: invalid REALITY public key".into());
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&public_key_bytes);

    // Subscription generators (e.g. Clash Verge) emit `short-id: null` when
    // the server has no short-id; mihomo treats it as absent (#388).
    //
    // An all-decimal short-id (e.g. `short-id: 1234`, unquoted) parses as a
    // YAML integer rather than a string, so it must be reformatted back to
    // its decimal digits before hex-decoding — otherwise the `as_str()` arm
    // below rejects it and the node is silently dropped. This mirrors
    // mihomo's weakly-typed decoder, which does the same int-to-decimal-string
    // coercion (`common/structure`'s `decodeString`) before hex-decoding, so
    // a subscription that yields a valid node on mihomo yields one here too
    // (#408). Note this only round-trips cleanly when the short-id happens to
    // be all decimal digits, e.g. `0x1f` parses as the number 31 and becomes
    // `"31"`, not `"1f"` — the same lossy coercion mihomo performs. (An
    // all-decimal literal with a leading zero like `0012` resolves as the
    // float `12.0` under serde-saphyr and *does* reach this branch — but the
    // `as_u64`/`as_i64` arms reject a non-integer `Number`, so the node
    // fails `must be a hex string` rather than silently losing the leading
    // zero; quoting is the fix — verified by
    // `parse_vless_reality_opts_leading_zero_short_id_drops_unquoted`.)
    // We warn on the Number coercion (see below) so operators who wrote a
    // notation like `0x1f` expecting it to be read as literal hex digits
    // know to quote the value instead.
    let short_id_str = match opts.get("short-id") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::Number(n)) => {
            let coerced = n
                .as_u64()
                .map(|u| u.to_string())
                .or_else(|| n.as_i64().map(|i| i.to_string()))
                .ok_or_else(|| "vless: reality-opts.short-id must be a hex string".to_string())?;
            // A bare numeric short-id (e.g. `short-id: 0x1f`) is reinterpreted
            // through YAML's own notation before we ever see it — `0x1f`
            // arrives here as the decimal integer 31, which then hex-decodes
            // to a different byte than the literal hex digits "1f" would.
            // mihomo's decoder has the same lossy behavior, so we match it
            // for the decoded value, but warn so operators who meant the
            // literal digits know to quote the value instead of leaving it
            // as a bare YAML number.
            tracing::warn!(
                proxy = %name,
                "reality-opts.short-id was given as an unquoted YAML number \
                 and coerced to its decimal digits \"{coerced}\" before hex-decoding; \
                 if you wrote a different notation (e.g. `0x1f`) expecting it to be \
                 read as literal hex digits, quote the value instead \
                 (e.g. short-id: \"1f\")"
            );
            coerced
        }
        Some(value) => value
            .as_str()
            .ok_or_else(|| "vless: reality-opts.short-id must be a hex string".to_string())?
            .to_string(),
    };
    let short_id_vec = parse_reality_short_id(&short_id_str)?;
    let mut short_id = [0u8; 8];
    short_id[..short_id_vec.len()].copy_from_slice(&short_id_vec);

    // Omitted or null offers the hybrid share. A non-boolean value stays
    // off, the same fail-closed reading the other weakly-typed opts use.
    let support_x25519_mlkem768 = match opts.get("support-x25519mlkem768") {
        None | Some(serde_json::Value::Null) => true,
        Some(value) => value.as_bool().unwrap_or(false),
    };

    // Absent, null, or empty string keeps the HMAC-only check (matching
    // `short-id: ""` and share-link `pqv=`). Any other value that is not a
    // 1952-byte ML-DSA-65 public key fails the node: dropping it would import
    // a pinned server as an unpinned one.
    let mldsa65_verify = match opts.get("mldsa65-verify") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(value) => {
            let text = value.as_str().ok_or_else(|| {
                "vless: reality-opts.mldsa65-verify must be a base64 ML-DSA-65 public key"
                    .to_string()
            })?;
            let bytes = decode_mldsa65_public_key(text).ok_or_else(|| {
                "vless: reality-opts.mldsa65-verify must be a base64 ML-DSA-65 public key"
                    .to_string()
            })?;
            if bytes.len() != meow_transport::tls::MLDSA65_PUBLIC_KEY_LEN {
                return Err(format!(
                    "vless: reality-opts.mldsa65-verify must be {} bytes, got {}",
                    meow_transport::tls::MLDSA65_PUBLIC_KEY_LEN,
                    bytes.len()
                ));
            }
            let mut key = Box::new([0u8; meow_transport::tls::MLDSA65_PUBLIC_KEY_LEN]);
            key.copy_from_slice(&bytes);
            Some(key)
        }
    };

    Ok(Some(meow_transport::tls::RealityConfig {
        public_key,
        short_id,
        support_x25519_mlkem768,
        // The REALITY timestamp is a protocol field; ride the shared
        // protocol clock so `ntp:` offsets apply (issue #974).
        protocol_clock: Some(meow_common::protocol_now),
        mldsa65_verify,
    }))
}

#[cfg(feature = "vless")]
fn parse_reality_short_id(s: &str) -> std::result::Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || s.len() / 2 > 8 {
        return Err("vless: invalid REALITY short ID".into());
    }

    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks(2) {
        let hex = std::str::from_utf8(chunk)
            .map_err(|_| "vless: invalid REALITY short ID".to_string())?;
        let byte = u8::from_str_radix(hex, 16)
            .map_err(|_| "vless: invalid REALITY short ID".to_string())?;
        out.push(byte);
    }
    Ok(out)
}

/// Parse a UUID string (dashed or hex-only) into a 16-byte array.
///
/// Accepts: `"b831381d-6324-4d53-ad4f-8cda48b30811"` or
///          `"b831381d63244d53ad4f8cda48b30811"`.
#[cfg(feature = "vless")]
fn parse_uuid(s: &str) -> std::result::Result<[u8; 16], String> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(format!(
            "invalid uuid: expected 32 hex chars (with or without dashes), got {}",
            hex.len()
        ));
    }
    let mut bytes = [0u8; 16];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let byte_str =
            std::str::from_utf8(chunk).map_err(|_| "invalid uuid: non-UTF8 chars".to_string())?;
        bytes[i] = u8::from_str_radix(byte_str, 16)
            .map_err(|_| format!("invalid uuid: invalid hex char at byte {i}"))?;
    }
    Ok(bytes)
}

/// Convert a YAML `plugin-opts` value to the SIP003 semicolon-separated format.
/// Accepts either a string (passed through) or a YAML map (serialized as `key=value;...`).
///
/// Nested maps are flattened: `headers` becomes repeated `header=K:V`
/// tokens (the SIP003 convention shared by `v2ray-plugin` and
/// `gost-plugin`), and any other map is dotted into its parent key
/// (`ech-opts: {enable: true}` → `ech-opts.enable=true`).
#[cfg(feature = "ss")]
fn serialize_plugin_opts(opts: &serde_json::Value) -> Option<String> {
    // `;` separates tokens and `=` separates key from value, so neither may
    // appear inside a serialized name or value — otherwise a nested map
    // could smuggle a top-level opt token (e.g. `headers: {X: "a;tls"}`
    // would emit a bare `tls` token).
    fn push_scalar(parts: &mut Vec<String>, key: &str, v: &serde_json::Value) {
        let val = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            // Sequences join on `,` — not a SIP003 separator, and the list
            // opts that exist (shadow-tls `alpn`) are comma-split downstream.
            // An element containing `,` or `;` would splice extra items or
            // a whole extra token into the serialized value, so drop it.
            serde_json::Value::Array(seq) => seq
                .iter()
                .filter_map(|i| {
                    let s = match i {
                        serde_json::Value::String(s) => s.clone(),
                        serde_json::Value::Bool(b) => b.to_string(),
                        serde_json::Value::Number(n) => n.to_string(),
                        _ => {
                            tracing::warn!(
                                "plugin-opts: dropping non-scalar sequence element under '{key}'"
                            );
                            return None;
                        }
                    };
                    if s.contains([',', ';']) {
                        tracing::warn!(
                            "plugin-opts: dropping sequence element under '{key}' containing a separator"
                        );
                        return None;
                    }
                    Some(s)
                })
                .collect::<Vec<_>>()
                .join(","),
            _ => {
                tracing::warn!("plugin-opts: dropping non-scalar value for '{key}'");
                return;
            }
        };
        if key.contains([';', '=']) || val.contains(';') {
            tracing::warn!(
                "plugin-opts: dropping '{key}' — ';' and '=' cannot appear in serialized opt names, nor ';' in values"
            );
            return;
        }
        parts.push(format!("{key}={val}"));
    }
    match opts {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(map) => {
            let mut parts: Vec<String> = Vec::new();
            for (k, v) in map {
                let key = k.as_str();
                match v {
                    serde_json::Value::Object(inner) if key.eq_ignore_ascii_case("headers") => {
                        for (hk, hv) in inner {
                            let hk = hk.as_str();
                            let hv = match hv {
                                serde_json::Value::String(s) => s.clone(),
                                serde_json::Value::Bool(b) => b.to_string(),
                                serde_json::Value::Number(n) => n.to_string(),
                                _ => {
                                    tracing::warn!(
                                        "plugin-opts: dropping non-scalar value for header '{hk}'"
                                    );
                                    continue;
                                }
                            };
                            if hk.contains([';', '=', ':']) || hv.contains(';') {
                                tracing::warn!(
                                    "plugin-opts: dropping header '{hk}' — ';', '=' and ':' cannot appear in header names, nor ';' in values"
                                );
                                continue;
                            }
                            parts.push(format!("header={hk}:{hv}"));
                        }
                    }
                    serde_json::Value::Object(inner) => {
                        for (sk, sv) in inner {
                            let sk = sk.as_str();
                            push_scalar(&mut parts, &format!("{key}.{sk}"), sv);
                        }
                    }
                    other => push_scalar(&mut parts, key, other),
                }
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(";"))
            }
        }
        _ => None,
    }
}

#[cfg(feature = "vmess")]
fn parse_vmess(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
    global_client_fingerprint: Option<&str>,
) -> std::result::Result<meow_proxy::VmessAdapter, String> {
    use meow_proxy::vmess::header::Security;

    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .ok_or("vmess: missing server")?;
    let port = required_port(config, "vmess")?;
    let uuid_str = config
        .get("uuid")
        .and_then(|v| v.as_str())
        .ok_or("vmess: missing uuid")?;
    let uuid_bytes = parse_uuid(uuid_str).map_err(|e| format!("vmess: {e}"))?;

    if server.len() > 255 {
        return Err(format!(
            "vmess: server domain is {} bytes; max 255",
            server.len()
        ));
    }

    // alterId: accept non-negative integer or numeric string (e.g. vmess:// URIs);
    // warn-and-coerce > 0 to 0 per ADR-0002, and carry the configured value onto
    // the adapter so a legacy-only server failing AEAD header decode surfaces an
    // explicit unsupported-alterId error at runtime (issue #1044).
    let alter_id = match config.get("alterId").filter(|v| !v.is_null()) {
        None => 0,
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| "vmess: alterId must be a non-negative integer".to_string())?,
        Some(serde_json::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                0
            } else {
                trimmed
                    .parse::<u64>()
                    .map_err(|_| "vmess: alterId must be a non-negative integer".to_string())?
            }
        }
        Some(_) => {
            return Err("vmess: alterId must be a non-negative integer".to_string());
        }
    };
    if alter_id > 0 {
        tracing::warn!(
            proxy = %name,
            "vmess: alterId={alter_id} is deprecated and coerced to 0; \
             AEAD header mode is always used (legacy-only alterId > 0 servers are unsupported)"
        );
    }

    let cipher_str = config
        .get("cipher")
        .and_then(|v| v.as_str())
        .unwrap_or("auto");
    let security = match cipher_str {
        "auto" => meow_proxy::vmess::header::auto_security(),
        "aes-128-gcm" => Security::Aes128Gcm,
        "chacha20-poly1305" => Security::ChaCha20Poly1305,
        "none" => Security::None,
        "zero" => {
            return Err(
                "vmess: cipher 'zero' is rejected — it disables body encryption \
                 with no visual cue in the config (security gap per ADR-0002)"
                    .into(),
            );
        }
        _other => return Err("vmess: unsupported cipher".to_string()),
    };

    let udp = config
        .get("udp")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let tls = config
        .get("tls")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let skip_cert_verify = config
        .get("skip-cert-verify")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let servername = config
        .get("servername")
        .and_then(|v| v.as_str())
        .unwrap_or(server);
    let alpn: Vec<String> = config
        .get("alpn")
        .and_then(|v| v.as_array())
        .unwrap_or(&vec![])
        .iter()
        .filter_map(|v| v.as_str().map(std::string::ToString::to_string))
        .collect();
    let network = config
        .get("network")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let client_fingerprint =
        resolve_node_client_fingerprint(config, "vmess", global_client_fingerprint, false)?;
    let ech = read_ech_request("vmess", config)?;
    if ech.required && !tls {
        return Err(
            "vmess: ech-opts.enable requires tls: true; refusing to dial without Encrypted Client Hello"
                .into(),
        );
    }

    // Build transport chain (same pattern as VLESS)
    let mut chain = TransportChain::empty();

    if tls {
        let has_ech = ech.required || ech.config.is_some();
        push_tls_fragment_layer("vmess", config, false, has_ech, &mut chain)?;
        use meow_transport::tls::{TlsConfig, TlsLayer};
        let sni = if servername.is_empty() {
            server.to_string()
        } else {
            servername.to_string()
        };
        let mut tls_cfg = TlsConfig::new(sni);
        tls_cfg.skip_cert_verify = skip_cert_verify;
        tls_cfg.alpn = default_transport_alpn(network, alpn);
        tls_cfg.fingerprint = client_fingerprint;
        apply_ech_request(&mut tls_cfg, ech);
        let tls_layer =
            TlsLayer::new(&tls_cfg).map_err(|e| format!("vmess: TLS layer error: {e}"))?;
        chain.push(Box::new(tls_layer));
    } else {
        reject_tls_fragment_without_tls("vmess", config)?;
    }

    match network {
        "tcp" => {}
        "ws" => {
            use meow_transport::ws::{WsConfig, WsLayer};
            let ws_opts = config.get("ws-opts");
            let path = ws_opts
                .and_then(|o| o.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("/")
                .to_string();
            let host_header = ws_opts
                .and_then(|o| o.get("headers"))
                .and_then(|h| h.get("Host"))
                .and_then(|v| v.as_str())
                .map_or_else(|| server.to_string(), std::string::ToString::to_string);
            // `max-early-data` buffers caller writes until the upgrade
            // completes — clamped to the 2048-byte ceiling (the transport
            // layer re-clamps programmatic configs at connect; #648).
            let max_early_data = ws_max_early_data(ws_opts);
            let early_data_header_name = ws_opts
                .and_then(|o| o.get("early-data-header-name"))
                .and_then(|v| v.as_str())
                .map(std::string::ToString::to_string);
            let ws_cfg = WsConfig {
                path,
                host_header: Some(host_header),
                extra_headers: vec![],
                max_early_data,
                early_data_header_name,
            };
            let ws_layer =
                WsLayer::new(ws_cfg).map_err(|e| format!("vmess: ws layer error: {e}"))?;
            chain.push(Box::new(ws_layer));
        }
        _other => {
            return Err("vmess: unsupported network; valid values: tcp, ws".to_string());
        }
    }

    let adapter = meow_proxy::VmessAdapter::new(
        name,
        server,
        port,
        uuid_bytes,
        security,
        udp,
        chain,
        Arc::clone(dialer),
    )
    .with_coerced_alter_id(alter_id);
    #[cfg(feature = "mux")]
    let adapter = match parse_mux_options(name, config)? {
        Some(mux_options) => adapter.with_mux(mux_options),
        None => adapter,
    };
    #[cfg(not(feature = "mux"))]
    parse_mux_options(name, config)?;

    Ok(adapter)
}

mod groups;
#[cfg(feature = "hysteria2")]
mod hysteria2;
#[cfg(feature = "masque")]
mod masque;
#[cfg(test)]
mod tests;
#[cfg(feature = "wireguard")]
mod wireguard;

pub use groups::{
    parse_proxy_group, parse_proxy_group_lenient, parse_proxy_group_lenient_with_store,
    parse_proxy_group_with_store,
};
#[cfg(feature = "hysteria2")]
use hysteria2::parse_hysteria2;
#[cfg(feature = "masque")]
use masque::parse_masque_with_destination;
#[cfg(feature = "wireguard")]
use wireguard::parse_wireguard;
