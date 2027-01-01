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

/// Shape-only description for error messages so misfiled credential mappings are never echoed.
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

/// Reject leading zeros in quoted ports: ambiguous with mihomo's base-zero integer parsing.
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

pub struct WrappedProxy {
    adapter: Box<dyn ProxyAdapter>,
    hop: Option<DialerHop>,
    node_opts: meow_common::NodeDialerOpts,
}

struct DialerHop {
    dialer: Arc<dyn meow_proxy::dialer::TcpDialer>,
    endpoint: Option<(SmolStr, u16)>,
}

impl WrappedProxy {
    pub fn new(adapter: Box<dyn ProxyAdapter>) -> Self {
        Self {
            adapter,
            hop: None,
            node_opts: meow_common::NodeDialerOpts::default(),
        }
    }

    pub fn with_node_dialer_opts(mut self, opts: meow_common::NodeDialerOpts) -> Self {
        self.node_opts = opts;
        self
    }

    // Resolved per dial so live PATCH /configs globals take effect on the next dial.
    fn effective_dialer_opts(&self) -> meow_common::DialerOpts {
        meow_common::DialerOpts::resolve(&self.node_opts, &meow_common::global_dialer_opts())
    }

    // Uses validated adapter.addr() instead of re-parsing raw YAML (e.g., hysteria2 ports).
    fn dialing_through(mut self, dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>) -> Self {
        if !dialer.is_proxy() {
            return self;
        }
        let endpoint = self
            .adapter
            .addr()
            .rsplit_once(':')
            .and_then(|(raw_host, raw_port)| {
                let port = raw_port.parse::<u16>().ok().filter(|&p| p > 0)?;
                let host = raw_host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(raw_host);
                (!host.is_empty()).then(|| (SmolStr::from(host), port))
            });
        self.hop = Some(DialerHop {
            dialer: Arc::clone(dialer),
            endpoint,
        });
        self
    }
}

// Outlined so WrappedProxy setup and Arc<dyn Proxy> coercion compile once.
#[inline(never)]
fn wrap_leaf(
    adapter: Box<dyn ProxyAdapter>,
    node_opts: meow_common::NodeDialerOpts,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> Arc<dyn Proxy> {
    Arc::new(
        WrappedProxy::new(adapter)
            .with_node_dialer_opts(node_opts)
            .dialing_through(dialer),
    )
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
        // dialer_opts_scope replaces on nesting, so chained front hops install their own opts.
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

    // Forward so wrapped group-typed adapters do not hide PASS/PASS-RULE members.
    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        self.adapter.unwrap_proxy(metadata, touch)
    }

    fn dialer_hop(&self, metadata: &Metadata) -> Option<Arc<dyn Proxy>> {
        match &self.hop {
            Some(hop) => {
                let (host, port) = hop.endpoint.as_ref()?;
                hop.dialer.front_hop(
                    host,
                    *port,
                    self.adapter.dialer_hop_network(metadata.network),
                )
            }
            None => self.adapter.dialer_hop(metadata),
        }
    }

    fn has_configured_dialer(&self) -> bool {
        self.hop.is_some()
    }

    fn prime_udp_selection_shape(&self, metadata: &Metadata) -> Option<Option<Arc<dyn Proxy>>> {
        self.adapter.prime_udp_selection_shape(metadata)
    }

    fn dialer_front(&self) -> Option<Arc<dyn Proxy>> {
        match &self.hop {
            Some(hop) => hop.dialer.front_proxy(),
            None => self.adapter.dialer_front(),
        }
    }

    fn rematch_action(&self) -> Option<meow_common::RematchAction<'_>> {
        self.adapter.rematch_action()
    }

    fn dialer_hop_network(&self, flow: meow_common::Network) -> meow_common::Network {
        self.adapter.dialer_hop_network(flow)
    }

    fn terminal_is_local_resolution(&self, metadata: &Metadata) -> bool {
        self.adapter.terminal_is_local_resolution(metadata)
    }

    // Forward session flush so wrapped leaves do not hide their connection pools.
    fn reset_sessions(&self) {
        self.adapter.reset_sessions();
    }

    fn health(&self) -> &ProxyHealth {
        self.adapter.health()
    }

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

    // Fail closed for UDP when the chained leaf cannot carry UDP.
    fn is_dialer_proxy_non_transparent(&self) -> bool {
        self.hop.is_some() && !self.adapter.support_udp()
    }
}

// Per-node dialer opts (groups never call this; routing-mark 0 / empty interface-name mean unset).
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
            // Reject NUL bytes rather than normalizing: Linux SO_BINDTODEVICE truncates at NUL.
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

pub fn normalize_client_fingerprint(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("none") {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

// Absent/empty inherits global; "none" opts out except under REALITY (keep_none_literal) which falls back to Chrome.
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

pub(crate) fn parse_static_proxy(
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    resolver: Option<&meow_dns::ResolverSlot>,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
    direct_policy: Option<&meow_common::DirectPolicyCell>,
) -> std::result::Result<Arc<dyn Proxy>, StaticProxyError> {
    match (config.get("type").and_then(|v| v.as_str()), resolver) {
        (Some("direct"), Some(slot)) => {
            let name = config
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or("missing proxy name")?;
            let adapter = parse_direct(name, config, ipv6, Some(slot), direct_policy)?;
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
                direct_policy,
            )
        }
    }
}

// TrustTunnel failures must bind a dead placeholder rather than drop to DIRECT; kept when feature is off.
pub(crate) fn node_is_trusttunnel(config: &HashMap<String, serde_json::Value>) -> bool {
    config
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("trusttunnel"))
}

// Missing built-in SS plugin features must bind a dead placeholder rather than drop to DIRECT; kept when ss is off.
pub(crate) fn node_needs_missing_plugin(config: &HashMap<String, serde_json::Value>) -> bool {
    #[cfg(feature = "ss")]
    {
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

#[derive(Debug)]
pub(crate) struct StaticProxyError {
    class: StaticFailureClass,
    message: String,
    no_relay_fallback: bool,
}

impl StaticProxyError {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            class: StaticFailureClass::InvalidConfiguration,
            message: message.into(),
            no_relay_fallback: false,
        }
    }

    #[cfg(any(feature = "ss", feature = "tailscale"))]
    pub(crate) fn unchainable(message: impl Into<String>) -> Self {
        Self {
            class: StaticFailureClass::InvalidConfiguration,
            message: message.into(),
            no_relay_fallback: true,
        }
    }

    fn build_gap(message: impl Into<String>) -> Self {
        Self {
            class: StaticFailureClass::BuildGap,
            message: message.into(),
            no_relay_fallback: false,
        }
    }

    pub(crate) fn no_relay_fallback(&self) -> bool {
        self.no_relay_fallback
    }

    pub(crate) fn class(&self) -> StaticFailureClass {
        self.class
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    pub(crate) fn into_message(self) -> String {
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
        // Masque failures must fail closed to a placeholder rather than drop to DIRECT; kept when feature is off.
        Some(AdapterType::Masque)
    } else {
        None
    }
}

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
        "tuic" => AdapterType::Tuic,
        "vmess" => AdapterType::Vmess,
        "snell" => AdapterType::Snell,
        "wireguard" | "WireGuard" => AdapterType::WireGuard,
        "masque" => AdapterType::Masque,
        "tailscale" => AdapterType::Tailscale,
        "rematch" => AdapterType::Rematch,
        "dns" => AdapterType::Dns,
        "reject" => AdapterType::Reject,
        "reject-drop" => AdapterType::RejectDrop,
        // Unknown and failed direct nodes use Unavailable so relay will not treat a dead hop as transparent.
        _ => AdapterType::Unavailable,
    }
}

/// True if this SS node would spawn an external SIP003 executable via Command::new.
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

/// True if SS plugin-opts specifies a filesystem cert/key path instead of inline PEM.
pub fn node_has_plugin_cert_path(config: &HashMap<String, serde_json::Value>) -> bool {
    #[cfg(feature = "ss")]
    {
        if config.get("type").and_then(|v| v.as_str()) != Some("ss") {
            return false;
        }
        let Some(opts) = config.get("plugin-opts") else {
            return false;
        };
        plugin_opts_has_cert_path(opts)
    }
    #[cfg(not(feature = "ss"))]
    {
        let _ = config;
        false
    }
}

pub fn parse_proxy_provider_node(
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    allow_external_plugin: bool,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_provider_node_with_fp(config, ipv6, allow_external_plugin, dialer, None, None)
}

pub(crate) fn parse_proxy_provider_node_with_fp_typed(
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    allow_external_plugin: bool,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
    direct_policy: Option<&meow_common::DirectPolicyCell>,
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
    parse_proxy_with_dialer_and_fp_typed(
        config,
        dialer,
        ipv6,
        global_client_fingerprint,
        dns_cell,
        direct_policy,
    )
}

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
        None,
    )
    .map_err(StaticProxyError::into_message)
}

pub fn parse_proxy_with_dialer(
    config: &HashMap<String, serde_json::Value>,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    ipv6: bool,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_with_dialer_and_fp(config, dialer, ipv6, None, None)
}

pub(crate) fn parse_proxy_with_dialer_and_fp_typed(
    config: &HashMap<String, serde_json::Value>,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    ipv6: bool,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
    direct_policy: Option<&meow_common::DirectPolicyCell>,
) -> std::result::Result<Arc<dyn Proxy>, StaticProxyError> {
    let name = config
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or("missing proxy name")?;
    let proxy_type = config
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or("missing proxy type")?;
    // Dispatch before parse_node_dialer_opts: rematch is a control outbound and warn-ignores socket options.
    if proxy_type == "rematch" {
        reject_unthreaded_dialer(name, "rematch", dialer)?;
        let adapter = parse_rematch(name, config)?;
        return Ok(Arc::new(WrappedProxy::new(Box::new(adapter))));
    }
    // Dispatch before parse_node_dialer_opts: dns is a local resolver and warn-ignores socket/dialer options.
    if proxy_type == "dns" {
        reject_unthreaded_dialer(name, "dns", dialer)?;
        let adapter = parse_dns_node(name, config, dns_cell)?;
        return Ok(Arc::new(WrappedProxy::new(Box::new(adapter))));
    }
    // Dispatch before parse_node_dialer_opts: reject / reject-drop open no sockets.
    if matches!(proxy_type, "reject" | "reject-drop") {
        if name.is_empty() {
            return Err(format!("{proxy_type} node requires a `name`").into());
        }
        reject_unthreaded_dialer(name, proxy_type, dialer)?;
        warn_ignored_transport_keys(
            name,
            proxy_type,
            "the leaf opens no sockets and owns no transport",
            config,
        );
        let adapter = meow_proxy::RejectAdapter::named(name, proxy_type == "reject-drop");
        return Ok(Arc::new(WrappedProxy::new(Box::new(adapter))));
    }
    let node_opts = parse_node_dialer_opts(config, name)?;
    let _ = global_client_fingerprint;

    match proxy_type {
        #[cfg(feature = "trusttunnel")]
        "trusttunnel" => {
            parse_trusttunnel(name, config, dialer, node_opts, global_client_fingerprint)
        }
        #[cfg(feature = "ss")]
        "ss" => {
            // Check missing built-in plugin feature before field validation so BuildGap stays independent of other field errors.
            if let Some(plugin_name) = config.get("plugin").and_then(|v| v.as_str()) {
                let plugin_name = plugin_name.trim();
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
                .map(str::trim)
                .filter(|s| !s.is_empty())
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
            let udp = match config.get("udp") {
                None | Some(serde_json::Value::Null) => false,
                Some(serde_json::Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(StaticProxyError::invalid(
                        "ss: `udp` must be a boolean".to_string(),
                    ));
                }
            };
            // Non-string plugin is malformed; null means unset (mihomo parity).
            let plugin = match config.get("plugin") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => {
                    let s = value
                        .as_str()
                        .ok_or("ss: `plugin` must be a string")?
                        .trim();
                    if s.is_empty() {
                        None
                    } else {
                        Some(s)
                    }
                }
            };
            let raw_plugin_opts = match config.get("plugin-opts") {
                None | Some(serde_json::Value::Null) => None,
                Some(opts) => {
                    if plugin.is_none() {
                        tracing::warn!(
                            "ss[{name}]: `plugin-opts` is set without `plugin`, ignored"
                        );
                        None
                    } else {
                        Some(
                            serialize_and_confine_plugin_opts(opts)
                                .map_err(StaticProxyError::invalid)?,
                        )
                        .flatten()
                    }
                }
            };
            let client_fingerprint =
                resolve_node_client_fingerprint(config, "ss", global_client_fingerprint, false)?;

            // Bail before adapter construction: external plugins spawn a local subprocess over loopback and ignore dialer-proxy.
            if dialer.is_proxy() && is_external_sip003_plugin(plugin) {
                return Err(StaticProxyError::unchainable(format!(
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
            // Suppress external plugin process spawning during offline validation or dry-run parses.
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
                raw_plugin_opts.as_deref(),
                client_fingerprint.as_deref(),
                Arc::clone(dialer),
            )
            .map_err(|e| format!("ss: {e}"))?;
            #[cfg(feature = "mux")]
            if let Some(mux_options) = parse_mux_options(name, config)? {
                // muxcool uses VLESS/VMess CommandMux and has no signaling in Shadowsocks.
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
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        #[cfg(feature = "trojan")]
        "trojan" => {
            let server = config
                .get("server")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("missing server")?;
            let port = required_port(config, "trojan")?;
            let password = config
                .get("password")
                .and_then(|v| v.as_str())
                .ok_or("missing password")?;
            reject_unsupported_fields(
                config,
                "trojan",
                &[
                    "fingerprint",
                    "cert-fingerprint",
                    "ca",
                    "ca-str",
                    "certificate",
                    "private-key",
                    "reality-opts",
                ],
            )?;
            let sni = config.get("sni").and_then(|v| v.as_str()).unwrap_or("");
            let skip_verify = parse_optional_bool(config, "skip-cert-verify", "trojan", false)?;
            let udp = parse_optional_bool(config, "udp", "trojan", false)?;
            let alpn = parse_optional_alpn(config, "trojan")?;
            let client_fingerprint = resolve_node_client_fingerprint(
                config,
                "trojan",
                global_client_fingerprint,
                false,
            )?;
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
            tls_cfg.alpn = default_transport_alpn(network, alpn);
            tls_cfg.fingerprint = client_fingerprint;
            apply_ech_request(&mut tls_cfg, read_ech_request("trojan", config)?);
            let tls_layer = meow_transport::tls::TlsLayer::new(&tls_cfg)
                .map_err(|e| format!("trojan: TLS layer error: {e}"))?;
            let mut chain = TransportChain::empty();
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
                // muxcool uses VLESS/VMess CommandMux; Trojan CommandMux (0x7f) is smux.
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
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        #[cfg(feature = "vless")]
        "vless" => {
            let adapter = parse_vless(name, config, dialer, global_client_fingerprint)?;
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        "http" => {
            let adapter = parse_http(name, config, dialer)?;
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        "socks5" => {
            let adapter = parse_socks5(name, config, dialer)?;
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        "direct" => {
            reject_unthreaded_dialer(name, "direct", dialer)?;
            let adapter = parse_direct(name, config, ipv6, None, direct_policy)?;
            Ok(Arc::new(
                WrappedProxy::new(Box::new(adapter)).with_node_dialer_opts(node_opts),
            ))
        }
        #[cfg(feature = "anytls")]
        "anytls" => {
            let adapter = parse_anytls(name, config, global_client_fingerprint)?;
            let adapter = if dialer.is_proxy() {
                adapter.with_dialer(Arc::clone(dialer))
            } else {
                adapter
            };
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        #[cfg(feature = "hysteria2")]
        "hysteria2" => {
            // Do not gate dialer-proxy on supports_udp() at parse time: unresolved group fronts report false; UDP-less fronts fail closed at dial.
            let adapter = parse_hysteria2(name, config, dialer)?;
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        #[cfg(feature = "tuic")]
        "tuic" => {
            let adapter = parse_tuic(name, config, dialer)?;
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        #[cfg(feature = "vmess")]
        "vmess" => {
            let adapter = parse_vmess(name, config, dialer, global_client_fingerprint)?;
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        #[cfg(feature = "snell")]
        "snell" => {
            let adapter = parse_snell(name, config, dialer)?;
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        #[cfg(feature = "wireguard")]
        "wireguard" | "WireGuard" => {
            let adapter = parse_wireguard_with_destination(name, config, dns_cell)?;
            // Do not gate dialer-proxy on supports_udp() at parse time: unresolved group fronts report false; UDP-less fronts fail closed at dial.
            let adapter = if dialer.is_proxy() {
                adapter.with_dialer(Arc::clone(dialer))
            } else {
                adapter
            };
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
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
        #[cfg(not(feature = "tuic"))]
        "tuic" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "tuic",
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
        #[cfg(feature = "masque")]
        "masque" => {
            let adapter = parse_masque_with_destination(name, config, dns_cell)?;
            let adapter = if dialer.is_proxy() {
                adapter.with_dialer(Arc::clone(dialer))
            } else {
                adapter
            };
            Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
        }
        #[cfg(not(feature = "masque"))]
        "masque" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "masque",
        ))),
        #[cfg(feature = "tailscale")]
        "tailscale" => parse_tailscale_standalone(name, config, dialer, node_opts, dns_cell),
        #[cfg(not(feature = "tailscale"))]
        "tailscale" => Err(StaticProxyError::build_gap(feature_gated_proxy_type(
            "tailscale",
        ))),
        // Surface exact-spelling rule for TrustTunnel case/whitespace variants instead of generic unsupported type.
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

pub fn parse_proxy_with_dialer_and_fp(
    config: &HashMap<String, serde_json::Value>,
    dialer: &std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>,
    ipv6: bool,
    global_client_fingerprint: Option<&str>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_with_dialer_and_fp_typed(
        config,
        dialer,
        ipv6,
        global_client_fingerprint,
        dns_cell,
        None,
    )
    .map_err(StaticProxyError::into_message)
}

// Depth counter suppressing external SIP003 plugin spawns during nested dry-run validation parses.
#[cfg(feature = "ss")]
thread_local! {
    static PLUGIN_SPAWN_DRY_RUN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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

// Feature-gated built-in plugins stay non-external when compiled out so they fail with missing-feature rather than spawning.
#[cfg(feature = "ss")]
fn is_external_sip003_plugin(plugin: Option<&str>) -> bool {
    plugin
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .is_some_and(|p| {
            !meow_proxy::shadowsocks_adapter::is_builtin_sip003_plugin(p)
                && meow_proxy::shadowsocks_adapter::missing_plugin_feature(p).is_none()
        })
}

pub fn check_rematch_node(
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<(), String> {
    let name = config
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or("rematch node requires a `name`")?;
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

// Mihomo C.Dns ignores all options except name.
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

fn warn_ignored_transport_keys(
    name: &str,
    proxy_type: &str,
    reason: &str,
    config: &HashMap<String, serde_json::Value>,
) {
    for key in [
        "dialer-proxy",
        "routing-mark",
        "interface-name",
        "ip-version",
        "tfo",
        "mptcp",
    ] {
        if config.get(key).is_some_and(|v| !v.is_null()) {
            tracing::warn!("proxy '{name}': `{key}` is ignored on type: {proxy_type} — {reason}");
        }
    }
}

// None dns_cell leaves the leaf unbound (SERVFAIL) rather than falling back to an upstream.
fn parse_dns_node(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<meow_proxy::DnsAdapter, String> {
    check_dns_node(config)?;
    warn_ignored_transport_keys(
        name,
        "dns",
        "the leaf answers locally and owns no transport",
        config,
    );
    let cell = dns_cell
        .cloned()
        .unwrap_or_else(meow_dns::new_dns_outbound_cell);
    Ok(meow_proxy::DnsAdapter::new(name, cell))
}

fn parse_rematch(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<meow_proxy::RematchAdapter, String> {
    check_rematch_node(config)?;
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

// Preserves exact string bytes without trimming ("" explicitly clears the field).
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

// Fail closed instead of silently dropping dialer-proxy when the adapter does not thread a TcpDialer.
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

#[cfg(not(all(
    feature = "ss",
    feature = "trojan",
    feature = "vless",
    feature = "anytls",
    feature = "hysteria2",
    feature = "tuic",
    feature = "vmess",
    feature = "snell",
    feature = "trusttunnel",
    feature = "wireguard",
    feature = "masque",
    feature = "tailscale"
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

    let version = match config.get("version") {
        None => SnellVersion::V4,
        Some(v) => {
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

    let obfs = match config.get("obfs-opts") {
        None | Some(serde_json::Value::Null) => SnellObfs::None,
        Some(serde_json::Value::Object(opts)) => {
            let mode = opts
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("off")
                .to_ascii_lowercase();
            let host = opts
                .get("host")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(|| server.to_string(), std::string::ToString::to_string);
            match mode.as_str() {
                "off" | "none" | "" => SnellObfs::None,
                "http" | "tls" => {
                    // Reject injectable bytes before host lands in HTTP Host header or TLS SNI.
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
        }
        Some(_) => {
            return Err(format!("snell[{name}]: obfs-opts must be a mapping"));
        }
    };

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

#[inline(never)]
pub(super) fn parse_optional_bool(
    config: &HashMap<String, serde_json::Value>,
    key: &str,
    proto: &str,
    default: bool,
) -> std::result::Result<bool, String> {
    match config.get(key) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{proto}: '{key}' must be a boolean")),
    }
}

#[inline(never)]
pub(super) fn reject_unsupported_fields(
    config: &HashMap<String, serde_json::Value>,
    proto: &str,
    fields: &[&str],
) -> std::result::Result<(), String> {
    for field in fields {
        let nonempty = config.get(*field).is_some_and(|v| match v {
            serde_json::Value::Null => false,
            serde_json::Value::String(s) => !s.trim().is_empty(),
            serde_json::Value::Array(a) => !a.is_empty(),
            serde_json::Value::Object(m) => !m.is_empty(),
            _ => true,
        });
        if nonempty {
            return Err(format!(
                "{proto}: this adapter does not implement the '{field}' policy"
            ));
        }
    }
    Ok(())
}

#[cfg(any(feature = "trojan", feature = "vless"))]
#[inline(never)]
fn parse_optional_alpn(
    config: &HashMap<String, serde_json::Value>,
    proto: &str,
) -> std::result::Result<Vec<String>, String> {
    match config.get("alpn") {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::Array(values)) => values
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| format!("{proto}: alpn entries must be non-empty strings"))
            })
            .collect(),
        Some(_) => Err(format!("{proto}: alpn must be a string list")),
    }
}

fn parse_http(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<HttpAdapter, String> {
    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("http: missing server")?;
    let port = required_port(config, "http")?;
    reject_unsupported_fields(
        config,
        "http",
        &[
            "fingerprint",
            "cert-fingerprint",
            "ca",
            "ca-str",
            "certificate",
            "private-key",
            "reality-opts",
            "client-fingerprint",
            "alpn",
        ],
    )?;
    let tls = parse_optional_bool(config, "tls", "http", false)?;
    let skip_cert_verify = parse_optional_bool(config, "skip-cert-verify", "http", false)?;

    let username = config.get("username").and_then(|v| v.as_str());
    let password = config.get("password").and_then(|v| v.as_str());
    let auth = match (username, password) {
        (Some(u), Some(p)) => Some((u.to_string(), p.to_string())),
        (None, None) => None,
        _ => {
            return Err("http: both 'username' and 'password' must be set, or neither".to_string());
        }
    };

    let extra_headers: Vec<(String, String)> = match config.get("headers") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Object(m)) => {
            if m.len() > meow_transport::MAX_EXTRA_HEADERS {
                return Err(format!(
                    "http[{name}]: headers has {} entries (max {})",
                    m.len(),
                    meow_transport::MAX_EXTRA_HEADERS
                ));
            }
            let mut out = Vec::with_capacity(m.len());
            for (k, v) in m {
                let val = v
                    .as_str()
                    .ok_or_else(|| format!("http[{name}]: headers.{k} must be a string"))?;
                out.push((k.clone(), val.to_string()));
            }
            HttpAdapter::validate_extra_headers(&out).map_err(|e| format!("http[{name}]: {e}"))?;
            out
        }
        Some(_) => return Err(format!("http[{name}]: headers must be a mapping")),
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
        let sni = config
            .get("sni")
            .or_else(|| config.get("servername"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(server);
        let mut tls_cfg = meow_transport::tls::TlsConfig {
            skip_cert_verify,
            ..meow_transport::tls::TlsConfig::new(sni)
        };
        apply_ech_request(&mut tls_cfg, ech);
        adapter = adapter
            .with_tls_config(&tls_cfg)
            .map_err(|e| format!("http: TLS layer error: {e}"))?;
    }
    Ok(adapter)
}

fn parse_socks5(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn meow_proxy::dialer::TcpDialer>,
) -> std::result::Result<Socks5Adapter, String> {
    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("socks5: missing server")?;
    let port = required_port(config, "socks5")?;
    reject_unsupported_fields(
        config,
        "socks5",
        &[
            "fingerprint",
            "cert-fingerprint",
            "ca",
            "ca-str",
            "certificate",
            "private-key",
            "reality-opts",
            "client-fingerprint",
            "alpn",
        ],
    )?;
    let tls = parse_optional_bool(config, "tls", "socks5", false)?;
    let skip_cert_verify = parse_optional_bool(config, "skip-cert-verify", "socks5", false)?;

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

    let udp = parse_optional_bool(config, "udp", "socks5", false)?;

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
        let sni = config
            .get("sni")
            .or_else(|| config.get("servername"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(server);
        let mut tls_cfg = meow_transport::tls::TlsConfig {
            skip_cert_verify,
            ..meow_transport::tls::TlsConfig::new(sni)
        };
        apply_ech_request(&mut tls_cfg, ech);
        adapter = adapter
            .with_tls_config(&tls_cfg)
            .map_err(|e| format!("socks5: TLS layer error: {e}"))?;
    }
    Ok(adapter)
}

fn parse_direct(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    ipv6: bool,
    direct_slot: Option<&meow_dns::ResolverSlot>,
    direct_policy: Option<&meow_common::DirectPolicyCell>,
) -> std::result::Result<DirectAdapter, String> {
    use meow_common::DnsMode;
    use meow_dns::Resolver;
    use meow_trie::DomainTrie;
    use std::net::{IpAddr, SocketAddr};

    let mut adapter = DirectAdapter::named(name);
    if let Some(policy) = direct_policy {
        adapter = adapter.with_direct_policy(policy.clone());
    }

    if let Some(v) = config.get("connect-timeout") {
        let secs = v.as_u64().ok_or_else(|| {
            format!("direct[{name}]: connect-timeout must be a non-negative integer (seconds)")
        })?;
        // Prevent Instant + Duration overflow in tokio::time::timeout.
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
        adapter = adapter.with_direct_resolver_slot(Arc::clone(slot));
    }

    Ok(adapter)
}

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
    let nonempty = |field: &str| {
        config.get(field).is_some_and(|value| match value {
            serde_json::Value::Null => false,
            serde_json::Value::String(text) => !text.is_empty(),
            serde_json::Value::Array(list) => !list.is_empty(),
            serde_json::Value::Object(map) => !map.is_empty(),
            _ => true,
        })
    };
    // Fail closed on unimplemented TLS policies instead of weakening security.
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
        // quiche cannot shape ClientHello (uTLS) or separate SNI from verify hostname.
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
    // H3 uses quiche (no uTLS), so skip global-client-fingerprint.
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
    // Absent/zero pool fields keep Options::new defaults rather than disabling pooling.
    if max_connections != 0 {
        options.max_connections = max_connections;
    }
    if min_streams != 0 {
        options.min_streams = min_streams;
    }
    if max_streams != 0 {
        if max_connections == 0 && min_streams == 0 {
            // Mihomo's legacy max-streams-only mode is unbounded upstream; map to a bounded pool.
            options.max_connections = 16;
            options.min_streams = max_streams;
            tracing::warn!(
                name,
                max_connections = options.max_connections,
                min_streams = options.min_streams,
                "trusttunnel: legacy pool is unbounded upstream; using bounded pool"
            );
        } else {
            options.max_streams = max_streams;
        }
    }
    options.max_streams = options.max_streams.max(options.min_streams);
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
    Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
}

#[cfg(feature = "anytls")]
fn parse_anytls(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    global_client_fingerprint: Option<&str>,
) -> std::result::Result<meow_proxy::AnytlsAdapter, String> {
    let server = config
        .get("server")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("anytls[{name}]: missing server"))?;
    let port = required_port(config, &format!("anytls[{name}]"))?;
    let password = config
        .get("password")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("anytls[{name}]: missing password"))?;
    let sni = config.get("sni").and_then(|v| v.as_str());
    let proto = format!("anytls[{name}]");
    let skip_cert_verify = parse_optional_bool(config, "skip-cert-verify", &proto, false)?;
    let udp = parse_optional_bool(config, "udp", &proto, false)?;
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
    let defaults = meow_proxy::AnytlsPoolOptions::default();
    let parse_pool_duration = |field: &str, default: std::time::Duration| match config.get(field) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(value) => {
            let secs = value.as_u64().ok_or_else(|| {
                format!("anytls[{name}]: {field} must be a non-negative integer (seconds)")
            })?;
            if secs > meow_common::MAX_DURATION_SECS {
                return Err(format!(
                    "anytls[{name}]: {field} {secs}s exceeds the {}s ceiling",
                    meow_common::MAX_DURATION_SECS
                ));
            }
            if secs == 0 {
                Ok(default)
            } else {
                Ok(std::time::Duration::from_secs(secs))
            }
        }
    };
    const MAX_ANYTLS_MIN_IDLE_SESSIONS: usize = 64;
    let min_idle_sessions = match config.get("min-idle-session") {
        None | Some(serde_json::Value::Null) => defaults.min_idle_sessions,
        Some(value) => {
            let raw = value.as_u64().ok_or_else(|| {
                format!("anytls[{name}]: min-idle-session must be a non-negative integer")
            })?;
            let parsed = usize::try_from(raw).map_err(|_| {
                format!("anytls[{name}]: min-idle-session {raw} exceeds usize::MAX")
            })?;
            if parsed > MAX_ANYTLS_MIN_IDLE_SESSIONS {
                return Err(format!(
                    "anytls[{name}]: min-idle-session {parsed} exceeds ceiling {MAX_ANYTLS_MIN_IDLE_SESSIONS}"
                ));
            }
            parsed
        }
    };
    let disable_reuse = match config.get("disable-reuse") {
        None | Some(serde_json::Value::Null) => defaults.disable_reuse,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("anytls[{name}]: disable-reuse must be a boolean"))?,
    };
    let pool = meow_proxy::AnytlsPoolOptions {
        check_interval: parse_pool_duration(
            "idle-session-check-interval",
            defaults.check_interval,
        )?,
        idle_timeout: parse_pool_duration("idle-session-timeout", defaults.idle_timeout)?,
        min_idle_sessions,
        disable_reuse,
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
    meow_proxy::AnytlsAdapter::new_with_options(name, server, port, password, &options, pool, udp)
}

// Fail closed on ECH/mTLS options that would silently weaken security.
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

pub(crate) fn parse_lb_strategy(strategy: Option<&str>) -> std::result::Result<LbStrategy, String> {
    match strategy.unwrap_or("round-robin") {
        "round-robin" => Ok(LbStrategy::RoundRobin),
        // Upstream maps "" to consistent-hashing, while absent defaults to round-robin.
        "" | "consistent-hashing" => Ok(LbStrategy::ConsistentHashing),
        other => Err(format!(
            "load-balance: unknown strategy '{other}'; valid values: \
             'round-robin' (default), 'consistent-hashing'. \
             (upstream also rejects via errStrategy — Class A ADR-0002)"
        )),
    }
}

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
fn ws_invalid<T>(
    protocol: &str,
    field: &str,
    reason: &str,
) -> std::result::Result<T, StaticProxyError> {
    Err(StaticProxyError::invalid(format!(
        "{protocol}: {field} {reason}"
    )))
}

#[cfg(feature = "trojan")]
fn trojan_ws_invalid<T>(field: &str, reason: &str) -> std::result::Result<T, StaticProxyError> {
    ws_invalid("trojan", field, reason)
}

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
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

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
fn valid_http_header_value(value: &str) -> bool {
    value.chars().all(|ch| ch == '\t' || !ch.is_control())
}

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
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

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
fn validate_ws_path(protocol: &str, path: &str) -> std::result::Result<(), StaticProxyError> {
    const FIELD: &str = "ws-opts.path";
    if path.is_empty() || !path.starts_with('/') || path.starts_with("//") {
        return ws_invalid(
            protocol,
            FIELD,
            "must be an origin-form request target starting with `/`",
        );
    }
    if path.contains('#') {
        return ws_invalid(protocol, FIELD, "must not contain a URI fragment");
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
        return ws_invalid(
            protocol,
            FIELD,
            "must contain only valid HTTP URI characters",
        );
    }
    if !valid_percent_escapes(path) {
        return ws_invalid(protocol, FIELD, "contains an invalid percent escape");
    }

    // Validate with a dummy base URL after lexical checks; never echo path in errors.
    let base = url::Url::parse("http://ws.invalid").expect("static base URL");
    let parsed = base.join(path).map_err(|_| {
        StaticProxyError::invalid(format!(
            "{protocol}: ws-opts.path is not a valid HTTP request target"
        ))
    })?;
    if parsed.host_str() != Some("ws.invalid") {
        return ws_invalid(protocol, FIELD, "must stay in origin form");
    }
    if let Some(query) = parsed.query() {
        let has_ed_key = url::form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key == "ed");
        if has_ed_key {
            return ws_invalid(
                protocol,
                FIELD,
                "uses the deferred `ed` URL shorthand; configure ws-opts.max-early-data instead",
            );
        }
    }
    Ok(())
}

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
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

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
fn valid_authority_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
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

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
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

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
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

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
fn parse_ws_options(
    protocol: &str,
    sni_field: &str,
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
        Some(_) => return ws_invalid(protocol, "ws-opts", "must be a mapping"),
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
                "unknown {protocol} ws-opts key ignored"
            );
        }
    }

    let path = match opts.get("path") {
        None => "/".to_owned(),
        Some(serde_json::Value::String(path)) => path.clone(),
        Some(_) => return ws_invalid(protocol, "ws-opts.path", "must be a string"),
    };
    validate_ws_path(protocol, &path)?;

    let mut host_header = None;
    let mut extra_headers = Vec::new();
    let mut seen_headers = std::collections::HashSet::new();
    if let Some(headers_value) = opts.get("headers") {
        let serde_json::Value::Object(headers) = headers_value else {
            return ws_invalid(
                protocol,
                "ws-opts.headers",
                "must be a string-to-string mapping",
            );
        };
        for (header_name, header_value) in headers {
            if !valid_http_header_name(header_name) {
                return ws_invalid(
                    protocol,
                    "ws-opts.headers",
                    "contains an invalid HTTP header name",
                );
            }
            let lower = header_name.to_ascii_lowercase();
            if !seen_headers.insert(lower.clone()) {
                return ws_invalid(
                    protocol,
                    "ws-opts.headers",
                    "contains case-insensitive duplicate header names",
                );
            }
            let serde_json::Value::String(value) = header_value else {
                return ws_invalid(protocol, "ws-opts.headers", "values must be strings");
            };
            if !valid_http_header_value(value) {
                return ws_invalid(
                    protocol,
                    "ws-opts.headers",
                    "contains an invalid HTTP header value",
                );
            }
            if lower == "host" {
                host_header = Some(value.clone());
            } else {
                if reserved_ws_header(&lower) {
                    return ws_invalid(
                        protocol,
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
                return ws_invalid(
                    protocol,
                    "ws-opts.max-early-data",
                    "must be a non-negative integer",
                );
            }
            ws_max_early_data(Some(
                &serde_json::json!({ "max-early-data": value.clone() }),
            ))
        }
        Some(_) => {
            return ws_invalid(
                protocol,
                "ws-opts.max-early-data",
                "must be a non-negative integer",
            )
        }
    };

    let early_data_header_name = match opts.get("early-data-header-name") {
        None => "Sec-WebSocket-Protocol".to_owned(),
        Some(serde_json::Value::String(header)) => header.clone(),
        Some(_) => {
            return ws_invalid(
                protocol,
                "ws-opts.early-data-header-name",
                "must be a string",
            )
        }
    };
    let early_lower = early_data_header_name.to_ascii_lowercase();
    if !valid_http_header_name(&early_data_header_name) {
        return ws_invalid(
            protocol,
            "ws-opts.early-data-header-name",
            "must be a valid non-empty HTTP header name",
        );
    }
    if early_lower == "host"
        || (reserved_ws_header(&early_lower) && early_lower != "sec-websocket-protocol")
    {
        return ws_invalid(
            protocol,
            "ws-opts.early-data-header-name",
            "must not use Host, a reserved WebSocket header, or a message-framing header",
        );
    }
    if seen_headers.contains(&early_lower) {
        return ws_invalid(
            protocol,
            "ws-opts.early-data-header-name",
            "conflicts with a user-supplied header of the same name",
        );
    }

    for key in ["v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"] {
        if let Some(value) = opts.get(key) {
            let field = format!("ws-opts.{key}");
            let Some(enabled) = value.as_bool() else {
                return ws_invalid(protocol, &field, "must be boolean");
            };
            if enabled {
                return ws_invalid(
                    protocol,
                    &field,
                    "selects a deferred HTTPUpgrade wire mode that is not implemented",
                );
            }
        }
    }

    // Authority-validate the final Host (explicit or SNI/server fallback) to prevent header/URI injection.
    let default_host_source = if sni.is_empty() { server } else { sni };
    let (host_header, host_field) = match host_header {
        Some(host) => (host, "ws-opts.headers.Host"),
        None => (
            bracketed_host_if_ipv6(default_host_source),
            if sni.is_empty() { "server" } else { sni_field },
        ),
    };
    if !valid_http_authority(&host_header) {
        return ws_invalid(
            protocol,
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
fn parse_trojan_ws_options(
    name: &str,
    ws_opts: Option<&serde_json::Value>,
    server: &str,
    sni: &str,
) -> std::result::Result<meow_transport::ws::WsConfig, StaticProxyError> {
    parse_ws_options("trojan", "sni", name, ws_opts, server, sni)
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

    if server.len() > 255 {
        let preview_end = server
            .char_indices()
            .map(|(i, ch)| i + ch.len_utf8())
            .take_while(|&end| end <= 20)
            .last()
            .unwrap_or(0);
        return Err(format!(
            "vless: server '{}…' domain is {} bytes; max 255 \
             (would be silently truncated — wrong destination, no diagnostic)",
            &server[..preview_end],
            server.len()
        )
        .into());
    }

    let udp = parse_optional_bool(config, "udp", "vless", false)?;
    let tls = parse_optional_bool(config, "tls", "vless", false)?;
    let skip_cert_verify = parse_optional_bool(config, "skip-cert-verify", "vless", false)?;
    let servername = config
        .get("servername")
        .and_then(|v| v.as_str())
        .unwrap_or(server)
        .to_string();
    let network = config
        .get("network")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let alpn: Vec<String> = if network == "xhttp" {
        normalize_xhttp_alpn(parse_optional_alpn(config, "vless")?)?
    } else {
        config
            .get("alpn")
            .and_then(serde_json::Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(|v| v.as_str().map(std::string::ToString::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };

    let reality = parse_vless_reality_opts(name, config)?;
    // Under REALITY, explicit "none" stays literal so HelloProfile falls back to Chrome.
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

    let encryption = config
        .get("encryption")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    #[cfg(feature = "vless-encryption")]
    let vless_encryption = parse_vless_encryption(encryption)?;
    #[cfg(not(feature = "vless-encryption"))]
    parse_vless_encryption(encryption)?;

    let flow_str = config.get("flow").and_then(|v| v.as_str()).unwrap_or("");

    let flow: Option<VlessFlow> = match flow_str {
        "" => None,

        "xtls-rprx-vision" => {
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
            return Err(format!(
                "vless: flow '{flow_str}' is deprecated and insecure; \
                 use `flow: xtls-rprx-vision` instead. \
                 (upstream: adapter/outbound/vless.go accepts this; we reject — Class A ADR-0002)"
            )
            .into());
        }

        other => {
            return Err(format!(
                "vless: unknown flow '{other}'; valid values: '' or 'xtls-rprx-vision'. \
                 (upstream: ignores unknown flows; we reject — Class A ADR-0002)"
            )
            .into());
        }
    };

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

    #[cfg(feature = "vless-encryption")]
    let has_vless_encryption = vless_encryption.is_some();
    #[cfg(not(feature = "vless-encryption"))]
    let has_vless_encryption = false;
    if !tls && !has_vless_encryption && flow.is_none() && network != "grpc" && network != "h2" {
        tracing::warn!(
            proxy = %name,
            "vless: tls is false and no TLS-enforcing transport is set; \
             traffic will be plaintext (correct destination, absent crypto). \
             Set `tls: true` to encrypt. (Class B divergence — upstream is silent)"
        );
    }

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

    let ech = read_ech_request("vless", config)?;
    if ech.required && !tls {
        return Err(
            "vless: ech-opts.enable requires tls: true; refusing to dial without Encrypted Client Hello"
                .into(),
        );
    }

    let mut chain = TransportChain::empty();
    let use_h3 = network == "xhttp" && alpn == ["h3"];
    #[cfg(feature = "xhttp-h3")]
    let mut h3 = None;

    if use_h3 {
        if !tls || reality.is_some() {
            return Err("vless: xhttp HTTP/3 requires TLS without REALITY".into());
        }
        #[cfg(not(feature = "xhttp-h3"))]
        return Err(StaticProxyError::build_gap(
            "vless: xhttp HTTP/3 requires the `xhttp-h3` Cargo feature",
        ));
        #[cfg(feature = "xhttp-h3")]
        {
            use meow_proxy::xhttp_h3::{XhttpH3Config, XhttpH3Layer};
            // mihomo's QUIC dial uses ToStdConfig, without a uTLS profile.
            if client_fingerprint.is_some() {
                tracing::warn!(proxy = %name, "vless: xhttp HTTP/3 uses native QUIC TLS, ignoring client-fingerprint");
            }
            for key in [
                "fingerprint",
                "name-cert-verify",
                "certificate",
                "private-key",
            ] {
                if config
                    .get(key)
                    .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
                {
                    return Err(format!("vless: xhttp HTTP/3 cannot honor {key}").into());
                }
            }
            let xhttp = parse_vless_xhttp_config(config, server, &servername, tls)?;
            meow_transport::xhttp::validate_config(&xhttp).map_err(|e| format!("vless: {e}"))?;
            let options = XhttpH3Config {
                xhttp,
                host: server.to_owned(),
                port,
                server_name: if servername.is_empty() {
                    server.to_owned()
                } else {
                    servername.clone()
                },
                skip_cert_verify,
                additional_roots: Vec::new(),
                dialer: dialer.is_proxy().then(|| Arc::clone(dialer)),
            };
            let layer = if ech.required {
                XhttpH3Layer::new_with_ech(options, ech.config)
            } else {
                XhttpH3Layer::new(options)
            }
            .map_err(|e| format!("vless: xhttp HTTP/3: {e}"))?;
            h3 = Some(Box::new(layer));
        }
    } else if tls {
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

        // REALITY uses a cover SNI, so ECH does not apply.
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
    }

    match network {
        "tcp" => {}
        "ws" => {
            use meow_transport::ws::WsLayer;
            let ws_opts = config.get("ws-opts");
            let ws_cfg =
                parse_ws_options("vless", "servername", name, ws_opts, server, &servername)?;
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
            // Mihomo's gun transport sets gRPC :authority to servername (falling back to server).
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
            // Empty host list violates H2Layer's non-empty invariant.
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
        "xhttp" if use_h3 => {} // QUIC handles its own TLS handshake above.
        "xhttp" => {
            let xhttp_cfg = parse_vless_xhttp_config(config, server, &servername, tls)?;
            meow_transport::xhttp::validate_config(&xhttp_cfg)
                .map_err(|e| format!("vless: {e}"))?;
            chain.push(Box::new(meow_transport::xhttp::XhttpLayer::new(xhttp_cfg)));
        }
        _other => {
            return Err(
                "vless: unsupported network; valid values: tcp, ws, grpc, h2, httpupgrade, xhttp"
                    .into(),
            );
        }
    }

    #[cfg(feature = "xhttp-h3")]
    let chain = match h3 {
        Some(layer) => meow_proxy::vless_adapter::VlessTransport::XhttpH3(layer),
        None => chain.into(),
    };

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
        // Sing-mux conflicts with XTLS Vision on sing-box/Xray, whereas Mux.Cool rides inside VLESS.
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
    // Decode brutal-opts eagerly before checking enabled (matches upstream mapstructure behavior).
    let brutal = parse_brutal_opts(name, mux_cfg)?;
    if !enabled {
        return Ok(None);
    }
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
        return Err(format!(
            "{name}: unknown mux protocol; valid values: smux, yamux, h2mux, muxcool"
        ));
    };
    let defaults = meow_proxy::mux::MuxOptions::default();
    let max_connections =
        mux_usize_field(name, mux_cfg, "max-connections", defaults.max_connections)?;
    let min_streams = mux_usize_field(name, mux_cfg, "min-streams", defaults.min_streams)?;
    let max_streams = mux_usize_field(name, mux_cfg, "max-streams", defaults.max_streams)?;
    if !quiet && max_connections == 0 && min_streams == 0 && max_streams == 0 {
        tracing::warn!(
            proxy = %name,
            "mux: max-connections, min-streams and max-streams are all 0 — a carrier that \
             already holds a stream is never shared, so concurrent streams each dial their \
             own connection; consider the 4/4/4 defaults"
        );
    }
    if mux_bool_field(name, mux_cfg, "statistic", false)? && !quiet {
        tracing::warn!(
            proxy = %name,
            "mux option 'statistic' is not supported in meow-rs (carrier-level traffic \
             accounting is not modeled); use GET /connections or GET /statistics for \
             per-flow counters"
        );
    }
    let padding = mux_bool_field(name, mux_cfg, "padding", false)?;
    if padding && protocol == meow_proxy::mux::Protocol::MuxCool {
        return Err(format!(
            "{name}: mux option 'padding' is sing-mux only (smux/yamux/h2mux); \
             Mux.Cool (`protocol: muxcool`) has no padding layer — remove `padding` \
             or pick a sing-mux protocol"
        ));
    }
    if brutal.is_some() && protocol == meow_proxy::mux::Protocol::MuxCool {
        return Err(format!(
            "{name}: mux option 'brutal-opts' is sing-mux only (smux/yamux/h2mux); \
             Mux.Cool (`protocol: muxcool`) has no bandwidth exchange"
        ));
    }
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

// Eagerly decodes mihomo smux.brutal-opts even when smux.enabled is false; rate=0 still runs negotiation.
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
    // Mihomo WeaklyTypedInput accepts bool/number for enabled, but rejects strings.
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

// Matches mihomo's weak string decoder for brutal-opts rates (rejects bool/list/map).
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
                // Go renders exact integral floats without ".0" (normalized within exact 2^53 range).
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

// Pre-ECH strict shape gate so malformed smux/brutal-opts fail before ECH network fetches.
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

/// Only the exact list `[h3]` selects QUIC. Reject mixed H3 lists. A mixed
/// `[h2, http/1.1]` list is narrowed to `["h2"]` with a Class B warning so
/// common exported configs still reach H2-capable servers.
#[cfg(feature = "vless")]
fn normalize_xhttp_alpn(alpn: Vec<String>) -> std::result::Result<Vec<String>, String> {
    if alpn == ["h3"] {
        return Ok(alpn);
    }
    if alpn.iter().any(|proto| proto.eq_ignore_ascii_case("h3")) {
        return Err("vless: xhttp HTTP/3 requires exactly alpn: [h3]".into());
    }
    let mut has_h2 = false;
    let mut has_http1 = false;
    for proto in &alpn {
        if proto == "h2" {
            has_h2 = true;
        } else if proto.eq_ignore_ascii_case("http/1.1") {
            has_http1 = true;
        } else {
            return Err(format!(
                "vless: xhttp alpn contains unsupported protocol {proto:?}; \
                 omit alpn or select [\"h2\"] or [\"h3\"]"
            ));
        }
    }
    if has_http1 && !has_h2 {
        return Err("vless: xhttp over HTTP/1.1 is not supported".into());
    }
    if has_http1 {
        tracing::warn!(
            "vless: xhttp over TCP supports HTTP/2 only; narrowing mixed alpn to [\"h2\"] \
             (Class B divergence per ADR-0002)"
        );
        return Ok(vec!["h2".to_string()]);
    }
    if has_h2 && alpn.len() > 1 {
        return Ok(vec!["h2".to_string()]);
    }
    Ok(alpn)
}

#[cfg(feature = "vless")]
fn parse_vless_xhttp_config(
    config: &HashMap<String, serde_json::Value>,
    server: &str,
    servername: &str,
    tls: bool,
) -> std::result::Result<meow_transport::xhttp::XhttpConfig, String> {
    use meow_transport::xhttp::{
        XhttpConfig, DEFAULT_SC_MAX_EACH_POST_BYTES, DEFAULT_SC_MIN_POSTS_INTERVAL_MS,
        MAX_EXTRA_HEADERS, MAX_SC_MAX_EACH_POST_BYTES, MAX_SC_MIN_POSTS_INTERVAL_MS,
        MAX_X_PADDING_BYTES,
    };

    let xhttp_opts = match config.get("xhttp-opts") {
        None => None,
        Some(value) if value.is_null() => None,
        Some(value) if value.is_object() => Some(value),
        Some(_) => return Err("vless: xhttp-opts must be a mapping".to_string()),
    };
    reject_conflicting_xhttp_aliases(xhttp_opts)?;
    warn_unknown_xhttp_opts(xhttp_opts);
    if xhttp_opt(xhttp_opts, &["reuse-settings", "reuseSettings", "xmux"]).is_some() {
        tracing::warn!(
            "vless: xhttp-opts.reuse-settings is ignored; connection sharing uses the transport defaults \
             (Class B divergence per ADR-0002)"
        );
    }
    if xhttp_opt(
        xhttp_opts,
        &["max-receive-buffer-per-stream", "maxReceiveBufferPerStream"],
    )
    .is_some()
    {
        tracing::warn!(
            "vless: xhttp-opts.max-receive-buffer-per-stream is ignored; using the transport default \
             receive window (Class B divergence per ADR-0002)"
        );
    }
    let path = match xhttp_opt(xhttp_opts, &["path"]) {
        None => "/",
        Some(value) => value
            .as_str()
            .ok_or_else(|| "vless: xhttp-opts.path must be a string".to_string())?,
    }
    .to_string();
    let fallback_host = if servername.is_empty() {
        server
    } else {
        servername
    };
    let hosts: Vec<String> = match xhttp_opt(xhttp_opts, &["host"]) {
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
    let raw_mode = match xhttp_opt(xhttp_opts, &["mode"]) {
        None => "",
        Some(value) => value
            .as_str()
            .ok_or_else(|| "vless: xhttp-opts.mode must be a string".to_string())?
            .trim(),
    };
    // `download-settings` is a second, separately-configured downlink
    // transport (its own host/TLS/stream settings). It is not implemented;
    // fail closed rather than silently routing the downlink through the main
    // endpoint (Class A per ADR-0002).
    if xhttp_opt(xhttp_opts, &["download-settings", "downloadSettings"]).is_some() {
        return Err("vless: xhttp download-settings is not implemented".to_string());
    }
    if xhttp_opt(xhttp_opts, &["extra"]).is_some() {
        return Err("vless: xhttp extra is not implemented".to_string());
    }
    // Session-id shape options change the wire-visible identifier format;
    // fail closed on any non-default value while accepting Go zero-value
    // exports (`""` / `0`) emitted in share-link `extra` JSON.
    reject_nonempty_xhttp_string(
        xhttp_opts,
        &["session-id-table", "sessionIDTable"],
        "session-id-table",
    )?;
    reject_nonempty_xhttp_string(
        xhttp_opts,
        &["session-table", "sessionTable"],
        "session-table",
    )?;
    reject_nonzero_xhttp_range(
        xhttp_opts,
        &["session-id-length", "sessionIDLength"],
        "session-id-length",
    )?;
    reject_nonzero_xhttp_range(
        xhttp_opts,
        &["session-length", "sessionLength"],
        "session-length",
    )?;
    // Wire-affecting layout/obfuscation options this client does not
    // implement: silently ignoring them would send a different wire shape
    // than the server expects (Class A per ADR-0002).
    reject_unsupported_xhttp_placement(
        xhttp_opts,
        &[
            "session-placement",
            "sessionIDPlacement",
            "sessionPlacement",
        ],
        &["path"],
        "session-placement",
    )?;
    reject_unsupported_xhttp_placement(
        xhttp_opts,
        &["seq-placement", "seqPlacement"],
        &["path"],
        "seq-placement",
    )?;
    reject_unsupported_xhttp_placement(
        xhttp_opts,
        &["uplink-data-placement", "uplinkDataPlacement"],
        &["body", "auto"],
        "uplink-data-placement",
    )?;
    reject_unsupported_xhttp_placement(
        xhttp_opts,
        &["uplink-http-method", "uplinkHTTPMethod"],
        &["POST"],
        "uplink-http-method",
    )?;
    reject_unsupported_xhttp_placement(
        xhttp_opts,
        &["x-padding-method", "xPaddingMethod"],
        &["repeat-x"],
        "x-padding-method",
    )?;
    reject_unsupported_xhttp_key(
        xhttp_opts,
        &["x-padding-key", "xPaddingKey"],
        "x_padding",
        "x-padding-key",
    )?;
    reject_unsupported_xhttp_placement(
        xhttp_opts,
        &["x-padding-header", "xPaddingHeader"],
        &["Referer"],
        "x-padding-header",
    )?;
    reject_unsupported_xhttp_placement(
        xhttp_opts,
        &["x-padding-placement", "xPaddingPlacement"],
        &["queryInHeader"],
        "x-padding-placement",
    )?;
    reject_nonempty_xhttp_string(
        xhttp_opts,
        &[
            "session-key",
            "sessionKey",
            "session-id-key",
            "sessionIDKey",
            "sessionIdKey",
        ],
        "session-key",
    )?;
    reject_nonempty_xhttp_string(xhttp_opts, &["seq-key", "seqKey"], "seq-key")?;
    reject_nonempty_xhttp_string(
        xhttp_opts,
        &["uplink-data-key", "uplinkDataKey"],
        "uplink-data-key",
    )?;
    reject_nonempty_xhttp_string(xhttp_opts, &["h2-params", "h2Params"], "h2-params")?;
    reject_nonzero_xhttp_range(
        xhttp_opts,
        &["uplink-chunk-size", "uplinkChunkSize"],
        "uplink-chunk-size",
    )?;
    if let Some(value) = xhttp_opt(xhttp_opts, &["x-padding-obfs-mode", "xPaddingObfsMode"]) {
        let enabled = value
            .as_bool()
            .ok_or_else(|| "vless: xhttp-opts.x-padding-obfs-mode must be a boolean".to_string())?;
        if enabled {
            return Err("vless: xhttp x-padding-obfs-mode is not implemented".to_string());
        }
    }
    // Absent/empty mode behaves like "auto" (Xray `NormalizedMode`):
    // REALITY -> stream-one, otherwise packet-up.
    let mode = if raw_mode.is_empty() || raw_mode.eq_ignore_ascii_case("auto") {
        if config.contains_key("reality-opts") {
            "stream-one"
        } else {
            "packet-up"
        }
    } else {
        match raw_mode.to_ascii_lowercase().as_str() {
            "stream-one" => "stream-one",
            "stream-up" => "stream-up",
            "packet-up" => "packet-up",
            _ => {
                return Err(format!(
                    "vless: unsupported xhttp mode '{raw_mode}'; expected auto, \
                     stream-one, stream-up, or packet-up"
                ));
            }
        }
    };
    let extra_headers: Vec<(String, String)> = match xhttp_opt(xhttp_opts, &["headers"]) {
        None => Vec::new(),
        Some(serde_json::Value::Object(map)) => {
            if map.len() > MAX_EXTRA_HEADERS {
                return Err(format!(
                    "vless: xhttp-opts.headers has {} entries (max {MAX_EXTRA_HEADERS})",
                    map.len()
                ));
            }
            map.iter()
                .map(|(key, value)| {
                    value
                        .as_str()
                        .map(|val| (key.clone(), val.to_string()))
                        .ok_or_else(|| format!("vless: xhttp-opts.headers.{key} must be a string"))
                })
                .collect::<std::result::Result<Vec<_>, _>>()?
        }
        Some(_) => {
            return Err("vless: xhttp-opts.headers must be a mapping of strings".to_string());
        }
    };
    let no_grpc_header = match xhttp_opt(xhttp_opts, &["no-grpc-header", "noGRPCHeader"]) {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| "vless: xhttp-opts.no-grpc-header must be a boolean".to_string())?,
    };
    let x_padding_bytes = parse_xhttp_range(
        xhttp_opt(xhttp_opts, &["x-padding-bytes", "xPaddingBytes"]),
        "x-padding-bytes",
        (100, 1000),
        MAX_X_PADDING_BYTES,
        true,
        true,
    )?;
    // Xray normalizes any range ending at 0 (0, "0-0", [0,0], {from:0,to:0})
    // back to the default 100-1000 padding; follow Xray so common exported
    // configs keep a valid Referer padding on the wire.
    let x_padding_bytes = Some(if x_padding_bytes.1 == 0 {
        (100, 1000)
    } else {
        x_padding_bytes
    });
    let sc_max_each_post_bytes = parse_xhttp_range(
        xhttp_opt(
            xhttp_opts,
            &["sc-max-each-post-bytes", "scMaxEachPostBytes"],
        ),
        "sc-max-each-post-bytes",
        (
            DEFAULT_SC_MAX_EACH_POST_BYTES,
            DEFAULT_SC_MAX_EACH_POST_BYTES,
        ),
        MAX_SC_MAX_EACH_POST_BYTES,
        false,
        false,
    )?;
    let sc_min_posts_interval_ms = parse_xhttp_range(
        xhttp_opt(
            xhttp_opts,
            &["sc-min-posts-interval-ms", "scMinPostsIntervalMs"],
        ),
        "sc-min-posts-interval-ms",
        (
            DEFAULT_SC_MIN_POSTS_INTERVAL_MS,
            DEFAULT_SC_MIN_POSTS_INTERVAL_MS,
        ),
        MAX_SC_MIN_POSTS_INTERVAL_MS,
        true,
        false,
    )?;

    Ok(XhttpConfig {
        path,
        hosts,
        scheme: if tls { "https" } else { "http" }.to_string(),
        extra_headers,
        mode: mode.to_string(),
        no_grpc_header,
        x_padding_bytes,
        sc_max_each_post_bytes,
        sc_min_posts_interval_ms,
    })
}

/// Reject a config that supplies both the kebab-case and camelCase spelling
/// of an XHTTP option with different values: `xhttp_opt` is first-wins and
/// silently picking one makes the wire behavior ambiguous.
#[cfg(feature = "vless")]
fn reject_conflicting_xhttp_aliases(
    opts: Option<&serde_json::Value>,
) -> std::result::Result<(), String> {
    const ALIAS_GROUPS: &[&[&str]] = &[
        &["download-settings", "downloadSettings"],
        &["reuse-settings", "reuseSettings", "xmux"],
        &["session-id-table", "sessionIDTable"],
        &["session-id-length", "sessionIDLength"],
        &["session-table", "sessionTable"],
        &["session-length", "sessionLength"],
        &[
            "session-placement",
            "sessionIDPlacement",
            "sessionPlacement",
        ],
        &["seq-placement", "seqPlacement"],
        &["uplink-data-placement", "uplinkDataPlacement"],
        &["uplink-http-method", "uplinkHTTPMethod"],
        &["x-padding-obfs-mode", "xPaddingObfsMode"],
        &["x-padding-method", "xPaddingMethod"],
        &["x-padding-key", "xPaddingKey"],
        &["x-padding-header", "xPaddingHeader"],
        &["x-padding-placement", "xPaddingPlacement"],
        &["no-grpc-header", "noGRPCHeader"],
        &["x-padding-bytes", "xPaddingBytes"],
        &["sc-max-each-post-bytes", "scMaxEachPostBytes"],
        &["sc-min-posts-interval-ms", "scMinPostsIntervalMs"],
        &[
            "session-key",
            "sessionKey",
            "session-id-key",
            "sessionIDKey",
            "sessionIdKey",
        ],
        &["seq-key", "seqKey"],
        &["uplink-data-key", "uplinkDataKey"],
        &["uplink-chunk-size", "uplinkChunkSize"],
        &["h2-params", "h2Params"],
    ];
    for keys in ALIAS_GROUPS {
        let present: Vec<(&str, &serde_json::Value)> = keys
            .iter()
            .filter_map(|key| {
                opts.and_then(|opts| opts.get(*key))
                    .filter(|value| !value.is_null())
                    .map(|value| (*key, value))
            })
            .collect();
        if present.len() > 1 && present.iter().any(|(_, value)| *value != present[0].1) {
            let names = present
                .iter()
                .map(|(key, _)| *key)
                .collect::<Vec<_>>()
                .join(" and ");
            return Err(format!(
                "vless: xhttp-opts.{names} conflict; use one spelling"
            ));
        }
    }
    Ok(())
}

/// Keys recognized by the XHTTP parser (including aliases it rejects or
/// warn-ignores); anything else gets an unknown-key warning like ws-opts.
#[cfg(feature = "vless")]
const KNOWN_XHTTP_OPTS: &[&str] = &[
    "path",
    "host",
    "mode",
    "headers",
    "no-grpc-header",
    "noGRPCHeader",
    "x-padding-bytes",
    "xPaddingBytes",
    "x-padding-obfs-mode",
    "xPaddingObfsMode",
    "x-padding-method",
    "xPaddingMethod",
    "x-padding-key",
    "xPaddingKey",
    "x-padding-header",
    "xPaddingHeader",
    "x-padding-placement",
    "xPaddingPlacement",
    "sc-max-each-post-bytes",
    "scMaxEachPostBytes",
    "sc-min-posts-interval-ms",
    "scMinPostsIntervalMs",
    "reuse-settings",
    "reuseSettings",
    "xmux",
    "max-receive-buffer-per-stream",
    "maxReceiveBufferPerStream",
    "download-settings",
    "downloadSettings",
    "session-id-table",
    "sessionIDTable",
    "session-id-length",
    "sessionIDLength",
    "session-table",
    "sessionTable",
    "session-length",
    "sessionLength",
    "session-placement",
    "sessionIDPlacement",
    "sessionPlacement",
    "seq-placement",
    "seqPlacement",
    "uplink-data-placement",
    "uplinkDataPlacement",
    "uplink-http-method",
    "uplinkHTTPMethod",
    "session-key",
    "sessionKey",
    "session-id-key",
    "sessionIDKey",
    "sessionIdKey",
    "seq-key",
    "seqKey",
    "uplink-data-key",
    "uplinkDataKey",
    "uplink-chunk-size",
    "uplinkChunkSize",
    "h2-params",
    "h2Params",
    "extra",
];

#[cfg(feature = "vless")]
fn warn_unknown_xhttp_opts(opts: Option<&serde_json::Value>) {
    let Some(serde_json::Value::Object(map)) = opts else {
        return;
    };
    for key in map.keys() {
        if !KNOWN_XHTTP_OPTS.contains(&key.as_str()) {
            tracing::warn!(
                key = %format_args!("xhttp-opts.{key}"),
                "unknown vless xhttp-opts key ignored"
            );
        }
    }
}

/// First present, non-null value among `keys` (kebab-case YAML and Xray's
/// camelCase aliases map to the same option).
#[cfg(feature = "vless")]
fn xhttp_opt<'a>(
    opts: Option<&'a serde_json::Value>,
    keys: &[&str],
) -> Option<&'a serde_json::Value> {
    keys.iter().find_map(|key| {
        opts.and_then(|o| o.get(*key))
            .filter(|value| !value.is_null())
    })
}

/// Reject non-default values of an XHTTP placement/method option whose wire
/// placement this client does not implement. Empty values and the listed
/// defaults are accepted; absent/null values are ignored.
#[cfg(feature = "vless")]
fn reject_unsupported_xhttp_placement(
    opts: Option<&serde_json::Value>,
    keys: &[&str],
    allowed: &[&str],
    label: &str,
) -> std::result::Result<(), String> {
    for key in keys {
        let Some(value) = opts.and_then(|o| o.get(*key)) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        let raw = value
            .as_str()
            .ok_or_else(|| format!("vless: xhttp-opts.{key} must be a string"))?;
        let value = raw.trim();
        if value.is_empty() || allowed.iter().any(|ok| value.eq_ignore_ascii_case(ok)) {
            continue;
        }
        return Err(format!(
            "vless: xhttp {label} '{value}' is not implemented (supported: {})",
            allowed.join(", ")
        ));
    }
    Ok(())
}

/// Reject non-empty values of an XHTTP key whose wire behavior is not
/// implemented (the default empty value is a no-op upstream).
#[cfg(feature = "vless")]
fn reject_nonempty_xhttp_string(
    opts: Option<&serde_json::Value>,
    keys: &[&str],
    label: &str,
) -> std::result::Result<(), String> {
    for key in keys {
        let Some(value) = opts.and_then(|o| o.get(*key)) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        let raw = value
            .as_str()
            .ok_or_else(|| format!("vless: xhttp-opts.{key} must be a string"))?;
        if !raw.is_empty() {
            return Err(format!("vless: xhttp {label} is not implemented"));
        }
    }
    Ok(())
}

#[cfg(feature = "vless")]
fn reject_nonzero_xhttp_range(
    opts: Option<&serde_json::Value>,
    keys: &[&str],
    label: &str,
) -> std::result::Result<(), String> {
    for key in keys {
        let Some(value) = opts.and_then(|o| o.get(*key)) else {
            continue;
        };
        if value.is_null() || value.as_str().is_some_and(|raw| raw.trim().is_empty()) {
            continue;
        }
        let (min, max) = parse_xhttp_range(Some(value), label, (0, 0), usize::MAX, true, true)?;
        if min != 0 || max != 0 {
            return Err(format!("vless: xhttp {label} is not implemented"));
        }
    }
    Ok(())
}

/// Reject non-default values of an XHTTP name/key option (case-sensitive,
/// unlike header names).
#[cfg(feature = "vless")]
fn reject_unsupported_xhttp_key(
    opts: Option<&serde_json::Value>,
    keys: &[&str],
    allowed: &str,
    label: &str,
) -> std::result::Result<(), String> {
    for key in keys {
        let Some(value) = opts.and_then(|o| o.get(*key)) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        let raw = value
            .as_str()
            .ok_or_else(|| format!("vless: xhttp-opts.{key} must be a string"))?;
        if raw.is_empty() || raw == allowed {
            continue;
        }
        return Err(format!(
            "vless: xhttp {label} '{raw}' is not implemented (supported: {allowed})"
        ));
    }
    Ok(())
}

/// Parse an XHTTP range option (`sc-max-each-post-bytes`,
/// `sc-min-posts-interval-ms`) in Xray/mihomo's `"min-max"` / single-integer
/// form, the 2-element integer array form `x-padding-bytes` also accepts, or
/// Xray's `{from,to}` object form. `allow_zero_min` distinguishes the pacing
/// interval (where `0` disables the delay) from the POST size (which panics
/// upstream when `from <= 0`).
#[cfg(feature = "vless")]
fn parse_xhttp_range(
    value: Option<&serde_json::Value>,
    key: &str,
    default: (usize, usize),
    cap: usize,
    allow_zero_min: bool,
    allow_zero_max: bool,
) -> std::result::Result<(usize, usize), String> {
    let Some(value) = value else {
        return Ok(default);
    };
    if value.is_null() {
        return Ok(default);
    }
    let (min, max) = if let Some(raw) = value.as_str() {
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(default);
        }
        if let Some((min_str, max_str)) = raw.split_once('-') {
            let min = min_str
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("vless: invalid min in {key}: {e}"))?;
            let max = max_str
                .trim()
                .parse::<usize>()
                .map_err(|e| format!("vless: invalid max in {key}: {e}"))?;
            (min, max)
        } else {
            let n = raw
                .parse::<usize>()
                .map_err(|e| format!("vless: invalid {key} range: {e}"))?;
            (n, n)
        }
    } else if let Some(seq) = value.as_array() {
        if seq.len() != 2 {
            return Err(format!("vless: {key} array must have 2 elements"));
        }
        let min = usize::try_from(
            seq[0]
                .as_u64()
                .ok_or_else(|| format!("vless: invalid min in {key}"))?,
        )
        .map_err(|_| format!("vless: {key} min out of range"))?;
        let max = usize::try_from(
            seq[1]
                .as_u64()
                .ok_or_else(|| format!("vless: invalid max in {key}"))?,
        )
        .map_err(|_| format!("vless: {key} max out of range"))?;
        (min, max)
    } else if let Some(obj) = value.as_object() {
        let min = obj
            .get("from")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| format!("vless: invalid from in {key}"))?;
        let max = obj
            .get("to")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| format!("vless: invalid to in {key}"))?;
        (min, max)
    } else if let Some(n) = value.as_u64() {
        let n = usize::try_from(n).map_err(|_| format!("vless: {key} out of range"))?;
        (n, n)
    } else {
        return Err(format!(
            "vless: {key} must be an integer, 'min-max' string, 2-element integer array, or {{from,to}} object"
        ));
    };
    if (!allow_zero_min && min == 0) || (!allow_zero_max && max == 0) {
        return Err(format!(
            "vless: {key} must be greater than zero (got {min}-{max})"
        ));
    }
    if min > max {
        return Err(format!("vless: {key} min ({min}) exceeds max ({max})"));
    }
    if max > cap {
        return Err(format!("vless: {key} max ({max}) exceeds {cap}"));
    }
    Ok((min, max))
}

#[cfg(all(feature = "vless", feature = "vless-encryption"))]
fn parse_vless_encryption(
    encryption: &str,
) -> std::result::Result<Option<std::sync::Arc<meow_proxy::VlessEncryptionClient>>, String> {
    meow_proxy::parse_client_encryption(encryption)
        .map(|opt| opt.map(std::sync::Arc::new))
        .map_err(|e| format!("vless: {e}"))
}

#[cfg(all(feature = "vless", not(feature = "vless-encryption")))]
fn parse_vless_encryption(encryption: &str) -> std::result::Result<(), StaticProxyError> {
    match meow_proxy::validate_vless_client_encryption_format(encryption) {
        Ok(false) => Ok(()),
        Ok(true) => Err(StaticProxyError::build_gap(format!(
            "vless: encryption '{encryption}' (VLESS post-quantum Encryption) requires the \
             `vless-encryption` Cargo feature; rebuild with --features vless-encryption"
        ))),
        Err(e) => Err(StaticProxyError::invalid(format!("vless: {e}"))),
    }
}

#[cfg(feature = "vless")]
use crate::decode_raw_url_base64_lenient;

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

// WsLayer writes an HTTP/1.1 Upgrade request. If a CDN selects h2 from
// a mixed list it expects a connection preface and never sees a valid GET.
#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
fn default_transport_alpn(network: &str, alpn: Vec<String>) -> Vec<String> {
    if network == "ws" {
        if !alpn.is_empty() && alpn != ["http/1.1"] {
            tracing::warn!("WebSocket Upgrade requires HTTP/1.1, overriding the configured ALPN");
        }
        return vec!["http/1.1".to_string()];
    }
    if !alpn.is_empty() {
        return alpn;
    }
    match network {
        "grpc" | "h2" | "xhttp" => vec!["h2".to_string()],
        _ => alpn,
    }
}

struct EchRequest {
    required: bool,
    config: Option<meow_transport::tls::EchOpts>,
}

// ech-opts.enable without inline config stays ech_required=true so DNS miss fails closed.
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

// support-x25519mlkem768 defaults on because Xray >= 26.9.8 diverts hellos without it.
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

    let short_id_str = match opts.get("short-id") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::Number(n)) => {
            let coerced = n
                .as_u64()
                .map(|u| u.to_string())
                .or_else(|| n.as_i64().map(|i| i.to_string()))
                .ok_or_else(|| "vless: reality-opts.short-id must be a hex string".to_string())?;
            // Mihomo coerces unquoted YAML integers (e.g. 1234, or lossy 0x1f -> 31) to decimal digits before hex-decoding.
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

    let support_x25519_mlkem768 = match opts.get("support-x25519mlkem768") {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Bool(value)) => *value,
        Some(_) => {
            return Err("vless: reality-opts.support-x25519mlkem768 must be a boolean".into());
        }
    };

    // Fail closed on non-empty invalid mldsa65-verify so a pinned server never downgrades to unpinned.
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

#[cfg(any(feature = "vless", feature = "vmess"))]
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

#[cfg(feature = "ss")]
#[inline(never)]
fn escape_sip003(s: &str, escape_eq: bool) -> std::borrow::Cow<'_, str> {
    let needs = s
        .bytes()
        .any(|b| b == b'\\' || b == b';' || (escape_eq && b == b'='));
    if !needs {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if c == '\\' || c == ';' || (escape_eq && c == '=') {
            out.push('\\');
        }
        out.push(c);
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(feature = "ss")]
#[inline(never)]
fn push_sip003_kv(parts: &mut Vec<String>, k: &str, v: &str) {
    let ev = escape_sip003(v, false);
    let mut item = String::with_capacity(k.len() + 1 + ev.len());
    item.push_str(k);
    item.push('=');
    item.push_str(&ev);
    parts.push(item);
}

#[inline(never)]
pub(crate) fn parse_sip003_string_opts(raw: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut split_idx: Option<usize> = None;
    let mut chars = raw.chars();
    let flush = |out: &mut Vec<(String, Option<String>)>,
                 cur: &mut String,
                 split_idx: &mut Option<usize>| {
        if let Some(idx) = split_idx.take() {
            let k = cur[..idx].trim().to_string();
            let v = cur[idx + 1..].trim().to_string();
            if !k.is_empty() {
                out.push((k, Some(v)));
            }
        } else {
            let k = cur.trim().to_string();
            if !k.is_empty() {
                out.push((k, None));
            }
        }
        cur.clear();
    };
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(esc @ (';' | '=' | '\\')) => cur.push(esc),
                Some(other) => {
                    cur.push('\\');
                    cur.push(other);
                }
                None => cur.push('\\'),
            }
        } else if c == ';' {
            flush(&mut out, &mut cur, &mut split_idx);
        } else if c == '=' && split_idx.is_none() {
            split_idx = Some(cur.len());
            cur.push('=');
        } else {
            cur.push(c);
        }
    }
    flush(&mut out, &mut cur, &mut split_idx);
    out
}

#[cfg(feature = "ss")]
fn is_plugin_cert_key(key: &str) -> bool {
    let key = key.trim();
    key.eq_ignore_ascii_case("certificate") || key.eq_ignore_ascii_case("private-key")
}

#[cfg(feature = "ss")]
fn is_inline_pem_value(val: &str) -> bool {
    val.contains("-----BEGIN")
}

#[cfg(feature = "ss")]
fn plugin_opt_scalar_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

#[cfg(feature = "ss")]
fn stringify_plugin_opt_value(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Array(seq) => Some(
            seq.iter()
                .filter_map(plugin_opt_scalar_to_string)
                .filter(|s| !s.contains(','))
                .collect::<Vec<_>>()
                .join(","),
        ),
        other => plugin_opt_scalar_to_string(other),
    }
}

#[cfg(feature = "ss")]
#[inline(never)]
fn confine_plugin_cert_path(k: &str, val: &str) -> std::result::Result<String, String> {
    let resolved = crate::resolve_home_contained(std::path::Path::new(val)).map_err(|_| {
        format!("ss: plugin-opts '{k}' path escapes the home / SAFE_PATHS directory")
    })?;
    resolved
        .to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("ss: plugin-opts '{k}' resolved path is not valid UTF-8"))
}

#[cfg(feature = "ss")]
#[inline(never)]
fn plugin_opts_has_cert_path(opts: &serde_json::Value) -> bool {
    let is_path = |s: &str| {
        let t = s.trim();
        !t.is_empty() && !is_inline_pem_value(t)
    };
    match opts {
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
            is_plugin_cert_key(k) && stringify_plugin_opt_value(v).is_some_and(|s| is_path(&s))
        }),
        serde_json::Value::String(raw) => {
            parse_sip003_string_opts(raw).into_iter().any(|(k, v)| {
                // Bare cert keys (`certificate`) map to `"true"` in `sip003_opts`, which is a non-inline path.
                is_plugin_cert_key(&k) && v.as_deref().is_none_or(is_path)
            })
        }
        _ => false,
    }
}

#[cfg(feature = "ss")]
#[inline(never)]
fn serialize_and_confine_plugin_opts(
    opts: &serde_json::Value,
) -> std::result::Result<Option<String>, String> {
    serialize_plugin_opts_inner(opts, true)
}

#[cfg(all(test, feature = "ss"))]
fn serialize_plugin_opts(opts: &serde_json::Value) -> Option<String> {
    serialize_plugin_opts_inner(opts, false).ok().flatten()
}

#[cfg(feature = "ss")]
#[inline(never)]
fn serialize_plugin_opts_inner(
    opts: &serde_json::Value,
    confine: bool,
) -> std::result::Result<Option<String>, String> {
    #[inline(never)]
    fn warn_drop(detail: &str, key: &str, suffix: &str) {
        tracing::warn!("plugin-opts: dropping {detail}'{key}'{suffix}");
    }
    fn push_scalar(
        parts: &mut Vec<String>,
        key: &str,
        v: &serde_json::Value,
        confine: bool,
    ) -> std::result::Result<(), String> {
        let key = key.trim();
        if key.is_empty() || key.contains([';', '=', '\\']) {
            warn_drop(
                "",
                key,
                " — ';', '=' and '\\' cannot appear in serialized opt names",
            );
            return Ok(());
        }
        let mut val = match v {
            serde_json::Value::Array(seq) => seq
                .iter()
                .filter_map(|i| {
                    let Some(s) = plugin_opt_scalar_to_string(i) else {
                        warn_drop("non-scalar sequence element under ", key, "");
                        return None;
                    };
                    if s.contains(',') {
                        warn_drop("sequence element under ", key, " containing ','");
                        return None;
                    }
                    Some(s)
                })
                .collect::<Vec<_>>()
                .join(","),
            other => match plugin_opt_scalar_to_string(other) {
                Some(s) => s,
                None => {
                    warn_drop("non-scalar value for ", key, "");
                    return Ok(());
                }
            },
        };
        if confine && is_plugin_cert_key(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && !is_inline_pem_value(trimmed) {
                val = confine_plugin_cert_path(key, trimmed)?;
            }
        }
        push_sip003_kv(parts, key, &val);
        Ok(())
    }
    match opts {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(raw) => {
            if !confine || !plugin_opts_has_cert_path(opts) {
                return Ok(Some(raw.clone()));
            }
            // Canonicalize and confine cert/key paths to home/SAFE_PATHS; re-escape keys so none smuggle `;` or `=`.
            let mut parts = Vec::new();
            for (k, v) in parse_sip003_string_opts(raw) {
                let ek = escape_sip003(&k, true);
                match v {
                    Some(val)
                        if is_plugin_cert_key(&k)
                            && !val.is_empty()
                            && !is_inline_pem_value(&val) =>
                    {
                        let resolved = confine_plugin_cert_path(&k, &val)?;
                        push_sip003_kv(&mut parts, &ek, &resolved);
                    }
                    None if is_plugin_cert_key(&k) => {
                        let resolved = confine_plugin_cert_path(&k, "true")?;
                        push_sip003_kv(&mut parts, &ek, &resolved);
                    }
                    Some(val) => push_sip003_kv(&mut parts, &ek, &val),
                    None => parts.push(ek.into_owned()),
                }
            }
            Ok((!parts.is_empty()).then(|| parts.join(";")))
        }
        serde_json::Value::Object(map) => {
            let mut parts: Vec<String> = Vec::new();
            for (k, v) in map {
                let key = k.trim();
                match v {
                    serde_json::Value::Object(inner) if key.eq_ignore_ascii_case("headers") => {
                        for (hk, hv) in inner {
                            let hk = hk.as_str();
                            let Some(hv) = plugin_opt_scalar_to_string(hv) else {
                                warn_drop("non-scalar value for header ", hk, "");
                                continue;
                            };
                            if hk.contains([';', '=', ':']) {
                                warn_drop(
                                    "header ",
                                    hk,
                                    " — ';', '=' and ':' cannot appear in header names",
                                );
                                continue;
                            }
                            parts.push(format!("header={hk}:{}", escape_sip003(&hv, false)));
                        }
                    }
                    serde_json::Value::Object(inner) => {
                        for (sk, sv) in inner {
                            push_scalar(&mut parts, &format!("{key}.{}", sk.trim()), sv, false)?;
                        }
                    }
                    other => push_scalar(&mut parts, key, other, confine)?,
                }
            }
            Ok((!parts.is_empty()).then(|| parts.join(";")))
        }
        _ if confine => Err("ss: `plugin-opts` must be a mapping or string".to_string()),
        _ => Ok(None),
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
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("vmess: missing server")?;
    let port = required_port(config, "vmess")?;
    let uuid_str = config
        .get("uuid")
        .and_then(|v| v.as_str())
        .ok_or("vmess: missing uuid")?;
    let uuid_bytes = parse_uuid(uuid_str).map_err(|e| format!("vmess: {e}"))?;
    reject_unsupported_fields(
        config,
        "vmess",
        &[
            "fingerprint",
            "cert-fingerprint",
            "ca",
            "ca-str",
            "certificate",
            "private-key",
            "reality-opts",
        ],
    )?;

    if server.len() > 255 {
        return Err(format!(
            "vmess: server domain is {} bytes; max 255",
            server.len()
        ));
    }

    // Coerce alterId > 0 to 0 (AEAD-only) while retaining original value for runtime error reporting.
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

    let udp = parse_optional_bool(config, "udp", "vmess", false)?;
    let tls = parse_optional_bool(config, "tls", "vmess", false)?;
    let skip_cert_verify = parse_optional_bool(config, "skip-cert-verify", "vmess", false)?;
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

    let mut chain = TransportChain::empty();

    if tls {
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
    }

    match network {
        "tcp" => {}
        "ws" => {
            use meow_transport::ws::WsLayer;
            let ws_cfg = parse_ws_options(
                "vmess",
                "servername",
                name,
                config.get("ws-opts"),
                server,
                servername,
            )
            .map_err(StaticProxyError::into_message)?;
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
#[cfg(feature = "tailscale")]
pub(crate) mod tailscale;
#[cfg(test)]
mod tests;
#[cfg(feature = "tuic")]
mod tuic;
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
#[cfg(feature = "tailscale")]
use tailscale::parse_tailscale_standalone;
#[cfg(feature = "tuic")]
use tuic::parse_tuic;
#[cfg(feature = "wireguard")]
use wireguard::parse_wireguard_with_destination;
