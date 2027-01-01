//! Configuration parsing, validation, subscriptions, and proxy/rule providers.

pub mod auth;
pub mod dns_parser;
mod dns_proxy;
mod dns_response_rules;
pub mod dropped_providers;
pub mod ech_dns;
// Force-disabled on mobile: apps embed their own UI and must not ship the unzip/download path.
#[cfg(all(
    feature = "external-ui-download",
    not(any(target_os = "ios", target_os = "android"))
))]
pub mod external_ui;
pub mod geodata;
pub mod internal_http;
pub mod persist;
mod private_file;
mod provider_payload;
pub mod proxy_parser;
pub mod proxy_provider;
pub mod proxy_provider_refresh;
pub mod raw;
pub mod rule_parser;
pub mod rule_provider;
pub mod rule_provider_refresh;
mod safe_path;
pub use safe_path::resolve_home_contained;
pub mod sub_rules_parser;
pub mod subscription;
pub mod subscription_userinfo;
pub mod surge_modules;
#[cfg(test)]
mod test_support;

/// Serializes tests mutating `set_global_ua`; `#[doc(hidden)]` for integration tests only.
#[doc(hidden)]
pub fn global_ua_serial() -> &'static tokio::sync::Mutex<()> {
    static SERIAL: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    SERIAL.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub(crate) mod validation;
mod yaml_tree;

pub use dropped_providers::DroppedProviders;
pub use geodata::{GeoDataConfig, GeodataEgress};
pub use persist::{
    load_raw_config_with_hash, merge_raw_config, persist_raw_config_async, raw_config_exact_eq,
    sha256_bytes, DiskConfigBaseline,
};

use meow_common::AuthConfig;
use meow_common::{AdapterType, Proxy, Rule, SnifferConfig, TunnelMode};
use meow_dns::Resolver;
use proxy_provider::ProxyProvider;
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, info, warn};

pub(crate) async fn spawn_blocking_with_current_dispatcher<F, R>(
    f: F,
) -> Result<R, tokio::task::JoinError>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    tokio::task::spawn_blocking(move || tracing::dispatcher::with_default(&dispatch, f)).await
}

pub(crate) fn parse_optional_socket_addr(
    field: &str,
    value: Option<&str>,
) -> Result<Option<SocketAddr>, anyhow::Error> {
    match value {
        Some(value) if !value.is_empty() => {
            let normalized = value
                .strip_prefix(':')
                .map_or_else(|| value.to_string(), |port| format!("0.0.0.0:{port}"));
            normalized
                .parse()
                .map(Some)
                .map_err(|e| anyhow::anyhow!("invalid {field} socket address '{value}': {e}"))
        }
        _ => Ok(None),
    }
}

pub struct Config {
    pub general: GeneralConfig,
    pub dns: DnsConfig,
    pub proxies: HashMap<SmolStr, Arc<dyn Proxy>>,
    pub proxy_providers: HashMap<String, Arc<ProxyProvider>>,
    /// Shared across rebuilds so long-lived provider nodes always resolve the current route map.
    pub provider_dialer_registry: meow_proxy::dialer::ProxyRegistry,
    /// Shared indirection bound by `type: dns` leaves; empty until `install_resolver_everywhere` populates it (SERVFAIL until then).
    pub provider_dns_cell: meow_dns::DnsOutboundCell,
    pub direct_policy: meow_common::DirectPolicyCell,
    pub rules: Vec<Box<dyn Rule>>,
    pub https: meow_common::conn::HttpsPolicy,
    /// Published into the route table in the same snapshot as `rules` so `listeners[].rule` never sees mismatched state.
    pub sub_rules: sub_rules_parser::SubRuleBlocks,
    pub rule_providers: HashMap<String, Arc<rule_provider::RuleProvider>>,
    pub dropped_providers: DroppedProviders,
    /// Must outlive this build in `Tunnel` because chained adapters hold it weakly.
    pub dialer_registry: meow_proxy::dialer::ProxyRegistry,
    /// Config-scoped `profile.store-selected` owner shared across all runtime rebuild lanes.
    pub selection: std::sync::Arc<meow_proxy::SelectionBacking>,
    pub ntp: NtpConfig,
    pub listeners: ListenerConfig,
    pub tun: TunConfig,
    pub api: ApiConfig,
    pub sniffer: SnifferConfig,
    pub auth: Arc<AuthConfig>,
    pub raw: raw::RawConfig,
    pub geodata: GeoDataConfig,
    /// Startup snapshot of referenced geodata DBs; frozen across later `PUT /configs` changes.
    pub geo_needs: GeoDataNeeds,
    pub tailscale_nodes: meow_common::StagedTailscaleNodes,
}

pub struct GeneralConfig {
    pub mode: TunnelMode,
    pub log_level: String,
    pub ipv6: bool,
    pub allow_lan: bool,
    pub allow_inbound_loopback: bool,
    pub disallow_inbound_private: bool,
    pub bind_address: String,
    pub connection_notes: bool,
    pub logbook: bool,
    /// Whole-connection idle bound; `None` (`tcp-idle-timeout: 0`) disables it.
    pub tcp_idle_timeout: Option<std::time::Duration>,
    /// Defaults to `true` (deliberate divergence from mihomo's `false` to preserve candidate racing).
    pub tcp_concurrent: bool,
    /// Default `lazy` setting for checkable proxy groups and proxy-provider health checks (`true`, matching mihomo).
    pub health_check_lazy: bool,
    pub find_process_mode: meow_common::ProcessLookupMode,
}

/// Single source of truth for `ipv6` default (`false`, matching mihomo) across parser and API.
pub fn effective_ipv6(raw_ipv6: Option<bool>) -> bool {
    raw_ipv6.unwrap_or(false)
}

/// Single source of truth for `tcp-concurrent` default (`true`, diverging from mihomo's `false`).
pub fn effective_tcp_concurrent(raw_tcp_concurrent: Option<bool>) -> bool {
    raw_tcp_concurrent.unwrap_or(true)
}

/// Single source of truth for `health-check-lazy` default (`true`, matching mihomo) across groups, providers, and API.
pub fn effective_health_check_lazy(raw_health_check_lazy: Option<bool>) -> bool {
    raw_health_check_lazy.unwrap_or(true)
}

pub fn effective_allow_inbound_loopback(raw: Option<bool>) -> bool {
    raw.unwrap_or(false)
}

pub fn effective_disallow_inbound_private(raw: Option<bool>) -> bool {
    raw.unwrap_or(false)
}

pub fn effective_rule_strict(raw_strict: Option<bool>) -> bool {
    raw_strict.unwrap_or(true)
}

pub fn effective_dead_domain_strict(raw_strict: Option<bool>) -> bool {
    raw_strict.unwrap_or(false)
}

#[derive(Debug, Clone, Copy)]
pub struct RuleAdmissionOverride {
    pub strict: bool,
    pub strict_key_present: bool,
}

/// Grants subscription leniency only if tracked claims cover every copy of a rule string (fail-closed on duplicates).
fn subscription_lenient_rule_indices(
    raw: &raw::RawConfig,
    strict_key_present: bool,
) -> HashSet<usize> {
    let mut indexes = HashSet::new();
    if strict_key_present {
        return indexes;
    }
    let mut contributed: HashMap<&str, usize> = HashMap::new();
    for subscription in raw.subscriptions.as_deref().unwrap_or(&[]) {
        for rule in &subscription.applied_rules {
            *contributed.entry(rule.as_str()).or_insert(0) += 1;
        }
    }
    if contributed.is_empty() {
        return indexes;
    }
    let mut physical: HashMap<&str, usize> = HashMap::new();
    for rule in raw.rules.as_deref().unwrap_or(&[]) {
        *physical.entry(rule.as_str()).or_insert(0) += 1;
    }
    for (index, rule) in raw.rules.as_deref().unwrap_or(&[]).iter().enumerate() {
        let claimed = contributed.get(rule.as_str()).copied().unwrap_or(0);
        let total = physical.get(rule.as_str()).copied().unwrap_or(0);
        if claimed > 0 && claimed >= total {
            indexes.insert(index);
        }
    }
    indexes
}

/// Mirrors `effective_download_proxy` fail-closed for forced admission: any uncertainty or fatal dialer graph counts as unresolvable.
fn download_proxy_declared_resolvable(
    cfg: &raw::RawRuleProvider,
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
) -> bool {
    match cfg.proxy.as_deref() {
        None | Some("") => true,
        // Whitespace-only errors resolution in the real loader, so the provider never registers.
        Some(s) if s.trim().is_empty() => false,
        Some(s) => {
            let name = s.trim();
            if name.eq_ignore_ascii_case("DIRECT") {
                return true;
            }
            // Built-ins and GLOBAL always occupy the built map (failed GLOBAL is backstopped by auto-GLOBAL).
            if BUILTIN_ADAPTER_NAMES.contains(&name) || name == "GLOBAL" {
                return true;
            }
            declared_leaf_binding(name, raw).is_some() || declared_group_lands(name, raw, cache_dir)
        }
    }
}

pub fn validate_rule_admission_candidate(
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
) -> Result<(), anyhow::Error> {
    let rule_strict = effective_rule_strict(raw.strict);
    surge_modules::compile(raw, cache_dir, None, |name| {
        BUILTIN_ADAPTER_NAMES.contains(&name)
            || name == "GLOBAL"
            || declared_leaf_binding(name, raw).is_some()
            || declared_group_lands(name, raw, cache_dir)
    })?;
    let dead_domain_strict = effective_dead_domain_strict(raw.strict);
    let ctx = meow_rules::ParserContext {
        geoip: Some(Arc::new(meow_rules::country_index::CountryIndex::default())),
        asn: Some(Arc::new(meow_rules::asn_index::AsnIndex::default())),
        geosite: Some(Arc::new(meow_rules::geosite::GeositeDB::empty())),
    };

    if let Some(providers) = raw.rule_providers.as_ref() {
        rule_provider::validate_paths(providers, cache_dir)?;

        let local: HashMap<_, _> = providers
            .iter()
            .filter(|(_, cfg)| matches!(cfg.provider_type.as_str(), "inline" | "file"))
            .map(|(name, cfg)| (name.clone(), cfg.clone()))
            .collect();
        if !local.is_empty() {
            let lookup: for<'a> fn(&'a str) -> Option<Arc<dyn Proxy>> = |_| None;
            let prefetched = rule_provider::PrefetchedPayloads::default();
            let mut dropped = DroppedProviders::default();
            rule_provider::load_providers_prefetched_split(
                &local,
                cache_dir,
                &ctx,
                None,
                &lookup,
                &prefetched,
                None,
                false,
                rule_strict,
                &mut dropped,
            )?;
        }
    }

    let mut rulesets: HashMap<String, Arc<dyn meow_rules::RuleSet>> = HashMap::new();
    if let Some(providers) = raw.rule_providers.as_ref() {
        for (name, cfg) in providers {
            let Ok(behavior) = cfg.behavior.parse::<meow_rules::RuleSetBehavior>() else {
                continue;
            };
            let format_ok = match cfg.provider_type.as_str() {
                "inline" => true,
                _ => cfg
                    .format
                    .as_deref()
                    .is_none_or(|format| format.parse::<meow_rules::RuleSetFormat>().is_ok()),
            };
            let path_ok = rule_provider::resolve_path(cfg, cache_dir, name, false).is_ok();
            let resolves = format_ok
                && path_ok
                && match cfg.provider_type.as_str() {
                    "inline" => cfg.payload.is_some() && !cfg.interval.is_some_and(|i| i > 0),
                    "file" => cfg.path.is_some(),
                    "http" => {
                        cfg.url.is_some() && download_proxy_declared_resolvable(cfg, raw, cache_dir)
                    }
                    _ => false,
                };
            if resolves {
                rulesets.insert(
                    name.clone(),
                    Arc::from(meow_rules::build_rule_set(behavior, &[], &ctx)),
                );
            }
        }
    }

    let sub_rules = match raw.sub_rules.as_ref() {
        Some(map) if !map.is_empty() => sub_rules_parser::parse_sub_rules_with_policy(
            map,
            &rulesets,
            &ctx,
            rule_strict,
            dead_domain_strict,
        )?,
        _ => HashMap::new(),
    };
    if let Some(raw_rules) = raw.rules.as_deref() {
        let lenient_items = subscription_lenient_rule_indices(raw, raw.strict.is_some());
        rule_parser::parse_rules_full_with_lenient_items(
            raw_rules,
            &rulesets,
            &ctx,
            &sub_rules,
            rule_strict,
            dead_domain_strict,
            Some(&lenient_items),
        )?;
        for (index, line) in raw_rules.iter().enumerate() {
            if let Ok(Some(reference)) = sub_rules_parser::parse_sub_rule_reference(line) {
                if !sub_rules.contains_key(&reference.name) {
                    anyhow::bail!(rule_parser::rule_item_error(
                        "rules",
                        index,
                        line.trim(),
                        &format!(
                            "SUB-RULE,{} references undefined sub-rule block",
                            rule_parser::input_excerpt(&reference.name)
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Reads local files once into a snapshot so shape-check and matcher-load judge identical bytes.
fn dns_lane_payload_snapshot(
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
    shared: Option<&Arc<rule_provider::PrefetchedPayloads>>,
) -> Arc<rule_provider::PrefetchedPayloads> {
    if let Some(shared) = shared {
        return Arc::clone(shared);
    }
    let files: HashMap<String, raw::RawRuleProvider> = raw
        .rule_providers
        .as_ref()
        .map(|providers| {
            providers
                .iter()
                .filter(|(_, cfg)| cfg.provider_type == "file")
                .map(|(name, cfg)| (name.clone(), cfg.clone()))
                .collect()
        })
        .unwrap_or_default();
    let lookup: for<'a> fn(&'a str) -> Option<Arc<dyn Proxy>> = |_| None;
    Arc::new(rule_provider::prefetch_payloads(
        &files, cache_dir, None, &lookup, None,
    ))
}

/// Strict-checks local provider payload shapes against empty geo stand-ins (using `prefetched`, not disk)
/// so malformed non-geo entries fail without false-firing on GEOIP/GEOSITE.
fn validate_dns_lane_local_payload_shapes(
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
    prefetched: &rule_provider::PrefetchedPayloads,
) -> Result<(), anyhow::Error> {
    if !effective_rule_strict(raw.strict) {
        return Ok(());
    }
    let Some(providers) = raw.rule_providers.as_ref() else {
        return Ok(());
    };
    let local: HashMap<_, _> = providers
        .iter()
        .filter(|(_, cfg)| matches!(cfg.provider_type.as_str(), "inline" | "file"))
        .map(|(name, cfg)| (name.clone(), cfg.clone()))
        .collect();
    if local.is_empty() {
        return Ok(());
    }
    let ctx = meow_rules::ParserContext {
        geoip: Some(Arc::new(meow_rules::country_index::CountryIndex::default())),
        asn: Some(Arc::new(meow_rules::asn_index::AsnIndex::default())),
        geosite: Some(Arc::new(meow_rules::geosite::GeositeDB::empty())),
    };
    let lookup: for<'a> fn(&'a str) -> Option<Arc<dyn Proxy>> = |_| None;
    let mut dropped = DroppedProviders::default();
    rule_provider::load_providers_prefetched_split(
        &local,
        cache_dir,
        &ctx,
        None,
        &lookup,
        prefetched,
        None,
        false,
        true,
        &mut dropped,
    )?;
    Ok(())
}

pub struct DnsConfig {
    pub resolver: Arc<Resolver>,
    /// Shared slot wrapped around `resolver` so built-in DIRECT tracks `set_resolver` swaps.
    pub resolver_slot: meow_dns::ResolverSlot,
    pub listen_addr: Option<SocketAddr>,
    /// When false, `resolver` is a system fallback and desktop targets leave `HostResolver` unset.
    pub enabled: bool,
    pub proxy_resolver: Option<Arc<Resolver>>,
    /// Present when `dns.respect-rules` is on; caller must install its tunnel-backed dialer or dials fail.
    pub respect_rules_cell: Option<meow_dns::RespectRulesCell>,
    /// Bootstrap resolver (`dns.default-nameserver`) for `respect-rules` hostname upstreams.
    pub respect_rules_bootstrap: Option<Arc<Resolver>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerSpec {
    Mixed,
    Http,
    Socks5,
    /// `firewall: false` delegates rules externally; `udp: true` adds Linux UDP TPROXY.
    TProxy {
        sni: bool,
        #[serde(default = "default_tproxy_firewall")]
        firewall: bool,
        #[serde(default)]
        udp: bool,
        #[serde(default = "default_udp_timeout_secs")]
        udp_timeout: u64,
        /// Real TPROXY instead of REDIRECT (requires `firewall: false`); never set by port shorthands.
        #[serde(default)]
        transparent: bool,
    },
    Shadowsocks(SsListenerConfig),
    /// Always parses; servability is gated at runtime by the `listener-wireguard` feature.
    WireGuard(WgListenerConfig),
    /// Named `type: tun` owns no socket port; at most one effective TUN (named or top-level) may exist.
    Tun(TunConfig),
    /// Always parses; servability is gated at runtime by `listener-anytls`.
    Anytls(AnytlsListenerConfig),
    /// Always parses; servability is gated at runtime by `listener-vless`.
    Vless(VlessListenerConfig),
    /// Attaches an AnyIP responder listener to a `type: tailscale` proxy node.
    Tailscale(TailscaleListenerConfig),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleListenerConfig {
    pub proxy_node: String,
    pub mtu: u16,
    pub udp: bool,
    pub udp_timeout: u64,
}

/// No file I/O at build; `certificate`/`private_key` stay raw for bind-time resolution.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AnytlsListenerConfig {
    /// Empty is valid (reject-all authentication while still serving TLS).
    pub users: Vec<AnytlsUser>,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    pub allow_insecure: bool,
    pub padding_scheme: Option<String>,
    /// Normalized bind targets in declaration order; always non-empty after build.
    pub addresses: Vec<ListenerBind>,
}

impl std::fmt::Debug for AnytlsListenerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnytlsListenerConfig")
            .field("users", &self.users)
            .field("certificate", &self.certificate.as_ref().map(|_| "<set>"))
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("allow_insecure", &self.allow_insecure)
            .field(
                "padding_scheme",
                &self.padding_scheme.as_ref().map(|_| "<set>"),
            )
            .field("addresses", &self.addresses)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerBind {
    pub listen: String,
    pub port: u16,
}

/// Wire credential is `SHA256(password)`, matching the auth preface lookup.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnytlsUser {
    pub name: String,
    #[serde(with = "digest_serde")]
    pub password_sha256: [u8; 32],
}

impl std::fmt::Debug for AnytlsUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnytlsUser")
            .field("name", &self.name)
            .field("password_sha256", &"<redacted>")
            .finish()
    }
}

/// Hex serde for `[u8; 32]` digests to avoid storing plaintext passwords.
mod digest_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(digest: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        hex.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        if s.len() != 64 {
            return Err(serde::de::Error::custom(
                "sha256 digest must be 64 hex chars",
            ));
        }
        let mut out = [0u8; 32];
        // Slice bytes, not `&str`, so non-ASCII 64-byte input cannot panic on a char boundary.
        let (pairs, _rest) = s.as_bytes().as_chunks::<2>();
        for (b, pair) in out.iter_mut().zip(pairs) {
            let hi = (pair[0] as char).to_digit(16);
            let lo = (pair[1] as char).to_digit(16);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(serde::de::Error::custom("sha256 digest must be hex"));
            };
            *b = (hi * 16 + lo) as u8;
        }
        Ok(out)
    }
}

/// No file I/O at build; secrets are redacted in nested types' `Debug` impls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessListenerConfig {
    /// Non-empty, unique usernames and normalized UUIDs; flow is always `xtls-rprx-vision`.
    pub users: Vec<VlessUser>,
    pub security: VlessSecurity,
    pub udp: bool,
    /// Normalized bind targets in declaration order; always non-empty after build.
    pub addresses: Vec<ListenerBind>,
}

/// `username` feeds `Metadata.in_user` for `IN-USER` rules (never sent on the wire).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessUser {
    pub username: String,
    #[serde(with = "uuid_serde")]
    pub uuid: [u8; 16],
}

impl std::fmt::Debug for VlessUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Both fields are on the redaction list.
        f.debug_struct("VlessUser")
            .field("username", &"[REDACTED]")
            .field("uuid", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VlessSecurity {
    StandardTls {
        certificate: String,
        private_key: String,
        /// Empty means no ALPN negotiated; ALPN selection alone does not enable H2.
        alpn: Vec<String>,
    },
    Reality(VlessRealityConfig),
}

impl std::fmt::Debug for VlessSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StandardTls {
                certificate: _,
                private_key: _,
                alpn,
            } => f
                .debug_struct("StandardTls")
                // Fields may contain inline PEM literals rather than paths; always redact.
                .field("certificate", &"[REDACTED]")
                .field("private_key", &"[REDACTED]")
                .field("alpn", &alpn)
                .finish(),
            Self::Reality(cfg) => f.debug_tuple("Reality").field(cfg).finish(),
        }
    }
}

/// `dest` stays unresolved for per-cover-dial resolution; `private_key` is redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessRealityConfig {
    pub dest: String,
    pub dest_host: String,
    pub dest_port: u16,
    #[serde(with = "reality_key_serde")]
    pub private_key: [u8; 32],
    /// Right-zero-padded to 8 bytes and deduped; empty and all-zero entries are rejected.
    #[serde(with = "short_ids_serde")]
    pub short_ids: Vec<[u8; 8]>,
    /// Exact-match ASCII DNS A-labels, deduped case-insensitively.
    pub server_names: Vec<String>,
    /// Freshness window in microseconds (default 120s; `0` disables).
    pub max_time_difference_us: u64,
    pub limit_fallback_upload: RealityLimitFallback,
    pub limit_fallback_download: RealityLimitFallback,
    #[serde(default)]
    pub mimic: meow_common::VlessRealityMimicSpec,
    /// When true, ClientHellos without a usable X25519MLKEM768 share fall back to the cover target.
    #[serde(default)]
    pub require_x25519_mlkem768: bool,
}

impl std::fmt::Debug for VlessRealityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redact cover identity, SNI allowlist, key material, and short IDs.
        f.debug_struct("VlessRealityConfig")
            .field("dest", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .field(
                "short_ids",
                &format_args!("[{} entries]", self.short_ids.len()),
            )
            .field(
                "server_names",
                &format_args!("[{} entries]", self.server_names.len()),
            )
            .field("max_time_difference_us", &self.max_time_difference_us)
            .field("limit_fallback_upload", &self.limit_fallback_upload)
            .field("limit_fallback_download", &self.limit_fallback_download)
            .field("mimic", &self.mimic)
            .field("require_x25519_mlkem768", &self.require_x25519_mlkem768)
            .finish()
    }
}

/// `bytes_per_sec: 0` disables the limiter; burst <= base rate uses base rate at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RealityLimitFallback {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

mod uuid_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(uuid: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            uuid[0], uuid[1], uuid[2], uuid[3], uuid[4], uuid[5], uuid[6], uuid[7], uuid[8],
            uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15],
        )
        .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let s = String::deserialize(d)?;
        crate::parse_strict_uuid(&s).map_err(serde::de::Error::custom)
    }
}

mod reality_key_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(key)
            .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        use base64::Engine;
        let s = String::deserialize(d)?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)?;
        <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| serde::de::Error::custom("reality private key must decode to 32 bytes"))
    }
}

/// Serializes padded 8-byte short IDs as 16-char lowercase hex.
mod short_ids_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(ids: &[[u8; 8]], s: S) -> Result<S::Ok, S::Error> {
        let hex: Vec<String> = ids
            .iter()
            .map(|id| {
                let mut out = String::with_capacity(16);
                for b in id {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{b:02x}");
                }
                out
            })
            .collect();
        hex.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 8]>, D::Error> {
        let hexes = Vec::<String>::deserialize(d)?;
        hexes
            .iter()
            .map(|h| crate::decode_padded_short_id(h).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// Strict UUID parser (canonical 8-4-4-4-12 or 32 bare hex) — rejects ambiguous hyphenation.
pub(crate) fn parse_strict_uuid(s: &str) -> Result<[u8; 16], String> {
    let hex_digits = if s.len() == 36 {
        for (i, c) in s.char_indices() {
            let expect_dash = matches!(i, 8 | 13 | 18 | 23);
            if expect_dash != (c == '-') {
                return Err(
                    "invalid uuid: hyphens must sit exactly at the 8-4-4-4-12 group boundaries"
                        .to_string(),
                );
            }
        }
        s.chars().filter(|c| *c != '-').collect::<String>()
    } else if s.len() == 32 {
        if s.contains('-') {
            return Err(
                "invalid uuid: use the canonical hyphenated form or 32 bare hex digits".to_string(),
            );
        }
        s.to_string()
    } else {
        return Err(format!(
            "invalid uuid: expected 32 hex chars (with or without hyphens), got {} chars",
            s.len()
        ));
    };
    // Never echo the candidate input into errors (UUIDs are redacted credentials).
    let mut bytes = [0u8; 16];
    for (i, chunk) in hex_digits.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "invalid uuid".to_string())?;
        bytes[i] =
            u8::from_str_radix(pair, 16).map_err(|_| "invalid uuid: non-hex digits".to_string())?;
    }
    Ok(bytes)
}

/// Decodes even-length hex <= 16 chars, right-zero-padded to 8 bytes (matching mihomo).
pub(crate) fn decode_padded_short_id(s: &str) -> Result<[u8; 8], String> {
    // Never echo the candidate input into errors (short IDs are redacted).
    if !s.len().is_multiple_of(2) || s.len() > 16 {
        return Err("must be an even number of hex digits, at most 16 chars".to_string());
    }
    if s.is_empty() {
        return Err("empty".to_string());
    }
    let mut out = [0u8; 8];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "not utf8".to_string())?;
        out[i] = u8::from_str_radix(pair, 16).map_err(|_| "non-hex digits".to_string())?;
    }
    Ok(out)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsListenerConfig {
    pub cipher: String,
    pub password: String,
    #[serde(default = "default_ss_udp")]
    pub udp: bool,
    pub simple_obfs: Option<SimpleObfsConfig>,
}

impl std::fmt::Debug for SsListenerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsListenerConfig")
            .field("cipher", &self.cipher)
            .field("password", &"[REDACTED]")
            .field("udp", &self.udp)
            .field("simple_obfs", &self.simple_obfs)
            .finish()
    }
}

fn default_ss_udp() -> bool {
    true
}

/// `peers` is non-empty and capped at 2^24-1 (`index << 8` demux namespace); `Debug` redacts keys.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgListenerConfig {
    pub private_key: [u8; 32],
    pub peers: Vec<WgPeerConfig>,
    /// Outer wire MTU (`inner_mtu = mtu - 64 >= 576`).
    #[serde(default = "default_wg_mtu")]
    pub mtu: u16,
    #[serde(default = "default_wg_udp")]
    pub udp: bool,
    /// Inner UDP flow idle timeout (`0` rejected at build time).
    #[serde(default = "default_wg_udp_timeout")]
    pub udp_timeout: std::time::Duration,
}

/// `allowed_ips` is a non-empty ACL (unlike outbound's empty-means-open); `Debug` redacts `preshared_key`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgPeerConfig {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub allowed_ips: Vec<ipnet::IpNet>,
    /// Diagnostic label only (`peer-<index>` when unnamed); never enters `Metadata`.
    pub name: SmolStr,
    /// WARP 3-byte `reserved` stamped on outbound datagrams; inbound reserved bytes are always cleared.
    pub reserved: Option<[u8; 3]>,
}

impl std::fmt::Debug for WgListenerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgListenerConfig")
            .field("private_key", &"[REDACTED]")
            .field("peers", &self.peers)
            .field("mtu", &self.mtu)
            .field("udp", &self.udp)
            .field("udp_timeout", &self.udp_timeout)
            .finish()
    }
}

impl std::fmt::Debug for WgPeerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgPeerConfig")
            .field("public_key", &self.public_key)
            .field("preshared_key", &self.preshared_key.map(|_| "[REDACTED]"))
            .field("allowed_ips", &self.allowed_ips)
            .field("name", &self.name)
            .field("reserved", &self.reserved)
            .finish()
    }
}

fn default_wg_mtu() -> u16 {
    1420
}

fn default_wg_udp() -> bool {
    true
}

fn default_wg_udp_timeout() -> std::time::Duration {
    std::time::Duration::from_secs(default_udp_timeout_secs())
}

fn default_tproxy_firewall() -> bool {
    true
}

fn default_udp_timeout_secs() -> u64 {
    60
}

/// Only `mode` is needed server-side; client fake Host/SNI is discarded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleObfsConfig {
    pub mode: ObfsMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObfsMode {
    Http,
    Tls,
}

impl ListenerSpec {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::Http => "http",
            Self::Socks5 => "socks5",
            Self::TProxy { .. } => "tproxy",
            Self::Shadowsocks(_) => "shadowsocks",
            Self::WireGuard(_) => "wireguard",
            Self::Tun(_) => "tun",
            Self::Anytls(_) => "anytls",
            Self::Vless(_) => "vless",
            Self::Tailscale(_) => "tailscale",
        }
    }
}

impl std::fmt::Display for ListenerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.type_name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedListener {
    pub name: String,
    pub spec: ListenerSpec,
    pub port: u16,
    pub listen: String,
    /// Concurrent connection cap (`0` disables; default 256).
    #[serde(default)]
    pub max_connections: usize,
    #[serde(default)]
    pub route_override: Option<meow_common::InboundRouteOverride>,
    /// `SO_MARK` applied to the listener socket at bind (Linux only; warned and ignored elsewhere).
    #[serde(default)]
    pub routing_mark: Option<u32>,
    #[serde(skip)]
    pub client_acl: Option<Arc<meow_common::LanAcl>>,
}

/// Named `type: tun` listeners resolve here too under their own defaults profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunConfig {
    pub enable: bool,
    pub device: Option<String>,
    pub mtu: u16,
    pub inet4_address: ipnet::Ipv4Net,
    /// Only populated in global route mode; `None` means IPv4-only.
    pub inet6_address: Option<ipnet::Ipv6Net>,
    pub auto_route: bool,
    pub route_mode: TunRouteMode,
    #[serde(default)]
    pub route_exclude_address: Vec<ipnet::IpNet>,
    pub outbound_interface: Option<String>,
    /// True when `dns-hijack` is absent or has a usable `:53` entry; `[]` disables.
    pub dns_hijack: bool,
    pub udp_timeout: std::time::Duration,
    /// Caps concurrent TUN TCP flows (the accept loop has no listen-queue backpressure).
    pub max_connections: usize,
    pub stack: TunStack,
}

/// `system`/`mixed` use host kernel TCP (Linux, falling back to lwIP elsewhere); others use lwIP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TunStack {
    #[default]
    Lwip,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunRouteMode {
    FakeIp,
    Global,
}

impl Default for TunRouteMode {
    /// Global where outbound sockets can bind to the physical interface; fake-IP elsewhere.
    fn default() -> Self {
        if cfg!(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )) {
            Self::Global
        } else {
            Self::FakeIp
        }
    }
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enable: false,
            device: None,
            mtu: 1500,
            inet4_address: default_tun_inet4_address(None),
            inet6_address: None,
            auto_route: true,
            route_mode: TunRouteMode::default(),
            route_exclude_address: Vec::new(),
            outbound_interface: None,
            dns_hijack: true,
            udp_timeout: std::time::Duration::from_secs(60),
            max_connections: 256,
            stack: TunStack::Lwip,
        }
    }
}

/// IPv6 minimum MTU floor (RFC 8200 §5); smaller values break v6 in userspace stack.
const TUN_MIN_MTU: u16 = 1280;

/// First /30 of `fake_ip_range` (pool skips first 4 IPs, avoiding collisions and private-subnet conflicts like 172.19/16).
pub fn default_tun_inet4_address(fake_ip_range: Option<&str>) -> ipnet::Ipv4Net {
    let from_range = |range: &str| {
        let range = range.parse::<ipnet::Ipv4Net>().ok()?;
        // Pool's first allocatable address is network + 4.
        if range.prefix_len() > 29 {
            return None;
        }
        let gateway = std::net::Ipv4Addr::from(u32::from(range.network()) + 1);
        ipnet::Ipv4Net::new(gateway, 30).ok()
    };
    fake_ip_range
        .and_then(from_range)
        .or_else(|| from_range(dns_parser::DEFAULT_FAKE_IP_RANGE_V4))
        .expect("the default fake-IP range is an IPv4 /16")
}

fn validate_connection_limit(value: usize) -> Result<(), anyhow::Error> {
    anyhow::ensure!(
        value <= tokio::sync::Semaphore::MAX_PERMITS,
        "max-connections exceeds the runtime maximum ({})",
        tokio::sync::Semaphore::MAX_PERMITS
    );
    Ok(())
}

/// Validates `global-ua` against header injection on the UNTRIMMED string (`str::trim` would strip `\r`/`\n`).
/// Only HTTP OWS (`' '`/`'\t'`) is trimmed; bare `"\r\n"` errors rather than returning `None`.
pub fn validate_global_ua(raw_ua: Option<&str>) -> Result<Option<&str>, anyhow::Error> {
    let Some(raw) = raw_ua else {
        return Ok(None);
    };
    anyhow::ensure!(
        meow_common::is_valid_http_header_value(raw),
        "global-ua contains bytes that are not legal in an HTTP header \
         value (newline/NUL/control characters are rejected)"
    );
    Ok(Some(raw.trim_matches([' ', '\t'])).filter(|s| !s.is_empty()))
}

/// Rejects path traversal (`..`/`.`) or absolute/prefix paths in `external-ui-name`.
pub fn validate_external_ui_name(name: Option<&str>) -> Result<(), anyhow::Error> {
    let Some(name) = name.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    anyhow::ensure!(
        !name.contains('\0'),
        "external-ui-name must not contain NUL bytes"
    );
    let mut components = std::path::Path::new(name).components();
    let valid = components
        .next()
        .is_some_and(|c| matches!(c, std::path::Component::Normal(_)))
        && components.all(|c| matches!(c, std::path::Component::Normal(_)));
    anyhow::ensure!(
        valid,
        "external-ui-name '{name}' must be a relative path without '..' or root components"
    );
    Ok(())
}

fn normalize_external_ui_name(name: Option<&str>) -> Option<String> {
    let name = name.filter(|s| !s.is_empty())?;
    let parts: Vec<&str> = std::path::Path::new(name)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn resolve_external_ui_dir(base: &str, cache_dir: Option<&Path>) -> anyhow::Result<PathBuf> {
    let path = PathBuf::from(base);
    let root = cache_dir.map_or_else(meow_common::resolved_home_dir, Path::to_path_buf);
    let is_plain_relative = !path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
    if is_plain_relative
        && meow_common::meow_home_dir().is_none()
        && !root.join(&path).is_dir()
        && path.is_dir()
    {
        let cwd = std::env::current_dir()
            .map_err(|e| anyhow::anyhow!("external-ui: cannot resolve current directory: {e}"))?;
        return safe_path::resolve_contained(&cwd, &path)
            .map_err(|e| anyhow::anyhow!("external-ui: {e}"));
    }
    safe_path::resolve_contained(&root, &path).map_err(|e| anyhow::anyhow!("external-ui: {e}"))
}

pub fn validate_external_ui_path(
    raw: Option<&str>,
    cache_dir: Option<&Path>,
) -> anyhow::Result<()> {
    let Some(base) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    resolve_external_ui_dir(base, cache_dir)?;
    Ok(())
}

pub fn parse_tun_config_with_dns(
    tun: Option<&raw::RawTun>,
    max_connections: Option<usize>,
    dns: Option<&raw::RawDns>,
) -> anyhow::Result<TunConfig> {
    let range = dns.and_then(|d| d.fake_ip_range.as_deref());
    let tun = parse_tun_config(tun, max_connections, range)?;
    check_fake_ip_exclusions("tun", &tun.route_exclude_address, dns)?;
    Ok(tun)
}

// Route exclusions must not punch holes in active fake-IP pools (matches `dns_parser` pool selection).
fn check_fake_ip_exclusions(
    owner: &str,
    excluded: &[ipnet::IpNet],
    dns: Option<&raw::RawDns>,
) -> anyhow::Result<()> {
    let Some(dns) =
        dns.filter(|d| d.enable == Some(true) && d.enhanced_mode.as_deref() == Some("fake-ip"))
    else {
        return Ok(());
    };
    if excluded.is_empty() {
        return Ok(());
    }
    let primary = dns
        .fake_ip_range
        .as_deref()
        .unwrap_or(dns_parser::DEFAULT_FAKE_IP_RANGE_V4);
    let pool: ipnet::IpNet = primary
        .parse()
        .map_err(|e| anyhow::anyhow!("dns.fake-ip-range '{primary}' is not a valid CIDR: {e}"))?;

    // `dns_parser` installs range6 last, replacing a primary IPv6 pool while keeping an IPv4 primary.
    if matches!(pool, ipnet::IpNet::V4(_)) || dns.fake_ip_range6.is_none() {
        check_excluded_pool(owner, excluded, "dns.fake-ip-range", pool)?;
    }
    if let Some(range) = &dns.fake_ip_range6 {
        let v6: ipnet::Ipv6Net = range.parse().map_err(|e| {
            anyhow::anyhow!("dns.fake-ip-range6 '{range}' is not a valid IPv6 CIDR: {e}")
        })?;
        check_excluded_pool(owner, excluded, "dns.fake-ip-range6", v6.into())?;
    }
    Ok(())
}

fn check_excluded_pool(
    owner: &str,
    excluded: &[ipnet::IpNet],
    source: &str,
    pool: ipnet::IpNet,
) -> anyhow::Result<()> {
    if let Some(net) = excluded
        .iter()
        .find(|net| net.contains(&pool.network()) || pool.contains(&net.network()))
    {
        anyhow::bail!("{owner}.route-exclude-address {net} overlaps {source} {pool}");
    }
    Ok(())
}

impl TunConfig {
    /// Also checks pools retained from a prior resolver across reloads.
    pub fn check_resolver_exclusions(&self, resolver: &meow_dns::Resolver) -> anyhow::Result<()> {
        for pool in resolver
            .fake_ip_v4_net()
            .into_iter()
            .chain(resolver.fake_ip_v6_net())
        {
            check_excluded_pool(
                "tun",
                &self.route_exclude_address,
                "the active fake-IP pool",
                pool,
            )?;
        }
        Ok(())
    }
}

pub fn parse_tun_config(
    raw: Option<&raw::RawTun>,
    global_max_connections: Option<usize>,
    fake_ip_range: Option<&str>,
) -> Result<TunConfig, anyhow::Error> {
    validate_connection_limit(global_max_connections.unwrap_or(256))?;
    let Some(r) = raw else {
        // Inherit `max-connections` symmetrically so config diffs match the `Some` arm.
        return Ok(TunConfig {
            max_connections: global_max_connections.unwrap_or(256),
            inet4_address: default_tun_inet4_address(fake_ip_range),
            ..TunConfig::default()
        });
    };

    for (name, val) in [
        ("strict-route", &r.strict_route),
        ("auto-detect-interface", &r.auto_detect_interface),
        ("auto-redirect", &r.auto_redirect),
        ("endpoint-independent-nat", &r.endpoint_independent_nat),
        ("mtu-v6", &r.mtu_v6),
        ("route-address", &r.route_address),
        ("include-uid", &r.include_uid),
        ("exclude-uid", &r.exclude_uid),
    ] {
        if val.is_some() {
            warn!(
                "tun.{name}: field is not supported in meow-rs and will be ignored; \
                 remove it to suppress this warning"
            );
        }
    }

    let defaults = TunConfig::default();

    let mtu = r.mtu.unwrap_or(defaults.mtu);
    if mtu < TUN_MIN_MTU {
        return Err(anyhow::anyhow!(
            "tun.mtu: {mtu} is below the minimum {TUN_MIN_MTU} required by the userspace stack"
        ));
    }

    let inet4_address = match first_cidr("tun.inet4-address", "IPv4", r.inet4_address.as_ref())? {
        Some(s) => s
            .parse::<ipnet::Ipv4Net>()
            .map_err(|e| anyhow::anyhow!("tun.inet4-address: invalid CIDR '{s}': {e}"))?,
        None => default_tun_inet4_address(fake_ip_range),
    };

    let mut dns_hijack = r.dns_hijack.is_none();
    for entry in r.dns_hijack.as_deref().unwrap_or(&[]) {
        match dns_hijack_entry(entry) {
            true => dns_hijack = true,
            false => warn!(
                "tun.dns-hijack: entry '{entry}' is not a wildcard UDP :53 target \
                 {DNS_HIJACK_FORMS}; meow-rs hijacks UDP/53 only — entry ignored",
                DNS_HIJACK_FORMS = DNS_HIJACK_FORMS
            ),
        }
    }

    let udp_timeout = std::time::Duration::from_secs(match r.udp_timeout {
        Some(0) => {
            return Err(anyhow::anyhow!(
                "tun.udp-timeout: must be at least 1 second"
            ));
        }
        // Feeds `Instant::now() + udp_timeout`; unbounded u64 overflows and panics.
        Some(secs) if secs > meow_common::MAX_DURATION_SECS => {
            return Err(anyhow::anyhow!(
                "tun.udp-timeout: {secs}s exceeds the {}s ceiling",
                meow_common::MAX_DURATION_SECS
            ));
        }
        Some(secs) => secs,
        None => defaults.udp_timeout.as_secs(),
    });

    let (auto_route, route_mode) = parse_auto_route(r)?;
    let global = auto_route && route_mode == TunRouteMode::Global;

    let outbound_interface = raw_outbound_interface(r);
    if outbound_interface.is_some() && !global {
        warn!(
            "tun.outbound-interface: only used when auto-route captures all traffic \
             ('auto-route: true'); ignored"
        );
    }
    // Normalize out ignored fields in non-global scope so config diffs don't bounce an unchanged listener.
    let outbound_interface = outbound_interface.filter(|_| global);

    let inet6_address = parse_inet6_address("tun.inet6-address", r.inet6_address.as_ref())?;
    if inet6_address.is_some() && !global {
        warn!(
            "tun.inet6-address: only used when auto-route captures all traffic \
             ('auto-route: true'); ignored (the device stays IPv4-only)"
        );
    }
    let inet6_address = inet6_address.filter(|_| global);

    Ok(TunConfig {
        enable: r.enable,
        device: r.device.clone().filter(|s| !s.is_empty()),
        mtu,
        inet4_address,
        inet6_address,
        auto_route,
        route_mode,
        route_exclude_address: parse_route_exclusions(
            "tun.route-exclude-address",
            r.route_exclude_address.as_ref(),
            auto_route,
            route_mode,
            inet4_address,
            inet6_address,
        )?,
        outbound_interface,
        dns_hijack,
        udp_timeout,
        max_connections: global_max_connections.unwrap_or(defaults.max_connections),
        stack: parse_tun_stack(r.stack.as_ref()),
    })
}

fn parse_route_exclusions(
    key: &str,
    value: Option<&serde_json::Value>,
    auto_route: bool,
    scope: TunRouteMode,
    v4: ipnet::Ipv4Net,
    v6: Option<ipnet::Ipv6Net>,
) -> anyhow::Result<Vec<ipnet::IpNet>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let nets: Vec<ipnet::IpNet> = serde_json::from_value(value.clone())
        .map_err(|error| anyhow::anyhow!("{key}: expected a list of CIDRs: {error}"))?;
    if nets.is_empty() {
        return Ok(nets);
    }
    anyhow::ensure!(auto_route, "{key} requires auto-route");
    anyhow::ensure!(
        scope != TunRouteMode::Global || cfg!(any(target_os = "linux", target_os = "macos")),
        "{key}: global exclusions require Linux policy routing or macOS split routes"
    );
    let nets = ipnet::IpNet::aggregate(&nets);
    for dev in std::iter::once(ipnet::IpNet::from(v4)).chain(v6.map(ipnet::IpNet::from)) {
        anyhow::ensure!(
            !nets
                .iter()
                .any(|net| net.contains(&dev.network()) || dev.contains(&net.network())),
            "{key} overlaps the TUN device subnet {dev}"
        );
    }
    Ok(nets)
}

fn parse_tun_stack(raw: Option<&serde_json::Value>) -> TunStack {
    let Some(value) = raw else {
        return TunStack::Lwip;
    };
    match value.as_str().map(str::to_ascii_lowercase).as_deref() {
        Some("system") => TunStack::System,
        Some("mixed") => {
            warn!(
                "tun.stack: mixed is system here — kernel TCP, and UDP parsed in \
                 the pump rather than by a userspace stack"
            );
            TunStack::System
        }
        Some("gvisor") => {
            warn!("tun.stack: gvisor is not available; using the userspace (lwip) stack");
            TunStack::Lwip
        }
        Some("mips") => {
            warn!("tun.stack: mips (mihomo's own stack) is not available; using the userspace (lwip) stack");
            TunStack::Lwip
        }
        Some("lwip" | "") => TunStack::Lwip,
        _ => {
            warn!("tun.stack: unknown value {value}; using the userspace (lwip) stack");
            TunStack::Lwip
        }
    }
}

/// Named `type: tun` profile defaults (explicit `0` for `mtu`/`udp-timeout` also selects these).
const NAMED_TUN_MTU: u16 = 9000;
const NAMED_TUN_UDP_TIMEOUT_SECS: u64 = 300;

/// Parses a flat `listeners:` `type: tun` entry; unlike top-level `tun:`, unknown `stack` values hard-error.
pub fn parse_named_tun_config(
    raw_l: &raw::RawListener,
    global_max_connections: usize,
    fake_ip_range: Option<&str>,
) -> Result<TunConfig, anyhow::Error> {
    let name = &raw_l.name;
    if raw_l.auto_detect_interface.is_some() {
        warn!(
            "listeners[{name}].auto-detect-interface: meow's loop-protection \
             outbound-interface binding is not governed by this flag — ignored"
        );
    }
    for (key, val) in [
        ("dns-mode", &raw_l.dns_mode),
        ("strict-route", &raw_l.strict_route),
        ("auto-redirect", &raw_l.auto_redirect),
        ("endpoint-independent-nat", &raw_l.endpoint_independent_nat),
        ("mtu-v6", &raw_l.mtu_v6),
        ("route-address", &raw_l.route_address),
        ("include-uid", &raw_l.include_uid),
        ("exclude-uid", &raw_l.exclude_uid),
        ("gso", &raw_l.gso),
        ("file-descriptor", &raw_l.file_descriptor),
    ] {
        if val.is_some() {
            warn!(
                "listeners[{name}].{key}: field is not supported in meow-rs and will \
                 be ignored; remove it to suppress this warning"
            );
        }
    }

    // Explicit `0` maps to `NAMED_TUN_MTU`, whereas below `TUN_MIN_MTU` is a hard error.
    let mtu = raw_l.mtu.unwrap_or(0);
    let mtu = if mtu == 0 { NAMED_TUN_MTU } else { mtu };
    if mtu < TUN_MIN_MTU {
        return Err(anyhow::anyhow!(
            "listeners[{name}].mtu: {mtu} is below the minimum {TUN_MIN_MTU} \
             required by the userspace stack"
        ));
    }

    let udp_timeout = std::time::Duration::from_secs(match raw_l.udp_timeout {
        // `0` maps to `NAMED_TUN_UDP_TIMEOUT_SECS` here (unlike tproxy/wireguard where `0` errors).
        Some(0) | None => NAMED_TUN_UDP_TIMEOUT_SECS,
        Some(secs) if secs > meow_common::MAX_DURATION_SECS => {
            return Err(anyhow::anyhow!(
                "listeners[{name}].udp-timeout: {secs}s exceeds the {}s ceiling",
                meow_common::MAX_DURATION_SECS
            ));
        }
        Some(secs) => secs,
    });

    let err_key = format!("listeners[{name}].auto-route");
    let (auto_route, route_mode) =
        parse_auto_route_value(raw_l.auto_route.as_ref(), false, &err_key)?;
    let global = auto_route && route_mode == TunRouteMode::Global;

    let outbound_interface = raw_l.outbound_interface.clone().filter(|s| !s.is_empty());
    if outbound_interface.is_some() && !global {
        warn!(
            "listeners[{name}].outbound-interface: only used when auto-route \
             captures all traffic ('auto-route: true' or 'global'); ignored"
        );
    }
    let outbound_interface = outbound_interface.filter(|_| global);

    let mut dns_hijack = raw_l.dns_hijack.is_none();
    for entry in raw_l.dns_hijack.as_deref().unwrap_or(&[]) {
        match dns_hijack_entry(entry) {
            true => dns_hijack = true,
            false => warn!(
                "listeners[{name}].dns-hijack: entry '{entry}' is not a wildcard \
                 UDP :53 target {DNS_HIJACK_FORMS}; meow-rs hijacks UDP/53 only — \
                 entry ignored",
                DNS_HIJACK_FORMS = DNS_HIJACK_FORMS
            ),
        }
    }

    let key4 = format!("listeners[{name}].inet4-address");
    let inet4_address = match first_cidr(&key4, "IPv4", raw_l.inet4_address.as_ref())? {
        Some(s) => s
            .parse::<ipnet::Ipv4Net>()
            .map_err(|e| anyhow::anyhow!("{key4}: invalid CIDR '{s}': {e}"))?,
        None => default_tun_inet4_address(fake_ip_range),
    };
    // Normalized out outside global scope so restart diffs ignore inert fields.
    let key6 = format!("listeners[{name}].inet6-address");
    let inet6_address = parse_inet6_address(&key6, raw_l.inet6_address.as_ref())?;
    if inet6_address.is_some() && !global {
        warn!(
            "listeners[{name}].inet6-address: only used when auto-route \
             captures all traffic ('auto-route: true' or 'global'); ignored \
             (the device stays IPv4-only)"
        );
    }
    let inet6_address = inet6_address.filter(|_| global);

    Ok(TunConfig {
        enable: true,
        device: raw_l.device.clone().filter(|s| !s.is_empty()),
        mtu,
        inet4_address,
        inet6_address,
        auto_route,
        route_mode,
        route_exclude_address: parse_route_exclusions(
            &format!("listeners[{name}].route-exclude-address"),
            raw_l.route_exclude_address.as_ref(),
            auto_route,
            route_mode,
            inet4_address,
            inet6_address,
        )?,
        outbound_interface,
        dns_hijack,
        udp_timeout,
        max_connections: raw_l.max_connections.unwrap_or(global_max_connections),
        stack: parse_named_tun_stack(name, raw_l.stack.as_ref())?,
    })
}

fn parse_named_tun_stack(
    name: &str,
    raw: Option<&serde_json::Value>,
) -> Result<TunStack, anyhow::Error> {
    let Some(value) = raw else {
        return Ok(TunStack::Lwip);
    };
    match value.as_str().map(str::to_ascii_lowercase).as_deref() {
        Some("system") => Ok(TunStack::System),
        Some("mixed") => {
            warn!(
                "listeners[{name}].stack: mixed is system here — kernel TCP, \
                 and UDP parsed in the pump rather than by a userspace stack"
            );
            Ok(TunStack::System)
        }
        Some("gvisor") => {
            warn!(
                "listeners[{name}].stack: gvisor is not available; using the \
                 userspace (lwip) stack"
            );
            Ok(TunStack::Lwip)
        }
        Some("mips") => {
            warn!(
                "listeners[{name}].stack: mips (mihomo's own stack) is not \
                 available; using the userspace (lwip) stack"
            );
            Ok(TunStack::Lwip)
        }
        Some("lwip" | "") => Ok(TunStack::Lwip),
        _ => Err(anyhow::anyhow!(
            "listeners[{name}].stack: unknown value {value} (expected \
             system, mixed, gvisor, mips, or lwip)"
        )),
    }
}

/// Wildcard UDP/53 spellings only (`tcp:` and host-specific targets are unsupported).
const DNS_HIJACK_FORMS: &str = "(0.0.0.0:53, any:53, *:53, [::]:53)";

fn dns_hijack_entry(entry: &str) -> bool {
    matches!(entry, "0.0.0.0:53" | "any:53" | "*:53" | "[::]:53")
}

/// `Value::Null` errors rather than unsetting because non-finite YAML floats (`.nan`/`.inf`) deserialize as `Null`.
fn first_cidr<'a>(
    key: &str,
    family: &str,
    raw: Option<&'a serde_json::Value>,
) -> Result<Option<&'a str>, anyhow::Error> {
    let cidr = match raw {
        None => return Ok(None),
        Some(serde_json::Value::Null) => {
            return Err(anyhow::anyhow!(
                "{key}: expected a CIDR string or a list of them, got a \
                 non-finite number (e.g. .nan, .inf)"
            ));
        }
        Some(serde_json::Value::String(s)) => s.as_str(),
        Some(serde_json::Value::Array(entries)) => {
            if entries.len() > 1 {
                warn!(
                    "{key}: {} entries given; meow-rs assigns one {family} \
                     address to the device — only the first is used",
                    entries.len()
                );
            }
            match entries.first() {
                None => return Ok(None),
                Some(serde_json::Value::String(s)) => s.as_str(),
                Some(other) => {
                    return Err(anyhow::anyhow!(
                        "{key}: expected a CIDR string, got {other:?}"
                    ));
                }
            }
        }
        Some(other) => {
            return Err(anyhow::anyhow!(
                "{key}: expected a CIDR string or a list of them, got {other:?}"
            ));
        }
    };
    Ok((!cidr.is_empty()).then_some(cidr))
}

fn parse_inet6_address(
    key: &str,
    raw: Option<&serde_json::Value>,
) -> Result<Option<ipnet::Ipv6Net>, anyhow::Error> {
    let Some(cidr) = first_cidr(key, "IPv6", raw)? else {
        return Ok(None);
    };
    cidr.parse::<ipnet::Ipv6Net>()
        .map(Some)
        .map_err(|e| anyhow::anyhow!("{key}: invalid CIDR '{cidr}': {e}"))
}

/// Shared `auto-route` parser (`default_on`: `true` for top-level `tun:`, `false` for named `type: tun`).
fn parse_auto_route_value(
    value: Option<&raw::RawAutoRoute>,
    default_on: bool,
    err_key: &str,
) -> Result<(bool, TunRouteMode), anyhow::Error> {
    let defaults = TunConfig::default();
    Ok(match value {
        None => (default_on, defaults.route_mode),
        Some(raw::RawAutoRoute::Enabled(on)) => (*on, defaults.route_mode),
        Some(raw::RawAutoRoute::Mode(s)) => match s.as_str() {
            "fake-ip" => (true, TunRouteMode::FakeIp),
            "global" => (true, TunRouteMode::Global),
            other => {
                return Err(anyhow::anyhow!(
                    "{err_key}: unknown value '{other}' (expected true, false, \
                     fake-ip, or global)"
                ));
            }
        },
    })
}

fn parse_auto_route(r: &raw::RawTun) -> Result<(bool, TunRouteMode), anyhow::Error> {
    parse_auto_route_value(
        r.auto_route.as_ref(),
        TunConfig::default().auto_route,
        "tun.auto-route",
    )
}

fn raw_outbound_interface(r: &raw::RawTun) -> Option<String> {
    r.outbound_interface.clone().filter(|s| !s.is_empty())
}

/// Side-effect-free pre-build probe so the binary can bind the outbound interface before the first dial.
pub fn named_tun_global_route_interface(raw: &raw::RawConfig) -> Option<Option<String>> {
    let l = raw
        .listeners
        .as_deref()?
        .iter()
        .find(|l| l.listener_type.eq_ignore_ascii_case("tun"))?;
    match parse_auto_route_value(l.auto_route.as_ref(), false, "") {
        Ok((true, TunRouteMode::Global)) => {
            Some(l.outbound_interface.clone().filter(|s| !s.is_empty()))
        }
        _ => None,
    }
}

/// Side-effect-free pre-build probe so the binary can bind the outbound interface before the first dial.
pub fn global_route_outbound_interface(raw: Option<&raw::RawTun>) -> Option<Option<String>> {
    let r = raw.filter(|r| r.enable)?;
    match parse_auto_route(r) {
        Ok((true, TunRouteMode::Global)) => Some(raw_outbound_interface(r)),
        _ => None,
    }
}

pub struct ListenerConfig {
    pub mixed_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub http_port: Option<u16>,
    pub bind_address: String,
    pub tproxy_port: Option<u16>,
    pub tproxy_sni: bool,
    pub routing_mark: Option<u32>,
    pub tcp_keepalive: meow_common::TcpKeepaliveConfig,
    pub lan_acl: std::sync::Arc<meow_common::LanAcl>,
    pub lan_acl_slot: meow_common::LanAclSlot,
    pub named: Vec<NamedListener>,
}

/// Startup snapshot (like listener addresses); `PUT /configs` commits raw config without hot-reloading CORS.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiCorsConfig {
    /// Both `[]` and `["*"]` mean allow-all (matching upstream).
    pub allow_origins: Vec<String>,
    pub allow_private_network: bool,
}

impl Default for ApiCorsConfig {
    fn default() -> Self {
        Self {
            allow_origins: vec!["*".to_string()],
            allow_private_network: true,
        }
    }
}

impl ApiCorsConfig {
    /// Under a configured secret, absent and present maps share the same `["*"]`/`true` defaults.
    pub fn from_raw(raw: Option<&raw::RawCors>) -> Self {
        match raw {
            None => Self::default(),
            Some(cors) => Self {
                allow_origins: cors
                    .allow_origins
                    .clone()
                    .unwrap_or_else(|| vec!["*".to_string()]),
                allow_private_network: cors.allow_private_network.unwrap_or(true),
            },
        }
    }
}

pub struct ApiConfig {
    pub external_controller: Option<SocketAddr>,
    /// Kept as string because `-t` validates shape only and hostnames resolve at bind time.
    pub external_controller_tls: Option<String>,
    pub external_controller_unix: Option<String>,
    pub external_controller_pipe: Option<String>,
    pub tls_certificate: Option<String>,
    pub tls_private_key: Option<String>,
    pub cors: ApiCorsConfig,
    pub secret: Option<String>,
    pub external_ui: Option<PathBuf>,
    pub external_ui_name: Option<String>,
    pub external_ui_url: Option<String>,
}

impl ApiConfig {
    /// `external-controller-tls` counts if configured even when the `api-tls` feature is disabled.
    pub fn has_servable_endpoint(&self) -> bool {
        self.external_controller.is_some()
            || self.external_controller_tls.is_some()
            || (cfg!(unix) && self.external_controller_unix.is_some())
            || (cfg!(windows) && self.external_controller_pipe.is_some())
    }
}

/// One-shot flag for `meow -t` to skip remote fetches so validation never blocks on network.
static OFFLINE_VALIDATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Never reset; binds hostname DNS upstreams to TEST-NET-1 (`192.0.2.1`) so the built resolver must not serve.
pub fn set_offline_validate(on: bool) {
    OFFLINE_VALIDATE.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn is_offline_validate() -> bool {
    OFFLINE_VALIDATE.load(std::sync::atomic::Ordering::Relaxed)
}

/// Max wait (ms) for uncached provider fetches; `u64::MAX` waits indefinitely.
static PROVIDER_FETCH_DEADLINE_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

/// Bounds uncached provider wait during config load; stragglers finish in background (cached providers never wait).
/// Under `strict`, remote payload defects degrade to empty+retry; local payloads and document defects remain fatal.
pub fn set_provider_fetch_deadline(deadline: Option<std::time::Duration>) {
    let ms = deadline.map_or(u64::MAX, |d| {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX - 1)
    });
    PROVIDER_FETCH_DEADLINE_MS.store(ms, std::sync::atomic::Ordering::Relaxed);
}

pub fn provider_fetch_deadline() -> Option<std::time::Duration> {
    match PROVIDER_FETCH_DEADLINE_MS.load(std::sync::atomic::Ordering::Relaxed) {
        u64::MAX => None,
        ms => Some(std::time::Duration::from_millis(ms)),
    }
}

static EXTERNAL_PLUGINS_ALLOWED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

pub fn set_external_plugins_allowed(allowed: bool) {
    EXTERNAL_PLUGINS_ALLOWED.store(allowed, std::sync::atomic::Ordering::Relaxed);
}

pub fn external_plugins_allowed() -> bool {
    EXTERNAL_PLUGINS_ALLOWED.load(std::sync::atomic::Ordering::Relaxed)
}

pub async fn load_config(path: &str) -> Result<Config, anyhow::Error> {
    let raw = load_raw_config(path).await?;
    let cache_dir = resource_cache_dir_for_config_path(path);
    build_config(raw, Some(cache_dir.as_path())).await
}

/// Network-free raw parse so callers can inspect `tun:` before `build_config` opens sockets.
pub async fn load_raw_config(path: &str) -> Result<raw::RawConfig, anyhow::Error> {
    load_raw_config_with_hash(path).await.map(|(raw, _)| raw)
}

pub async fn load_config_from_str(content: &str) -> Result<Config, anyhow::Error> {
    let raw: raw::RawConfig = parse_raw_yaml(content)?;
    build_config(raw, None).await
}

/// Shared `serde_saphyr` options for untrusted YAML ingest (`strict_booleans`, tag rejection, `PassThrough` floats, `MAX_DEPTH`).
/// Note: saphyr still case-folds `TrUe`/`nUll`; `yaml_tree` avoids streaming monomorphization bloat and preserves key order.
/// The depth budget relies on callers running inside `meow_common::yaml::run_on_parse_stack` (1 MiB main stacks overflow around depth 25 < 32).
fn yaml_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
        reject_unsupported_tags: true,
        ignore_binary_tag_for_string: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
        budget: serde_saphyr::budget! { max_depth: meow_common::yaml::MAX_DEPTH },
    }
}

/// Shared YAML-to-`Value` ingest keeping `serde_saphyr` out of public signatures.
pub(crate) fn parse_yaml_value(content: &str) -> Result<serde_json::Value, anyhow::Error> {
    // Run on dedicated parse stack so `budget.max_depth` trips before stack overflow.
    let value = meow_common::yaml::run_on_parse_stack(content, |doc| {
        serde_saphyr::from_str_with_options(doc, yaml_options())
    })
    .map_err(|e| anyhow::anyhow!("cannot spawn YAML parse thread: {e}"))?;
    Ok(value?)
}

/// Disables 80-col `>` folding to avoid re-wrapping long scalars in saved configs.
fn yaml_ser_options() -> serde_saphyr::SerializerOptions {
    serde_saphyr::ser_options! {
        folded_wrap_chars: usize::MAX,
    }
}

/// Untrusted YAML-to-`RawConfig` entry enforcing merge-key expansion (`<<:`), duplicate-key rejection, and depth bounds.
/// Uses `yaml_tree` instead of `serde_saphyr`'s streaming struct deserializers to preserve scalar coercions, key order, spans, and binary size.
pub fn parse_raw_yaml(content: &str) -> Result<raw::RawConfig, anyhow::Error> {
    let raw = meow_common::yaml::run_on_parse_stack(
        content,
        |doc| -> Result<raw::RawConfig, anyhow::Error> {
            // Nearby lines can contain the inline signing key and passphrase.
            let mut options = yaml_options();
            options.with_snippet = false;
            let root: yaml_tree::SpannedNode = serde_saphyr::from_str_with_options(doc, options)?;
            yaml_tree::deserialize_config(&root, doc).map_err(Into::into)
        },
    )
    .map_err(|e| anyhow::anyhow!("cannot spawn YAML parse thread: {e}"))??;
    anyhow::ensure!(
        !raw.extra.contains_key("surge-modules"),
        "unsupported key 'surge-modules': use 'module' with a list of HTTP(S) URLs"
    );
    // Scope alias-conflict warnings to document admission, not later rebuild passes.
    validation::warn_store_fake_ip_alias(&raw);
    Ok(raw)
}

/// Per-call unique scratch path (`{path}.{pid}.{counter}.tmp`) to prevent concurrent save truncation/splicing.
pub(crate) fn unique_scratch_path(path: &Path) -> PathBuf {
    // `AtomicU` may be 32-bit on some targets; u32 wrap is unreachable at save rates.
    static COUNTER: meow_common::atomic::AtomicU = meow_common::atomic::AtomicU::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{}.{}.tmp", std::process::id(), n));
    PathBuf::from(name)
}

/// Atomic save with `.bak` and owner-only permissions; ordering across concurrent callers requires `CONFIG_MUTATION`.
pub fn save_raw_config(path: &str, raw: &raw::RawConfig) -> Result<(), anyhow::Error> {
    let yaml = serde_saphyr::to_string_with_options(raw, yaml_ser_options())?;
    private_file::save_config(Path::new(path), &yaml)?;
    info!("Config saved to {}", path);
    Ok(())
}

pub async fn save_raw_config_async(path: &str, raw: &raw::RawConfig) -> Result<(), anyhow::Error> {
    let yaml = serde_saphyr::to_string_with_options(raw, yaml_ser_options())?;
    private_file::save_config_async(Path::new(path), yaml, None).await?;
    info!("Config saved to {}", path);
    Ok(())
}

#[cfg(test)]
mod save_scratch_tests {
    use super::*;

    fn leftovers(dir: &std::path::Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn save_config_and_backup_with_private_modes() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let backup = dir.path().join("config.yaml.bak");
        let raw = raw::RawConfig::default();

        save_raw_config(path.to_str().unwrap(), &raw).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        fs::write(&path, "mode: rule\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        save_raw_config(path.to_str().unwrap(), &raw).unwrap();
        for file in [&path, &backup] {
            assert_eq!(
                fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(fs::read_to_string(&backup).unwrap(), "mode: rule\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn async_save_preserves_stricter_owner_permissions() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let backup = dir.path().join("config.yaml.bak");
        fs::write(&path, "mode: rule\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::write(&backup, "mode: global\n").unwrap();
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).unwrap();

        save_raw_config_async(path.to_str().unwrap(), &raw::RawConfig::default())
            .await
            .unwrap();
        for file in [&path, &backup] {
            assert_eq!(
                fs::metadata(file).unwrap().permissions().mode() & 0o777,
                0o400
            );
        }
        assert_eq!(fs::read_to_string(&backup).unwrap(), "mode: rule\n");
    }

    #[test]
    fn concurrent_saves_publish_a_complete_document() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let path_str = path.to_string_lossy().into_owned();

        let a: raw::RawConfig =
            serde_saphyr::from_str("mode: rule\nlog-level: info\nrules:\n  - MATCH,DIRECT\n")
                .unwrap();
        let b: raw::RawConfig = serde_saphyr::from_str(
            "mode: global\nlog-level: debug\nipv6: true\nrules:\n  - MATCH,REJECT\n",
        )
        .unwrap();
        let ser_a = serde_saphyr::to_string_with_options(&a, yaml_ser_options()).unwrap();
        let ser_b = serde_saphyr::to_string_with_options(&b, yaml_ser_options()).unwrap();

        std::thread::scope(|s| {
            for raw in [&a, &b] {
                let path = path_str.clone();
                s.spawn(move || {
                    for _ in 0..64 {
                        save_raw_config(&path, raw).unwrap();
                    }
                });
            }
        });

        let final_doc = std::fs::read_to_string(&path).unwrap();
        assert!(
            final_doc == ser_a || final_doc == ser_b,
            "concurrent saves must publish a complete document"
        );
        assert!(
            leftovers(dir.path()).is_empty(),
            "no scratch survives a successful save storm"
        );
    }

    #[test]
    fn save_preserves_nameserver_policy_key_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "mode: rule\ndns:\n  nameserver-policy:\n    '+.first.example': 1.1.1.1\n    'second.example': 2.2.2.2\n    'rule-set:x': 3.3.3.3\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        save_raw_config(path.to_str().unwrap(), &raw).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        let i_first = saved.find("+.first.example").unwrap();
        let i_second = saved.find("second.example").unwrap();
        let i_third = saved.find("rule-set:x").unwrap();
        assert!(
            i_first < i_second && i_second < i_third,
            "saved document must keep the policy key order:\n{saved}"
        );
        let reloaded: raw::RawConfig = serde_saphyr::from_str(&saved).unwrap();
        let map = reloaded.dns.unwrap().nameserver_policy.unwrap();
        let keys: Vec<&String> = map.keys().collect();
        assert_eq!(keys, ["+.first.example", "second.example", "rule-set:x"]);
    }

    #[test]
    fn save_preserves_hosts_key_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "mode: rule\nhosts:\n  '+.first.example': 1.1.1.1\n  'second.example': 2.2.2.2\n  '*.third.example': 3.3.3.3\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        save_raw_config(path.to_str().unwrap(), &raw).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        let i_first = saved.find("+.first.example").unwrap();
        let i_second = saved.find("second.example").unwrap();
        let i_third = saved.find("*.third.example").unwrap();
        assert!(
            i_first < i_second && i_second < i_third,
            "saved document must keep the hosts key order:\n{saved}"
        );
        let reloaded: raw::RawConfig = serde_saphyr::from_str(&saved).unwrap();
        let map = reloaded.hosts.unwrap();
        let keys: Vec<&String> = map.keys().collect();
        assert_eq!(
            keys,
            ["+.first.example", "second.example", "*.third.example"]
        );
    }

    #[test]
    fn failed_save_leaves_no_scratch() {
        let dir = tempfile::tempdir().unwrap();
        let raw: raw::RawConfig = serde_saphyr::from_str("mode: rule\n").unwrap();

        let bad = dir.path().join("as-dir");
        std::fs::create_dir(&bad).unwrap();
        assert!(save_raw_config(bad.to_str().unwrap(), &raw).is_err());
        assert!(bad.is_dir());
        assert!(
            leftovers(dir.path()).is_empty(),
            "rename failure must sweep its scratch: {:?}",
            leftovers(dir.path())
        );
    }

    #[cfg(unix)]
    #[test]
    fn unwritable_dir_leaves_no_scratch() {
        use std::os::unix::fs::PermissionsExt as _;
        // Root bypasses permission checks (CAP_DAC_OVERRIDE), making the write test vacuous.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: running as root");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let ro = dir.path().join("ro");
        std::fs::create_dir(&ro).unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        let raw: raw::RawConfig = serde_saphyr::from_str("mode: rule\n").unwrap();

        let path = ro.join("config.yaml").to_string_lossy().into_owned();
        assert!(save_raw_config(&path, &raw).is_err());
        assert!(
            leftovers(&ro).is_empty(),
            "write failure must sweep its scratch: {:?}",
            leftovers(&ro)
        );
    }
}

/// Callers must retain `dialer_registry` across adapter lifetimes because chained adapters hold it weakly.
#[derive(Default)]
pub struct RebuildResult {
    pub proxies: HashMap<SmolStr, Arc<dyn Proxy>>,
    pub rules: Vec<Box<dyn Rule>>,
    pub https: meow_common::conn::HttpsPolicy,
    pub sub_rules: sub_rules_parser::SubRuleBlocks,
    pub dialer_registry: meow_proxy::dialer::ProxyRegistry,
    /// Commit into live state only after all validation passes; rejected builds' fetch contexts pin this dialer cell.
    pub rule_providers: HashMap<String, Arc<rule_provider::RuleProvider>>,
    /// Materialized from candidate declarations only; commit after validation so removed providers cannot zombie-bind.
    pub proxy_providers: HashMap<String, Arc<ProxyProvider>>,
    pub dropped_providers: DroppedProviders,
    /// Shared with the commit's DNS rebuild to avoid re-fetching and to scan payloads for geo keys; empty when `shared_rule_providers` is bound.
    pub prefetched_payloads: Arc<rule_provider::PrefetchedPayloads>,
    pub tailscale_nodes: meow_common::StagedTailscaleNodes,
}

/// Non-committing rebuild (binds providers to a throwaway dialer registry; committing callers must use `rebuild_from_raw_runtime`).
pub fn rebuild_from_raw(raw: &raw::RawConfig) -> Result<RebuildResult, anyhow::Error> {
    rebuild_from_raw_impl(
        raw,
        None,
        None,
        &HashMap::new(),
        None,
        None,
        None,
        &meow_proxy::dialer::ProxyRegistry::default(),
        &meow_proxy::dialer::ProxyRegistry::default(),
        &meow_dns::new_dns_outbound_cell(),
        None,
        None,
        false,
        None,
    )
}

/// Rebuilds with `resolver` slot and `cache_dir`; `shared_rule_providers` reuses live providers (and skips payload prefetch/DNS sharing).
/// Binds new proxy providers to a throwaway dialer registry — committing callers must use `rebuild_from_raw_runtime`.
pub fn rebuild_from_raw_with_resolver(
    raw: &raw::RawConfig,
    resolver: Option<&meow_dns::ResolverSlot>,
    cache_dir: Option<&Path>,
    providers: &HashMap<String, Arc<ProxyProvider>>,
    shared_rule_providers: Option<HashMap<String, Arc<rule_provider::RuleProvider>>>,
    selection: &meow_proxy::SelectionBacking,
) -> Result<RebuildResult, anyhow::Error> {
    let store_selected = resolve_profile(raw).store_selected;
    selection.prepare_sync(store_selected);
    let writer = selection.attach(store_selected);
    // Bind `resolver` into a temporary dns-outbound cell so `type: dns` leaves aren't left unbound.
    let dns_cell = meow_dns::new_dns_outbound_cell();
    *dns_cell.write() = resolver.cloned();
    rebuild_from_raw_impl(
        raw,
        cache_dir,
        resolver,
        providers,
        writer.as_ref(),
        None,
        None,
        &meow_proxy::dialer::ProxyRegistry::default(),
        &meow_proxy::dialer::ProxyRegistry::default(),
        &dns_cell,
        None,
        shared_rule_providers,
        false,
        None,
    )
}

/// Live-reload rebuild (`PUT /configs`, subscription refresh); downloads missing geodata on a blocking thread.
pub fn rebuild_from_raw_runtime(
    raw: &raw::RawConfig,
    resolver: Option<&meow_dns::ResolverSlot>,
    providers: &HashMap<String, Arc<ProxyProvider>>,
    cache_dir: Option<&Path>,
    provider_dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    selection: &meow_proxy::SelectionBacking,
    provider_dns_cell: &meow_dns::DnsOutboundCell,
) -> Result<RebuildResult, anyhow::Error> {
    rebuild_from_raw_runtime_with_rule_strict(
        raw,
        resolver,
        providers,
        cache_dir,
        provider_dialer_registry,
        selection,
        provider_dns_cell,
        None,
    )
}

/// Allows API force-retry to retain strict rule admission while degrading other sections leniently.
#[allow(
    clippy::too_many_arguments,
    reason = "the runtime rebuild wires several independent live-owner slots"
)]
pub fn rebuild_from_raw_runtime_with_rule_strict(
    raw: &raw::RawConfig,
    resolver: Option<&meow_dns::ResolverSlot>,
    providers: &HashMap<String, Arc<ProxyProvider>>,
    cache_dir: Option<&Path>,
    provider_dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    selection: &meow_proxy::SelectionBacking,
    provider_dns_cell: &meow_dns::DnsOutboundCell,
    rule_admission_override: Option<RuleAdmissionOverride>,
) -> Result<RebuildResult, anyhow::Error> {
    rebuild_from_raw_runtime_with_policy(
        raw,
        resolver,
        providers,
        cache_dir,
        provider_dialer_registry,
        selection,
        provider_dns_cell,
        None,
        rule_admission_override,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the runtime rebuild wires several independent live-owner slots"
)]
pub fn rebuild_from_raw_runtime_with_policy(
    raw: &raw::RawConfig,
    resolver: Option<&meow_dns::ResolverSlot>,
    providers: &HashMap<String, Arc<ProxyProvider>>,
    cache_dir: Option<&Path>,
    provider_dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    selection: &meow_proxy::SelectionBacking,
    provider_dns_cell: &meow_dns::DnsOutboundCell,
    direct_policy: Option<&meow_common::DirectPolicyCell>,
    rule_admission_override: Option<RuleAdmissionOverride>,
) -> Result<RebuildResult, anyhow::Error> {
    // Safe to open store synchronously: callers always run on a blocking thread.
    let store_selected = resolve_profile(raw).store_selected;
    selection.prepare_sync(store_selected);
    let writer = selection.attach(store_selected);
    rebuild_from_raw_impl(
        raw,
        cache_dir,
        resolver,
        providers,
        writer.as_ref(),
        None,
        None,
        &meow_proxy::dialer::ProxyRegistry::default(),
        provider_dialer_registry,
        provider_dns_cell,
        direct_policy,
        None,
        true,
        rule_admission_override,
    )
}

pub fn rebuild_from_raw_with_cache_dir(
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
    resolver: Option<&meow_dns::ResolverSlot>,
) -> Result<RebuildResult, anyhow::Error> {
    let dns_cell = meow_dns::new_dns_outbound_cell();
    *dns_cell.write() = resolver.cloned();
    rebuild_from_raw_impl(
        raw,
        cache_dir,
        resolver,
        &HashMap::new(),
        None,
        None,
        None,
        &meow_proxy::dialer::ProxyRegistry::default(),
        &meow_proxy::dialer::ProxyRegistry::default(),
        &dns_cell,
        None,
        None,
        false,
        None,
    )
}

/// Parses `dns:` for hot reload against candidate `rule-providers:` (never live state) and optional `prior_resolver` fake-IP inheritance.
/// Pass the rebuild's `rule_providers` and `prefetched_payloads` when available to share provider objects and avoid re-fetching.
pub async fn parse_dns_from_raw(
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
    proxy_registry: &HashMap<SmolStr, Arc<dyn Proxy>>,
    rule_providers: Option<&HashMap<String, Arc<rule_provider::RuleProvider>>>,
    prefetched_payloads: Option<&Arc<rule_provider::PrefetchedPayloads>>,
    prior_resolver: Option<&meow_dns::Resolver>,
    dialer_registry: Option<&meow_proxy::dialer::ProxyRegistry>,
) -> Result<DnsConfig, anyhow::Error> {
    dns_parser::validate_node_policy_sources(raw)?;
    let geo = geodata::parse_geodata_with_base(raw, cache_dir)?;
    let empty = rule_provider::PrefetchedPayloads::default();
    let scan_payloads: &rule_provider::PrefetchedPayloads =
        prefetched_payloads.map_or(&empty, Arc::as_ref);
    let ctx = build_parser_context_with_geo(raw, &geo, scan_payloads)?;
    let rule_providers = if dns_parser::dns_needs_rule_providers(raw) {
        match rule_providers {
            Some(shared) => shared.clone(),
            None => {
                // Validate local payload shapes strictly against empty geo stand-ins using the same snapshot the lenient matcher load consumes.
                let lane_payloads = dns_lane_payload_snapshot(raw, cache_dir, prefetched_payloads);
                validate_dns_lane_local_payload_shapes(raw, cache_dir, &lane_payloads)?;
                load_rule_providers_async(
                    raw.rule_providers.clone().unwrap_or_default(),
                    cache_dir.map(Path::to_path_buf),
                    ctx.clone(),
                    internal_http::first_named_proxy(raw.proxies.as_deref(), proxy_registry),
                    proxy_registry.clone(),
                    lane_payloads,
                    dialer_registry.cloned(),
                    raw.strict.unwrap_or(false),
                    // Keep matcher load lenient here: payload-blind geo scan may lack DBs already validated by the main build.
                    raw.strict.unwrap_or(false),
                )
                .await?
                .0
            }
        }
    } else {
        HashMap::new()
    };
    let bound_proxies =
        dialer_registry.map(|generation| dns_proxy::registry(proxy_registry, generation));
    let proxy_registry = bound_proxies.as_ref().unwrap_or(proxy_registry);
    let dns = dns_parser::parse_dns(
        raw,
        geo.mmdb_path.as_deref(),
        cache_dir,
        proxy_registry,
        ctx.geosite,
        &rule_providers,
        prior_resolver,
    )
    .await?;
    Ok(dns)
}

/// Unregistered sentinel target for malformed `dialer-proxy` in lenient mode so dials fail loudly instead of bypassing direct.
const MALFORMED_DIALER_PREFIX: &str = "__malformed_dialer_proxy__";

#[cfg(feature = "tailscale")]
type TailscaleSplitEdges = HashMap<usize, [Option<SmolStr>; 3]>;
#[cfg(not(feature = "tailscale"))]
struct TailscaleSplitEdges;

#[cfg(feature = "tailscale")]
fn new_tailscale_split_edges() -> TailscaleSplitEdges {
    HashMap::new()
}
#[cfg(not(feature = "tailscale"))]
fn new_tailscale_split_edges() -> TailscaleSplitEdges {
    TailscaleSplitEdges
}

/// Collected upfront so each edged block builds once (avoiding double SIP003 plugin spawns).
struct DialerEdges {
    declared: Vec<(SmolStr, SmolStr)>,
    /// Maps only the winning (last) block index per duplicate name so superseded duplicates don't spawn extra plugins or get chained.
    by_index: HashMap<usize, SmolStr>,
    /// Optional 3-way split dialer overrides (`control-dialer-proxy`, `derp-dialer-proxy`, `wg-dialer-proxy`) on `type: tailscale` leaves.
    tailscale_split_by_index: TailscaleSplitEdges,
}

/// Single definition of bindable static leaf names shared across edge collection, leaf insertion, and declared-side mirrors.
fn bindable_leaf_name(block: &HashMap<String, serde_json::Value>) -> Option<&str> {
    match block.get("name").and_then(|v| v.as_str()) {
        Some(name) if !name.trim().is_empty() => Some(name),
        _ => None,
    }
}

/// Rejects self-references and leaf cycles in `dialer-proxy` edges (group cycles are checked post-group-build).
fn reject_dialer_leaf_cycles(edges: &[(SmolStr, SmolStr)]) -> Result<(), anyhow::Error> {
    if edges.is_empty() {
        return Ok(());
    }
    for (name, dialer) in edges {
        if dialer == name {
            anyhow::bail!("proxy '{name}': dialer-proxy points to itself");
        }
    }
    let mut live: std::collections::HashSet<&SmolStr> = edges.iter().map(|(n, _)| n).collect();
    loop {
        let before = live.len();
        for (name, dialer) in edges {
            if live.contains(name) && !live.contains(dialer) {
                live.remove(name);
            }
        }
        if live.is_empty() || live.len() == before {
            break;
        }
    }
    if !live.is_empty() {
        let cycle: Vec<String> = edges
            .iter()
            .filter(|(name, _)| live.contains(name))
            .map(|(name, dialer)| format!("{name} -> {dialer}"))
            .collect();
        anyhow::bail!("dialer-proxy cycle detected: {}", cycle.join(", "));
    }
    Ok(())
}

fn collect_dialer_edges(
    raw_proxies: &[HashMap<String, serde_json::Value>],
    strict: bool,
) -> Result<DialerEdges, anyhow::Error> {
    let mut declared: Vec<(SmolStr, SmolStr)> = Vec::new();
    let mut by_index: HashMap<usize, SmolStr> = HashMap::new();
    #[cfg_attr(not(feature = "tailscale"), allow(unused_mut))]
    let mut tailscale_split_by_index: TailscaleSplitEdges = new_tailscale_split_edges();
    let mut seen_names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (index, raw_proxy) in raw_proxies.iter().enumerate().rev() {
        let Some(name) = bindable_leaf_name(raw_proxy) else {
            continue;
        };
        let is_last_for_name = seen_names.insert(name);
        // Built-in-shadowing entries are dropped by leaf insertion; never chain their edges onto the built-in.
        if BUILTIN_ADAPTER_NAMES.contains(&name) {
            continue;
        }
        // `rematch`, `dns`, and `reject`/`reject-drop` leaves never dial; skip their edges so they aren't wrapped or bound to sentinels.
        if matches!(
            raw_proxy.get("type").and_then(|v| v.as_str()),
            Some("rematch") | Some("dns") | Some("reject") | Some("reject-drop")
        ) {
            continue;
        }
        let parse_edge_field = |field: &str| -> Result<Option<SmolStr>, anyhow::Error> {
            match raw_proxy.get(field) {
                None => Ok(None),
                Some(v) => match v.as_str() {
                    Some(s) if !s.trim().is_empty() => Ok(Some(SmolStr::from(s.trim()))),
                    Some("") => Ok(None),
                    _ if v.is_null() => Ok(None),
                    _ if strict
                        || raw_proxy.get("type").and_then(|t| t.as_str()) == Some("tailscale") =>
                    {
                        anyhow::bail!("proxy '{name}': malformed {field} value")
                    }
                    _ => {
                        warn!(
                            "proxy '{name}': malformed {field} value; the node will fail its dials"
                        );
                        Ok(Some(SmolStr::from(format!(
                            "{MALFORMED_DIALER_PREFIX}{name}"
                        ))))
                    }
                },
            }
        };

        if let Some(dialer) = parse_edge_field("dialer-proxy")? {
            by_index.insert(index, dialer.clone());
            if is_last_for_name {
                declared.push((SmolStr::from(name), dialer));
            }
        }

        #[cfg(feature = "tailscale")]
        if raw_proxy.get("type").and_then(|v| v.as_str()) == Some("tailscale") {
            let ctrl = parse_edge_field("control-dialer-proxy")?;
            let derp = parse_edge_field("derp-dialer-proxy")?;
            let wg = parse_edge_field("wg-dialer-proxy")?;
            if ctrl.is_some() || derp.is_some() || wg.is_some() {
                for split_target in [&ctrl, &derp, &wg].into_iter().flatten() {
                    if is_last_for_name {
                        declared.push((SmolStr::from(name), split_target.clone()));
                    }
                }
                tailscale_split_by_index.insert(index, [ctrl, derp, wg]);
            }
        }
        #[cfg(not(feature = "tailscale"))]
        let _ = &mut tailscale_split_by_index;
    }
    reject_dialer_leaf_cycles(&declared)?;

    Ok(DialerEdges {
        declared,
        by_index,
        tailscale_split_by_index,
    })
}

/// Lenient declared-side mirror of `collect_dialer_edges` (matches winning, non-built-in, non-control edges).
pub fn declared_dialer_edges(
    raw_proxies: &[HashMap<String, serde_json::Value>],
) -> Result<Vec<(SmolStr, SmolStr)>, anyhow::Error> {
    collect_dialer_edges(raw_proxies, false).map(|edges| edges.declared)
}

/// Last-wins declared-side set of `type: rematch` names (excluding built-in shadows).
pub fn declared_rematch_names(
    raw_proxies: &[HashMap<String, serde_json::Value>],
) -> std::collections::HashSet<SmolStr> {
    let mut rematch = std::collections::HashSet::new();
    let mut seen = std::collections::HashSet::new();
    for node in raw_proxies.iter().rev() {
        let Some(name) = node.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if !seen.insert(name) || BUILTIN_ADAPTER_NAMES.contains(&name) {
            continue;
        }
        if node.get("type").and_then(|v| v.as_str()) == Some("rematch") {
            rematch.insert(SmolStr::from(name));
        }
    }
    rematch
}

/// Conservative set of any named `type: dns` declaration (excluding built-in shadows) since lenient drops can leave an earlier binding live.
pub fn declared_dns_names(
    raw_proxies: &[HashMap<String, serde_json::Value>],
) -> std::collections::HashSet<SmolStr> {
    let mut dns = std::collections::HashSet::new();
    for node in raw_proxies {
        let Some(name) = node.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if BUILTIN_ADAPTER_NAMES.contains(&name) {
            continue;
        }
        if node.get("type").and_then(|v| v.as_str()) == Some("dns") {
            dns.insert(SmolStr::from(name));
        }
    }
    dns
}

/// Validates `dialer-proxy` targets against built leaves, declared groups, and `GLOBAL` (caller re-checks against finished registry post-groups).
fn apply_dialer_proxies_validate(
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    dialer_edges: &[(SmolStr, SmolStr)],
    raw_groups: &[raw::RawProxyGroup],
) -> Result<(), anyhow::Error> {
    if dialer_edges.is_empty() {
        return Ok(());
    }
    let dialable: std::collections::HashSet<&str> = proxies
        .keys()
        .map(SmolStr::as_str)
        .chain(raw_groups.iter().map(|group| group.name.as_str()))
        .chain(std::iter::once("GLOBAL"))
        .collect();
    for (name, dialer) in dialer_edges {
        if !dialable.contains(dialer.as_str()) && !dialer.starts_with(MALFORMED_DIALER_PREFIX) {
            anyhow::bail!("proxy '{name}': dialer-proxy '{dialer}' not found");
        }
        // Control/in-process leaves (`rematch`/`dns`) cannot carry dialer hops; group fronts check this at dial time.
        if proxies.get(dialer.as_str()).is_some_and(|p| {
            matches!(
                p.adapter_type(),
                meow_common::AdapterType::Rematch | meow_common::AdapterType::Dns
            )
        }) {
            anyhow::bail!(
                "proxy '{name}': dialer-proxy '{dialer}' is a control/resolver \
                 leaf — it cannot carry a dialer front"
            );
        }
    }
    Ok(())
}

/// Rejects cycles in declared `proxy-groups:` before construction (before lenient passes drop unresolved edges); assumes unique group names.
fn reject_declared_group_cycles(raw_groups: &[raw::RawProxyGroup]) -> Result<(), anyhow::Error> {
    debug_assert!(
        raw_groups
            .iter()
            .map(|g| g.name.as_str())
            .collect::<std::collections::HashSet<_>>()
            .len()
            == raw_groups.len(),
        "caller must run the duplicate-name check first"
    );
    let declared: std::collections::HashSet<&str> =
        raw_groups.iter().map(|g| g.name.as_str()).collect();
    let edges: HashMap<&str, Vec<&str>> = raw_groups
        .iter()
        .map(|g| {
            (
                g.name.as_str(),
                g.proxies
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .map(String::as_str)
                    .filter(|m| declared.contains(m))
                    .collect::<Vec<_>>(),
            )
        })
        .collect();

    #[derive(Clone, Copy)]
    enum Mark {
        Visiting,
        Done,
    }
    let mut marks: HashMap<&str, Mark> = HashMap::with_capacity(raw_groups.len());
    for group in raw_groups {
        let start = group.name.as_str();
        if marks.contains_key(start) {
            continue;
        }
        marks.insert(start, Mark::Visiting);
        let mut stack: Vec<&str> = vec![start];
        let mut progress: Vec<usize> = vec![0];
        while let Some(&node) = stack.last() {
            let idx = progress.last_mut().expect("progress tracks stack");
            let children = &edges[node];
            if *idx < children.len() {
                let child = children[*idx];
                *idx += 1;
                match marks.get(child) {
                    Some(Mark::Visiting) => {
                        let pos = stack
                            .iter()
                            .position(|&n| n == child)
                            .expect("visiting node is on the DFS stack");
                        let cycle: Vec<&str> = stack[pos..]
                            .iter()
                            .copied()
                            .chain(std::iter::once(child))
                            .collect();
                        anyhow::bail!("proxy-group cycle detected: {}", cycle.join(" -> "));
                    }
                    Some(Mark::Done) => {}
                    None => {
                        marks.insert(child, Mark::Visiting);
                        stack.push(child);
                        progress.push(0);
                    }
                }
            } else {
                marks.insert(node, Mark::Done);
                stack.pop();
                progress.pop();
            }
        }
    }
    Ok(())
}

/// Rejects `dialer-proxy` edges that loop back through built group membership (preventing synchronous poll stack exhaustion).
/// Provider-slot cycles are dynamic and caught at dial time by `meow_proxy::dialer`.
fn reject_group_membership_cycles(
    edges: &[(SmolStr, SmolStr)],
    raw_groups: &[raw::RawProxyGroup],
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxy_names: &std::collections::HashSet<SmolStr>,
    global_auto_created: bool,
) -> Result<(), anyhow::Error> {
    if edges.is_empty() {
        return Ok(());
    }
    let mut members_of: HashMap<&str, Vec<&str>> = HashMap::new();
    for group in raw_groups {
        if !proxies.contains_key(group.name.as_str()) {
            continue;
        }
        let mut members: Vec<&str> = group
            .proxies
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .filter(|m| proxies.contains_key(*m))
            .collect();
        if group.include_all_proxies.unwrap_or(false) {
            members.extend(
                include_all_proxy_names
                    .iter()
                    .filter(|name| proxies.contains_key(name.as_str()))
                    .map(SmolStr::as_str),
            );
        }
        members_of
            .entry(group.name.as_str())
            .or_default()
            .extend(members);
    }
    if global_auto_created {
        // `or_default().extend` safely handles a failed declared `GLOBAL` (filtered built-ins are dead ends in this graph).
        members_of
            .entry("GLOBAL")
            .or_default()
            .extend(proxies.keys().map(SmolStr::as_str));
    }
    let mut edge_map: HashMap<&str, Vec<&str>> = HashMap::new();
    for (name, dialer) in edges {
        if proxies.contains_key(name) {
            edge_map
                .entry(name.as_str())
                .or_default()
                .push(dialer.as_str());
        }
    }
    for (name, dialer) in edges {
        if !proxies.contains_key(name) {
            continue;
        }
        let mut stack: Vec<&str> = vec![dialer.as_str()];
        let mut visited: std::collections::HashSet<&str> = std::collections::HashSet::new();
        while let Some(node) = stack.pop() {
            if node == name.as_str() {
                anyhow::bail!(
                    "proxy '{name}': dialer-proxy '{dialer}' can route back to \
                     '{name}' through group membership, which would recurse \
                     forever on the first dial"
                );
            }
            if !visited.insert(node) {
                continue;
            }
            if let Some(nexts) = edge_map.get(node) {
                stack.extend(nexts.iter().copied());
            }
            if let Some(members) = members_of.get(node) {
                stack.extend(members.iter().copied());
            }
        }
    }
    Ok(())
}

/// Internal policies excluded as default pick for auto-created `GLOBAL`.
const BUILTIN_GLOBAL_POLICIES: [&str; 8] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "COMPATIBLE",
    "GLOBAL",
    "BLOCK",
];

/// Built-ins cannot be shadowed (e.g. shadowing `PASS` would invert rule-skip into proxying).
const BUILTIN_ADAPTER_NAMES: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "COMPATIBLE",
    "PASS",
    "PASS-RULE",
];

fn is_usable_global_target(name: &str, proxies: &HashMap<SmolStr, Arc<dyn Proxy>>) -> bool {
    !BUILTIN_GLOBAL_POLICIES
        .iter()
        .any(|policy| name.eq_ignore_ascii_case(policy))
        // `Rematch`/`Dns`/`Reject`/`RejectDrop` stay out of `GLOBAL`'s default pick.
        && proxies.get(name).is_some_and(|p| {
            !matches!(
                p.adapter_type(),
                AdapterType::Rematch
                    | AdapterType::Dns
                    | AdapterType::Reject
                    | AdapterType::RejectDrop
            )
        })
}

/// Target of the last top-level `MATCH` rule (case-insensitive); `MATCH` cannot occur in logic rules or classical rule-sets.
fn last_match_target(raw: &raw::RawConfig) -> Option<&str> {
    raw.rules
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .rev()
        .find_map(|rule| {
            let mut parts = rule.split(',').map(str::trim);
            if !parts.next()?.eq_ignore_ascii_case("MATCH") {
                return None;
            }
            parts.next()
        })
}

fn primary_global_target<'a>(
    raw: &'a raw::RawConfig,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
) -> Option<&'a str> {
    let match_target = last_match_target(raw);
    if let Some(target) = match_target.filter(|target| is_usable_global_target(target, proxies)) {
        return Some(target);
    }

    if let Some(group) = raw
        .proxy_groups
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .find(|group| is_usable_global_target(&group.name, proxies))
    {
        return Some(&group.name);
    }

    raw.proxies
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|proxy| proxy.get("name").and_then(serde_json::Value::as_str))
        .find(|name| is_usable_global_target(name, proxies))
}

/// Cycles are rejected upfront, so any unbuilt declared group here failed to build.
fn has_unresolved_group_dependency(
    group: &raw::RawProxyGroup,
    declared_group_names: &std::collections::HashSet<&str>,
    built_group_names: &std::collections::HashSet<SmolStr>,
) -> bool {
    group.proxies.as_deref().unwrap_or(&[]).iter().any(|name| {
        declared_group_names.contains(name.as_str()) && !built_group_names.contains(name.as_str())
    })
}

/// Binds a failed node to a dead stand-in so `select`/rules/`dialer-proxy` fail closed instead of shifting traffic; liveness groups still skip it.
pub(crate) fn unavailable_placeholder(
    name: &str,
    reason: &str,
    declared: meow_common::AdapterType,
    cause: proxy_parser::StaticFailureClass,
) -> Arc<dyn Proxy> {
    let cause = match cause {
        proxy_parser::StaticFailureClass::BuildGap => meow_proxy::UnavailableCause::BuildGap,
        proxy_parser::StaticFailureClass::InvalidConfiguration => {
            meow_proxy::UnavailableCause::InvalidConfiguration
        }
    };
    Arc::new(proxy_parser::WrappedProxy::new(Box::new(
        meow_proxy::UnavailableAdapter::with_cause(name, reason, declared, cause),
    )))
}

/// `Some((proxy, is_placeholder))` or `None` if warn-skipped.
type ParsedLeaf = Option<(Arc<dyn Proxy>, bool)>;

fn static_leaf_terminal_error(
    index: usize,
    name: &str,
    raw_proxy: &HashMap<String, serde_json::Value>,
    error: &str,
) -> anyhow::Error {
    let kind = match raw_proxy.get("type") {
        Some(serde_json::Value::String(kind)) => kind.as_str(),
        Some(_) => "<non-string type>",
        None => "<missing type>",
    };
    anyhow::anyhow!(
        "proxies[{index}] '{name}' (type '{kind}'): terminal static proxy parse failure: {error}"
    )
}

/// Builds a `dialer-proxy`-edged leaf once via injected `NamedProxyDialer`, falling back to direct parse + `DialerProxyAdapter` relay.
/// In lenient mode, preserves an existing placeholder (unwrapped so `support_udp` stays `true`) or wraps a live prior binding.
#[allow(clippy::too_many_arguments)]
fn parse_dialered_leaf(
    raw_proxy: &HashMap<String, serde_json::Value>,
    index: usize,
    dialer: &SmolStr,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    resolver: Option<&meow_dns::ResolverSlot>,
    ipv6: bool,
    strict: bool,
    registry: &meow_proxy::dialer::ProxyRegistry,
    global_client_fingerprint: Option<&str>,
    dns_cell: &meow_dns::DnsOutboundCell,
    direct_policy: &meow_common::DirectPolicyCell,
) -> Result<ParsedLeaf, anyhow::Error> {
    let name = raw_proxy
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("<unnamed>");
    let key = SmolStr::from(name);
    let target = meow_proxy::dialer::DialerTarget::new(dialer.clone(), registry);
    let proxy_dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
        Arc::new(meow_proxy::dialer::NamedProxyDialer::new(target.clone()).owned_by(key.clone()));
    #[inline(never)]
    fn bind_failed_leaf(
        index: usize,
        name: &str,
        key: &SmolStr,
        dialer: &str,
        raw_proxy: &HashMap<String, serde_json::Value>,
        proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
        err: &proxy_parser::StaticProxyError,
    ) -> anyhow::Result<Option<(Arc<dyn Proxy>, bool)>> {
        let msg = err.message();
        if crate::is_offline_validate() {
            return Err(static_leaf_terminal_error(index, name, raw_proxy, msg));
        }
        if proxies.contains_key(key) {
            debug!(
                "proxy '{name}': dialer-proxy '{dialer}' not applied ({msg}), leaving earlier binding untouched"
            );
            Ok(None)
        } else {
            let declared = proxy_parser::static_placeholder_adapter_type(raw_proxy);
            warn!(
                "proxies: '{name}' failed to parse ({msg}); keeping the name bound \
                 to an unavailable node so no dial can fall back past it"
            );
            Ok(Some((
                unavailable_placeholder(name, msg, declared, err.class()),
                true,
            )))
        }
    }

    match proxy_parser::parse_proxy_with_dialer_and_fp_typed(
        raw_proxy,
        &proxy_dialer,
        ipv6,
        global_client_fingerprint,
        Some(dns_cell),
        Some(direct_policy),
    ) {
        // `WrappedProxy::dialing_through` sets `chained = true` for `is_dialer_proxy_non_transparent`.
        Ok(built) => Ok(Some((built, false))),
        Err(chain_err) if strict => Err(anyhow::anyhow!(
            "proxy '{name}': cannot inject dialer-proxy '{dialer}' \
                 (strict mode): {}",
            chain_err.message()
        )),
        Err(chain_err) if chain_err.no_relay_fallback() => {
            bind_failed_leaf(index, name, &key, dialer, raw_proxy, proxies, &chain_err)
        }
        Err(chain_err) => {
            let chain_err = chain_err.into_message();
            match proxy_parser::parse_static_proxy(
                raw_proxy,
                ipv6,
                resolver,
                global_client_fingerprint,
                Some(dns_cell),
                Some(direct_policy),
            ) {
                Ok(inner) => {
                    warn!(
                        "proxy '{name}': cannot inject dialer-proxy '{dialer}' \
                         ({chain_err}); falling back to the relay-based wrapper"
                    );
                    let wrapped: Arc<dyn Proxy> =
                        Arc::new(meow_proxy::DialerProxyAdapter::new(inner, target));
                    Ok(Some((wrapped, false)))
                }
                Err(parse_err) => {
                    bind_failed_leaf(index, name, &key, dialer, raw_proxy, proxies, &parse_err)
                }
            }
        }
    }
}

/// Inserts `proxies:` keyed by their configured YAML `name:`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn insert_parsed_leaves(
    proxies: &mut HashMap<SmolStr, Arc<dyn Proxy>>,
    static_proxy_names: &mut std::collections::HashSet<SmolStr>,
    raw_proxies: &[HashMap<String, serde_json::Value>],
    resolver: Option<&meow_dns::ResolverSlot>,
    ipv6: bool,
    strict: bool,
    registry: &meow_proxy::dialer::ProxyRegistry,
    dialer_edges: &HashMap<usize, SmolStr>,
    global_client_fingerprint: Option<&str>,
    dns_cell: &meow_dns::DnsOutboundCell,
    direct_policy: &meow_common::DirectPolicyCell,
) -> Result<std::collections::HashSet<SmolStr>, anyhow::Error> {
    let empty_split = new_tailscale_split_edges();
    let ts_reg = meow_common::TailscaleRegistry::new();
    insert_parsed_leaves_with_edges(
        proxies,
        static_proxy_names,
        raw_proxies,
        resolver,
        ipv6,
        strict,
        registry,
        dialer_edges,
        &empty_split,
        global_client_fingerprint,
        dns_cell,
        direct_policy,
        None,
        &ts_reg,
        false,
    )
    .map(|inserted| inserted.placeholder_names)
}

struct InsertedLeaves {
    placeholder_names: std::collections::HashSet<SmolStr>,
    effective_edges: Vec<(SmolStr, SmolStr)>,
    tailscale_nodes: meow_common::StagedTailscaleNodes,
}

fn validate_tailscale_declarations(
    raw_proxies: &[HashMap<String, serde_json::Value>],
    base_dir: Option<&Path>,
) -> Result<(), anyhow::Error> {
    let mut winning_indices: Vec<usize> = Vec::new();
    let mut seen_names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (index, raw_proxy) in raw_proxies.iter().enumerate().rev() {
        let Some(name) = bindable_leaf_name(raw_proxy) else {
            continue;
        };
        if BUILTIN_ADAPTER_NAMES.contains(&name) || !seen_names.insert(name) {
            continue;
        }
        if raw_proxy.get("type").and_then(|v| v.as_str()) == Some("tailscale") {
            winning_indices.push(index);
        }
    }
    if winning_indices.is_empty() {
        return Ok(());
    }
    #[cfg(not(feature = "tailscale"))]
    {
        let _ = base_dir;
        let first_idx = *winning_indices.last().expect("non-empty");
        let first_name = bindable_leaf_name(&raw_proxies[first_idx]).unwrap_or("<unnamed>");
        anyhow::bail!(
            "proxies[{first_idx}] '{first_name}': proxy type 'tailscale' is not compiled into \
             this build; rebuild with `--features full` (or `--features tailscale`)"
        );
    }
    #[cfg(feature = "tailscale")]
    {
        winning_indices.reverse();
        let mut seen_state_files: HashMap<PathBuf, &str> =
            HashMap::with_capacity(winning_indices.len());
        for idx in winning_indices {
            let raw_proxy = &raw_proxies[idx];
            let name = bindable_leaf_name(raw_proxy).unwrap_or("<unnamed>");
            let raw_state = match raw_proxy.get("state-file") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.as_str()),
                Some(_) => anyhow::bail!("proxies[{idx}] '{name}': `state-file` must be a string"),
            };
            let raw_state_dir = match raw_proxy.get("state-dir") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(s)) => Some(s.as_str()),
                Some(_) => anyhow::bail!("proxies[{idx}] '{name}': `state-dir` must be a string"),
            };
            let resolved = proxy_parser::tailscale::resolve_tailscale_state_file(
                name,
                raw_state,
                raw_state_dir,
                base_dir,
            )
            .map_err(|e| anyhow::anyhow!("proxies[{idx}]: {e}"))?;
            if let Some(prev) = seen_state_files.insert(resolved.clone(), name) {
                anyhow::bail!(
                    "proxies[{idx}] '{name}': Tailscale `state-file` '{}' is already used by \
                     Tailscale proxy '{prev}' (each active node requires a distinct state-file)",
                    resolved.display()
                );
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_parsed_leaves_with_edges(
    proxies: &mut HashMap<SmolStr, Arc<dyn Proxy>>,
    static_proxy_names: &mut std::collections::HashSet<SmolStr>,
    raw_proxies: &[HashMap<String, serde_json::Value>],
    resolver: Option<&meow_dns::ResolverSlot>,
    ipv6: bool,
    strict: bool,
    registry: &meow_proxy::dialer::ProxyRegistry,
    dialer_edges: &HashMap<usize, SmolStr>,
    tailscale_split_edges: &TailscaleSplitEdges,
    global_client_fingerprint: Option<&str>,
    dns_cell: &meow_dns::DnsOutboundCell,
    direct_policy: &meow_common::DirectPolicyCell,
    base_dir: Option<&Path>,
    candidate_ts_registry: &meow_common::TailscaleRegistry,
    allow_live_ts_reuse: bool,
) -> Result<InsertedLeaves, anyhow::Error> {
    #[cfg(not(feature = "tailscale"))]
    let _ = (
        tailscale_split_edges,
        base_dir,
        candidate_ts_registry,
        allow_live_ts_reuse,
    );
    let mut placeholder_names = std::collections::HashSet::new();
    let mut effective_edges: Vec<(SmolStr, SmolStr)> = Vec::new();
    #[cfg_attr(not(feature = "tailscale"), allow(unused_mut))]
    let mut tailscale_nodes = meow_common::StagedTailscaleNodes::default();
    let replace_winning_edges =
        |edges: &mut Vec<(SmolStr, SmolStr)>, key: &SmolStr, new_targets: &[SmolStr]| {
            edges.retain(|(k, _)| k != key);
            for target in new_targets {
                edges.push((key.clone(), target.clone()));
            }
        };
    for (index, raw_proxy) in raw_proxies.iter().enumerate() {
        let Some(leaf_name) = bindable_leaf_name(raw_proxy) else {
            let msg = format!(
                "proxies[{index}].name: static proxy entries require a non-empty string name"
            );
            if strict || crate::is_offline_validate() {
                return Err(anyhow::anyhow!(msg));
            }
            warn!("{msg}; skipping the entry");
            continue;
        };

        if raw_proxy.get("type").and_then(|v| v.as_str()) == Some("tailscale") {
            let key: SmolStr = leaf_name.into();
            if BUILTIN_ADAPTER_NAMES.contains(&key.as_str()) {
                if strict {
                    return Err(anyhow::anyhow!(
                        "proxies: '{key}' shadows a built-in adapter (strict mode)"
                    ));
                }
                warn!(
                    "Proxy named '{key}' shadows a built-in adapter; the \
                     entry is dropped and the built-in stays"
                );
                continue;
            }
            #[cfg(not(feature = "tailscale"))]
            {
                return Err(anyhow::anyhow!(
                    "proxies[{index}] '{leaf_name}': proxy type 'tailscale' is not compiled \
                     into this build; rebuild with `--features full` (or `--features tailscale`)"
                ));
            }
            #[cfg(feature = "tailscale")]
            {
                let base_dialer_name = dialer_edges.get(&index);
                let base_dialer: Arc<dyn meow_proxy::dialer::TcpDialer> = match base_dialer_name {
                    Some(d) => Arc::new(
                        meow_proxy::dialer::NamedProxyDialer::new(
                            meow_proxy::dialer::DialerTarget::new(d.clone(), registry),
                        )
                        .owned_by(leaf_name),
                    ),
                    None => Arc::new(meow_proxy::dialer::DirectDialer),
                };
                let split_names = tailscale_split_edges.get(&index);
                let make_split = |slot: usize| -> Option<Arc<dyn meow_proxy::dialer::TcpDialer>> {
                    let target_name = split_names.and_then(|arr| arr[slot].as_ref())?;
                    Some(Arc::new(
                        meow_proxy::dialer::NamedProxyDialer::new(
                            meow_proxy::dialer::DialerTarget::new(target_name.clone(), registry),
                        )
                        .owned_by(leaf_name),
                    ))
                };
                let split_dialers = [make_split(0), make_split(1), make_split(2)];
                let base_str = base_dialer_name.map_or("", SmolStr::as_str);
                let detour_chain_names = [
                    split_names
                        .and_then(|a| a[0].as_ref())
                        .map_or_else(|| base_str.to_owned(), ToString::to_string),
                    split_names
                        .and_then(|a| a[1].as_ref())
                        .map_or_else(|| base_str.to_owned(), ToString::to_string),
                    split_names
                        .and_then(|a| a[2].as_ref())
                        .map_or_else(String::new, ToString::to_string),
                ];
                let (proxy, ctrl_handle, on_commit) =
                    proxy_parser::tailscale::parse_tailscale_for_layer(
                        leaf_name,
                        raw_proxy,
                        &base_dialer,
                        split_dialers,
                        detour_chain_names,
                        base_dir,
                        candidate_ts_registry,
                        allow_live_ts_reuse,
                        Some(dns_cell),
                    )
                    .map_err(|e| {
                        anyhow::anyhow!("proxies[{index}] '{leaf_name}': {}", e.message())
                    })?;

                let repeated = !static_proxy_names.insert(key.clone());
                if repeated {
                    warn!("duplicate proxy name '{key}': the later entry replaces the earlier one");
                }
                placeholder_names.remove(&key);
                let mut node_edges: Vec<SmolStr> = Vec::new();
                if let Some(d) = base_dialer_name {
                    node_edges.push(d.clone());
                }
                if let Some(arr) = split_names {
                    for s in arr.iter().flatten() {
                        if !node_edges.contains(s) {
                            node_edges.push(s.clone());
                        }
                    }
                }
                replace_winning_edges(&mut effective_edges, &key, &node_edges);
                tailscale_nodes.push(ctrl_handle, on_commit);
                proxies.insert(key, proxy);
                continue;
            }
        }

        let (proxy, placeholder_bound) = if let Some(dialer) = dialer_edges.get(&index) {
            match parse_dialered_leaf(
                raw_proxy,
                index,
                dialer,
                proxies,
                resolver,
                ipv6,
                strict,
                registry,
                global_client_fingerprint,
                dns_cell,
                direct_policy,
            )? {
                Some(bound) => bound,
                None => continue,
            }
        } else {
            match proxy_parser::parse_static_proxy(
                raw_proxy,
                ipv6,
                resolver,
                global_client_fingerprint,
                Some(dns_cell),
                Some(direct_policy),
            ) {
                Ok(proxy) => (proxy, false),
                Err(e) if strict => {
                    return Err(anyhow::anyhow!(
                        "proxies: failed to parse '{leaf_name}' (strict mode): {}",
                        e.message()
                    ));
                }
                // Bindable terminal failures keep a dead placeholder (never silently drop); `-t` still rejects.
                Err(e) => {
                    if crate::is_offline_validate() {
                        return Err(static_leaf_terminal_error(
                            index,
                            leaf_name,
                            raw_proxy,
                            e.message(),
                        ));
                    }
                    if BUILTIN_ADAPTER_NAMES.contains(&leaf_name) {
                        warn!(
                            "Proxy named '{leaf_name}' shadows a built-in adapter; the \
                             entry is dropped and the built-in stays"
                        );
                        continue;
                    }
                    let declared = proxy_parser::static_placeholder_adapter_type(raw_proxy);
                    let reason = e.message();
                    warn!(
                        "proxies: '{leaf_name}' failed to parse ({reason}); keeping the name \
                         bound to an unavailable node so no dial can fall back past it"
                    );
                    (
                        unavailable_placeholder(leaf_name, reason, declared, e.class()),
                        true,
                    )
                }
            }
        };
        let key: SmolStr = leaf_name.into();
        if BUILTIN_ADAPTER_NAMES.contains(&key.as_str()) {
            if strict {
                return Err(anyhow::anyhow!(
                    "proxies: '{key}' shadows a built-in adapter (strict mode)"
                ));
            }
            warn!(
                "Proxy named '{key}' shadows a built-in adapter; the \
                 entry is dropped and the built-in stays"
            );
            continue;
        }
        // Repeated leaf names are last-wins (safe because leaves settle before groups capture members).
        let repeated = !static_proxy_names.insert(key.clone());
        if placeholder_bound {
            // Dead placeholders only fill vacant slots so they never overwrite a live earlier binding.
            if let std::collections::hash_map::Entry::Vacant(slot) = proxies.entry(key.clone()) {
                slot.insert(proxy);
                placeholder_names.insert(key.clone());
                if let Some(dialer) = dialer_edges.get(&index) {
                    replace_winning_edges(&mut effective_edges, &key, std::slice::from_ref(dialer));
                }
            } else if repeated {
                warn!(
                    "duplicate proxy name '{key}': the unparseable later \
                     entry leaves the earlier binding untouched"
                );
            }
        } else {
            if repeated {
                warn!("duplicate proxy name '{key}': the later entry replaces the earlier one");
            }
            // Unmark before overwriting a placeholder so later edged duplicates don't treat the live binding as one.
            placeholder_names.remove(&key);
            #[cfg(feature = "tailscale")]
            tailscale_nodes.remove_by_name(&key);
            if let Some(dialer) = dialer_edges.get(&index) {
                replace_winning_edges(&mut effective_edges, &key, std::slice::from_ref(dialer));
            } else {
                effective_edges.retain(|(k, _)| k != &key);
            }
            proxies.insert(key, proxy);
        }
    }
    Ok(InsertedLeaves {
        placeholder_names,
        effective_edges,
        tailscale_nodes,
    })
}

/// Materializes candidate `proxy-providers:`: reuses unchanged live providers, adopts retained payloads on fingerprint-only changes,
/// and validates new `file:` payloads locally (with deferred ECH DNS) while keeping `http:` fetches detached.
#[allow(
    clippy::too_many_arguments,
    reason = "wires independent live-owner cells into provider materialization"
)]
fn materialize_proxy_providers(
    raw: &raw::RawConfig,
    live: &HashMap<String, Arc<ProxyProvider>>,
    cache_dir: Option<&Path>,
    strict: bool,
    provider_dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    provider_dns_cell: &meow_dns::DnsOutboundCell,
    direct_policy: &meow_common::DirectPolicyCell,
    dropped: &mut DroppedProviders,
) -> Result<HashMap<String, Arc<ProxyProvider>>, anyhow::Error> {
    let Some(raw_map) = raw.proxy_providers.as_ref() else {
        return Ok(HashMap::new());
    };
    let ipv6 = effective_ipv6(raw.ipv6);
    let global_fp = raw.global_client_fingerprint.as_deref();
    let default_hc_lazy = effective_health_check_lazy(raw.health_check_lazy);
    let mut out = HashMap::with_capacity(raw_map.len());
    for (name, def) in raw_map {
        let mut inherited: Option<String> = None;
        if let Some(provider) = live.get(name) {
            // Don't reuse a leniently ingested local provider when escalating to `strict: true`.
            let strict_reuse_ok =
                !strict || !provider.is_local_vehicle() || provider.is_strictly_validated();
            if strict_reuse_ok
                && provider.matches_def_with_health_check_lazy(
                    def,
                    ipv6,
                    global_fp,
                    default_hc_lazy,
                )
            {
                out.insert(name.clone(), Arc::clone(provider));
                continue;
            }
            // Adopt predecessor's payload on fingerprint-only or `health-check-lazy` changes so `use:` slots don't go empty awaiting re-fetch.
            if provider.matches_def_modulo_fingerprint(def, ipv6) {
                inherited = provider.retained_payload();
            }
        }
        match ProxyProvider::new_with_defaults(
            name,
            def,
            cache_dir,
            ipv6,
            strict,
            provider_dialer_registry.clone(),
            global_fp,
            default_hc_lazy,
            Some(Arc::clone(provider_dns_cell)),
        ) {
            Ok(provider) => {
                let provider = provider.with_direct_policy(Some(direct_policy.clone()));
                // Validate new `file:` payloads now (strict failures reject PUT); remote providers stay detached.
                if provider.is_local_vehicle() {
                    provider.initial_load_blocking(strict)?;
                } else if let Some(content) = inherited {
                    // Remote payload failures degrade to empty+retry rather than rejecting config.
                    if let Err(e) = provider.adopt_transferred_payload(content) {
                        warn!(provider = %name, error = %e,
                            "inherited proxy-provider payload failed to re-parse under \
                             the rebuilt provider config; starting empty until a fetch succeeds");
                    }
                }
                out.insert(name.clone(), Arc::new(provider));
            }
            Err(e) if strict => {
                return Err(anyhow::anyhow!(
                    "proxy-provider '{name}' failed to load (strict mode): {e}"
                ));
            }
            Err(e) => {
                warn!("failed to create proxy-provider '{name}': {e}");
                dropped.proxy(name, e);
            }
        }
    }
    Ok(out)
}

type BuiltProxyLayer = (
    HashMap<SmolStr, Arc<dyn Proxy>>,
    std::collections::HashSet<SmolStr>,
    meow_common::StagedTailscaleNodes,
);

/// Builds the complete proxy layer; shared between real builds and the pre-registry prefetch map.
#[allow(clippy::too_many_arguments)]
fn build_proxy_layer(
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
    resolver: Option<&meow_dns::ResolverSlot>,
    providers: &HashMap<String, Arc<ProxyProvider>>,
    selection: Option<&meow_proxy::SelectorWriter>,
    registry: &meow_proxy::dialer::ProxyRegistry,
    dns_cell: &meow_dns::DnsOutboundCell,
    direct_policy: &meow_common::DirectPolicyCell,
    strict: bool,
    candidate_ts_registry: &meow_common::TailscaleRegistry,
    allow_live_ts_reuse: bool,
) -> Result<BuiltProxyLayer, anyhow::Error> {
    let ipv6 = effective_ipv6(raw.ipv6);
    let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
    let mut static_proxy_names = std::collections::HashSet::new();
    // Prevent `Instant + Duration` overflow panic in `tokio::time::timeout` (checked here because `make_direct` is infallible).
    if let Some(secs) = raw.tcp_connect_timeout {
        anyhow::ensure!(
            secs <= meow_common::MAX_DURATION_SECS,
            "tcp-connect-timeout: {secs}s exceeds the {}s ceiling",
            meow_common::MAX_DURATION_SECS
        );
    }
    let make_direct = |compatible: bool| {
        let mut direct = if compatible {
            meow_proxy::DirectAdapter::compatible()
        } else {
            meow_proxy::DirectAdapter::new()
        };
        direct = direct.with_direct_policy(direct_policy.clone());
        if let Some(slot) = resolver.cloned() {
            direct = direct.with_resolver_slot(slot);
        }
        if let Some(secs) = raw.tcp_connect_timeout {
            direct = direct.with_connect_timeout(std::time::Duration::from_secs(secs));
        }
        direct
    };
    proxies.insert(
        SmolStr::new_static("DIRECT"),
        Arc::new(proxy_parser::WrappedProxy::new(Box::new(make_direct(
            false,
        )))),
    );
    proxies.insert(
        SmolStr::new_static("REJECT"),
        Arc::new(proxy_parser::WrappedProxy::new(Box::new(
            meow_proxy::RejectAdapter::new(false),
        ))),
    );
    proxies.insert(
        SmolStr::new_static("REJECT-DROP"),
        Arc::new(proxy_parser::WrappedProxy::new(Box::new(
            meow_proxy::RejectAdapter::new(true),
        ))),
    );
    proxies.insert(
        SmolStr::new_static("COMPATIBLE"),
        Arc::new(proxy_parser::WrappedProxy::new(Box::new(make_direct(true)))),
    );
    // `PASS`/`PASS-RULE` are match-engine skip signals, never dialed.
    proxies.insert(
        SmolStr::new_static("PASS"),
        Arc::new(proxy_parser::WrappedProxy::new(Box::new(
            meow_proxy::RejectAdapter::pass(),
        ))),
    );
    proxies.insert(
        SmolStr::new_static("PASS-RULE"),
        Arc::new(proxy_parser::WrappedProxy::new(Box::new(
            meow_proxy::RejectAdapter::pass_rule(),
        ))),
    );

    let raw_proxies = raw.proxies.as_deref().unwrap_or(&[]);
    // Reject malformed `rematch`/`dns` upfront in both modes so they can't vanish under leniency.
    for raw_proxy in raw_proxies {
        match raw_proxy.get("type").and_then(|v| v.as_str()) {
            Some("rematch") => {
                if let Err(e) = proxy_parser::check_rematch_node(raw_proxy) {
                    anyhow::bail!("proxies: {e}");
                }
            }
            Some("dns") => {
                if let Err(e) = proxy_parser::check_dns_node(raw_proxy) {
                    anyhow::bail!("proxies: {e}");
                }
            }
            _ => {}
        }
    }
    validate_tailscale_declarations(raw_proxies, cache_dir)?;
    let dialer_edges = collect_dialer_edges(raw_proxies, strict)?;

    // Normalized once per build and baked into adapters (config-threaded so `PUT /configs` rebuilds cleanly).
    let global_fp =
        proxy_parser::normalize_client_fingerprint(raw.global_client_fingerprint.as_deref());
    let InsertedLeaves {
        placeholder_names,
        effective_edges: effective_dialer_edges,
        tailscale_nodes,
    } = insert_parsed_leaves_with_edges(
        &mut proxies,
        &mut static_proxy_names,
        raw_proxies,
        resolver,
        ipv6,
        strict,
        registry,
        &dialer_edges.by_index,
        &dialer_edges.tailscale_split_by_index,
        global_fp.as_deref(),
        dns_cell,
        direct_policy,
        cache_dir,
        candidate_ts_registry,
        allow_live_ts_reuse,
    )?;
    // Re-check cycles on surviving edges (an earlier chained duplicate may survive a failed later one).
    reject_dialer_leaf_cycles(&effective_dialer_edges)?;

    let raw_groups = raw.proxy_groups.as_deref().unwrap_or(&[]);

    // Reject duplicate group/built-in/leaf names upfront so multi-pass member resolution can't split references.
    ensure_group_names_unique(|name| proxies.contains_key(name), raw_groups)?;
    for group in raw_groups {
        // Prevent `Instant + Duration` overflow panic in health-check intervals.
        anyhow::ensure!(
            group.interval.unwrap_or(0) <= meow_common::MAX_DURATION_SECS,
            "proxy group '{}': interval exceeds the {}s ceiling",
            group.name,
            meow_common::MAX_DURATION_SECS
        );
    }

    reject_declared_group_cycles(raw_groups)?;

    // Validate edges before groups are built (groups clone already-chained leaves); re-checked against built groups below.
    apply_dialer_proxies_validate(&proxies, &effective_dialer_edges, raw_groups)?;

    // Expand `include-all-proxies` from top-level `proxies:` only, in sorted order.
    let mut include_all_names: Vec<&str> = static_proxy_names
        .iter()
        .map(SmolStr::as_str)
        .filter(|name| proxies.contains_key(*name))
        .collect();
    include_all_names.sort_unstable();
    let include_all_proxies: Vec<Arc<dyn Proxy>> = include_all_names
        .into_iter()
        .map(|name| Arc::clone(&proxies[name]))
        .collect();

    // Reject static `rematch`/`dns` members in relay groups upfront (dynamic group picks are caught at dial time).
    let is_non_transport_leaf =
        |p: &Arc<dyn Proxy>| p.rematch_action().is_some() || p.adapter_type() == AdapterType::Dns;
    for group in raw_groups {
        if group.group_type != "relay" {
            continue;
        }
        for member in group.proxies.as_deref().unwrap_or(&[]) {
            if proxies
                .get(member.as_str())
                .is_some_and(is_non_transport_leaf)
            {
                anyhow::bail!(
                    "relay group '{}': member '{member}' is a control/resolver \
                     leaf — it cannot be a relay transport hop",
                    group.name
                );
            }
        }
        if group.include_all_proxies.unwrap_or(false) {
            if let Some(hop) = include_all_proxies
                .iter()
                .find(|p| is_non_transport_leaf(p))
            {
                anyhow::bail!(
                    "relay group '{}': include-all-proxies supplies control/resolver \
                     leaf '{}' — it cannot be a relay transport hop",
                    group.name,
                    hop.name()
                );
            }
        }
    }

    if strict {
        for raw_group in raw_groups {
            // `use:` is ignored when `include-all*` is set or on `relay` groups; don't reject unused names.
            if raw_group.include_all.unwrap_or(false)
                || raw_group.include_all_providers.unwrap_or(false)
                || raw_group.group_type == "relay"
            {
                continue;
            }
            for pname in raw_group.use_providers.as_deref().unwrap_or(&[]) {
                if !providers.contains_key(pname.as_str()) {
                    return Err(anyhow::anyhow!(
                        "proxy-groups: group '{}' references unknown proxy-provider \
                         '{pname}' (strict mode)",
                        raw_group.name
                    ));
                }
            }
        }
    }

    let declared_group_names: std::collections::HashSet<&str> =
        raw_groups.iter().map(|group| group.name.as_str()).collect();
    let mut built_group_names: std::collections::HashSet<SmolStr> =
        std::collections::HashSet::new();
    let mut remaining: Vec<&raw::RawProxyGroup> = raw_groups.iter().collect();
    let mut max_passes = remaining.len() + 1;
    while !remaining.is_empty() && max_passes > 0 {
        max_passes -= 1;
        let mut still_remaining = Vec::new();
        let mut strict_progress = false;
        for raw_group in &remaining {
            if has_unresolved_group_dependency(raw_group, &declared_group_names, &built_group_names)
            {
                still_remaining.push(*raw_group);
                continue;
            }

            match proxy_parser::parse_proxy_group_with_store(
                raw_group,
                &proxies,
                &include_all_proxies,
                providers,
                selection,
            ) {
                Ok(group) => {
                    let name = SmolStr::from(group.name());
                    built_group_names.insert(name.clone());
                    proxies.insert(name, group);
                    strict_progress = true;
                }
                Err(_) => {
                    still_remaining.push(*raw_group);
                }
            }
        }

        if still_remaining.is_empty() {
            remaining.clear();
            break;
        }
        if strict_progress {
            remaining = still_remaining;
            continue;
        }

        // Stalled in strict mode: re-parse strictly to surface the exact missing member error.
        if strict {
            let mut details = Vec::new();
            for raw_group in &still_remaining {
                if let Err(e) = proxy_parser::parse_proxy_group_with_store(
                    raw_group,
                    &proxies,
                    &include_all_proxies,
                    providers,
                    selection,
                ) {
                    details.push(format!("'{}': {e}", raw_group.name));
                }
            }
            return Err(anyhow::anyhow!(
                "proxy-groups: strict mode rejected {} group(s): {}",
                details.len(),
                details.join("; ")
            ));
        }

        // Leniently build ready groups first so missing static members don't block forward group references.
        let mut lenient_remaining = Vec::new();
        let mut lenient_progress = false;
        for raw_group in &still_remaining {
            if has_unresolved_group_dependency(raw_group, &declared_group_names, &built_group_names)
            {
                lenient_remaining.push(*raw_group);
                continue;
            }

            match proxy_parser::parse_proxy_group_lenient_with_store(
                raw_group,
                &proxies,
                &include_all_proxies,
                providers,
                selection,
            ) {
                Ok(group) => {
                    let name = SmolStr::from(group.name());
                    built_group_names.insert(name.clone());
                    proxies.insert(name, group);
                    lenient_progress = true;
                }
                Err(_) => {
                    lenient_remaining.push(*raw_group);
                }
            }
        }

        if !lenient_progress {
            for raw_group in &lenient_remaining {
                match proxy_parser::parse_proxy_group_lenient_with_store(
                    raw_group,
                    &proxies,
                    &include_all_proxies,
                    providers,
                    selection,
                ) {
                    Ok(group) => {
                        let name = SmolStr::from(group.name());
                        proxies.insert(name, group);
                    }
                    Err(e) => warn!("Failed to parse proxy group '{}': {}", raw_group.name, e),
                }
            }
            break;
        }
        remaining = lenient_remaining;
    }

    if strict && !remaining.is_empty() {
        let names: Vec<&str> = remaining.iter().map(|g| g.name.as_str()).collect();
        return Err(anyhow::anyhow!(
            "proxy-groups: strict mode could not resolve {} group(s) after {} passes: {}",
            names.len(),
            raw_groups.len() + 1,
            names.join(", ")
        ));
    }

    // Auto-create `GLOBAL` preserving YAML declaration order (matching mihomo's
    // `proxyList`: DIRECT, REJECT, `proxies:` in declaration order, then
    // `proxy-groups:` in declaration order) while keeping the primary outbound
    // as the initial selection via `default_selected` instead of relocating it
    // to index 0 (issue #1277).
    let had_global = proxies.contains_key("GLOBAL");
    if !had_global {
        let is_global_member = |p: &Arc<dyn Proxy>| {
            !matches!(
                p.adapter_type(),
                AdapterType::Pass
                    | AdapterType::PassRule
                    | AdapterType::Compatible
                    | AdapterType::RejectDrop
            )
        };
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut global_names: Vec<SmolStr> = Vec::with_capacity(proxies.len());
        let mut push_member = |name: &str| {
            if let Some((key, proxy)) = proxies.get_key_value(name) {
                if is_global_member(proxy) && seen.insert(key.as_str()) {
                    global_names.push(key.clone());
                }
            }
        };
        push_member("DIRECT");
        push_member("REJECT");
        for raw_proxy in raw_proxies {
            if let Some(name) = bindable_leaf_name(raw_proxy) {
                push_member(name);
            }
        }
        for raw_group in raw_groups {
            push_member(&raw_group.name);
        }
        let mut remaining_names: Vec<&str> = proxies
            .iter()
            .filter(|(name, p)| is_global_member(p) && !seen.contains(name.as_str()))
            .map(|(name, _)| name.as_str())
            .collect();
        remaining_names.sort_unstable();
        for name in remaining_names {
            global_names.push(SmolStr::new(name));
        }

        let primary = primary_global_target(raw, &proxies).map(SmolStr::new);
        // Default pick must be a dialable outbound, never a `Rematch`/`Dns` leaf.
        let default_selected = primary.or_else(|| {
            global_names
                .iter()
                .find(|name| {
                    proxies.get(name.as_str()).is_some_and(|p| {
                        !matches!(p.adapter_type(), AdapterType::Rematch | AdapterType::Dns)
                    })
                })
                .cloned()
        });
        let global_proxies: Vec<Arc<dyn Proxy>> = global_names
            .iter()
            .filter_map(|name| proxies.get(name.as_str()).cloned())
            .collect();
        if !global_proxies.is_empty() {
            let mut group = meow_proxy::SelectorGroup::new("GLOBAL", global_proxies);
            if let Some(default_name) = default_selected.as_deref() {
                group = group.with_default_selected(default_name);
            }
            if let Some(store) = selection {
                group = group.with_store(store.clone());
            }
            proxies.insert(SmolStr::new_static("GLOBAL"), Arc::new(group));
            info!(
                primary = default_selected.as_deref().unwrap_or("DIRECT"),
                "Auto-created GLOBAL selector with all proxies"
            );
        }
    }
    let global_auto_created = !had_global && proxies.contains_key("GLOBAL");

    // Re-check dialer targets against the finished map (skipping `MALFORMED_DIALER_PREFIX` sentinels).
    for (name, dialer) in &effective_dialer_edges {
        if !proxies.contains_key(dialer.as_str()) && !dialer.starts_with(MALFORMED_DIALER_PREFIX) {
            anyhow::bail!(
                "proxy '{name}': dialer-proxy '{dialer}' is declared but did \
                 not build into a registry entry"
            );
        }
    }

    reject_group_membership_cycles(
        &effective_dialer_edges,
        raw_groups,
        &proxies,
        &static_proxy_names,
        global_auto_created,
    )?;

    seed_chain_owners(&effective_dialer_edges, &proxies);

    Ok((proxies, placeholder_names, tailscale_nodes))
}

/// Seed automatic dialer groups with their chained targets so initial health checks probe them (skipping `DialerProxyAdapter` relays).
fn seed_chain_owners(
    dialer_edges: &[(SmolStr, SmolStr)],
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
) {
    for (name, dialer) in dialer_edges {
        let (Some(owner), Some(front)) = (proxies.get(name), proxies.get(dialer)) else {
            continue;
        };
        if owner
            .as_any()
            .is_some_and(<dyn std::any::Any>::is::<meow_proxy::DialerProxyAdapter>)
        {
            continue;
        }
        let Some(front) = meow_proxy::group::active_chain_front(Arc::clone(front)) else {
            continue;
        };
        let Some(chain) = front.chain_health() else {
            continue;
        };
        if let Some(target) = meow_common::ChainTarget::from_server_addr(owner.addr()) {
            chain.note_owner(&target, name);
        }
    }
}

/// Pre-registry proxy layer for payload prefetch; `_registry` must outlive `map` because adapters hold it weakly.
struct PrefetchProxies {
    map: HashMap<SmolStr, Arc<dyn Proxy>>,
    _registry: meow_proxy::dialer::ProxyRegistry,
}

fn prefetch_proxy_map(
    raw: &raw::RawConfig,
    providers: &HashMap<String, Arc<ProxyProvider>>,
    selection: Option<&meow_proxy::SelectorWriter>,
    // Also publish into `provider_dialer_registry` so provider-sourced chained nodes resolve during prefetch.
    provider_dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    provider_dns_cell: &meow_dns::DnsOutboundCell,
) -> Result<Option<PrefetchProxies>, anyhow::Error> {
    // Groups alone still need a prefetch layer (e.g. a provider-fed group targeted by `geodata.proxy`).
    if raw.proxies.as_deref().unwrap_or(&[]).is_empty()
        && raw.proxy_groups.as_deref().unwrap_or(&[]).is_empty()
    {
        return Ok(None);
    }
    let registry = meow_proxy::dialer::ProxyRegistry::default();
    // Let bad-chain/cycle errors abort before default-proxy fetches could egress direct.
    let throwaway_policy = meow_common::DirectPolicyCell::new(
        effective_allow_inbound_loopback(raw.allow_inbound_loopback),
        effective_disallow_inbound_private(raw.disallow_inbound_private),
    );
    let throwaway_ts_reg = meow_common::TailscaleRegistry::new();
    let (map, _, _) = build_proxy_layer(
        raw,
        None,
        None,
        providers,
        selection,
        &registry,
        provider_dns_cell,
        &throwaway_policy,
        raw.strict.unwrap_or(false),
        &throwaway_ts_reg,
        false,
    )?;
    registry.publish(Arc::new(map.clone()));
    provider_dialer_registry.publish(Arc::new(map.clone()));
    Ok(Some(PrefetchProxies {
        map,
        _registry: registry,
    }))
}

/// Runs on a blocking thread because adapter construction may spawn plugin subprocesses or read TLS files.
async fn prefetch_proxy_layer_async(
    raw: &raw::RawConfig,
    providers: &HashMap<String, Arc<ProxyProvider>>,
    selection: Option<&meow_proxy::SelectorWriter>,
    provider_dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    provider_dns_cell: &meow_dns::DnsOutboundCell,
) -> Result<Option<Arc<PrefetchProxies>>, anyhow::Error> {
    let raw = raw.clone();
    let providers = providers.clone();
    let selection = selection.cloned();
    let provider_dialer_registry = provider_dialer_registry.clone();
    let provider_dns_cell = Arc::clone(provider_dns_cell);
    spawn_blocking_with_current_dispatcher(move || {
        prefetch_proxy_map(
            &raw,
            &providers,
            selection.as_ref(),
            &provider_dialer_registry,
            &provider_dns_cell,
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("prefetch proxy-layer build task failed: {e}"))?
    .map(|o| o.map(Arc::new))
}

#[allow(
    clippy::too_many_arguments,
    reason = "the rebuild passes every stage of one config build through; \
              bundling them would only rename the same list"
)]
fn rebuild_from_raw_impl(
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
    resolver: Option<&meow_dns::ResolverSlot>,
    providers: &HashMap<String, Arc<ProxyProvider>>,
    selection: Option<&meow_proxy::SelectorWriter>,
    shared_ctx: Option<&meow_rules::ParserContext>,
    prefetched_payloads: Option<Arc<rule_provider::PrefetchedPayloads>>,
    registry: &meow_proxy::dialer::ProxyRegistry,
    provider_dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    provider_dns_cell: &meow_dns::DnsOutboundCell,
    direct_policy: Option<&meow_common::DirectPolicyCell>,
    shared_providers: Option<HashMap<String, Arc<rule_provider::RuleProvider>>>,
    fetch_geodata: bool,
    // `rule_admission_override` lets API force-retry preserve strict rule policy while degrading other sections.
    rule_admission_override: Option<RuleAdmissionOverride>,
) -> Result<RebuildResult, anyhow::Error> {
    // Validate `global-ua` upfront (live `GLOBAL_UA` is updated only at commit; pass `candidate_ua` explicitly to prefetch).
    let candidate_ua =
        validate_global_ua(raw.global_ua.as_deref())?.unwrap_or(meow_common::DEFAULT_USER_AGENT);
    let ntp_resolved = resolve_ntp(raw)?;
    dns_parser::validate_node_policy_sources(raw)?;
    validation::validate_and_warn(raw);
    let strict = raw.strict.unwrap_or(false);
    let rule_strict =
        rule_admission_override.map_or_else(|| effective_rule_strict(raw.strict), |o| o.strict);

    // Reject duplicate subscription names because `applied-*` tracking keys by name.
    let mut seen_subscription_names: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(
            raw.subscriptions.as_deref().map_or(0, <[_]>::len),
        );
    for s in raw.subscriptions.as_deref().unwrap_or(&[]) {
        anyhow::ensure!(
            seen_subscription_names.insert(s.name.as_str()),
            "subscription '{}': the duplicate name — declared more than once",
            s.name
        );
    }

    let fallback_direct_policy;
    let direct_policy = match direct_policy {
        Some(policy) => policy,
        None => {
            fallback_direct_policy = meow_common::DirectPolicyCell::new(
                effective_allow_inbound_loopback(raw.allow_inbound_loopback),
                effective_disallow_inbound_private(raw.disallow_inbound_private),
            );
            &fallback_direct_policy
        }
    };
    let mut dropped = DroppedProviders::default();
    let candidate_providers = materialize_proxy_providers(
        raw,
        providers,
        cache_dir,
        strict,
        provider_dialer_registry,
        provider_dns_cell,
        direct_policy,
        &mut dropped,
    )?;
    let candidate_ts_registry = meow_common::TailscaleRegistry::new();
    let allow_live_ts_reuse = !is_offline_validate();
    let (proxies, placeholder_names, tailscale_nodes) = build_proxy_layer(
        raw,
        cache_dir,
        resolver,
        &candidate_providers,
        selection,
        registry,
        provider_dns_cell,
        direct_policy,
        strict,
        &candidate_ts_registry,
        allow_live_ts_reuse,
    )?;
    check_ntp_dialer_target(&ntp_resolved, &proxies, &placeholder_names)?;

    // Publish finished map before provider fetches so chained `download_proxy` targets resolve.
    // Provider `dialer-proxy` fronts bind late: warn on unresolved targets, but fail on static `rematch`/`dns` leaves.
    for provider in candidate_providers.values() {
        for dialer in provider.declared_dialer_names() {
            match proxies.get(dialer.as_str()) {
                Some(target)
                    if matches!(
                        target.adapter_type(),
                        AdapterType::Rematch | AdapterType::Dns
                    ) =>
                {
                    anyhow::bail!(
                        "proxy-provider '{}': dialer-proxy '{dialer}' is a \
                         control/resolver leaf — it cannot carry a dialer front",
                        provider.name
                    );
                }
                None => {
                    warn!(
                        provider = %provider.name,
                        "provider node declares dialer-proxy '{dialer}', which is \
                         not a built proxy or group — chained dials will fail"
                    );
                }
                _ => {}
            }
        }
    }

    registry.publish(Arc::new(proxies.clone()));

    let download_proxy = internal_http::first_named_proxy(raw.proxies.as_deref(), &proxies);
    let proxy_lookup = |name: &str| proxies.get(name).cloned();

    // Validate provider paths before any fetch/disk write so escaping paths fail without touching the filesystem.
    if let Some(map) = raw.rule_providers.as_ref() {
        rule_provider::validate_paths(map, cache_dir)?;
    }
    if let Some(map) = raw.proxy_providers.as_ref() {
        proxy_provider::validate_paths(map, cache_dir).map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    let payloads: Arc<rule_provider::PrefetchedPayloads> = match prefetched_payloads {
        Some(p) => p,
        // Skip prefetch when reusing `shared_providers` to avoid redundant HTTP fetches.
        None if shared_providers.is_some() => Arc::default(),
        None => Arc::new(match raw.rule_providers.as_ref() {
            Some(map) if !map.is_empty() => rule_provider::prefetch_payloads(
                map,
                cache_dir,
                download_proxy.as_ref(),
                &proxy_lookup,
                Some(candidate_ua),
            ),
            _ => rule_provider::PrefetchedPayloads::default(),
        }),
    };

    let owned_ctx;
    let ctx = match shared_ctx {
        Some(c) => c,
        None => {
            let geo = geodata::parse_geodata_with_base(raw, cache_dir)?;
            if fetch_geodata {
                ensure_geodata_blocking(
                    raw,
                    &geo,
                    &collect_geo_scan_lines(raw, &payloads),
                    &proxies,
                    &chained_provider_names(&candidate_providers),
                );
            }
            owned_ctx = build_parser_context_with_geo(raw, &geo, &payloads)?;
            &owned_ctx
        }
    };

    let (rule_providers, sub_rules, rules, https) = meow_rules::parser::with_tailscale_registry(
        &candidate_ts_registry,
        || -> Result<_, anyhow::Error> {
            let rule_providers = match shared_providers {
                Some(shared) => shared,
                None => match raw.rule_providers.as_ref() {
                    Some(map) if !map.is_empty() => rule_provider::load_providers_prefetched_split(
                        map,
                        cache_dir,
                        ctx,
                        download_proxy.as_ref(),
                        &proxy_lookup,
                        &payloads,
                        Some(registry),
                        strict,
                        rule_strict,
                        &mut dropped,
                    )?,
                    _ => HashMap::new(),
                },
            };
            let ruleset_map = rule_provider::live_ruleset_map(&rule_providers);

            let strict_key_present = rule_admission_override
                .map_or_else(|| raw.strict.is_some(), |o| o.strict_key_present);
            let dead_domain_strict = rule_strict && strict_key_present;

            let sub_rules = match raw.sub_rules.as_ref() {
                Some(map) if !map.is_empty() => sub_rules_parser::parse_sub_rules_with_policy(
                    map,
                    &ruleset_map,
                    ctx,
                    rule_strict,
                    dead_domain_strict,
                )
                .map_err(|e| rule_admission_err(&e))?,
                _ => HashMap::new(),
            };

            let subscription_lenient_items =
                subscription_lenient_rule_indices(raw, strict_key_present);
            let surge_modules::Compiled { mut rules, https } =
                surge_modules::compile(raw, cache_dir, Some(&proxies), |name| {
                    proxies.contains_key(name) && !placeholder_names.contains(name)
                })
                .map_err(|e| rule_admission_err(&e))?;
            let base_rules = rule_parser::parse_rules_full_with_lenient_items(
                raw.rules.as_deref().unwrap_or(&[]),
                &ruleset_map,
                ctx,
                &sub_rules,
                rule_strict,
                dead_domain_strict,
                Some(&subscription_lenient_items),
            )
            .map_err(|e| rule_admission_err(&e))?;
            if rules.is_empty() {
                rules = base_rules;
            } else {
                rules.extend(base_rules);
            }
            Ok((rule_providers, sub_rules, rules, https))
        },
    )?;

    // Promote undefined `SUB-RULE` targets to hard errors here (only well-formed refs; malformed ones fail at parse).
    if let Some(raw_rules) = raw.rules.as_deref() {
        for (index, line) in raw_rules.iter().enumerate() {
            if let Ok(Some(reference)) = sub_rules_parser::parse_sub_rule_reference(line) {
                if !sub_rules.contains_key(&reference.name) {
                    return Err(rule_admission_err(&anyhow::anyhow!(
                        rule_parser::rule_item_error(
                            "rules",
                            index,
                            line.trim(),
                            &format!(
                                "SUB-RULE,{} references undefined sub-rule block",
                                rule_parser::input_excerpt(&reference.name)
                            ),
                        )
                    )));
                }
            }
        }
    }

    // `rematch.target-sub-rule` misses fall back to main rules at match time, so warn only.
    if let Some(raw_proxies) = raw.proxies.as_deref() {
        for node in raw_proxies {
            if node.get("type").and_then(|v| v.as_str()) != Some("rematch") {
                continue;
            }
            let Some(block) = node.get("target-sub-rule").and_then(|v| v.as_str()) else {
                continue;
            };
            if !block.is_empty() && !sub_rules.contains_key(block) {
                warn!(
                    "rematch '{}': target-sub-rule '{block}' is not a declared \
                     sub-rules block — flows selecting it fall back to the main rules",
                    node.get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("<unnamed>")
                );
            }
        }
    }
    for (provider_name, provider) in &candidate_providers {
        if !provider.is_local_vehicle() {
            continue;
        }
        for proxy in provider.proxies() {
            let Some(block) = proxy.rematch_action().and_then(|a| a.sub_rule) else {
                continue;
            };
            if !block.is_empty() && !sub_rules.contains_key(block) {
                warn!(
                    provider = %provider_name,
                    "rematch '{}': target-sub-rule '{block}' is not a declared \
                     sub-rules block — flows selecting it fall back to the main rules",
                    proxy.name()
                );
            }
        }
    }

    #[cfg(feature = "tailscale")]
    validate_tailscale_rule_targets(&rules, &sub_rules, &proxies)?;
    validate_listener_proxy_targets_with_tailscale(
        raw,
        &proxies,
        &candidate_providers,
        &tailscale_nodes,
    )?;

    Ok(RebuildResult {
        proxies,
        rules,
        https,
        sub_rules,
        dialer_registry: registry.clone(),
        rule_providers,
        proxy_providers: candidate_providers,
        dropped_providers: dropped,
        prefetched_payloads: payloads,
        tailscale_nodes,
    })
}

async fn build_parser_context_with_geo_async(
    raw: raw::RawConfig,
    geo: GeoDataConfig,
    provider_payloads: Arc<rule_provider::PrefetchedPayloads>,
) -> Result<meow_rules::ParserContext, anyhow::Error> {
    spawn_blocking_with_current_dispatcher(move || {
        build_parser_context_with_geo(&raw, &geo, &provider_payloads)
    })
    .await
    .map_err(|e| anyhow::anyhow!("parser context build task failed: {e}"))?
}

/// Prefetches rule-provider payloads using the `prefetch` proxy layer so chained download proxies retain `dialer-proxy`.
async fn prefetch_rule_provider_payloads_async(
    raw: &raw::RawConfig,
    cache_dir: Option<PathBuf>,
    prefetch: Option<Arc<PrefetchProxies>>,
) -> rule_provider::PrefetchedPayloads {
    let Some(raw_providers) = raw.rule_providers.as_ref().filter(|m| !m.is_empty()) else {
        return rule_provider::PrefetchedPayloads::default();
    };
    let raw_providers = raw_providers.clone();
    let raw_proxies: Vec<HashMap<String, serde_json::Value>> =
        raw.proxies.clone().unwrap_or_default();
    // Thread validated `global-ua` explicitly so downloads don't depend on static install timing.
    let user_agent = validate_global_ua(raw.global_ua.as_deref())
        .ok()
        .flatten()
        .unwrap_or(meow_common::DEFAULT_USER_AGENT)
        .to_string();
    spawn_blocking_with_current_dispatcher(move || {
        let default_proxy = prefetch
            .as_ref()
            .and_then(|m| internal_http::first_named_proxy(Some(&raw_proxies), &m.map));
        let lookup = |wanted: &str| match prefetch.as_ref() {
            Some(m) => m.map.get(wanted).cloned(),
            // Satisfy `GLOBAL`/`COMPATIBLE` directly when no proxies/groups exist so `load_http` avoids the stub resolver.
            None if wanted == "COMPATIBLE" || wanted == "GLOBAL" => Some(Arc::new(
                proxy_parser::WrappedProxy::new(Box::new(meow_proxy::DirectAdapter::new())),
            )
                as Arc<dyn Proxy>),
            None => None,
        };
        rule_provider::prefetch_payloads(
            &raw_providers,
            cache_dir.as_deref(),
            default_proxy.as_ref(),
            &lookup,
            Some(&user_agent),
        )
    })
    .await
    .unwrap_or_else(|e| {
        warn!("rule-provider payload prefetch task failed: {e}");
        rule_provider::PrefetchedPayloads::default()
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors rebuild_from_raw_impl, which stays one argument list \
              per build stage"
)]
async fn rebuild_from_raw_impl_async(
    raw: raw::RawConfig,
    cache_dir: Option<PathBuf>,
    resolver: Option<meow_dns::ResolverSlot>,
    providers: HashMap<String, Arc<ProxyProvider>>,
    selection: Option<meow_proxy::SelectorWriter>,
    ctx: meow_rules::ParserContext,
    provider_payloads: Arc<rule_provider::PrefetchedPayloads>,
    registry: meow_proxy::dialer::ProxyRegistry,
    provider_dialer_registry: meow_proxy::dialer::ProxyRegistry,
    provider_dns_cell: meow_dns::DnsOutboundCell,
    direct_policy: meow_common::DirectPolicyCell,
) -> Result<RebuildResult, anyhow::Error> {
    spawn_blocking_with_current_dispatcher(move || {
        rebuild_from_raw_impl(
            &raw,
            cache_dir.as_deref(),
            resolver.as_ref(),
            &providers,
            selection.as_ref(),
            Some(&ctx),
            Some(provider_payloads),
            &registry,
            &provider_dialer_registry,
            &provider_dns_cell,
            Some(&direct_policy),
            None,
            false,
            None,
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("config rebuild task failed: {e}"))?
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct piece of one provider's load context"
)]
async fn load_rule_providers_async(
    raw_providers: HashMap<String, raw::RawRuleProvider>,
    cache_dir: Option<PathBuf>,
    ctx: meow_rules::ParserContext,
    download_proxy: Option<Arc<dyn Proxy>>,
    proxies: HashMap<SmolStr, Arc<dyn Proxy>>,
    provider_payloads: Arc<rule_provider::PrefetchedPayloads>,
    dialer_registry: Option<meow_proxy::dialer::ProxyRegistry>,
    strict: bool,
    local_payload_strict: bool,
) -> Result<
    (
        HashMap<String, Arc<rule_provider::RuleProvider>>,
        DroppedProviders,
    ),
    anyhow::Error,
> {
    spawn_blocking_with_current_dispatcher(move || {
        let lookup = |name: &str| proxies.get(name).cloned();
        let mut dropped = DroppedProviders::default();
        rule_provider::load_providers_prefetched_split(
            &raw_providers,
            cache_dir.as_deref(),
            &ctx,
            download_proxy.as_ref(),
            &lookup,
            &provider_payloads,
            dialer_registry.as_ref(),
            strict,
            local_payload_strict,
            &mut dropped,
        )
        .map(|providers| (providers, dropped))
    })
    .await
    .map_err(|e| anyhow::anyhow!("rule-provider load task failed: {e}"))?
}

pub fn sniffer_config_from_raw(raw: &raw::RawConfig) -> Result<SnifferConfig, anyhow::Error> {
    parse_sniffer_config(raw, raw.strict.unwrap_or(false))
}

fn parse_sniffer_config(
    raw: &raw::RawConfig,
    strict: bool,
) -> Result<SnifferConfig, anyhow::Error> {
    let has_tproxy_sni = raw.tproxy_sni.unwrap_or(false);

    match raw.sniffer.as_ref() {
        Some(rs) => {
            if has_tproxy_sni {
                warn!(
                    "`tproxy_sni` is deprecated; migrate to the top-level `sniffer:` block. \
                    `sniffer:` wins; `tproxy_sni` is ignored."
                );
            }
            if rs.force_dns_mapping.unwrap_or(false) {
                warn!(
                    "sniffer.force-dns-mapping is accepted and ignored: meow-rs \
                    always maps fake-ip / snooped destinations back to their \
                    domain via the DNS reverse table, so the flag has no effect"
                );
            }
            let enable = rs.enable.unwrap_or(false);
            let timeout_ms = rs.timeout.unwrap_or(100);
            if !(1..=60000).contains(&timeout_ms) {
                anyhow::bail!("sniffer.timeout must be between 1 and 60000 ms, got {timeout_ms}");
            }

            let mut tls_ports: Vec<u16> = Vec::new();
            let mut http_ports: Vec<u16> = Vec::new();
            let mut quic_ports: Vec<u16> = Vec::new();
            if let Some(sniff_map) = rs.sniff.as_ref() {
                for (key, proto) in sniff_map {
                    match key.to_uppercase().as_str() {
                        "TLS" => {
                            tls_ports = proto.ports.clone().unwrap_or_default();
                        }
                        "HTTP" => {
                            http_ports = proto.ports.clone().unwrap_or_default();
                        }
                        "QUIC" => {
                            quic_ports = proto.ports.clone().unwrap_or_else(|| vec![443]);
                        }
                        other if strict => {
                            anyhow::bail!(
                                "sniffer.sniff.{other}: unknown protocol (strict mode); \
                                 supported: TLS, HTTP, QUIC"
                            );
                        }
                        other => {
                            warn!("sniffer.sniff.{}: unknown protocol, ignoring", other);
                        }
                    }
                }
                if enable && tls_ports.is_empty() && http_ports.is_empty() && quic_ports.is_empty()
                {
                    anyhow::bail!(
                        "sniffer.sniff is present and enable: true, but no ports are configured \
                        for any supported protocol (TLS/HTTP/QUIC)"
                    );
                }
            } else if enable {
                anyhow::bail!("sniffer.enable is true but sniffer.sniff map is absent or empty");
            }

            // Reject dead domain keys upfront since the runtime's `DomainTrie` silently ignores them.
            for (field, list) in [
                ("sniffer.skip-domain", &rs.skip_domain),
                ("sniffer.force-domain", &rs.force_domain),
            ] {
                for s in list.iter().flatten() {
                    crate::dns_parser::check_domain_key(field, s, strict)?;
                }
            }

            // Canonicalize port/domain order so respellings don't trigger unnecessary TUN restarts.
            for ports in [&mut tls_ports, &mut http_ports, &mut quic_ports] {
                ports.sort_unstable();
                ports.dedup();
            }
            let normalize_domains = |list: &Option<Vec<String>>| {
                let mut v: Vec<SmolStr> = list
                    .iter()
                    .flatten()
                    .map(|s| SmolStr::from(s.as_str()))
                    .collect();
                v.sort_unstable();
                v.dedup();
                v
            };

            Ok(SnifferConfig {
                enable,
                timeout: std::time::Duration::from_millis(timeout_ms),
                parse_pure_ip: rs.parse_pure_ip.unwrap_or(true),
                override_destination: rs.override_destination.unwrap_or(false),
                tls_ports,
                http_ports,
                quic_ports,
                skip_domain: normalize_domains(&rs.skip_domain),
                force_domain: normalize_domains(&rs.force_domain),
            })
        }
        None if has_tproxy_sni => {
            warn!(
                "`tproxy_sni` is deprecated; migrate to the top-level `sniffer:` block. \
                Accepting as `sniffer.enable: true, sniff.TLS.ports: [443]` for this release. \
                Will be removed in a future version."
            );
            Ok(SnifferConfig {
                enable: true,
                timeout: std::time::Duration::from_millis(100),
                parse_pure_ip: true,
                override_destination: false,
                tls_ports: vec![443],
                http_ports: Vec::new(),
                quic_ports: Vec::new(),
                skip_domain: Vec::new(),
                force_domain: Vec::new(),
            })
        }
        None => Ok(SnifferConfig::default()),
    }
}

/// Referenced geodata DBs across rules, DNS policies, and fallback-filter; shared by startup downloads and auto-update.
#[derive(Debug, Clone, Copy, Default)]
pub struct GeoDataNeeds {
    pub mmdb: bool,
    pub asn: bool,
    pub geosite: bool,
}

pub(crate) fn geo_references(raw: &raw::RawConfig, scan_lines: &[String]) -> GeoDataNeeds {
    GeoDataNeeds {
        mmdb: scan_lines.iter().any(|l| line_references_geoip(l))
            || dns_fallback_filter_uses_geoip(raw),
        asn: scan_lines.iter().any(|l| line_references_asn(l)),
        geosite: scan_lines.iter().any(|l| line_references_geosite(l))
            || dns_policy_uses_geosite(raw),
    }
}

/// Mirrors `dns_parser::parse_dns` (`enable: true`, non-empty `fallback:`, geoip gate defaulting to `true`).
fn dns_fallback_filter_uses_geoip(raw: &raw::RawConfig) -> bool {
    let Some(dns) = raw.dns.as_ref() else {
        return false;
    };
    if !dns.enable.unwrap_or(false) {
        return false;
    }
    if dns.fallback.as_deref().unwrap_or(&[]).is_empty() {
        return false;
    }
    dns.fallback_filter
        .as_ref()
        .and_then(|f| f.geoip)
        .unwrap_or(true)
}

fn missing_geodata_downloads(geo: &GeoDataConfig, needs: GeoDataNeeds) -> Vec<(&String, PathBuf)> {
    if !needs.mmdb && !needs.asn && !needs.geosite {
        return Vec::new();
    }

    let geoip_path = geo.mmdb_path.clone().unwrap_or_else(default_geoip_path);
    let asn_path = geo.asn_path.clone().unwrap_or_else(default_asn_path);
    let geosite_path = geo
        .geosite_path
        .clone()
        .unwrap_or_else(default_geosite_path);

    let geoip_missing = needs.mmdb && !geoip_path.exists();
    let asn_missing = needs.asn && !asn_path.exists();
    let geosite_missing = needs.geosite && !geosite_db_present(geo);

    let mut downloads = Vec::new();
    if geoip_missing {
        downloads.push((&geo.mmdb_url, geoip_path));
    }
    if asn_missing {
        downloads.push((&geo.asn_url, asn_path));
    }
    if geosite_missing {
        downloads.push((&geo.geosite_url, geosite_path));
    }
    downloads
}

pub fn geosite_db_present(geo: &GeoDataConfig) -> bool {
    geo.geosite_path.as_ref().map_or_else(
        || {
            meow_rules::geosite::default_geosite_candidates()
                .iter()
                .any(|p| p.exists())
        },
        |p| p.exists(),
    )
}

enum DownloadTarget {
    Builtin(GeodataEgress),
    Proxy(Arc<dyn Proxy>),
    Unknown,
}

/// Exact built-ins first, then `map` entries (so a user node named `pass` wins), then case-insensitive built-ins.
fn classify_download_target(name: &str, map: &HashMap<SmolStr, Arc<dyn Proxy>>) -> DownloadTarget {
    let builtin = |b: &&'static str| match *b {
        "REJECT" | "REJECT-DROP" => GeodataEgress::Rejected(b),
        _ => GeodataEgress::Direct,
    };
    if let Some(b) = BUILTIN_ADAPTER_NAMES.iter().find(|b| **b == name) {
        return DownloadTarget::Builtin(builtin(b));
    }
    if let Some(p) = map.get(name) {
        return DownloadTarget::Proxy(Arc::clone(p));
    }
    BUILTIN_ADAPTER_NAMES
        .iter()
        .find(|b| name.eq_ignore_ascii_case(b))
        .map_or(DownloadTarget::Unknown, |b| {
            DownloadTarget::Builtin(builtin(b))
        })
}

/// Resolves geodata download egress (`geodata.proxy` > mode default > first proxy).
/// Mode/legacy fallbacks retry direct on first-boot dial failure unless `geodata.proxy` is explicit or `reaches_dialer_chain` is true.
pub fn resolve_geodata_egress(
    raw: &raw::RawConfig,
    geo: &GeoDataConfig,
    mode: TunnelMode,
    map: &HashMap<SmolStr, Arc<dyn Proxy>>,
    chained_providers: &std::collections::HashSet<String>,
) -> GeodataEgress {
    let named = |proxy: Arc<dyn Proxy>| GeodataEgress::Proxy {
        proxy,
        direct_fallback: false,
    };
    let implied = |name: &str, proxy: Arc<dyn Proxy>| GeodataEgress::Proxy {
        proxy,
        direct_fallback: !reaches_dialer_chain(raw, name, chained_providers),
    };

    if let Some(name) = geo.proxy.as_deref() {
        let name = name.trim();
        if name.is_empty() {
            warn!("geodata.proxy: blank value ignored; using the default egress");
        } else {
            match classify_download_target(name, map) {
                DownloadTarget::Builtin(egress) => return egress,
                DownloadTarget::Proxy(proxy) => return named(proxy),
                DownloadTarget::Unknown => warn!(
                    "geodata.proxy '{name}' is not a known proxy or group; \
                     falling back to the default egress"
                ),
            }
        }
    }

    match mode {
        TunnelMode::Direct => return GeodataEgress::Direct,
        TunnelMode::Global => {
            return map
                .get("GLOBAL")
                .map_or(GeodataEgress::Direct, |p| implied("GLOBAL", Arc::clone(p)));
        }
        TunnelMode::Rule => {
            if let Some(target) = last_match_target(raw) {
                match classify_download_target(target, map) {
                    DownloadTarget::Builtin(egress) => return egress,
                    DownloadTarget::Proxy(proxy) => return implied(target, proxy),
                    DownloadTarget::Unknown => warn!(
                        "geodata download: MATCH target '{target}' is not a known proxy \
                         or group; falling back to the first named proxy"
                    ),
                }
            }
        }
    }

    let first = raw
        .proxies
        .as_deref()
        .and_then(<[_]>::first)
        .and_then(|p| p.get("name"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    internal_http::first_named_proxy(raw.proxies.as_deref(), map)
        .map_or(GeodataEgress::Direct, |proxy| implied(first, proxy))
}

/// Conservative check (ignores `filter`, assumes `GLOBAL` reaches all) whether `name` can dial a `dialer-proxy` chain.
fn reaches_dialer_chain(
    raw: &raw::RawConfig,
    name: &str,
    chained_providers: &std::collections::HashSet<String>,
) -> bool {
    let statics = raw.proxies.as_deref().unwrap_or(&[]);
    let groups = raw.proxy_groups.as_deref().unwrap_or(&[]);
    let chained = |p: &HashMap<String, serde_json::Value>| {
        p.get("dialer-proxy")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|d| !d.trim().is_empty())
    };
    let any_static_chain = || statics.iter().any(chained);
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![name];
    while let Some(name) = stack.pop() {
        if !seen.insert(name) {
            continue;
        }
        if let Some(group) = groups.iter().find(|g| g.name == name) {
            let include_all = group.include_all.unwrap_or(false);
            let pulls_statics = include_all || group.include_all_proxies.unwrap_or(false);
            if pulls_statics && any_static_chain() {
                return true;
            }
            let pulls_providers = include_all || group.include_all_providers.unwrap_or(false);
            if (pulls_providers && !chained_providers.is_empty())
                || group
                    .use_providers
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|p| chained_providers.contains(p))
            {
                return true;
            }
            stack.extend(
                group
                    .proxies
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .map(String::as_str),
            );
        } else if let Some(p) = statics
            .iter()
            .rfind(|p| p.get("name").and_then(serde_json::Value::as_str) == Some(name))
        {
            if chained(p) {
                return true;
            }
        } else if name == "GLOBAL" && (any_static_chain() || !chained_providers.is_empty()) {
            return true;
        }
    }
    false
}

pub fn chained_provider_names<'a>(
    providers: impl IntoIterator<Item = (&'a String, &'a Arc<ProxyProvider>)>,
) -> std::collections::HashSet<String> {
    providers
        .into_iter()
        .filter(|(_, p)| !p.declared_dialer_names().is_empty())
        .map(|(name, _)| name.clone())
        .collect()
}

fn configured_mode(raw: &raw::RawConfig) -> TunnelMode {
    raw.mode
        .as_deref()
        .and_then(|m| m.parse().ok())
        .unwrap_or_default()
}

/// Exact check for whether a prefetch proxy layer is needed (inline providers are in `raw`; `proxy-providers` fetch later).
fn prefetch_proxy_layer_needed(raw: &raw::RawConfig, geo: &GeoDataConfig) -> bool {
    if raw.proxies.as_deref().unwrap_or(&[]).is_empty()
        && raw.proxy_groups.as_deref().unwrap_or(&[]).is_empty()
    {
        return false;
    }
    let has_fetchable_provider = raw
        .rule_providers
        .as_ref()
        .is_some_and(|m| m.values().any(|c| c.provider_type != "inline"));
    if has_fetchable_provider {
        return true;
    }
    let scan = collect_geo_scan_lines(raw, &rule_provider::PrefetchedPayloads::default());
    !missing_geodata_downloads(geo, geo_references(raw, &scan)).is_empty()
}

/// Downloads missing referenced geodata DBs; failures warn here and hard-error later for GeoIP/ASN (geosite is tolerated absent).
async fn ensure_geodata(
    raw: &raw::RawConfig,
    geo: &GeoDataConfig,
    scan_lines: &[String],
    map: Option<&HashMap<SmolStr, Arc<dyn Proxy>>>,
    chained_providers: &std::collections::HashSet<String>,
) {
    if is_offline_validate() {
        // Offline `-t` validates local DBs if present and skips downloads.
        return;
    }
    let downloads = missing_geodata_downloads(geo, geo_references(raw, scan_lines));
    if downloads.is_empty() {
        return;
    }

    // Still classify built-in `geodata.proxy`/`MATCH` targets even without a proxy layer.
    let empty = HashMap::new();
    let egress = resolve_geodata_egress(
        raw,
        geo,
        configured_mode(raw),
        map.unwrap_or(&empty),
        chained_providers,
    );

    for (url, dest) in downloads {
        info!("geodata: downloading {} to {}", url, dest.display());
        if let Err(e) = geodata::download_and_replace(url, &dest, &egress).await {
            warn!("geodata: failed to download {} — {:#}", url, e);
        }
    }
}

/// Sync wrapper for blocking rebuilds; spawns a scoped thread + temporary runtime only when DBs are missing.
fn ensure_geodata_blocking(
    raw: &raw::RawConfig,
    geo: &GeoDataConfig,
    scan_lines: &[String],
    map: &HashMap<SmolStr, Arc<dyn Proxy>>,
    chained_providers: &std::collections::HashSet<String>,
) {
    if is_offline_validate()
        || missing_geodata_downloads(geo, geo_references(raw, scan_lines)).is_empty()
    {
        return;
    }
    // Propagate tracing dispatcher so download warnings reach the caller's subscriber.
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let joined = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tracing::dispatcher::with_default(&dispatch, || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    rt.block_on(ensure_geodata(
                        raw,
                        geo,
                        scan_lines,
                        Some(map),
                        chained_providers,
                    ));
                    Ok::<(), std::io::Error>(())
                })
            })
            .join()
    });
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("geodata: building the download runtime failed: {e}"),
        Err(payload) => warn!(
            "geodata: download thread panicked: {}",
            rule_provider::panic_message(payload.as_ref())
        ),
    }
}

fn build_parser_context_with_geo(
    raw: &raw::RawConfig,
    geo: &GeoDataConfig,
    provider_payloads: &rule_provider::PrefetchedPayloads,
) -> Result<meow_rules::ParserContext, anyhow::Error> {
    let geoip_path = geo.mmdb_path.clone().unwrap_or_else(default_geoip_path);
    let asn_path = geo.asn_path.clone().unwrap_or_else(default_asn_path);
    build_parser_context_at(
        raw,
        &geoip_path,
        &asn_path,
        &meow_rules::geosite::default_geosite_candidates(),
        geo.geosite_path.as_deref(),
        provider_payloads,
    )
}

fn build_parser_context_at(
    raw: &raw::RawConfig,
    geoip_path: &Path,
    asn_path: &Path,
    geosite_candidates: &[PathBuf],
    geosite_explicit: Option<&Path>,
    provider_payloads: &rule_provider::PrefetchedPayloads,
) -> Result<meow_rules::ParserContext, anyhow::Error> {
    let lines = collect_geo_scan_lines(raw, provider_payloads);

    let geoip_trigger = lines.iter().find(|l| line_references_geoip(l));
    let geoip = match geoip_trigger {
        Some(_) if is_offline_validate() && !geoip_path.exists() => {
            Some(Arc::new(meow_rules::country_index::CountryIndex::default()))
        }
        Some(trigger) => {
            let reader = load_mmdb_mmap(geoip_path, "GeoIP", trigger)?;
            let allowed = collect_geoip_countries(&lines);
            let index = meow_rules::country_index::CountryIndex::build(&reader, &allowed)
                .map_err(|e| anyhow::anyhow!("failed to build GeoIP country index: {e}"))?;
            // Drop mmap reader immediately so OS reclaims pages.
            drop(reader);
            Some(Arc::new(index))
        }
        None => None,
    };

    let asn_trigger = lines.iter().find(|l| line_references_asn(l));
    let asn = match asn_trigger {
        Some(_) if is_offline_validate() && !asn_path.exists() => {
            Some(Arc::new(meow_rules::asn_index::AsnIndex::default()))
        }
        Some(trigger) => {
            let reader = load_mmdb_mmap(asn_path, "GeoLite2-ASN", trigger)?;
            let allowed = collect_asn_numbers(&lines);
            let index = meow_rules::asn_index::AsnIndex::build(&reader, &allowed)
                .map_err(|e| anyhow::anyhow!("failed to build ASN index: {e}"))?;
            drop(reader);
            Some(Arc::new(index))
        }
        None => None,
    };

    let geosite_trigger =
        lines.iter().any(|l| line_references_geosite(l)) || dns_policy_uses_geosite(raw);
    let geosite = if geosite_trigger {
        let mut allowed = collect_geosite_categories(&lines);
        allowed.extend(collect_dns_policy_geosite_categories(raw));
        info!(
            "Loading geosite database for {} referenced categories",
            allowed.len()
        );
        let loaded = meow_rules::geosite::discover_and_load_at(
            geosite_explicit,
            geosite_candidates,
            Some(&allowed),
        );
        if loaded.is_some() {
            info!("Loaded geosite database");
        }
        loaded
    } else {
        None
    };

    Ok(meow_rules::ParserContext {
        geoip,
        asn,
        geosite,
    })
}

fn load_mmdb_mmap(
    path: &Path,
    kind: &str,
    trigger: &str,
) -> Result<maxminddb::Reader<maxminddb::Mmap>, anyhow::Error> {
    // SAFETY: file is read-only and unmodified during the reader's lifetime (dropped before return).
    let reader = unsafe { maxminddb::Reader::open_mmap(path) }.map_err(|e| {
        anyhow::anyhow!(
            "Failed to load {} database at {}\n  required by rule: {}\n  underlying error: {}",
            kind,
            path.display(),
            trigger.trim(),
            e
        )
    })?;
    info!("Loaded {} database from {} (mmap)", kind, path.display());
    Ok(reader)
}

fn geoip_scan_regex() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // `^` anchors to rule type so payload occurrences (e.g. `DOMAIN-KEYWORD,GEOIP,x`) don't trigger a load.
        regex::Regex::new(r"(?i)^\s*(?:SRC-)?GEOIP\s*,\s*([A-Za-z0-9]+)")
            .expect("compile GEOIP scan regex")
    })
}

/// Excludes free-form pattern/regex payloads from geo regex scans; malformed lines are left to the parser.
#[derive(Default)]
struct GeoLineScan<'a> {
    texts: Vec<&'a str>,
    conds: Vec<meow_rules::sub_rule_cond::CondExpr>,
}

fn geo_scan_targets(line: &str) -> GeoLineScan<'_> {
    let mut scan = GeoLineScan::default();
    let trimmed = line.trim();
    // Mirror the parser's length cap to bound pre-parse work.
    if !trimmed.is_empty()
        && !trimmed.starts_with('#')
        && trimmed.len() <= meow_rules::parser::MAX_RULE_LINE_LEN
    {
        collect_geo_segments(trimmed, &mut scan, 0);
    }
    scan
}

/// Recurses logic groups up to `MAX_LOGIC_DEPTH` before parsing so over-deep lines cannot overflow the stack.
fn collect_geo_segments<'a>(text: &'a str, scan: &mut GeoLineScan<'a>, depth: usize) {
    use meow_rules::sub_rule_cond::{parse_cond, parse_sub_rule_reference};
    let ty = text.split(',').next().map_or("", str::trim);
    let ty = meow_common::RuleType::from_mihomo_name(ty)
        .map_or_else(|| ty.to_ascii_uppercase(), |t| t.as_str().to_string());
    match ty.as_str() {
        // Pattern payloads (glob/regex) can contain `GEOIP,x` text that is not a geo rule.
        "PROCESS-NAME"
        | "PROCESS-PATH"
        | "PROCESS-NAME-REGEX"
        | "PROCESS-PATH-REGEX"
        | "PROCESS-NAME-WILDCARD"
        | "PROCESS-PATH-WILDCARD"
        | "DOMAIN-REGEX" => {}
        "SUB-RULE" => {
            if let Some(cond) = parse_sub_rule_reference(text)
                .ok()
                .flatten()
                .and_then(|r| r.cond)
                .and_then(|c| parse_cond(&c).ok())
            {
                scan.conds.push(cond);
            }
        }
        "AND" | "OR" | "NOT" => {
            if depth >= meow_rules::parser::MAX_LOGIC_DEPTH {
                return;
            }
            let decomposed = text
                .split_once(',')
                .map(|(_, rest)| rest.trim_start())
                .filter(|rest| rest.starts_with('('))
                .and_then(|rest| {
                    let end = meow_rules::parser::matching_paren(rest)?;
                    meow_rules::parser::split_logic_groups(&rest[1..end]).ok()
                });
            match decomposed {
                Some(legs) => {
                    for leg in legs {
                        collect_geo_segments(leg.trim(), scan, depth + 1);
                    }
                }
                None => scan.texts.push(text),
            }
        }
        _ => scan.texts.push(text),
    }
}

fn collect_geoip_countries(lines: &[String]) -> std::collections::HashSet<String> {
    let re = geoip_scan_regex();
    let mut out = std::collections::HashSet::new();
    for line in lines {
        let scan = geo_scan_targets(line);
        for text in &scan.texts {
            for cap in re.captures_iter(text) {
                out.insert(cap[1].to_ascii_uppercase());
            }
        }
        for cond in &scan.conds {
            for leaf in cond.leaves() {
                if matches!(leaf.ty.as_str(), "GEOIP" | "SRC-GEOIP") {
                    out.insert(leaf.payload.to_ascii_uppercase());
                }
            }
        }
    }
    out
}

fn geosite_scan_regex() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)^\s*GEOSITE\s*,\s*([A-Za-z0-9_!\-]+)(?:@[A-Za-z0-9_!\-]+)*")
            .expect("compile GEOSITE scan regex")
    })
}

fn collect_geosite_categories(lines: &[String]) -> std::collections::HashSet<String> {
    let re = geosite_scan_regex();
    let mut out = std::collections::HashSet::new();
    for line in lines {
        let scan = geo_scan_targets(line);
        for text in &scan.texts {
            for cap in re.captures_iter(text) {
                out.insert(cap[1].to_ascii_lowercase());
            }
        }
        for cond in &scan.conds {
            for leaf in cond.leaves() {
                if leaf.ty == "GEOSITE" {
                    if let Some(cat) = leaf.payload.split('@').next() {
                        let cat = cat.trim();
                        if !cat.is_empty() {
                            out.insert(cat.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
    }
    out
}

fn dns_policy_uses_geosite(raw: &raw::RawConfig) -> bool {
    // `dns.enable: false` skips building `nameserver-policy`, so ignore dead `geosite:` references.
    let enabled = raw.dns.as_ref().and_then(|dns| dns.enable).unwrap_or(false);
    if !enabled {
        return false;
    }
    dns_parser::dns_policy_keys(raw)
        .flat_map(dns_parser::expand_policy_keys)
        .any(|key| key.to_ascii_lowercase().starts_with("geosite:"))
        || dns_parser::active_fake_ip_filter_rule_geosite_payloads(raw)
            .next()
            .is_some()
}

fn collect_dns_policy_geosite_categories(
    raw: &raw::RawConfig,
) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for expanded in dns_parser::dns_policy_keys(raw).flat_map(dns_parser::expand_policy_keys) {
        let lower = expanded.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("geosite:") else {
            continue;
        };
        let category = rest.split('@').next().unwrap_or("").trim();
        if !category.is_empty() {
            out.insert(category.to_string());
        }
    }
    for payload in dns_parser::active_fake_ip_filter_rule_geosite_payloads(raw) {
        let category = payload.split('@').next().unwrap_or("").trim();
        if !category.is_empty() {
            out.insert(category.to_ascii_lowercase());
        }
    }
    out
}

fn asn_scan_regex() -> &'static regex::Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)^\s*(?:SRC-)?IP-ASN\s*,\s*(\d+)")
            .expect("compile IP-ASN scan regex")
    })
}

fn collect_asn_numbers(lines: &[String]) -> std::collections::HashSet<u32> {
    let re = asn_scan_regex();
    let mut out = std::collections::HashSet::new();
    for line in lines {
        let scan = geo_scan_targets(line);
        for text in &scan.texts {
            for cap in re.captures_iter(text) {
                if let Ok(asn) = cap[1].parse::<u32>() {
                    out.insert(asn);
                }
            }
        }
        for cond in &scan.conds {
            for leaf in cond.leaves() {
                if matches!(leaf.ty.as_str(), "IP-ASN" | "SRC-IP-ASN") {
                    if let Ok(asn) = leaf.payload.trim().parse::<u32>() {
                        out.insert(asn);
                    }
                }
            }
        }
    }
    out
}

fn line_references_geoip(line: &str) -> bool {
    let scan = geo_scan_targets(line);
    scan.texts.iter().any(|t| geoip_scan_regex().is_match(t))
        || scan.conds.iter().any(|c| {
            c.leaves()
                .iter()
                .any(|l| matches!(l.ty.as_str(), "GEOIP" | "SRC-GEOIP"))
        })
}

fn line_references_geosite(line: &str) -> bool {
    let scan = geo_scan_targets(line);
    scan.texts.iter().any(|t| geosite_scan_regex().is_match(t))
        || scan
            .conds
            .iter()
            .any(|c| c.leaves().iter().any(|l| l.ty == "GEOSITE"))
}

fn line_references_asn(line: &str) -> bool {
    let scan = geo_scan_targets(line);
    scan.texts.iter().any(|t| asn_scan_regex().is_match(t))
        || scan.conds.iter().any(|c| {
            c.leaves()
                .iter()
                .any(|l| matches!(l.ty.as_str(), "IP-ASN" | "SRC-IP-ASN"))
        })
}

/// Collects rule lines across `rules:`, `sub-rules:`, and text providers (binary MRS sets cannot contain geo rules).
fn collect_geo_scan_lines(
    raw: &raw::RawConfig,
    provider_payloads: &rule_provider::PrefetchedPayloads,
) -> Vec<String> {
    let mut lines: Vec<String> = raw.rules.clone().unwrap_or_default();
    if let Some(sub_rules) = raw.sub_rules.as_ref() {
        for block in sub_rules.values() {
            lines.extend(block.iter().cloned());
        }
    }
    if let Some(providers) = raw.rule_providers.as_ref() {
        for cfg in providers.values() {
            if let Some(payload) = cfg.payload.as_ref() {
                lines.extend(payload.iter().cloned());
            }
        }
    }
    // Ignore payloads for providers not declared in `raw` (in case caller passed a superset map).
    let declared = raw.rule_providers.as_ref();
    for (name, bytes) in provider_payloads.iter() {
        let Some(cfg) = declared.and_then(|m| m.get(name)) else {
            continue;
        };
        if meow_rules::is_mrs_bytes(bytes) {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        // Decode YAML payloads per `format:` before scanning; fall back to raw lines if undecodable.
        match rule_provider::payload_entries_for_scan(cfg, &text) {
            Some(entries) => lines.extend(entries),
            None => lines.extend(
                text.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(String::from),
            ),
        }
    }
    lines
}

pub fn default_geoip_path() -> PathBuf {
    existing_or_first(&meow_config_dir(), &["Country.mmdb"])
}

pub fn default_asn_path() -> PathBuf {
    existing_or_first(&meow_config_dir(), &["GeoLite2-ASN.mmdb", "ASN.mmdb"])
}

/// Case-insensitive file lookup in `dir`, falling back to `dir/names[0]` for downloads.
fn existing_or_first(dir: &Path, names: &[&str]) -> PathBuf {
    let files: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| dir.join(name).is_file())
        .collect();
    names
        .iter()
        .find_map(|want| {
            files
                .iter()
                .find(|name| name == want)
                .or_else(|| files.iter().find(|name| name.eq_ignore_ascii_case(want)))
        })
        .map_or_else(|| dir.join(names[0]), |name| dir.join(name))
}

/// Uses `geosite.dat` (MetaCubeX stopped publishing `.mrs`), though loader accepts either.
pub fn default_geosite_path() -> PathBuf {
    meow_config_dir().join("geosite.dat")
}

pub fn meow_config_dir() -> PathBuf {
    meow_common::resolved_home_dir()
}

/// Must match startup `cache_dir` on trusted rebuilds so relative rule-provider paths keep resolving.
pub fn resource_cache_dir_for_config_path(path: &str) -> PathBuf {
    resource_cache_dir_for_config_path_with_home(path, meow_common::meow_home_dir())
}

fn resource_cache_dir_for_config_path_with_home(path: &str, home_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = home_dir {
        return dir;
    }
    std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(meow_common::xdg_home_dir, std::path::Path::to_path_buf)
}

/// Resolves `listen` + `port`; port `0` means OS ephemeral port.
pub(crate) fn resolve_listener_bind(
    listen: &str,
    port: Option<u16>,
) -> Result<(String, u16), anyhow::Error> {
    let explicit_port = port.unwrap_or(0);

    if listen.parse::<IpAddr>().is_ok() {
        return Ok((listen.to_string(), explicit_port));
    }

    if let Some(inner) = listen.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.parse::<std::net::Ipv6Addr>().is_ok() {
            return Ok((inner.to_string(), explicit_port));
        }
    }

    if let Ok(addr) = listen.parse::<SocketAddr>() {
        let listen_port = addr.port();
        let resolved = match (listen_port, explicit_port) {
            (0, p) => p,
            (lp, 0) => lp,
            (lp, p) if lp == p => lp,
            (lp, p) => anyhow::bail!("listen '{listen}' port {lp} conflicts with port {p}"),
        };
        return Ok((addr.ip().to_string(), resolved));
    }

    anyhow::bail!(
        "invalid bind address '{listen}': expected an IP literal or host:port (e.g. 127.0.0.1:0)"
    )
}

/// Must run before `resolve_listener_bind` because socket normalization drops IPv6 scope IDs.
fn validate_tproxy_udp_listen(listen: &str, name: &str) -> Result<(), anyhow::Error> {
    let (ip, scope_id) = if let Ok(ip) = listen.parse::<IpAddr>() {
        (ip, 0)
    } else if let Ok(addr) = listen.parse::<SocketAddr>() {
        let scope = match addr {
            SocketAddr::V6(v6) => v6.scope_id(),
            SocketAddr::V4(_) => 0,
        };
        (addr.ip(), scope)
    } else if let Some((v6, has_zone)) = parse_bracketed_v6_for_tproxy_validation(listen) {
        (IpAddr::V6(v6), u32::from(has_zone))
    } else {
        return Ok(());
    };
    let IpAddr::V6(ip) = ip else {
        return Ok(());
    };
    if listen.contains('%') || scope_id != 0 {
        anyhow::bail!(
            "listeners[{name}]: `udp: true` does not accept scoped IPv6 listen \
             address '{listen}' — UDP TPROXY v1 supports only unscoped routable \
             IPv6; use the address without a zone, or `::` for dual-stack"
        );
    }
    if ip.to_ipv4_mapped().is_some() {
        anyhow::bail!(
            "listeners[{name}]: `udp: true` does not accept IPv4-mapped IPv6 \
             listen address '{listen}' — use the IPv4 literal, or `::` for \
             dual-stack"
        );
    }
    // Link-local (`fe80::/10`) requires end-to-end scope zones unsupported by v1 UDP.
    if ip.segments()[0] & 0xffc0 == 0xfe80 {
        anyhow::bail!(
            "listeners[{name}]: `udp: true` does not accept link-local IPv6 \
             listen address '{listen}' — use a routable/ULA IPv6 address, or \
             `::` for dual-stack"
        );
    }
    Ok(())
}

/// Extracts IPv6 literal + `%zone` presence before `SocketAddr` parsing rejects/drops it.
fn parse_bracketed_v6_for_tproxy_validation(listen: &str) -> Option<(std::net::Ipv6Addr, bool)> {
    let rest = listen.strip_prefix('[')?;
    let (inner, tail) = rest.split_once(']')?;
    if !tail.is_empty() {
        let port = tail.strip_prefix(':')?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        port.parse::<u16>().ok()?;
    }
    let (addr_part, has_zone) = match inner.split_once('%') {
        Some((addr, zone)) if !zone.is_empty() => (addr, true),
        Some(_) => return None,
        None => (inner, false),
    };
    let v6 = addr_part.parse::<std::net::Ipv6Addr>().ok()?;
    Some((v6, has_zone))
}

fn parse_listener_spec(
    raw_l: &raw::RawListener,
    default_bind: &str,
    global_tproxy_sni: bool,
    sniffer_declared: bool,
) -> Result<ListenerSpec, anyhow::Error> {
    let tproxy_shaped = matches!(
        raw_l.listener_type.to_lowercase().as_str(),
        "redir" | "tproxy"
    );
    if tproxy_shaped && sniffer_declared && raw_l.tproxy_sni.is_some() {
        warn!(
            "listeners[{}]: `tproxy-sni` is ignored — the `sniffer:` block \
             takes precedence (deprecated alias)",
            raw_l.name
        );
    }
    let sni = raw_l.tproxy_sni.unwrap_or(global_tproxy_sni) && !sniffer_declared;
    match raw_l.listener_type.to_lowercase().as_str() {
        "mixed" => Ok(ListenerSpec::Mixed),
        "http" => Ok(ListenerSpec::Http),
        "socks" | "socks5" => Ok(ListenerSpec::Socks5),
        "redir" => {
            for (key, set) in [
                ("firewall", raw_l.firewall.is_some()),
                ("udp", raw_l.udp.is_some()),
                ("udp-timeout", raw_l.udp_timeout.is_some()),
                ("transparent", raw_l.transparent.is_some()),
                ("cipher", raw_l.cipher.is_some()),
                ("password", raw_l.password.is_some()),
                ("simple-obfs", raw_l.simple_obfs.is_some()),
                ("shadow-tls", raw_l.shadow_tls.is_some()),
                ("res-tls", raw_l.res_tls.is_some()),
                ("jls-config", raw_l.jls_config.is_some()),
                ("kcp-tun", raw_l.kcp_tun.is_some()),
                ("mux-option", raw_l.mux_option.is_some()),
            ] {
                if set {
                    warn!(
                        "listeners[{}]: `{key}` is ignored on `type: redir` \
                         (REDIRECT TCP, rules owned by the deployer)",
                        raw_l.name
                    );
                }
            }
            Ok(ListenerSpec::TProxy {
                sni,
                firewall: false,
                udp: false,
                udp_timeout: default_udp_timeout_secs(),
                transparent: false,
            })
        }
        "tproxy" => {
            // Managed firewall only installs host TCP REDIRECT rules and cannot set up LAN UDP TPROXY.
            let udp = raw_l.udp.unwrap_or(false);
            let firewall = raw_l.firewall.unwrap_or_else(default_tproxy_firewall);
            if raw_l.transparent.is_none() {
                warn!(
                    "listeners[{}]: mihomo's `type: tproxy` is real TPROXY — meow \
                     defaults to REDIRECT for backward compatibility; set \
                     `transparent: true` for upstream semantics (requires \
                     `firewall: false`)",
                    raw_l.name
                );
            }
            let transparent = raw_l.transparent.unwrap_or(false);
            if transparent && firewall {
                anyhow::bail!(
                    "listeners[{}]: `transparent: true` (TCP by TPROXY) requires \
                     `firewall: false` — meow's managed rules are REDIRECT",
                    raw_l.name
                );
            }
            if transparent && !cfg!(target_os = "linux") {
                anyhow::bail!(
                    "listeners[{}]: `transparent: true` (TPROXY) is Linux-only",
                    raw_l.name
                );
            }
            if udp && firewall {
                anyhow::bail!(
                    "listeners[{}]: `udp: true` requires `firewall: false` — meow does \
                     not manage UDP TPROXY rules/policy routing (managed mode only \
                     installs host TCP REDIRECT); install the UDP rules externally",
                    raw_l.name
                );
            }
            let udp_timeout = match raw_l.udp_timeout {
                Some(0) => anyhow::bail!(
                    "listeners[{}].udp-timeout: must be at least 1 second",
                    raw_l.name
                ),
                // Bound `udp-timeout` to prevent `Instant + Duration` overflow.
                Some(s) if s > meow_common::MAX_DURATION_SECS => anyhow::bail!(
                    "listeners[{}].udp-timeout: {s}s exceeds the {}s ceiling",
                    raw_l.name,
                    meow_common::MAX_DURATION_SECS
                ),
                Some(s) => s,
                None => default_udp_timeout_secs(),
            };
            Ok(ListenerSpec::TProxy {
                sni,
                firewall,
                udp,
                udp_timeout,
                transparent,
            })
        }
        "shadowsocks" | "ss" => Ok(ListenerSpec::Shadowsocks(build_ss_listener_spec(raw_l)?)),
        "wireguard" => Ok(ListenerSpec::WireGuard(build_wg_listener_spec(raw_l)?)),
        "anytls" => Ok(ListenerSpec::Anytls(build_anytls_listener_spec(
            raw_l,
            default_bind,
        )?)),
        "vless" => Ok(ListenerSpec::Vless(build_vless_listener_spec(
            raw_l,
            default_bind,
        )?)),
        other => anyhow::bail!(
            "unknown listener type '{other}'; expected mixed, http, socks, socks5, tproxy, redir, shadowsocks, wireguard, anytls, vless, or tun"
        ),
    }
}

fn build_ss_listener_spec(raw_l: &raw::RawListener) -> Result<SsListenerConfig, anyhow::Error> {
    for (name, val) in [
        ("shadow-tls", &raw_l.shadow_tls),
        ("res-tls", &raw_l.res_tls),
        ("jls-config", &raw_l.jls_config),
        ("kcp-tun", &raw_l.kcp_tun),
        ("mux-option", &raw_l.mux_option),
    ] {
        if val.is_some() {
            warn!(
                "listeners[{}].{name}: not supported in meow-rs shadowsocks listener, ignored; \
                 remove it to suppress this warning",
                raw_l.name
            );
        }
    }

    let cipher = raw_l.cipher.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "listeners[{}]: shadowsocks listener requires 'cipher'",
            raw_l.name
        )
    })?;
    let password = raw_l.password.clone().ok_or_else(|| {
        anyhow::anyhow!(
            "listeners[{}]: shadowsocks listener requires 'password'",
            raw_l.name
        )
    })?;

    let simple_obfs = match raw_l.simple_obfs.as_ref() {
        Some(o) if o.enable == Some(true) => {
            let mode = o.mode.as_deref().unwrap_or("").trim().to_ascii_lowercase();
            Some(SimpleObfsConfig {
                mode: match mode.as_str() {
                    "http" => ObfsMode::Http,
                    "tls" => ObfsMode::Tls,
                    other => anyhow::bail!(
                        "listeners[{}]: simple-obfs mode '{other}' invalid; expected http or tls",
                        raw_l.name
                    ),
                },
            })
        }
        Some(o) if o.enable.is_none() && o.mode.is_some() => {
            warn!(
                "listeners[{}].simple-obfs: `mode` is set without `enable: true`, \
                 obfs stays disabled; set `enable: true` to activate it",
                raw_l.name
            );
            None
        }
        _ => None,
    };

    Ok(SsListenerConfig {
        cipher,
        password,
        udp: raw_l.udp.unwrap_or(true),
        simple_obfs,
    })
}

fn wg_b64_key(value: Option<&str>, ctx: &str) -> Result<[u8; 32], anyhow::Error> {
    use base64::Engine;
    let raw = match value {
        None => anyhow::bail!("{ctx}: missing base64 key"),
        Some("") => anyhow::bail!("{ctx}: must not be empty"),
        Some(s) => s,
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|_| anyhow::anyhow!("{ctx}: must be base64"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{ctx}: must decode to exactly 32 bytes"))
}

fn wg_peer_reserved(
    value: Option<&serde_json::Value>,
    ctx: &str,
) -> Result<Option<[u8; 3]>, anyhow::Error> {
    use base64::Engine;
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Array(list)) => {
            if list.len() != 3 {
                anyhow::bail!("{ctx}: must be a list of exactly 3 bytes");
            }
            let mut out = [0u8; 3];
            for (i, v) in list.iter().enumerate() {
                let n = v
                    .as_u64()
                    .ok_or_else(|| anyhow::anyhow!("{ctx}: entries must be bytes (0-255)"))?;
                out[i] = u8::try_from(n)
                    .map_err(|_| anyhow::anyhow!("{ctx}: entries must be bytes (0-255)"))?;
            }
            Ok(Some(out))
        }
        Some(serde_json::Value::String(s)) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(s)
                .map_err(|_| anyhow::anyhow!("{ctx}: must be a 3-byte list or base64"))?;
            <[u8; 3]>::try_from(bytes.as_slice())
                .map(Some)
                .map_err(|_| anyhow::anyhow!("{ctx}: base64 must decode to exactly 3 bytes"))
        }
        Some(_) => anyhow::bail!("{ctx}: must be a 3-byte list or base64"),
    }
}

/// Self-peering (`peer.public_key == listener_public_key`) is checked here if `wireguard` feature is enabled, and always at listener startup.
fn build_wg_listener_spec(raw_l: &raw::RawListener) -> Result<WgListenerConfig, anyhow::Error> {
    for (key, set) in [
        ("cipher", raw_l.cipher.is_some()),
        ("password", raw_l.password.is_some()),
        ("simple-obfs", raw_l.simple_obfs.is_some()),
        ("shadow-tls", raw_l.shadow_tls.is_some()),
        ("res-tls", raw_l.res_tls.is_some()),
        ("jls-config", raw_l.jls_config.is_some()),
        ("kcp-tun", raw_l.kcp_tun.is_some()),
        ("mux-option", raw_l.mux_option.is_some()),
    ] {
        if set {
            warn!(
                "listeners[{}]: `{key}` is ignored on `type: wireguard`; \
                 remove it to suppress this warning",
                raw_l.name
            );
        }
    }
    let mut unknown_keys: Vec<&String> = raw_l.extra.keys().collect();
    unknown_keys.sort();
    for key in unknown_keys {
        warn!(
            "listeners[{}]: `{key}` is not a known `type: wireguard` field, ignored",
            raw_l.name
        );
    }

    let private_key = wg_b64_key(
        raw_l.private_key.as_deref(),
        &format!("listeners[{}].private-key", raw_l.name),
    )?;
    if private_key == [0u8; 32] {
        anyhow::bail!(
            "listeners[{}].private-key: the all-zero key is not a valid WireGuard key",
            raw_l.name
        );
    }

    let mtu = match raw_l.mtu.unwrap_or_else(default_wg_mtu) {
        m if !(640..=9000).contains(&m) => anyhow::bail!(
            "listeners[{}].mtu: {m} must be in 640..=9000 (outer MTU; inner = mtu - 64)",
            raw_l.name
        ),
        m => m,
    };
    let udp_timeout = match raw_l.udp_timeout {
        Some(0) => anyhow::bail!(
            "listeners[{}].udp-timeout: must be at least 1 second",
            raw_l.name
        ),
        // Bound `udp-timeout` to prevent `Instant + Duration` overflow.
        Some(s) if s > meow_common::MAX_DURATION_SECS => anyhow::bail!(
            "listeners[{}].udp-timeout: {s}s exceeds the {}s ceiling",
            raw_l.name,
            meow_common::MAX_DURATION_SECS
        ),
        Some(s) => std::time::Duration::from_secs(s),
        None => default_wg_udp_timeout(),
    };
    if raw_l.udp == Some(false) && raw_l.udp_timeout.is_some() {
        warn!(
            "listeners[{}].udp-timeout: has no effect unless `udp: true` is set; \
             remove it to suppress this warning",
            raw_l.name
        );
    }

    let raw_peers = raw_l.peers.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "listeners[{}]: wireguard listener requires 'peers' (non-empty)",
            raw_l.name
        )
    })?;
    if raw_peers.is_empty() {
        anyhow::bail!(
            "listeners[{}].peers: must contain at least one peer",
            raw_l.name
        );
    }
    // `index << 8` reserves 8 bits for per-peer sessions, capping peers at 2^24 - 1.
    if raw_peers.len() >= (1 << 24) {
        anyhow::bail!(
            "listeners[{}].peers: {} peers exceeds the 2^24-1 demux-namespace cap",
            raw_l.name,
            raw_peers.len()
        );
    }

    let mut seen_keys = std::collections::HashSet::new();
    let mut peers = Vec::with_capacity(raw_peers.len());
    for (i, rp) in raw_peers.iter().enumerate() {
        let mut unknown_peer_keys: Vec<&String> = rp.extra.keys().collect();
        unknown_peer_keys.sort();
        for key in unknown_peer_keys {
            warn!(
                "listeners[{}].peers[{i}]: `{key}` is not a known wireguard peer field, ignored",
                raw_l.name
            );
        }
        let public_key = wg_b64_key(
            rp.public_key.as_deref(),
            &format!("listeners[{}].peers[{i}].public-key", raw_l.name),
        )?;
        if public_key == [0u8; 32] {
            anyhow::bail!(
                "listeners[{}].peers[{i}].public-key: the all-zero key is not a valid WireGuard key",
                raw_l.name
            );
        }
        if !seen_keys.insert(public_key) {
            anyhow::bail!(
                "listeners[{}].peers[{i}].public-key: duplicates an earlier peer",
                raw_l.name
            );
        }
        let preshared_key = match rp.preshared_key.as_deref() {
            Some(_) => Some(wg_b64_key(
                rp.preshared_key.as_deref(),
                &format!("listeners[{}].peers[{i}].preshared-key", raw_l.name),
            )?),
            None => None,
        };
        let allowed_ips = match rp.allowed_ips.as_deref() {
            None => anyhow::bail!(
                "listeners[{}].peers[{i}]: wireguard peer requires 'allowed-ips' (non-empty; \
                 write 0.0.0.0/0 and ::/0 explicitly for full openness)",
                raw_l.name
            ),
            Some([]) => anyhow::bail!(
                "listeners[{}].peers[{i}].allowed-ips: must not be empty (inbound ACL; \
                 write 0.0.0.0/0 and ::/0 explicitly for full openness)",
                raw_l.name
            ),
            Some(list) => list
                .iter()
                .map(|s| {
                    s.parse::<ipnet::IpNet>().map_err(|_| {
                        anyhow::anyhow!(
                            "listeners[{}].peers[{i}].allowed-ips: '{s}' is not a valid CIDR",
                            raw_l.name
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        };
        let reserved = wg_peer_reserved(
            rp.reserved.as_ref(),
            &format!("listeners[{}].peers[{i}].reserved", raw_l.name),
        )?;
        peers.push(WgPeerConfig {
            public_key,
            preshared_key,
            allowed_ips,
            name: rp
                .name
                .as_deref()
                .filter(|s| !s.is_empty())
                .map_or_else(|| SmolStr::from(format!("peer-{i}")), SmolStr::from),
            reserved,
        });
    }

    #[cfg(feature = "wireguard")]
    {
        let self_public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private_key));
        if let Some(i) = peers
            .iter()
            .position(|p| p.public_key == *self_public.as_bytes())
        {
            anyhow::bail!(
                "listeners[{}].peers[{i}].public-key: equals the listener's own public key \
                 (self-peering is not a valid peer)",
                raw_l.name
            );
        }
    }

    Ok(WgListenerConfig {
        private_key,
        peers,
        mtu,
        udp: raw_l.udp.unwrap_or_else(default_wg_udp),
        udp_timeout,
    })
}

fn is_pem_literal(value: &str) -> bool {
    value.contains("-----BEGIN")
}

fn anytls_front_layer_enabled(
    raw_l: &raw::RawListener,
    key: &str,
    value: Option<&serde_json::Value>,
) -> Result<bool, anyhow::Error> {
    let Some(value) = value else {
        return Ok(false);
    };
    if value.is_null() {
        return Ok(false);
    }
    let Some(obj) = value.as_object() else {
        anyhow::bail!("listeners[{}].{key}: must be a mapping", raw_l.name);
    };
    match obj.get("enable") {
        None => {
            warn!(
                "listeners[{}].{key}: present but `enable` unset — ignored \
                 (no front layer is selected)",
                raw_l.name
            );
            Ok(false)
        }
        Some(serde_json::Value::Bool(enabled)) => {
            if !enabled {
                warn!(
                    "listeners[{}].{key}: `enable: false` selects no front layer — ignored",
                    raw_l.name
                );
            }
            Ok(*enabled)
        }
        Some(_) => anyhow::bail!("listeners[{}].{key}.enable: must be a boolean", raw_l.name),
    }
}

fn resolve_multi_listener_binds(
    raw_l: &raw::RawListener,
    default_bind: &str,
) -> Result<Vec<ListenerBind>, anyhow::Error> {
    let listen_raw = raw_l.listen.as_deref().unwrap_or(default_bind);
    let mut addresses: Vec<ListenerBind> = Vec::new();
    for segment in listen_raw.split(',') {
        let segment = segment.trim();
        if segment.is_empty() {
            anyhow::bail!(
                "listeners[{}].listen: empty address in comma-separated list '{listen_raw}'",
                raw_l.name
            );
        }
        let (listen, port) = resolve_listener_bind(segment, raw_l.port)
            .map_err(|e| anyhow::anyhow!("listeners[{}].listen: {e}", raw_l.name))?;
        addresses.push(ListenerBind { listen, port });
    }
    // Compare via parsed `IpAddr` so non-canonical IPv6 spellings collide.
    let mut seen = std::collections::HashSet::new();
    for b in &addresses {
        let ip = b.listen.parse::<IpAddr>().map_err(|_| {
            anyhow::anyhow!(
                "listeners[{}].listen: '{}' is not an IP literal",
                raw_l.name,
                b.listen
            )
        })?;
        if !seen.insert((ip, b.port)) {
            anyhow::bail!(
                "listeners[{}].listen: duplicate bind address '{}':{}",
                raw_l.name,
                b.listen,
                b.port
            );
        }
    }
    Ok(addresses)
}

fn build_anytls_listener_spec(
    raw_l: &raw::RawListener,
    default_bind: &str,
) -> Result<AnytlsListenerConfig, anyhow::Error> {
    // Judge security-layer shape first so missing/malformed TLS isn't masked by other field errors.
    let tls_selected = match (raw_l.certificate.as_deref(), raw_l.private_key.as_deref()) {
        (Some(cert), Some(key)) => {
            if cert.trim().is_empty() || key.trim().is_empty() {
                anyhow::bail!(
                    "listeners[{}]: `certificate`/`private-key` must not be empty",
                    raw_l.name
                );
            }
            if is_pem_literal(cert) != is_pem_literal(key) {
                anyhow::bail!(
                    "listeners[{}]: `certificate`/`private-key` must use the same \
                     form — both inline PEM or both filesystem paths, not mixed",
                    raw_l.name
                );
            }
            true
        }
        (None, None) => false,
        _ => anyhow::bail!(
            "listeners[{}]: `certificate` and `private-key` must be provided \
             together",
            raw_l.name
        ),
    };

    let shadow_tls_on = anytls_front_layer_enabled(raw_l, "shadow-tls", raw_l.shadow_tls.as_ref())?;
    let res_tls_on = anytls_front_layer_enabled(raw_l, "res-tls", raw_l.res_tls.as_ref())?;
    let jls_on = anytls_front_layer_enabled(raw_l, "jls-config", raw_l.jls_config.as_ref())?;

    let mut enabled_layers: Vec<&str> = Vec::new();
    if tls_selected {
        enabled_layers.push("certificate/private-key");
    }
    if shadow_tls_on {
        enabled_layers.push("shadow-tls");
    }
    if res_tls_on {
        enabled_layers.push("res-tls");
    }
    if jls_on {
        enabled_layers.push("jls-config");
    }
    if enabled_layers.len() > 1 {
        anyhow::bail!(
            "listeners[{}]: `type: anytls` accepts at most one TLS/front layer \
             — enabled together: {}",
            raw_l.name,
            enabled_layers.join(", ")
        );
    }
    for (key, on) in [
        ("shadow-tls", shadow_tls_on),
        ("res-tls", res_tls_on),
        ("jls-config", jls_on),
    ] {
        if on {
            anyhow::bail!(
                "listeners[{}].{key}: `{key}` front layers are not supported by \
                 meow's `type: anytls` inbound — remove it or terminate it \
                 upstream",
                raw_l.name
            );
        }
    }

    // Any non-empty (even whitespace) mTLS/ECH value errors rather than being silently ignored.
    for (key, value) in [
        ("client-auth-type", raw_l.client_auth_type.as_deref()),
        ("client-auth-cert", raw_l.client_auth_cert.as_deref()),
        ("ech-key", raw_l.ech_key.as_deref()),
    ] {
        if value.is_some_and(|v| !v.is_empty()) {
            anyhow::bail!(
                "listeners[{}].{key}: `{key}` is not supported by meow's \
                 `type: anytls` inbound — remove it",
                raw_l.name
            );
        }
    }

    let allow_insecure = raw_l.allow_insecure.unwrap_or(false);
    if !tls_selected && !allow_insecure {
        anyhow::bail!(
            "listeners[{}]: `type: anytls` requires `certificate` + `private-key` \
             (TLS), or the explicit `allow-insecure: true` plaintext opt-in",
            raw_l.name
        );
    }
    if !tls_selected && allow_insecure {
        warn!(
            "listeners[{}]: `allow-insecure: true` — the AnyTLS listener accepts \
             PLAINTEXT connections; credentials are visible to any on-path \
             observer. Use only on a trusted network or behind a tunnel",
            raw_l.name
        );
    }

    match raw_l.enable {
        Some(false) => anyhow::bail!(
            "listeners[{}].enable: `false` is invalid — an AnyTLS listener entry \
             is enabled by existing; remove the entry to disable it",
            raw_l.name
        ),
        Some(true) => warn!(
            "listeners[{}].enable: `true` is redundant — the entry's presence \
             already enables the listener",
            raw_l.name
        ),
        None => {}
    }

    match raw_l.udp {
        Some(false) => anyhow::bail!(
            "listeners[{}].udp: `false` is invalid — AnyTLS inbound always \
             supports UoT v2; remove the key or set `true`",
            raw_l.name
        ),
        Some(true) => warn!(
            "listeners[{}].udp: `true` is redundant — AnyTLS inbound always \
             supports UoT v2",
            raw_l.name
        ),
        None => {}
    }

    // `users:` must be a mapping (list form is VLESS-only); usernames/passwords are kept verbatim without trimming.
    let user_pairs: &[(String, String)] = match raw_l.users.as_ref() {
        None => &[],
        Some(raw::RawListenerUsers::Mapping(pairs)) => pairs,
        Some(raw::RawListenerUsers::List(_)) => anyhow::bail!(
            "listeners[{}].users: `type: anytls` takes a username → password MAPPING \
             (e.g. `users: {{alice: secret}}`); the list-of-entries shape belongs to \
             `type: vless` — reshape the key for the listener type you mean",
            raw_l.name
        ),
    };
    let mut digest_seen: std::collections::HashMap<[u8; 32], String> =
        std::collections::HashMap::new();
    let mut name_seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut users: Vec<AnytlsUser> = Vec::new();
    for (user, password) in user_pairs {
        if user.is_empty() {
            anyhow::bail!(
                "listeners[{}].users: empty username is not allowed",
                raw_l.name
            );
        }
        if password.is_empty() {
            anyhow::bail!(
                "listeners[{}].users: empty password for user '{user}' is not allowed",
                raw_l.name
            );
        }
        if !name_seen.insert(user.as_str()) {
            anyhow::bail!(
                "listeners[{}].users: duplicate username '{user}'",
                raw_l.name
            );
        }
        let digest = {
            use sha2::Digest as _;
            let mut h = sha2::Sha256::new();
            h.update(password.as_bytes());
            let out: [u8; 32] = h.finalize().into();
            out
        };
        if let Some(existing) = digest_seen.insert(digest, user.clone()) {
            anyhow::bail!(
                "listeners[{}].users: '{user}' shares a password (SHA-256 digest) \
                 with earlier user '{existing}' — users must have distinct passwords",
                raw_l.name
            );
        }
        users.push(AnytlsUser {
            name: user.clone(),
            password_sha256: digest,
        });
    }
    if users.is_empty() {
        warn!(
            "listeners[{}].users: empty/absent — the AnyTLS listener will \
             REJECT every authentication (upstream reject-all); add at \
             least one user to admit clients",
            raw_l.name
        );
    }

    if let Some(scheme) = raw_l.padding_scheme.as_deref().filter(|s| !s.is_empty()) {
        meow_common::anytls_padding::validate_scheme(scheme.as_bytes())
            .map_err(|e| anyhow::anyhow!("listeners[{}].padding-scheme: {e}", raw_l.name))?;
    }

    for (key, set) in [
        ("kcp-tun", raw_l.kcp_tun.is_some()),
        ("mux-option", raw_l.mux_option.is_some()),
        ("cipher", raw_l.cipher.is_some()),
        ("password", raw_l.password.is_some()),
        ("simple-obfs", raw_l.simple_obfs.is_some()),
    ] {
        if set {
            warn!(
                "listeners[{}].{key}: `{key}` is not supported on `type: anytls`, \
                 ignored; remove it to suppress this warning",
                raw_l.name
            );
        }
    }

    let addresses = resolve_multi_listener_binds(raw_l, default_bind)?;

    Ok(AnytlsListenerConfig {
        users,
        certificate: raw_l.certificate.clone(),
        private_key: raw_l.private_key.clone(),
        allow_insecure,
        // Normalize `""` to `None` so `PUT /configs` diffs treat both default-scheme spellings as equal.
        padding_scheme: raw_l
            .padding_scheme
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        addresses,
    })
}

fn parse_reality_dest(dest: &str, ctx: &str) -> Result<(String, u16), anyhow::Error> {
    if dest.is_empty() {
        anyhow::bail!("{ctx}: must not be empty — a REALITY server needs a cover target");
    }
    if dest.contains("://") {
        anyhow::bail!(
            "{ctx}: '{dest}' looks like a URL — use bare `host:port` (e.g. `www.example.com:443`)"
        );
    }
    if dest.contains('@') || dest.contains('/') {
        anyhow::bail!(
            "{ctx}: userinfo/path syntax is not valid here — use bare `host:port` \
             (e.g. `www.example.com:443`)"
        );
    }
    let (host, port_str) = if let Some(rest) = dest.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            anyhow::bail!("{ctx}: bracketed IPv6 must close as `[addr]:port`");
        };
        let Some(port_str) = tail.strip_prefix(':') else {
            anyhow::bail!("{ctx}: bracketed IPv6 must be followed by `:port`");
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            anyhow::bail!("{ctx}: '{host}' inside the brackets is not an IPv6 literal");
        }
        (host.to_string(), port_str)
    } else {
        let Some((host, port_str)) = dest.rsplit_once(':') else {
            anyhow::bail!("{ctx}: missing `:port` — use `host:port`");
        };
        if host.contains(':') {
            anyhow::bail!("{ctx}: IPv6 destinations must be bracketed — `[addr]:port`");
        }
        (host.to_string(), port_str)
    };
    if host.is_empty() {
        anyhow::bail!("{ctx}: the host part must not be empty");
    }
    if host.chars().any(char::is_whitespace) {
        anyhow::bail!("{ctx}: the host must not contain whitespace");
    }
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        anyhow::bail!("{ctx}: port must be decimal digits in 1..=65535");
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("{ctx}: port must be in 1..=65535"))?;
    if port == 0 {
        anyhow::bail!("{ctx}: port 0 is not a dialable cover target — use 1..=65535");
    }
    Ok((host, port))
}

pub fn parse_vless_reality_dest(dest: &str) -> Result<(String, u16), anyhow::Error> {
    parse_reality_dest(dest, "reality-config.dest")
}

const MAX_TLS_IDENTITY_FILE_BYTES: u64 = 1 << 20;

fn read_tls_identity_file(path: &std::path::Path, what: &str) -> Result<Vec<u8>, anyhow::Error> {
    use std::io::Read as _;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| anyhow::anyhow!("{what}: cannot open PEM file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| anyhow::anyhow!("{what}: cannot stat PEM file: {e}"))?;
    if !meta.is_file() {
        anyhow::bail!("{what}: not a regular file");
    }
    let mut buf = Vec::new();
    file.take(MAX_TLS_IDENTITY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| anyhow::anyhow!("{what}: cannot read PEM file: {e}"))?;
    if buf.len() as u64 > MAX_TLS_IDENTITY_FILE_BYTES {
        anyhow::bail!("{what}: PEM file exceeds {MAX_TLS_IDENTITY_FILE_BYTES} bytes");
    }
    Ok(buf)
}

pub fn load_tls_identity_pair(
    cert: &str,
    key: &str,
    protocol: &str,
) -> Result<(Vec<u8>, Vec<u8>), anyhow::Error> {
    let cert_inline = is_pem_literal(cert);
    let key_inline = is_pem_literal(key);
    if cert_inline != key_inline {
        anyhow::bail!(
            "{protocol} certificate and private-key must be both inline PEM or both file paths"
        );
    }
    if cert_inline {
        return Ok((cert.as_bytes().to_vec(), key.as_bytes().to_vec()));
    }
    let cert_path = resolve_home_contained(std::path::Path::new(cert)).map_err(|_| {
        anyhow::anyhow!("{protocol} certificate: path escapes the configured safe roots")
    })?;
    let key_path = resolve_home_contained(std::path::Path::new(key)).map_err(|_| {
        anyhow::anyhow!("{protocol} private-key: path escapes the configured safe roots")
    })?;
    Ok((
        read_tls_identity_file(&cert_path, &format!("{protocol} certificate"))?,
        read_tls_identity_file(&key_path, &format!("{protocol} private-key"))?,
    ))
}

/// Treats `null` as missing (e.g. keyless YAML `dest:`).
fn reality_required_string<'a>(
    map: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> Result<&'a str, anyhow::Error> {
    match map.get(key) {
        Some(serde_json::Value::String(s)) if !s.is_empty() => Ok(s),
        Some(serde_json::Value::String(_)) => {
            anyhow::bail!("{ctx}.{key}: must not be empty")
        }
        Some(_) => anyhow::bail!("{ctx}.{key}: must be a string"),
        None => anyhow::bail!("{ctx}.{key}: required — a REALITY server cannot operate without it"),
    }
}

fn reality_required_string_list<'a>(
    map: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    ctx: &str,
) -> Result<&'a [serde_json::Value], anyhow::Error> {
    match map.get(key) {
        Some(serde_json::Value::Array(list)) if !list.is_empty() => Ok(list),
        Some(serde_json::Value::Array(_)) => {
            anyhow::bail!("{ctx}.{key}: must not be an empty list")
        }
        Some(_) => anyhow::bail!("{ctx}.{key}: must be a list of strings"),
        None => anyhow::bail!("{ctx}.{key}: required (a non-empty list of strings)"),
    }
}

fn validate_server_name(name: &str, ctx: &str) -> Result<(), anyhow::Error> {
    if name.is_empty() {
        anyhow::bail!("{ctx}: entries must not be empty");
    }
    if !name.is_ascii() {
        anyhow::bail!(
            "{ctx}: non-ASCII names are not accepted — write the punycode A-label \
             (e.g. `xn--…`) instead"
        );
    }
    if name.contains('*') {
        anyhow::bail!(
            "{ctx}: wildcards are not supported — server-names is an exact-match \
             allowlist; list every name explicitly"
        );
    }
    if name.ends_with('.') || name.starts_with('.') {
        anyhow::bail!("{ctx}: trailing/leading dots are not accepted — use the bare DNS name");
    }
    if name.parse::<IpAddr>().is_ok() {
        anyhow::bail!(
            "{ctx}: IP literals are not valid server-names entries — the allowlist \
             matches ClientHello SNI hostnames"
        );
    }
    if name.len() > 253 {
        anyhow::bail!("{ctx}: name exceeds the 253-byte DNS limit");
    }
    for label in name.split('.') {
        if label.is_empty() {
            anyhow::bail!("{ctx}: empty label (double dot) is not a valid DNS name");
        }
        if label.len() > 63 {
            anyhow::bail!("{ctx}: a label exceeds the 63-byte DNS limit");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            anyhow::bail!("{ctx}: labels may only contain ASCII letters, digits and hyphens");
        }
        if label.starts_with('-') || label.ends_with('-') {
            anyhow::bail!("{ctx}: labels must not start or end with a hyphen");
        }
    }
    Ok(())
}

pub fn validate_vless_security_identity(security: &VlessSecurity) -> Result<(), anyhow::Error> {
    match security {
        VlessSecurity::StandardTls {
            certificate,
            private_key,
            alpn,
        } => {
            let (certificate_chain_pem, private_key_pem) =
                load_tls_identity_pair(certificate, private_key, "vless")?;
            meow_transport::tls::server::TlsServer::new(
                &meow_transport::tls::server::TlsServerConfig {
                    certificate_chain_pem,
                    private_key_pem,
                    alpn: alpn.clone(),
                },
            )
            .map_err(|e| anyhow::anyhow!("vless TLS: {e}"))?;
        }
        VlessSecurity::Reality(reality) => {
            let (dest_host, dest_port) = parse_vless_reality_dest(&reality.dest)?;
            if dest_host != reality.dest_host || dest_port != reality.dest_port {
                anyhow::bail!(
                    "reality-config.dest: structured cover host/port do not match the dest string"
                );
            }
            if reality.short_ids.is_empty() || reality.short_ids.len() > 64 {
                anyhow::bail!("reality-config.short-id: must contain 1..=64 entries");
            }
            if reality.server_names.is_empty() || reality.server_names.len() > 64 {
                anyhow::bail!("reality-config.server-names: must contain 1..=64 entries");
            }
            for (i, name) in reality.server_names.iter().enumerate() {
                validate_server_name(name, &format!("reality-config.server-names[{i}]"))?;
            }
            reality
                .mimic
                .validate()
                .map_err(|e| anyhow::anyhow!("reality-config.mimic: {e}"))?;
        }
    }
    Ok(())
}

fn parse_limit_fallback(
    value: Option<&serde_json::Value>,
    ctx: &str,
) -> Result<RealityLimitFallback, anyhow::Error> {
    let mut out = RealityLimitFallback::default();
    let Some(value) = value else {
        return Ok(out);
    };
    if value.is_null() {
        return Ok(out);
    }
    let Some(obj) = value.as_object() else {
        anyhow::bail!(
            "{ctx}: must be a mapping of `after-bytes`/`bytes-per-sec`/`burst-bytes-per-sec`"
        );
    };
    for (key, val) in obj {
        let slot = match key.as_str() {
            "after-bytes" => &mut out.after_bytes,
            "bytes-per-sec" => &mut out.bytes_per_sec,
            "burst-bytes-per-sec" => &mut out.burst_bytes_per_sec,
            other => anyhow::bail!(
                "{ctx}.{other}: unknown key — the limiter only takes \
                 `after-bytes`/`bytes-per-sec`/`burst-bytes-per-sec`"
            ),
        };
        match val {
            serde_json::Value::Number(n) => {
                let Some(v) = n.as_u64() else {
                    anyhow::bail!("{ctx}.{key}: must be a non-negative integer (bytes)");
                };
                *slot = v;
            }
            _ => anyhow::bail!("{ctx}.{key}: must be a non-negative integer (bytes)"),
        }
    }
    Ok(out)
}

fn parse_vless_reality_mimic(
    obj: &serde_json::Map<String, serde_json::Value>,
    ctx: &str,
) -> Result<meow_common::VlessRealityMimicSpec, anyhow::Error> {
    let Some(value) = obj.get("mimic") else {
        return Ok(meow_common::VlessRealityMimicSpec::default());
    };
    let mctx = format!("{ctx}.mimic");
    if value.is_null() {
        anyhow::bail!("{mctx}: explicit null is not accepted — omit it or use a mapping");
    }
    let Some(mimic) = value.as_object() else {
        anyhow::bail!("{mctx}: must be a mapping");
    };
    for (key, val) in mimic {
        if val.is_null() {
            anyhow::bail!("{mctx}.{key}: explicit null is not accepted — omit the key");
        }
        if key == "mode" {
            if !matches!(val.as_str(), Some("dial-first" | "off")) {
                anyhow::bail!("{mctx}.mode: must be exactly `dial-first` or `off`");
            }
        } else if matches!(
            key.as_str(),
            "probe-timeout-ms"
                | "quiescence-min-ms"
                | "quiescence-max-ms"
                | "max-concurrent-probes"
        ) && val.as_u64().is_none()
        {
            anyhow::bail!("{mctx}.{key}: must be a non-negative integer");
        }
    }
    serde_json::from_value(value.clone()).map_err(|e| anyhow::anyhow!("{mctx}: {e}"))
}

/// Tolerates non-canonical trailing bits in Go `RawURLEncoding` keys seen in 3x-ui/Xray configs.
pub(crate) fn decode_raw_url_base64_lenient(s: &str) -> Option<Vec<u8>> {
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

fn build_vless_reality_config(
    raw_l: &raw::RawListener,
    value: &serde_json::Value,
) -> Result<VlessRealityConfig, anyhow::Error> {
    let ctx = format!("listeners[{}].reality-config", raw_l.name);
    let Some(obj) = value.as_object() else {
        anyhow::bail!("{ctx}: must be a mapping — see the `type: vless` REALITY example");
    };
    if obj.is_empty() {
        anyhow::bail!(
            "{ctx}: an empty map is not a REALITY config — either fill in \
             `dest`/`private-key`/`short-id`/`server-names`, or drop the key and use \
             the `certificate` + `private-key` pair (standard TLS)"
        );
    }

    // Check unknown keys first so typos aren't masked by missing-required-key errors.
    for key in obj.keys() {
        match key.as_str() {
            "dest"
            | "private-key"
            | "short-id"
            | "server-names"
            | "max-time-difference"
            | "mimic"
            | "limit-fallback-upload"
            | "limit-fallback-download"
            | "require-x25519mlkem768" => {}
            "target" => anyhow::bail!(
                "{ctx}.target: Xray's spelling — meow follows mihomo: rename it to `dest`"
            ),
            "proxy" => anyhow::bail!(
                "{ctx}.proxy: dialing the cover through a proxy is not supported — \
                 the cover `dest` is always dialed directly; remove the key"
            ),
            "xver" => anyhow::bail!(
                "{ctx}.xver: PROXY-protocol handoff to the cover target is not \
                 supported — remove the key"
            ),
            "min-client-ver" | "max-client-ver" | "minClientVer" | "maxClientVer" => {
                anyhow::bail!(
                    "{ctx}.{key}: client-version pinning is not supported — remove the key"
                )
            }
            "show" | "masterKeyLog" | "master-key-log" | "mldsa65" | "mldsa65-verify"
            | "server-name" | "short_ids" | "short-ids" => anyhow::bail!(
                "{ctx}.{key}: not a meow REALITY server key — supported keys are \
                 `dest`, `private-key`, `short-id`, `server-names`, \
                 `max-time-difference`, `mimic`, `limit-fallback-upload`, \
                 `limit-fallback-download`, `require-x25519mlkem768`"
            ),
            other => anyhow::bail!(
                "{ctx}.{other}: unknown key — supported keys are `dest`, `private-key`, \
                 `short-id`, `server-names`, `max-time-difference`, `mimic`, \
                 `limit-fallback-upload`, `limit-fallback-download`, `require-x25519mlkem768`"
            ),
        }
    }

    let dest = reality_required_string(obj, "dest", &ctx)?;
    let (dest_host, dest_port) = parse_reality_dest(dest, &format!("{ctx}.dest"))?;

    let private_key_str = reality_required_string(obj, "private-key", &ctx)?;
    let private_key = {
        let bytes = decode_raw_url_base64_lenient(private_key_str).ok_or_else(|| {
            anyhow::anyhow!(
                "{ctx}.private-key: must be unpadded URL-safe base64 of the 32-byte \
                 X25519 private key (as `xray x25519` prints it) — not PEM, hex, \
                 or a file path"
            )
        })?;
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
            anyhow::anyhow!(
                "{ctx}.private-key: must decode to exactly 32 bytes (an X25519 private key)"
            )
        })?
    };

    let mut short_ids: Vec<[u8; 8]> = Vec::new();
    let mut seen_ids: std::collections::HashSet<[u8; 8]> = std::collections::HashSet::new();
    for (i, entry) in reality_required_string_list(obj, "short-id", &ctx)?
        .iter()
        .enumerate()
    {
        let serde_json::Value::String(s) = entry else {
            anyhow::bail!("{ctx}.short-id[{i}]: must be a hex string (quote it)");
        };
        if s.is_empty() {
            anyhow::bail!(
                "{ctx}.short-id[{i}]: empty string is not a wildcard — meow does not \
                 mint implicit credentials; use a real hex short-id"
            );
        }
        let padded =
            decode_padded_short_id(s).map_err(|e| anyhow::anyhow!("{ctx}.short-id[{i}]: {e}"))?;
        if padded == [0u8; 8] {
            anyhow::bail!(
                "{ctx}.short-id[{i}]: the all-zero value is not accepted — meow does \
                 not mint implicit credentials; use a real hex short-id"
            );
        }
        if !seen_ids.insert(padded) {
            anyhow::bail!(
                "{ctx}.short-id[{i}]: duplicates an earlier entry after zero-padding \
                 (e.g. \"ab\" and \"ab00\" are the same id) — keep one"
            );
        }
        short_ids.push(padded);
    }
    if short_ids.len() > 64 {
        anyhow::bail!(
            "{ctx}.short-id: at most 64 entries — the REALITY acceptor cannot serve more"
        );
    }

    let mut server_names: Vec<String> = Vec::new();
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (i, entry) in reality_required_string_list(obj, "server-names", &ctx)?
        .iter()
        .enumerate()
    {
        let serde_json::Value::String(name) = entry else {
            anyhow::bail!("{ctx}.server-names[{i}]: must be a string");
        };
        validate_server_name(name, &format!("{ctx}.server-names[{i}]"))?;
        if !seen_names.insert(name.to_ascii_lowercase()) {
            anyhow::bail!("{ctx}.server-names[{i}]: '{name}' duplicates an earlier entry");
        }
        server_names.push(name.clone());
    }
    if server_names.len() > 64 {
        anyhow::bail!(
            "{ctx}.server-names: at most 64 entries — the REALITY acceptor cannot serve more"
        );
    }

    let max_time_difference_us = match obj.get("max-time-difference") {
        None | Some(serde_json::Value::Null) => 120_000_000,
        Some(serde_json::Value::Number(n)) => match n.as_u64() {
            Some(v) => v,
            None => anyhow::bail!(
                "{ctx}.max-time-difference: must be a non-negative integer of \
                 microseconds (0 disables the freshness check)"
            ),
        },
        Some(_) => anyhow::bail!(
            "{ctx}.max-time-difference: must be a non-negative integer of \
             microseconds (0 disables the freshness check)"
        ),
    };

    let limit_fallback_upload = parse_limit_fallback(
        obj.get("limit-fallback-upload"),
        &format!("{ctx}.limit-fallback-upload"),
    )?;
    let limit_fallback_download = parse_limit_fallback(
        obj.get("limit-fallback-download"),
        &format!("{ctx}.limit-fallback-download"),
    )?;
    let mimic = parse_vless_reality_mimic(obj, &ctx)?;
    let require_x25519_mlkem768 = match obj.get("require-x25519mlkem768") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(value)) => *value,
        Some(_) => anyhow::bail!(
            "{ctx}.require-x25519mlkem768: must be a boolean — true admits only a \
             usable X25519MLKEM768 share and cover-relays everything else; false \
             keeps the X25519 fallback"
        ),
    };

    Ok(VlessRealityConfig {
        dest: dest.to_string(),
        dest_host,
        dest_port,
        private_key,
        short_ids,
        server_names,
        max_time_difference_us,
        limit_fallback_upload,
        limit_fallback_download,
        mimic,
        require_x25519_mlkem768,
    })
}

fn build_vless_listener_spec(
    raw_l: &raw::RawListener,
    default_bind: &str,
) -> Result<VlessListenerConfig, anyhow::Error> {
    // Judge security-mode shape first so mode errors aren't masked by other fields.

    // Check `reality-config` presence before `certificate`/`private-key` pairing so conflict errors win over half-pair errors.
    let reality_value = raw_l
        .reality_config
        .as_ref()
        .map(|v| &v.0)
        .filter(|v| !v.is_null());

    if reality_value.is_some() && (raw_l.certificate.is_some() || raw_l.private_key.is_some()) {
        anyhow::bail!(
            "listeners[{}]: `reality-config` is mutually exclusive with the flat \
             `certificate`/`private-key` pair — the outer transport is either a \
             standard TLS certificate pair or REALITY; remove one of them",
            raw_l.name
        );
    }

    let cert_pair = match (raw_l.certificate.as_deref(), raw_l.private_key.as_deref()) {
        (Some(cert), Some(key)) => {
            if cert.trim().is_empty() || key.trim().is_empty() {
                anyhow::bail!(
                    "listeners[{}]: `certificate`/`private-key` must not be empty",
                    raw_l.name
                );
            }
            if is_pem_literal(cert) != is_pem_literal(key) {
                anyhow::bail!(
                    "listeners[{}]: `certificate`/`private-key` must use the same \
                     form — both inline PEM or both filesystem paths, not mixed",
                    raw_l.name
                );
            }
            Some((cert.to_string(), key.to_string()))
        }
        (None, None) => None,
        _ => anyhow::bail!(
            "listeners[{}]: `certificate` and `private-key` must be provided \
             together",
            raw_l.name
        ),
    };

    if reality_value.is_none() && cert_pair.is_none() {
        anyhow::bail!(
            "listeners[{}]: `type: vless` has no plaintext mode — configure either a \
             `certificate` + `private-key` pair (standard TLS 1.3) or a \
             `reality-config` block",
            raw_l.name
        );
    }

    let reality = match reality_value {
        Some(value) => Some(build_vless_reality_config(raw_l, value)?),
        None => None,
    };

    // Reject any non-empty (even whitespace) mTLS/ECH value.
    for (key, value) in [
        ("client-auth-type", raw_l.client_auth_type.as_deref()),
        ("client-auth-cert", raw_l.client_auth_cert.as_deref()),
        ("ech-key", raw_l.ech_key.as_deref()),
    ] {
        if value.is_some_and(|v| !v.is_empty()) {
            anyhow::bail!(
                "listeners[{}].{key}: `{key}` is not supported by meow's \
                 `type: vless` inbound — remove it",
                raw_l.name
            );
        }
    }

    if raw_l.allow_insecure == Some(true) {
        anyhow::bail!(
            "listeners[{}].allow-insecure: `true` is invalid on `type: vless` — the \
             inbound has no plaintext mode (VLESS credentials inside cleartext are \
             trivially harvestable); remove the key and keep TLS",
            raw_l.name
        );
    }

    if let Some(decryption) = raw_l.decryption.as_deref() {
        if !decryption.is_empty() && decryption != "none" {
            anyhow::bail!(
                "listeners[{}].decryption: value is not supported — meow's VLESS \
                 inbound serves only `decryption: none` (the outer TLS/REALITY layer \
                 is the encryption); remove the key or set `none`",
                raw_l.name
            );
        }
    }

    // Non-null deferred transport/front-layer keys hard-error rather than silently degrading to bare TCP.
    for (key, value) in [
        ("shadow-tls", raw_l.shadow_tls.as_ref()),
        ("res-tls", raw_l.res_tls.as_ref()),
        ("jls-config", raw_l.jls_config.as_ref()),
        ("mux-option", raw_l.mux_option.as_ref()),
    ] {
        if let Some(value) = value.filter(|v| !v.is_null()) {
            let _ = value;
            anyhow::bail!(
                "listeners[{}].{key}: `{key}` is a mihomo VLESS listener key meow \
                 does not serve in this release — the inbound runs on native TCP \
                 only; remove it (there is no silent fallback)",
                raw_l.name
            );
        }
    }

    // Sort for deterministic reporting; every unknown key is fatal on VLESS (credential terminator).
    let mut extra_keys: Vec<&String> = raw_l.extra.keys().collect();
    extra_keys.sort();
    if let Some(key) = extra_keys.first() {
        let key = key.as_str();
        let hint = match key {
            "encryption" => "`encryption` is the OUTBOUND direction's key — on a \
                 `type: vless` listener the inbound selector is `decryption`, and \
                 the only served value is `none`"
                .to_string(),
            "reality-opts" => "`reality-opts` is the outbound spelling — the \
                 inbound REALITY block is `reality-config`"
                .to_string(),
            "tls" | "certificates" => format!(
                "`{key}` is not a mihomo VLESS listener key — TLS is enabled by the \
                 flat `certificate` + `private-key` pair (or `reality-config`)"
            ),
            "fallback" | "fallbacks" => format!(
                "`{key}` is not served: meow's VLESS inbound has no fallback — \
                 unauthenticated connections get no VLESS response (REALITY mode \
                 relays them to the cover `dest` instead)"
            ),
            "network" => "`network` is not served: meow's VLESS inbound runs on \
                 native TCP only (no ws/grpc/xhttp)"
                .to_string(),
            "flow" => "`flow` is a per-user key here — write it inside each \
                 `users` entry, not at the listener level"
                .to_string(),
            "ws-path" | "xhttp-config" | "grpc-service-name" => format!(
                "`{key}` is a mihomo VLESS listener key meow does not serve in this \
                 release — the inbound runs on native TCP only; remove it"
            ),
            other => {
                let near = match other {
                    "user" | "username" => Some("did you mean `users`?"),
                    "privatekey" | "private_key" => Some("did you mean `private-key`?"),
                    "reality" | "realityconfig" => Some("did you mean `reality-config`?"),
                    "short-id" | "short-ids" | "server-names" | "dest" => {
                        Some("REALITY keys nest under `reality-config`, not the listener")
                    }
                    _ => None,
                };
                match near {
                    Some(near) => format!("unknown key — {near}"),
                    None => "unknown key — meow's `type: vless` listener rejects keys it \
                         does not know rather than silently ignoring them (a dead key \
                         on a credential-terminating inbound hides config bugs)"
                        .to_string(),
                }
            }
        };
        anyhow::bail!("listeners[{}].{key}: {hint}", raw_l.name);
    }

    let entries: &[serde_json::Value] = match raw_l.users.as_ref() {
        Some(raw::RawListenerUsers::List(entries)) if !entries.is_empty() => entries,
        Some(raw::RawListenerUsers::List(_)) => anyhow::bail!(
            "listeners[{}].users: must not be empty — a VLESS listener without users \
             authenticates nothing; add at least one `{{username, uuid, flow}}` entry",
            raw_l.name
        ),
        Some(raw::RawListenerUsers::Mapping(_)) => anyhow::bail!(
            "listeners[{}].users: `type: vless` takes a LIST of \
             `{{username, uuid, flow}}` entries — the username → password mapping \
             shape belongs to `type: anytls`",
            raw_l.name
        ),
        None => anyhow::bail!(
            "listeners[{}]: `type: vless` requires a non-empty `users` list of \
             `{{username, uuid, flow}}` entries — the UUID is the bearer credential \
             every client authenticates with",
            raw_l.name
        ),
    };
    let mut users: Vec<VlessUser> = Vec::with_capacity(entries.len());
    let mut name_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut uuid_seen: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    for (i, entry) in entries.iter().enumerate() {
        let ctx = format!("listeners[{}].users[{i}]", raw_l.name);
        let Some(obj) = entry.as_object() else {
            anyhow::bail!("{ctx}: each user entry must be a mapping of `username`, `uuid`, `flow`");
        };
        for key in obj.keys() {
            if !matches!(key.as_str(), "username" | "uuid" | "flow") {
                anyhow::bail!(
                    "{ctx}.{key}: unknown key — a vless user entry is exactly \
                     `username`, `uuid`, `flow`"
                );
            }
        }
        let username = match obj.get("username") {
            Some(serde_json::Value::String(s)) if !s.is_empty() => s.clone(),
            Some(serde_json::Value::String(_)) => {
                anyhow::bail!("{ctx}.username: must not be empty — it feeds `IN-USER` rules")
            }
            Some(_) => anyhow::bail!("{ctx}.username: must be a string"),
            None => anyhow::bail!(
                "{ctx}.username: required — upstream tolerates its absence, meow does \
                 not: the username is what `IN-USER` rules match on"
            ),
        };
        if !name_seen.insert(username.clone()) {
            anyhow::bail!("{ctx}.username: '{username}' duplicates an earlier entry");
        }
        // Never echo UUIDs into error messages (redacted credentials).
        let uuid_str = match obj.get("uuid") {
            Some(serde_json::Value::String(s)) => s,
            Some(_) => anyhow::bail!("{ctx}.uuid: must be a string"),
            None => anyhow::bail!("{ctx}.uuid: required — the bearer credential"),
        };
        let uuid = parse_strict_uuid(uuid_str).map_err(|_| {
            anyhow::anyhow!(
                "{ctx}.uuid: invalid UUID — use the canonical hyphenated form \
                 (8-4-4-4-12 hex groups) or 32 bare hex digits"
            )
        })?;
        if uuid == [0u8; 16] {
            anyhow::bail!(
                "{ctx}.uuid: the all-zero UUID is not a credential — generate a real \
                 one (e.g. `xray uuid`)"
            );
        }
        if !uuid_seen.insert(uuid) {
            anyhow::bail!(
                "{ctx}.uuid: duplicates an earlier user's UUID — credentials must be \
                 distinct per user"
            );
        }
        match obj.get("flow") {
            Some(serde_json::Value::String(flow)) if flow == "xtls-rprx-vision" => {}
            Some(serde_json::Value::String(flow)) if flow == "xtls-rprx-vision-udp443" => {
                anyhow::bail!(
                    "{ctx}.flow: `xtls-rprx-vision-udp443` is client-local syntax — on \
                     the wire the flow is always the 16-char `xtls-rprx-vision` and \
                     UDP/443 gating is purely the client's own policy; write plain \
                     `xtls-rprx-vision` here"
                )
            }
            Some(serde_json::Value::String(flow)) if flow.starts_with("xtls-rprx-vision") => {
                anyhow::bail!(
                    "{ctx}.flow: only the literal `xtls-rprx-vision` is accepted — \
                     suffixes are client-local syntax and never reach the wire"
                )
            }
            Some(serde_json::Value::String(flow)) if flow.is_empty() => {
                anyhow::bail!(
                    "{ctx}.flow: empty flow means plaintext VLESS without vision \
                     padding — meow's inbound serves only `xtls-rprx-vision`"
                )
            }
            Some(serde_json::Value::String(flow)) => {
                anyhow::bail!(
                    "{ctx}.flow: '{flow}' is not supported — meow's VLESS inbound \
                     serves only `xtls-rprx-vision` (there is no plain/legacy flow)"
                )
            }
            Some(_) => anyhow::bail!("{ctx}.flow: must be a string"),
            None => anyhow::bail!(
                "{ctx}.flow: required — upstream tolerates its absence, meow does \
                 not: the only served value is `xtls-rprx-vision`"
            ),
        }
        users.push(VlessUser { username, uuid });
    }

    let mut alpn: Vec<String> = Vec::new();
    if let Some(raw_alpn) = raw_l.alpn.as_ref().map(|v| &v.0).filter(|v| !v.is_null()) {
        let ctx = format!("listeners[{}].alpn", raw_l.name);
        let Some(list) = raw_alpn.as_array() else {
            anyhow::bail!("{ctx}: must be a list of protocol strings (e.g. `[h2, http/1.1]`)");
        };
        if list.len() > 16 {
            anyhow::bail!("{ctx}: at most 16 entries — the TLS ALPN extension is small");
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (i, entry) in list.iter().enumerate() {
            let serde_json::Value::String(proto) = entry else {
                anyhow::bail!("{ctx}[{i}]: must be a string");
            };
            if proto.is_empty() {
                anyhow::bail!("{ctx}[{i}]: must not be empty");
            }
            if proto.len() > 255 {
                anyhow::bail!("{ctx}[{i}]: exceeds the 255-byte ALPN protocol limit");
            }
            if !proto.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
                anyhow::bail!(
                    "{ctx}[{i}]: must be printable ASCII (no control or non-ASCII bytes)"
                );
            }
            if !seen.insert(proto.as_str()) {
                anyhow::bail!("{ctx}[{i}]: '{proto}' duplicates an earlier entry");
            }
            alpn.push(proto.clone());
        }
    }
    if !alpn.is_empty() && reality.is_some() {
        anyhow::bail!(
            "listeners[{}].alpn: not configurable in REALITY mode — the cover branch's \
             ALPN belongs to the probe client and the target alone, and the REALITY \
             handshake offers no local override; remove it",
            raw_l.name
        );
    }

    let udp = raw_l.udp.unwrap_or(true);

    for (key, set) in [
        ("cipher", raw_l.cipher.is_some()),
        ("password", raw_l.password.is_some()),
        ("simple-obfs", raw_l.simple_obfs.is_some()),
        ("kcp-tun", raw_l.kcp_tun.is_some()),
        ("padding-scheme", raw_l.padding_scheme.is_some()),
    ] {
        if set {
            warn!(
                "listeners[{}].{key}: `{key}` is not meaningful on `type: vless`, \
                 ignored; remove it to suppress this warning",
                raw_l.name
            );
        }
    }

    let addresses = resolve_multi_listener_binds(raw_l, default_bind)?;

    // Reject provable IP-literal self-loops statically; domains and `port: 0` binds are checked at runtime.
    if let Some(reality_cfg) = &reality {
        if let Ok(dest_ip) = reality_cfg.dest_host.parse::<IpAddr>() {
            for bind in &addresses {
                if bind.port != reality_cfg.dest_port || bind.port == 0 {
                    continue;
                }
                let Ok(bind_ip) = bind.listen.parse::<IpAddr>() else {
                    continue;
                };
                let exact = bind_ip == dest_ip;
                let wildcard_covers =
                    bind_ip.is_unspecified() && (dest_ip.is_loopback() || dest_ip.is_unspecified());
                let loopback_pair = bind_ip.is_loopback()
                    && (dest_ip.is_loopback() || dest_ip.is_unspecified())
                    && bind_ip.is_ipv4() == dest_ip.is_ipv4();
                if exact || wildcard_covers || loopback_pair {
                    anyhow::bail!(
                        "listeners[{}].reality-config.dest: points back at this \
                         listener's own bind `{bind_ip}:{port}` — every cover relay \
                         would loop into the REALITY classifier itself; pick a real \
                         cover site (a TLS server the probe client can be relayed to)",
                        raw_l.name,
                        port = bind.port
                    );
                }
            }
        }
    }

    let security = match (cert_pair, reality) {
        (Some((certificate, private_key)), None) => VlessSecurity::StandardTls {
            certificate,
            private_key,
            alpn,
        },
        (None, Some(reality_cfg)) => VlessSecurity::Reality(reality_cfg),
        _ => unreachable!("security-mode exclusivity is enforced before this point"),
    };

    Ok(VlessListenerConfig {
        users,
        security,
        udp,
        addresses,
    })
}

fn listener_bind_inputs(raw: &raw::RawConfig) -> (String, bool) {
    let bind_address = match raw.bind_address.as_deref() {
        None => "127.0.0.1".to_string(),
        Some("*" | "") => "0.0.0.0".to_string(),
        Some(addr) => addr.to_string(),
    };
    let bind_addr = if raw.allow_lan.unwrap_or(false) {
        bind_address
    } else {
        "127.0.0.1".to_string()
    };
    (bind_addr, raw.tproxy_sni.unwrap_or(true))
}

pub fn validate_named_listeners(raw: &raw::RawConfig) -> Result<(), anyhow::Error> {
    resolve_named_listeners(raw)?;
    Ok(())
}

/// Resolves `listeners:` without constructing sockets so `PUT /configs` can gate on compiled listener features.
pub fn resolve_named_listeners(raw: &raw::RawConfig) -> Result<Vec<NamedListener>, anyhow::Error> {
    let (bind_addr, global_tproxy_sni) = listener_bind_inputs(raw);
    build_named_listeners(raw, &bind_addr, global_tproxy_sni)
}

/// Rejects proxy-provider names (providers only feed groups) and unresolved targets for `listeners[].proxy`.
pub fn listener_proxy_target_err(
    name: &str,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    proxy_providers: &HashMap<String, Arc<ProxyProvider>>,
) -> Option<String> {
    if proxy_providers.contains_key(name) {
        return Some(format!(
            "'{name}' is a proxy-provider — providers feed groups and are \
             not forced-route targets"
        ));
    }
    (!proxies.contains_key(name))
        .then(|| format!("'{name}' does not name a built proxy or proxy group"))
}

#[cfg(feature = "tailscale")]
fn validate_tailscale_rule_targets(
    rules: &[Box<dyn Rule>],
    sub_rules: &sub_rules_parser::SubRuleBlocks,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
) -> Result<(), anyhow::Error> {
    {
        let check = |r: &dyn Rule| -> Result<(), anyhow::Error> {
            if r.rule_type() == meow_common::RuleType::Tailscale {
                let node_name = r.payload();
                match proxies.get(node_name) {
                    Some(p) if p.adapter_type() == AdapterType::Tailscale => {}
                    Some(_) => anyhow::bail!(
                        "TAILSCALE rule references '{node_name}', which is not a `type: tailscale` proxy"
                    ),
                    None => anyhow::bail!(
                        "TAILSCALE rule references unknown Tailscale proxy '{node_name}'"
                    ),
                }
            }
            Ok(())
        };
        for r in rules {
            check(r.as_ref())?;
        }
        for block in sub_rules.values() {
            for r in block.iter() {
                check(r.as_ref())?;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "tailscale")]
fn tailscale_listener_node_and_route(l: &raw::RawListener) -> (Option<&str>, Option<&str>) {
    if let Some(node_val) = l.extra.get("node") {
        let node_str = node_val.0.as_str().map(str::trim).filter(|s| !s.is_empty());
        (
            node_str,
            l.proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        )
    } else {
        (
            l.proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            None,
        )
    }
}

pub fn validate_listener_proxy_targets(
    raw: &raw::RawConfig,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    proxy_providers: &HashMap<String, Arc<ProxyProvider>>,
) -> Result<(), anyhow::Error> {
    validate_listener_proxy_targets_with_tailscale(
        raw,
        proxies,
        proxy_providers,
        &meow_common::StagedTailscaleNodes::default(),
    )
}

fn validate_listener_proxy_targets_with_tailscale(
    raw: &raw::RawConfig,
    proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    proxy_providers: &HashMap<String, Arc<ProxyProvider>>,
    tailscale_nodes: &meow_common::StagedTailscaleNodes,
) -> Result<(), anyhow::Error> {
    #[cfg(not(feature = "tailscale"))]
    let _ = tailscale_nodes;
    #[cfg(feature = "tailscale")]
    let mut claimed_ts_inbound: HashMap<&str, String> = {
        let mut map = HashMap::new();
        for node in tailscale_nodes.iter_nodes() {
            if node.inline_inbound_config().is_some() {
                map.insert(
                    node.name(),
                    format!("proxies[name={}].inbound", node.name()),
                );
            }
        }
        map
    };
    for l in raw.listeners.as_deref().unwrap_or(&[]) {
        #[cfg(not(feature = "tailscale"))]
        if l.listener_type.eq_ignore_ascii_case("tailscale") {
            anyhow::bail!(
                "listeners[{}]: listener type 'tailscale' is not compiled into this build; \
                 rebuild with `--features full` (or `--features tailscale`)",
                l.name
            );
        }
        #[cfg(feature = "tailscale")]
        if l.listener_type.eq_ignore_ascii_case("tailscale") {
            let (node_opt, forced_route) = tailscale_listener_node_and_route(l);
            let Some(node_name) = node_opt else {
                anyhow::bail!(
                    "listeners[{}]: `type: tailscale` requires `proxy: <tailscale-node-name>`",
                    l.name
                );
            };
            match proxies.get(node_name) {
                Some(p) if p.adapter_type() == AdapterType::Tailscale => {}
                Some(_) => anyhow::bail!(
                    "listeners[{}]: '{node_name}' is not a `type: tailscale` proxy",
                    l.name
                ),
                None => anyhow::bail!(
                    "listeners[{}]: Tailscale proxy '{node_name}' not found",
                    l.name
                ),
            }
            if let Some(prev) =
                claimed_ts_inbound.insert(node_name, format!("listeners[{}]", l.name))
            {
                anyhow::bail!(
                    "listeners[{}]: cannot attach a second inbound responder to Tailscale \
                     node '{node_name}' (already claimed by {prev})",
                    l.name
                );
            }
            if let Some(route_name) = forced_route {
                if let Some(why) = listener_proxy_target_err(route_name, proxies, proxy_providers) {
                    anyhow::bail!("listeners[{}].proxy: {why}", l.name);
                }
            }
            continue;
        }
        let Some(name) = l.proxy.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(why) = listener_proxy_target_err(name, proxies, proxy_providers) {
            anyhow::bail!("listeners[{}].proxy: {why}", l.name);
        }
    }
    Ok(())
}

/// Document-local shape check so `PUT /configs?force=true` rejects undeclared `listeners[].proxy` names.
pub fn listener_proxy_target_shape_err(raw: &raw::RawConfig) -> Option<String> {
    for l in raw.listeners.as_deref().unwrap_or(&[]) {
        #[cfg(not(feature = "tailscale"))]
        if l.listener_type.eq_ignore_ascii_case("tailscale") {
            return Some(format!(
                "listeners[{}]: listener type 'tailscale' is not compiled into this build; \
                 rebuild with `--features full` (or `--features tailscale`)",
                l.name
            ));
        }
        #[cfg(feature = "tailscale")]
        if l.listener_type.eq_ignore_ascii_case("tailscale") {
            let (node_opt, forced_route) = tailscale_listener_node_and_route(l);
            let Some(node_name) = node_opt else {
                return Some(format!(
                    "listeners[{}]: `type: tailscale` requires `proxy: <tailscale-node-name>`",
                    l.name
                ));
            };
            let is_ts_proxy = raw
                .proxies
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .rev()
                .find(|p| p.get("name").and_then(serde_json::Value::as_str) == Some(node_name))
                .is_some_and(|p| {
                    p.get("type").and_then(serde_json::Value::as_str) == Some("tailscale")
                });
            if !is_ts_proxy {
                return Some(format!(
                    "listeners[{}]: '{node_name}' does not name a declared `type: tailscale` proxy",
                    l.name
                ));
            }
            if let Some(route_name) = forced_route {
                let declared =
                    raw.proxies.as_deref().unwrap_or(&[]).iter().any(|p| {
                        p.get("name").and_then(serde_json::Value::as_str) == Some(route_name)
                    }) || raw
                        .proxy_groups
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .any(|g| g.name == route_name)
                        || BUILTIN_ADAPTER_NAMES.contains(&route_name)
                        || route_name == "GLOBAL";
                if !declared {
                    return Some(format!(
                        "listeners[{}].proxy: '{route_name}' names no declared proxy, \
                         proxy group, or built-in",
                        l.name
                    ));
                }
            }
            continue;
        }
        let Some(name) = l.proxy.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        if raw
            .proxy_providers
            .as_ref()
            .is_some_and(|pp| pp.contains_key(name))
        {
            return Some(format!(
                "listeners[{}].proxy: '{name}' is a proxy-provider — providers \
                 feed groups and are not forced-route targets",
                l.name
            ));
        }
        let declared = raw
            .proxies
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|p| p.get("name").and_then(serde_json::Value::as_str) == Some(name))
            || raw
                .proxy_groups
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|g| g.name == name)
            || BUILTIN_ADAPTER_NAMES.contains(&name)
            || name == "GLOBAL";
        if !declared {
            return Some(format!(
                "listeners[{}].proxy: '{name}' names no declared proxy, \
                 proxy group, or built-in",
                l.name
            ));
        }
    }
    None
}

/// Caps keepalive knobs at Linux `EINVAL` bounds (32767s / 127) so `setsockopt` never silently falls back to OS defaults.
pub fn resolve_tcp_keepalive(
    raw: &raw::RawConfig,
) -> Result<meow_common::TcpKeepaliveConfig, anyhow::Error> {
    let enabled = raw.tcp_keepalive.unwrap_or(true);
    let config = meow_common::TcpKeepaliveConfig {
        enabled,
        idle: std::time::Duration::from_secs(match raw.tcp_keepalive_idle {
            Some(0) => anyhow::bail!("tcp-keepalive-idle: must be at least 1 second"),
            Some(secs) if secs > meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS => {
                anyhow::bail!(
                    "tcp-keepalive-idle: {secs}s exceeds the {}s ceiling",
                    meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS
                )
            }
            Some(secs) => secs,
            None => meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_IDLE_SECS,
        }),
        interval: std::time::Duration::from_secs(match raw.tcp_keepalive_interval {
            Some(0) => anyhow::bail!("tcp-keepalive-interval: must be at least 1 second"),
            Some(secs) if secs > meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS => {
                anyhow::bail!(
                    "tcp-keepalive-interval: {secs}s exceeds the {}s ceiling",
                    meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS
                )
            }
            Some(secs) => secs,
            None => meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS,
        }),
        probes: match raw.tcp_keepalive_probes {
            Some(0) => anyhow::bail!("tcp-keepalive-probes: must be at least 1"),
            Some(n) if n > 127 => anyhow::bail!("tcp-keepalive-probes: must be at most 127"),
            Some(n) => n,
            None => meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_PROBES,
        },
    };
    if !enabled {
        for (key, present) in [
            ("tcp-keepalive-idle", raw.tcp_keepalive_idle.is_some()),
            (
                "tcp-keepalive-interval",
                raw.tcp_keepalive_interval.is_some(),
            ),
            ("tcp-keepalive-probes", raw.tcp_keepalive_probes.is_some()),
        ] {
            if present {
                warn!(
                    "{key}: has no effect while tcp-keepalive is false; \
                     remove it to suppress this warning"
                );
            }
        }
    }
    Ok(config)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedProfile {
    pub store_selected: bool,
    pub store_fake_ip: bool,
}

/// Resolves `store-selected` (default `true`) and `store-fake-ip` (`profile` > `dns` > `false`; `null` falls through).
pub fn resolve_profile(raw: &raw::RawConfig) -> ResolvedProfile {
    let profile = raw.profile.as_ref();
    ResolvedProfile {
        store_selected: profile.and_then(|p| p.store_selected).unwrap_or(true),
        store_fake_ip: profile
            .and_then(|p| p.store_fake_ip)
            .or_else(|| raw.dns.as_ref().and_then(|d| d.store_fake_ip))
            .unwrap_or(false),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpConfig {
    pub enable: bool,
    pub server: String,
    pub port: u16,
    pub interval_minutes: u32,
    pub dialer_proxy: Option<String>,
}

/// Validates `ntp:` ranges even when `enable: false` so `-t` and `PUT` reject bad endpoints consistently.
pub fn resolve_ntp(raw: &raw::RawConfig) -> Result<NtpConfig, anyhow::Error> {
    let ntp = raw.ntp.as_ref();
    let server_raw = ntp
        .and_then(|n| n.server.as_deref())
        .unwrap_or("time.apple.com");
    let server = {
        let s = server_raw.trim();
        anyhow::ensure!(!s.is_empty(), "ntp.server must not be empty");
        let inner = s
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .unwrap_or(s);
        if inner.parse::<std::net::IpAddr>().is_err() {
            anyhow::ensure!(
                meow_common::is_valid_host(inner),
                "ntp.server '{server_raw}': expected a host or IP literal, not a host:port or URI"
            );
        }
        inner.to_string()
    };
    let port = ntp.and_then(|n| n.port).unwrap_or(123);
    anyhow::ensure!(port >= 1, "ntp.port {port}: expected 1..=65535");
    let interval = ntp.and_then(|n| n.interval).unwrap_or(30);
    anyhow::ensure!(
        (1..=525_600).contains(&interval),
        "ntp.interval {interval}: expected 1..=525600 minutes"
    );
    let interval_minutes = u32::try_from(interval)
        .map_err(|_| anyhow::anyhow!("ntp.interval {interval} is out of range"))?;
    // `dialer-proxy` matches verbatim (no trim); `""` and `"DIRECT"` both normalize to `None` so reconcile diffs match.
    let dialer_proxy = ntp
        .and_then(|n| n.dialer_proxy.as_deref())
        .filter(|s| !s.is_empty())
        .filter(|s| *s != "DIRECT")
        .map(str::to_string);
    Ok(NtpConfig {
        enable: ntp.and_then(|n| n.enable).unwrap_or(false),
        server,
        port,
        interval_minutes,
        dialer_proxy,
    })
}

/// Structured rejection downcast by forced `PUT /configs` so an authoritative built-map `ntp.dialer-proxy` error cannot persist verbatim.
#[derive(Debug)]
pub struct NtpDialerTargetRejection(String);

impl std::fmt::Display for NtpDialerTargetRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NtpDialerTargetRejection {}

/// Structured rejection downcast by forced `PUT /configs` so invalid `rules:`/`sub-rules:` cannot persist verbatim.
#[derive(Debug)]
pub struct RuleAdmissionRejection(String);

impl std::fmt::Display for RuleAdmissionRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RuleAdmissionRejection {}

fn rule_admission_err(e: &anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(RuleAdmissionRejection(format!("{e:#}")))
}

/// Requires enabled `ntp.dialer-proxy` to resolve to a built non-placeholder top-level proxy/group or `DIRECT`.
pub(crate) fn check_ntp_dialer_target(
    cfg: &NtpConfig,
    proxies: &HashMap<SmolStr, Arc<dyn meow_common::Proxy>>,
    placeholder_names: &std::collections::HashSet<SmolStr>,
) -> Result<(), anyhow::Error> {
    check_ntp_dialer_target_impl(cfg, |name| {
        name == "DIRECT" || (proxies.contains_key(name) && !placeholder_names.contains(name))
    })
    .map_err(|e| anyhow::Error::new(NtpDialerTargetRejection(e.to_string())))
}

/// Shared duplicate-name gate; `GLOBAL` is excluded from `occupied` because user-declared `GLOBAL` groups are allowed.
fn ensure_group_names_unique(
    occupied: impl Fn(&str) -> bool,
    raw_groups: &[raw::RawProxyGroup],
) -> Result<(), anyhow::Error> {
    let mut seen_group_names: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(raw_groups.len());
    for group in raw_groups {
        anyhow::ensure!(
            !occupied(group.name.as_str()),
            "proxy group '{}': the duplicate name — already used by a \
             proxy or reserved built-in",
            group.name
        );
        anyhow::ensure!(
            seen_group_names.insert(group.name.as_str()),
            "proxy group '{}': the duplicate name — declared more than once",
            group.name
        );
    }
    Ok(())
}

/// Forced-commit mirror of `ensure_group_names_unique`; allows group/group duplicates while rejecting group collisions with built-ins or leaves.
pub fn check_declared_group_name_conflicts(raw: &raw::RawConfig) -> Result<(), anyhow::Error> {
    let raw_groups = raw.proxy_groups.as_deref().unwrap_or(&[]);
    if raw_groups.is_empty() {
        return Ok(());
    }
    let leaf_names: std::collections::HashSet<&str> = raw
        .proxies
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(bindable_leaf_name)
        .collect();
    for group in raw_groups {
        anyhow::ensure!(
            !BUILTIN_ADAPTER_NAMES.contains(&group.name.as_str())
                && !leaf_names.contains(group.name.as_str()),
            "proxy group '{}': the duplicate name — already used by a \
             proxy or reserved built-in",
            group.name
        );
    }
    Ok(())
}

/// Forced-commit mirror of `check_ntp_dialer_target`; canonicalizes provider paths on disk (call off write guard / async lane).
pub fn check_ntp_dialer_target_declared(
    cfg: &NtpConfig,
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
) -> Result<(), anyhow::Error> {
    check_ntp_dialer_target_impl(cfg, |name| {
        match name {
            "DIRECT" | "COMPATIBLE" => true,
            // Static `GLOBAL` leaf shadows user/auto `GLOBAL` group (placeholder still fails dials).
            "GLOBAL" => {
                let static_leaf = raw
                    .proxies
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|block| bindable_leaf_name(block) == Some(name));
                if static_leaf {
                    declared_leaf_binding(name, raw) == Some(false)
                } else {
                    true
                }
            }
            _ => {
                declared_leaf_binding(name, raw) == Some(false)
                    || declared_group_lands(name, raw, cache_dir)
            }
        }
    })
}

/// Returns `Some(false)` for live leaf, `Some(true)` for placeholder, `None` if unlanded.
fn declared_leaf_binding(name: &str, raw: &raw::RawConfig) -> Option<bool> {
    if BUILTIN_ADAPTER_NAMES.contains(&name) {
        return None;
    }
    if name.trim().is_empty() {
        return None;
    }
    // Suppress SIP003 plugin subprocess spawns during dry-run mirror checks.
    #[cfg(feature = "ss")]
    let _plugin_dry_run = proxy_parser::plugin_spawn_dry_run();
    let raw_proxies = raw.proxies.as_ref()?;
    // Model the lenient retry (`strict = false`) even if the candidate sets `strict: true`.
    let strict = false;
    let Ok(edges) = collect_dialer_edges(raw_proxies, strict) else {
        return None;
    };
    let ipv6 = effective_ipv6(raw.ipv6);
    let fp = raw.global_client_fingerprint.as_deref();
    let registry = meow_proxy::dialer::ProxyRegistry::default();
    let dns_cell = meow_dns::new_dns_outbound_cell();
    let key = SmolStr::from(name);
    let mut bound: Option<(Arc<dyn Proxy>, bool)> = None;
    for (index, block) in raw_proxies.iter().enumerate() {
        if block.get("name").and_then(|v| v.as_str()) != Some(name) {
            continue;
        }
        if let Some(dialer) = edges.by_index.get(&index) {
            let mut prior = HashMap::new();
            if let Some((proxy, _)) = &bound {
                prior.insert(key.clone(), Arc::clone(proxy));
            }
            let direct_policy = meow_common::DirectPolicyCell::default();
            match parse_dialered_leaf(
                block,
                index,
                dialer,
                &prior,
                None,
                ipv6,
                strict,
                &registry,
                fp,
                &dns_cell,
                &direct_policy,
            ) {
                Ok(Some((p, placeholder))) => {
                    if !placeholder || bound.is_none() {
                        bound = Some((p, placeholder));
                    }
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            continue;
        }
        match proxy_parser::parse_static_proxy(block, ipv6, None, fp, Some(&dns_cell), None) {
            Ok(proxy) => bound = Some((proxy, false)),
            Err(e) => {
                if strict {
                    return None;
                }
                if bound.is_none() {
                    let declared = proxy_parser::static_placeholder_adapter_type(block);
                    bound = Some((
                        unavailable_placeholder(name, e.message(), declared, e.class()),
                        true,
                    ));
                }
            }
        }
    }
    bound.map(|(_, placeholder)| placeholder)
}

/// Mirrors `build_config`'s multi-pass group settle (not a plain fixpoint); canonicalizes provider paths on disk.
fn declared_group_lands(name: &str, raw: &raw::RawConfig, cache_dir: Option<&Path>) -> bool {
    let Some(groups) = raw.proxy_groups.as_ref() else {
        return false;
    };
    let strict = raw.strict.unwrap_or(false);
    let mut resolvable: std::collections::HashSet<&str> =
        BUILTIN_ADAPTER_NAMES.iter().copied().collect();
    let mut landed_leaves = 0usize;
    let mut seen = std::collections::HashSet::new();
    for block in raw.proxies.as_deref().unwrap_or(&[]) {
        let Some(n) = bindable_leaf_name(block) else {
            continue;
        };
        if !seen.insert(n) {
            continue;
        }
        if declared_leaf_binding(n, raw).is_some() {
            resolvable.insert(n);
            landed_leaves += 1;
        }
    }
    // Only providers that would actually construct supply member slots.
    let providers: std::collections::HashSet<&str> = raw
        .proxy_providers
        .as_ref()
        .map(|defs| {
            defs.iter()
                .filter(|(name, def)| declared_provider_buildable(name, def, raw, cache_dir))
                .map(|(name, _)| name.as_str())
                .collect()
        })
        .unwrap_or_default();
    let declared: std::collections::HashSet<&str> =
        groups.iter().map(|g| g.name.as_str()).collect();
    let mut landed: std::collections::HashSet<&str> = std::collections::HashSet::new();
    // Final lenient pass runs once in declaration order without revisiting late-landed dependencies.
    let mut remaining: Vec<&raw::RawProxyGroup> = groups.iter().collect();
    loop {
        let mut still = Vec::new();
        let mut progress = false;
        for g in remaining {
            let dep_pending = g
                .proxies
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|m| declared.contains(m.as_str()) && !landed.contains(m.as_str()));
            if dep_pending {
                still.push(g);
                continue;
            }
            if declared_group_would_land(g, &resolvable, &providers, landed_leaves, strict) {
                landed.insert(g.name.as_str());
                resolvable.insert(g.name.as_str());
                progress = true;
            } else {
                still.push(g);
            }
        }
        if still.is_empty() {
            break;
        }
        if !progress {
            for g in &still {
                if declared_group_would_land(g, &resolvable, &providers, landed_leaves, strict) {
                    landed.insert(g.name.as_str());
                    resolvable.insert(g.name.as_str());
                }
            }
            break;
        }
        remaining = still;
    }
    landed.contains(name)
}

fn declared_provider_buildable(
    name: &str,
    def: &raw::RawProxyProvider,
    raw: &raw::RawConfig,
    cache_dir: Option<&Path>,
) -> bool {
    proxy_provider::ProxyProvider::new_with_defaults(
        name,
        def,
        cache_dir,
        effective_ipv6(raw.ipv6),
        raw.strict.unwrap_or(false),
        meow_proxy::dialer::ProxyRegistry::default(),
        raw.global_client_fingerprint.as_deref(),
        effective_health_check_lazy(raw.health_check_lazy),
        None,
    )
    .is_ok()
}

fn declared_group_would_land(
    g: &raw::RawProxyGroup,
    resolvable: &std::collections::HashSet<&str>,
    providers: &std::collections::HashSet<&str>,
    landed_leaves: usize,
    strict: bool,
) -> bool {
    if !declared_group_type_buildable(&g.group_type) {
        return false;
    }
    if crate::proxy_provider::GroupFilter::from_raw_group(g).is_err() {
        return false;
    }
    let is_relay = g.group_type == "relay";
    let proxy_names = g.proxies.as_deref().unwrap_or(&[]);
    // `include-all*` ignores `use:`, so an unknown `use:` entry cannot fail the parse.
    let include_all_providers =
        g.include_all.unwrap_or(false) || g.include_all_providers.unwrap_or(false);
    if strict {
        if proxy_names.iter().any(|n| !resolvable.contains(n.as_str())) {
            return false;
        }
        if !is_relay
            && !include_all_providers
            && g.use_providers
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|p| !providers.contains(p.as_str()))
        {
            return false;
        }
    }
    let mut members = proxy_names
        .iter()
        .filter(|n| resolvable.contains(n.as_str()))
        .count();
    if g.include_all_proxies.unwrap_or(false) {
        members += landed_leaves;
    }
    let slots = if is_relay {
        0
    } else if include_all_providers {
        providers.len()
    } else {
        let mut seen = std::collections::HashSet::new();
        g.use_providers
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter(|p| providers.contains(p.as_str()) && seen.insert(p.as_str()))
            .count()
    };
    if members == 0 && slots == 0 {
        return false;
    }
    match g.group_type.as_str() {
        "url-test" | "fallback" => g
            .chain_url
            .as_deref()
            .is_none_or(meow_proxy::health::is_valid_probe_url),
        "load-balance" => {
            g.chain_url
                .as_deref()
                .is_none_or(meow_proxy::health::is_valid_probe_url)
                && proxy_parser::parse_lb_strategy(g.strategy.as_deref()).is_ok()
        }
        "relay" => members >= 2,
        _ => true,
    }
}

fn declared_group_type_buildable(group_type: &str) -> bool {
    matches!(
        group_type,
        "select" | "url-test" | "fallback" | "load-balance" | "relay"
    )
}

fn check_ntp_dialer_target_impl(
    cfg: &NtpConfig,
    target_exists: impl Fn(&str) -> bool,
) -> Result<(), anyhow::Error> {
    if !cfg.enable {
        return Ok(());
    }
    if let Some(name) = &cfg.dialer_proxy {
        anyhow::ensure!(
            !matches!(
                name.as_str(),
                "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE"
            ),
            "ntp.dialer-proxy '{name}': non-transport built-ins cannot carry \
             the exchange — name a built proxy/group, DIRECT, COMPATIBLE, \
             or GLOBAL"
        );
        anyhow::ensure!(
            target_exists(name.as_str()),
            "ntp.dialer-proxy '{name}': no such top-level proxy or group — \
             name a built proxy/group or DIRECT (provider-member and \
             built-in non-dialer names are not valid targets)"
        );
    }
    Ok(())
}

/// Resolves outbound TCP keepalive (`0` -> 15s default), bounded at Linux `EINVAL` limits (0..=32767s).
pub fn resolve_outbound_tcp_keepalive(
    raw: &raw::RawConfig,
) -> Result<meow_common::OutboundTcpKeepalive, anyhow::Error> {
    let bound = |key: &str, value: Option<u64>| -> Result<u64, anyhow::Error> {
        match value {
            None | Some(0) => Ok(meow_common::tcp_opts::DEFAULT_OUTBOUND_KEEPALIVE_SECS),
            Some(secs) if secs > meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS => {
                anyhow::bail!(
                    "{key}: {secs}s exceeds the {}s ceiling",
                    meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS
                )
            }
            Some(secs) => Ok(secs),
        }
    };
    Ok(meow_common::OutboundTcpKeepalive {
        enabled: !raw.disable_keep_alive.unwrap_or(false),
        idle: std::time::Duration::from_secs(bound("keep-alive-idle", raw.keep_alive_idle)?),
        interval: std::time::Duration::from_secs(bound(
            "keep-alive-interval",
            raw.keep_alive_interval,
        )?),
        probes: meow_common::tcp_opts::OUTBOUND_KEEPALIVE_PROBES,
    })
}

/// Rejects `lan-*-ips` nested under `listeners:` so access controls cannot silently land in `extra`.
fn check_listener_acl_placement(l: &raw::RawListener) -> Result<(), anyhow::Error> {
    for key in ["lan-allowed-ips", "lan-disallowed-ips"] {
        if l.extra.contains_key(key) {
            anyhow::bail!(
                "listeners[{}].{key}: the LAN ACL keys are top-level only — \
                 move '{key}' to the config root",
                l.name
            );
        }
    }
    Ok(())
}

/// Accepts `<ip>/<prefix>` with host bits (normalized); rejects bare IPs.
fn parse_lan_cidr(s: &str) -> Result<ipnet::IpNet, anyhow::Error> {
    let (addr, plen) = s
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("'{s}' is not a CIDR (expected 'addr/prefix')"))?;
    let addr: std::net::IpAddr = addr
        .parse()
        .map_err(|e| anyhow::anyhow!("'{s}': bad address ({e})"))?;
    let plen: u8 = plen
        .parse()
        .map_err(|_| anyhow::anyhow!("'{s}': bad prefix length '{plen}'"))?;
    ipnet::IpNet::new(addr, plen)
        .map(|n| n.trunc())
        .map_err(|e| anyhow::anyhow!("'{s}': {e}"))
}

/// Resolves allow/deny CIDR pair (omitted allow defaults to all; explicit `[]` admits none).
fn parse_cidr_acl_pair(
    allow_key: &str,
    allowed_raw: Option<&[String]>,
    deny_key: &str,
    disallowed_raw: Option<&[String]>,
) -> Result<meow_common::LanAcl, anyhow::Error> {
    let parse_list =
        |key: &str, entries: Option<&[String]>| -> Result<Vec<ipnet::IpNet>, anyhow::Error> {
            entries
                .unwrap_or(&[])
                .iter()
                .enumerate()
                .map(|(i, s)| parse_lan_cidr(s).map_err(|e| anyhow::anyhow!("{key}[{i}]: {e}")))
                .collect()
        };
    let allowed = match allowed_raw {
        None => vec![
            "0.0.0.0/0".parse().expect("static CIDR"),
            "::/0".parse().expect("static CIDR"),
        ],
        Some(list) => parse_list(allow_key, Some(list))?,
    };
    let denied = parse_list(deny_key, disallowed_raw)?;
    Ok(meow_common::LanAcl::new(allowed, denied))
}

fn resolve_listener_client_acl(
    raw_l: &raw::RawListener,
) -> Result<Option<Arc<meow_common::LanAcl>>, anyhow::Error> {
    if raw_l.client_allowed_ips.is_none() && raw_l.client_disallowed_ips.is_none() {
        return Ok(None);
    }
    if raw_l.listener_type.eq_ignore_ascii_case("tun") {
        let key = if raw_l.client_allowed_ips.is_some() {
            "client-allowed-ips"
        } else {
            "client-disallowed-ips"
        };
        anyhow::bail!(
            "listeners[{}].{key} is supported only on socket listeners \
             (mixed, http, socks5, tproxy, redir, shadowsocks, anytls, vless, wireguard), \
             not on L3 virtual-interface listener '{}'",
            raw_l.name,
            raw_l.listener_type
        );
    }
    let allow_key = format!("listeners[{}].client-allowed-ips", raw_l.name);
    let deny_key = format!("listeners[{}].client-disallowed-ips", raw_l.name);
    let acl = parse_cidr_acl_pair(
        &allow_key,
        raw_l.client_allowed_ips.as_deref(),
        &deny_key,
        raw_l.client_disallowed_ips.as_deref(),
    )?;
    Ok(Some(Arc::new(acl)))
}

pub fn resolve_lan_acl(raw: &raw::RawConfig) -> Result<meow_common::LanAcl, anyhow::Error> {
    for l in raw.listeners.iter().flatten() {
        check_listener_acl_placement(l)?;
    }
    parse_cidr_acl_pair(
        "lan-allowed-ips",
        raw.lan_allowed_ips.as_deref(),
        "lan-disallowed-ips",
        raw.lan_disallowed_ips.as_deref(),
    )
}

/// Resolves `tcp-idle-timeout` (`0`/absent disables; bounded to prevent `Instant + Duration` overflow).
pub fn resolve_tcp_idle_timeout(
    raw: &raw::RawConfig,
) -> Result<Option<std::time::Duration>, anyhow::Error> {
    match raw.tcp_idle_timeout {
        Some(0) | None => Ok(None),
        Some(secs) if secs > meow_common::MAX_DURATION_SECS => anyhow::bail!(
            "tcp-idle-timeout: {secs}s exceeds the {}s ceiling",
            meow_common::MAX_DURATION_SECS
        ),
        Some(secs) => Ok(Some(std::time::Duration::from_secs(secs))),
    }
}

/// Builds the `tproxy-port` shorthand spec. Linux follows mihomo (real TCP
/// TPROXY, `firewall: false`, `transparent: true`); non-Linux platforms keep
/// the historical managed-REDIRECT shorthand bound to `127.0.0.1`.
fn shorthand_tproxy_spec(sni: bool, linux_real_tproxy: bool) -> ListenerSpec {
    ListenerSpec::TProxy {
        sni,
        firewall: !linux_real_tproxy,
        udp: false,
        udp_timeout: default_udp_timeout_secs(),
        transparent: linux_real_tproxy,
    }
}

fn build_named_listeners(
    raw: &raw::RawConfig,
    default_bind: &str,
    global_tproxy_sni: bool,
) -> Result<Vec<NamedListener>, anyhow::Error> {
    let sniffer_declared = raw.sniffer.is_some();
    let global_tproxy_sni = global_tproxy_sni && !sniffer_declared;
    let mut result: Vec<NamedListener> = Vec::new();
    let mut used_ports: HashMap<u16, String> = HashMap::new();
    let mut used_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let global_max_conns = raw.max_connections.unwrap_or(256);
    validate_connection_limit(global_max_conns)?;

    let mut add = |name: &str,
                   spec: ListenerSpec,
                   port: u16,
                   listen: &str,
                   max_connections: usize,
                   route_override: Option<meow_common::InboundRouteOverride>,
                   routing_mark: Option<u32>,
                   client_acl: Option<Arc<meow_common::LanAcl>>,
                   extra_ports: &[u16]|
     -> Result<(), anyhow::Error> {
        validate_connection_limit(max_connections)
            .map_err(|e| anyhow::anyhow!("listener '{name}': {e}"))?;
        // Port 0 is ephemeral (never conflicts); `seen` dedupes multi-address binds within one listener.
        let mut seen = std::collections::HashSet::new();
        for candidate in std::iter::once(port).chain(extra_ports.iter().copied()) {
            if candidate != 0 && seen.insert(candidate) {
                if let Some(existing) = used_ports.get(&candidate) {
                    anyhow::bail!(
                        "port {candidate} already used by listener '{existing}' (duplicate port, Class A per ADR-0002)"
                    );
                }
                used_ports.insert(candidate, name.to_string());
            }
        }
        if !used_names.insert(name.to_string()) {
            anyhow::bail!(
                "listener name '{name}' already defined (duplicate name, Class A per ADR-0002)"
            );
        }
        result.push(NamedListener {
            name: name.to_string(),
            spec,
            port,
            listen: listen.to_string(),
            max_connections,
            route_override,
            routing_mark,
            client_acl,
        });
        Ok(())
    };

    // Port 0 on shorthands means disabled (ephemeral ports are `listeners:`-only).
    if let Some(port) = raw.mixed_port.filter(|p| *p != 0) {
        add(
            "mixed",
            ListenerSpec::Mixed,
            port,
            default_bind,
            global_max_conns,
            None,
            None,
            None,
            &[],
        )?;
    }
    if let Some(port) = raw.socks_port.filter(|p| *p != 0) {
        add(
            "socks",
            ListenerSpec::Socks5,
            port,
            default_bind,
            global_max_conns,
            None,
            None,
            None,
            &[],
        )?;
    }
    if let Some(port) = raw.port.filter(|p| *p != 0) {
        add(
            "http",
            ListenerSpec::Http,
            port,
            default_bind,
            global_max_conns,
            None,
            None,
            None,
            &[],
        )?;
    }
    if raw.firewall.is_some() {
        warn!(
            "firewall: only meaningful under a `listeners:` tproxy entry; \
             the top-level key is ignored — `tproxy-port` uses real TPROXY on \
             Linux and managed REDIRECT elsewhere; `redir-port` never installs \
             rules (issue #563)"
        );
    }
    if raw.udp.is_some() {
        warn!(
            "udp: only meaningful under a `listeners:` entry (`tproxy`/`ss`); \
             the top-level key is ignored (issue #564)"
        );
    }
    if raw.udp_timeout.is_some() {
        warn!(
            "udp-timeout: only meaningful under a `listeners:`/`tun:` entry; \
             the top-level key is ignored (issue #564)"
        );
    }
    if let Some(port) = raw.redir_port.filter(|p| *p != 0) {
        add(
            "redir",
            ListenerSpec::TProxy {
                sni: global_tproxy_sni,
                firewall: false,
                udp: false,
                udp_timeout: default_udp_timeout_secs(),
                transparent: false,
            },
            port,
            default_bind,
            global_max_conns,
            None,
            None,
            None,
            &[],
        )?;
    }
    if let Some(port) = raw.tproxy_port.filter(|p| *p != 0) {
        // Linux follows mihomo: the shorthand is a real TCP TPROXY inbound
        // (accepted local address = original destination) whose rules are
        // owned by the deployer, bound like the other shorthands. Non-Linux
        // platforms keep the historical managed pf REDIRECT shorthand so
        // macOS behavior is unchanged.
        let linux_real_tproxy = cfg!(target_os = "linux");
        add(
            "tproxy",
            shorthand_tproxy_spec(global_tproxy_sni, linux_real_tproxy),
            port,
            if linux_real_tproxy {
                default_bind
            } else {
                "127.0.0.1"
            },
            global_max_conns,
            None,
            None,
            None,
            &[],
        )?;
    }

    let mut named_tun_seen: Option<String> = None;
    for raw_l in raw.listeners.as_deref().unwrap_or(&[]) {
        let is_redir = raw_l.listener_type.eq_ignore_ascii_case("redir");
        check_listener_acl_placement(raw_l)?;
        let client_acl = resolve_listener_client_acl(raw_l)?;
        // Only one effective TUN (named or top-level) is permitted because global TUN/lwIP state is singular.
        if raw_l.listener_type.eq_ignore_ascii_case("tun") {
            if raw.tun.as_ref().is_some_and(|t| t.enable) {
                anyhow::bail!(
                    "listeners[{}]: `type: tun` cannot coexist with `tun.enable: true` — \
                     meow-rs runs one effective TUN; disable the top-level section \
                     or remove this listener",
                    raw_l.name
                );
            }
            if let Some(first) = named_tun_seen.replace(raw_l.name.clone()) {
                anyhow::bail!(
                    "listeners[{}]: second named `type: tun` listener ('{first}' \
                     already declares one) — meow-rs runs one effective TUN",
                    raw_l.name
                );
            }
            for (key, present) in [
                ("enable", raw_l.enable.is_some()),
                ("tun", raw_l.extra.contains_key("tun")),
                ("listen", raw_l.listen.is_some()),
                ("port", raw_l.port.is_some()),
            ] {
                if present {
                    anyhow::bail!(
                        "listeners[{}].{key}: a named `type: tun` takes its options \
                         flat on the entry — `{key}` has no meaning here (the \
                         entry itself is the enabled device; drop it, or use the \
                         top-level `tun:` section instead)",
                        raw_l.name
                    );
                }
            }
            validation::warn_extra(&format!("listener '{}'", raw_l.name), &raw_l.extra);
            for (key, set) in [
                ("firewall", raw_l.firewall.is_some()),
                ("tproxy-sni", raw_l.tproxy_sni.is_some()),
                ("transparent", raw_l.transparent.is_some()),
                ("udp", raw_l.udp.is_some()),
                ("cipher", raw_l.cipher.is_some()),
                ("password", raw_l.password.is_some()),
                ("simple-obfs", raw_l.simple_obfs.is_some()),
                ("shadow-tls", raw_l.shadow_tls.is_some()),
                ("res-tls", raw_l.res_tls.is_some()),
                ("jls-config", raw_l.jls_config.is_some()),
                ("kcp-tun", raw_l.kcp_tun.is_some()),
                ("mux-option", raw_l.mux_option.is_some()),
                ("private-key", raw_l.private_key.is_some()),
                ("peers", raw_l.peers.is_some()),
                ("routing-mark", raw_l.routing_mark.is_some()),
                ("users", raw_l.users.is_some()),
                ("certificate", raw_l.certificate.is_some()),
                ("client-auth-type", raw_l.client_auth_type.is_some()),
                ("client-auth-cert", raw_l.client_auth_cert.is_some()),
                ("ech-key", raw_l.ech_key.is_some()),
                ("allow-insecure", raw_l.allow_insecure.is_some()),
                ("padding-scheme", raw_l.padding_scheme.is_some()),
                ("decryption", raw_l.decryption.is_some()),
                ("alpn", raw_l.alpn.is_some()),
                ("reality-config", raw_l.reality_config.is_some()),
            ] {
                if set {
                    warn!(
                        "listeners[{}].{key}: not meaningful on `type: tun`, ignored; \
                         remove it to suppress this warning",
                        raw_l.name
                    );
                }
            }
            if let Some(name) = raw_l.rule.as_deref().filter(|s| !s.is_empty()) {
                let defined = raw.sub_rules.as_ref().is_some_and(|m| m.contains_key(name));
                if !defined {
                    anyhow::bail!(
                        "listeners[{}].rule: '{name}' references undefined sub-rules block",
                        raw_l.name
                    );
                }
            }
            let route_override = meow_common::InboundRouteOverride::with_policy(
                raw_l.proxy.as_deref(),
                raw_l.rule.as_deref(),
                raw_l.disallow_private.unwrap_or(false),
            );
            let tun = parse_named_tun_config(raw_l, global_max_conns, raw.fake_ip_range())?;
            check_fake_ip_exclusions(
                &format!("listeners[{}]", raw_l.name),
                &tun.route_exclude_address,
                raw.dns.as_ref(),
            )?;
            add(
                &raw_l.name,
                ListenerSpec::Tun(tun),
                // Port `0` keeps the named TUN inert in the port-uniqueness registry.
                0,
                "",
                raw_l.max_connections.unwrap_or(global_max_conns),
                route_override,
                None,
                client_acl,
                &[],
            )?;
            continue;
        }
        #[cfg(not(feature = "tailscale"))]
        if raw_l.listener_type.eq_ignore_ascii_case("tailscale") {
            anyhow::bail!(
                "listeners[{}]: listener type 'tailscale' is not compiled into this build; \
                 rebuild with `--features full` (or `--features tailscale`)",
                raw_l.name
            );
        }
        #[cfg(feature = "tailscale")]
        if raw_l.listener_type.eq_ignore_ascii_case("tailscale") {
            for (key, present) in [
                ("enable", raw_l.enable.is_some()),
                ("listen", raw_l.listen.is_some()),
                ("port", raw_l.port.is_some()),
            ] {
                if present {
                    anyhow::bail!(
                        "listeners[{}].{key}: `type: tailscale` attaches to an in-process \
                         Tailscale node and does not bind a host socket",
                        raw_l.name
                    );
                }
            }
            if let Some(val) = raw_l.extra.get("node") {
                if val.0.as_str().map_or("", str::trim).is_empty() {
                    anyhow::bail!(
                        "listeners[{}].node: must be a non-empty string naming a `type: tailscale` proxy",
                        raw_l.name
                    );
                }
            }
            let mut filtered_extra = raw_l.extra.clone();
            filtered_extra.remove("node");
            validation::warn_extra(&format!("listener '{}'", raw_l.name), &filtered_extra);
            let (node_opt, forced_route) = tailscale_listener_node_and_route(raw_l);
            let Some(proxy_node) = node_opt else {
                anyhow::bail!(
                    "listeners[{}]: `type: tailscale` requires `proxy: <tailscale-node-name>`",
                    raw_l.name
                );
            };
            let mtu = raw_l.mtu.unwrap_or(1280);
            if !(576..=1500).contains(&mtu) {
                anyhow::bail!(
                    "listeners[{}].mtu: {mtu} out of range (must be in 576..=1500)",
                    raw_l.name
                );
            }
            let udp_timeout = match raw_l.udp_timeout {
                Some(0) => anyhow::bail!(
                    "listeners[{}].udp-timeout: must be at least 1 second",
                    raw_l.name
                ),
                Some(s) if s > meow_common::MAX_DURATION_SECS => anyhow::bail!(
                    "listeners[{}].udp-timeout: {s}s exceeds the {}s ceiling",
                    raw_l.name,
                    meow_common::MAX_DURATION_SECS
                ),
                Some(s) => s,
                None => default_udp_timeout_secs(),
            };
            if let Some(name) = raw_l.rule.as_deref().filter(|s| !s.is_empty()) {
                let defined = raw.sub_rules.as_ref().is_some_and(|m| m.contains_key(name));
                if !defined {
                    anyhow::bail!(
                        "listeners[{}].rule: '{name}' references undefined sub-rules block",
                        raw_l.name
                    );
                }
            }
            let route_override = meow_common::InboundRouteOverride::with_policy(
                forced_route,
                raw_l.rule.as_deref(),
                raw_l.disallow_private.unwrap_or(false),
            );
            add(
                &raw_l.name,
                ListenerSpec::Tailscale(TailscaleListenerConfig {
                    proxy_node: proxy_node.to_owned(),
                    mtu,
                    udp: raw_l.udp.unwrap_or(true),
                    udp_timeout,
                }),
                0,
                "",
                raw_l.max_connections.unwrap_or(global_max_conns),
                route_override,
                None,
                client_acl,
                &[],
            )?;
            continue;
        }
        let spec = parse_listener_spec(raw_l, default_bind, global_tproxy_sni, sniffer_declared)?;
        if !matches!(spec, ListenerSpec::WireGuard(_) | ListenerSpec::Vless(_)) {
            validation::warn_extra(&format!("listener '{}'", raw_l.name), &raw_l.extra);
            if let Some(obfs) = &raw_l.simple_obfs {
                validation::warn_extra(
                    &format!("listener '{}' simple-obfs", raw_l.name),
                    &obfs.extra,
                );
            }
        }
        #[inline(never)]
        fn warn_fields_only_on(name: &str, only_on: &str, fields: &[(&str, bool)]) {
            for &(key, set) in fields {
                if set {
                    warn!(
                        "listeners[{name}].{key}: only meaningful on {only_on}, ignored; \
                         remove it to suppress this warning"
                    );
                }
            }
        }
        if !matches!(spec, ListenerSpec::TProxy { .. }) {
            warn_fields_only_on(
                &raw_l.name,
                "`type: tproxy`",
                &[
                    ("firewall", raw_l.firewall.is_some()),
                    ("tproxy-sni", raw_l.tproxy_sni.is_some()),
                    ("transparent", raw_l.transparent.is_some()),
                ],
            );
        }
        if !is_redir
            && matches!(
                spec,
                ListenerSpec::Mixed
                    | ListenerSpec::Http
                    | ListenerSpec::Socks5
                    | ListenerSpec::TProxy { .. }
            )
        {
            warn_fields_only_on(
                &raw_l.name,
                "`type: shadowsocks`",
                &[
                    ("cipher", raw_l.cipher.is_some()),
                    ("password", raw_l.password.is_some()),
                    ("simple-obfs", raw_l.simple_obfs.is_some()),
                    ("shadow-tls", raw_l.shadow_tls.is_some()),
                    ("res-tls", raw_l.res_tls.is_some()),
                    ("jls-config", raw_l.jls_config.is_some()),
                    ("kcp-tun", raw_l.kcp_tun.is_some()),
                    ("mux-option", raw_l.mux_option.is_some()),
                ],
            );
        }
        match (&spec, raw_l.udp_timeout) {
            (ListenerSpec::TProxy { udp: true, .. }, _)
            | (ListenerSpec::WireGuard(_), _)
            | (_, None) => {}
            (ListenerSpec::TProxy { .. }, Some(_)) if is_redir => {}
            (ListenerSpec::TProxy { .. }, Some(_)) => warn!(
                "listeners[{}].udp-timeout: has no effect unless `udp: true` is set; \
                 remove it to suppress this warning",
                raw_l.name
            ),
            (_, Some(_)) => {
                warn_fields_only_on(
                    &raw_l.name,
                    "`type: tproxy`/`wireguard`",
                    &[("udp-timeout", true)],
                );
            }
        }
        if !matches!(
            spec,
            ListenerSpec::TProxy { .. }
                | ListenerSpec::Shadowsocks(_)
                | ListenerSpec::WireGuard(_)
                | ListenerSpec::Anytls(_)
                | ListenerSpec::Vless(_)
        ) {
            warn_fields_only_on(
                &raw_l.name,
                "`type: tproxy`/`shadowsocks`/`wireguard`/`vless`",
                &[("udp", raw_l.udp.is_some())],
            );
        }
        if !matches!(
            spec,
            ListenerSpec::WireGuard(_) | ListenerSpec::Anytls(_) | ListenerSpec::Vless(_)
        ) {
            warn_fields_only_on(
                &raw_l.name,
                "`type: wireguard`/`anytls`/`vless`",
                &[("private-key", raw_l.private_key.is_some())],
            );
        }
        if !matches!(spec, ListenerSpec::WireGuard(_)) {
            warn_fields_only_on(
                &raw_l.name,
                "`type: wireguard`/`tun`",
                &[
                    ("mtu", raw_l.mtu.is_some()),
                    ("peers", raw_l.peers.is_some()),
                ],
            );
        }
        if !matches!(spec, ListenerSpec::Anytls(_) | ListenerSpec::Vless(_)) {
            warn_fields_only_on(
                &raw_l.name,
                "`type: anytls`/`vless`",
                &[
                    ("users", raw_l.users.is_some()),
                    ("certificate", raw_l.certificate.is_some()),
                    ("client-auth-type", raw_l.client_auth_type.is_some()),
                    ("client-auth-cert", raw_l.client_auth_cert.is_some()),
                    ("ech-key", raw_l.ech_key.is_some()),
                    ("allow-insecure", raw_l.allow_insecure.is_some()),
                ],
            );
        }
        if !matches!(spec, ListenerSpec::Anytls(_)) {
            warn_fields_only_on(
                &raw_l.name,
                "`type: anytls`",
                &[
                    ("padding-scheme", raw_l.padding_scheme.is_some()),
                    ("enable", raw_l.enable.is_some()),
                ],
            );
        }
        if !matches!(spec, ListenerSpec::Vless(_)) {
            warn_fields_only_on(
                &raw_l.name,
                "`type: vless`",
                &[
                    ("decryption", raw_l.decryption.is_some()),
                    ("alpn", raw_l.alpn.is_some()),
                    ("reality-config", raw_l.reality_config.is_some()),
                ],
            );
        }
        warn_fields_only_on(
            &raw_l.name,
            "`type: tun`",
            &[
                ("device", raw_l.device.is_some()),
                ("stack", raw_l.stack.is_some()),
                ("dns-hijack", raw_l.dns_hijack.is_some()),
                ("auto-route", raw_l.auto_route.is_some()),
                ("outbound-interface", raw_l.outbound_interface.is_some()),
                ("inet4-address", raw_l.inet4_address.is_some()),
                ("inet6-address", raw_l.inet6_address.is_some()),
                ("dns-mode", raw_l.dns_mode.is_some()),
                ("strict-route", raw_l.strict_route.is_some()),
                (
                    "auto-detect-interface",
                    raw_l.auto_detect_interface.is_some(),
                ),
                ("auto-redirect", raw_l.auto_redirect.is_some()),
                (
                    "endpoint-independent-nat",
                    raw_l.endpoint_independent_nat.is_some(),
                ),
                ("mtu-v6", raw_l.mtu_v6.is_some()),
                ("route-address", raw_l.route_address.is_some()),
                (
                    "route-exclude-address",
                    raw_l.route_exclude_address.is_some(),
                ),
                ("include-uid", raw_l.include_uid.is_some()),
                ("exclude-uid", raw_l.exclude_uid.is_some()),
                ("gso", raw_l.gso.is_some()),
                ("file-descriptor", raw_l.file_descriptor.is_some()),
            ],
        );
        let listen_raw = raw_l.listen.as_deref().unwrap_or_else(|| {
            // `redir` and `transparent: true` see PREROUTING traffic on interface IPs, so default to `default_bind`; other tproxy defaults to `127.0.0.1`.
            let gateway_facing = is_redir
                || matches!(
                    spec,
                    ListenerSpec::TProxy {
                        transparent: true,
                        ..
                    }
                );
            if matches!(spec, ListenerSpec::WireGuard(_)) {
                // WireGuard defaults to `0.0.0.0` to accept network peers.
                "0.0.0.0"
            } else if gateway_facing || !matches!(spec, ListenerSpec::TProxy { .. }) {
                default_bind
            } else {
                "127.0.0.1"
            }
        });
        // Check raw `listen` before socket normalization strips IPv6 zone IDs.
        if matches!(&spec, ListenerSpec::TProxy { udp: true, .. }) {
            validate_tproxy_udp_listen(listen_raw, &raw_l.name)?;
        }
        let (listen, port) = match &spec {
            ListenerSpec::Anytls(cfg) => (cfg.addresses[0].listen.clone(), cfg.addresses[0].port),
            ListenerSpec::Vless(cfg) => (cfg.addresses[0].listen.clone(), cfg.addresses[0].port),
            _ => resolve_listener_bind(listen_raw, raw_l.port)?,
        };
        // `listeners[].rule` selects a `sub-rules:` block by name (required in the same document).
        if let Some(name) = raw_l.rule.as_deref().filter(|s| !s.is_empty()) {
            let defined = raw.sub_rules.as_ref().is_some_and(|m| m.contains_key(name));
            if !defined {
                anyhow::bail!(
                    "listeners[{}].rule: '{name}' references undefined sub-rules block",
                    raw_l.name
                );
            }
        }
        let route_override = meow_common::InboundRouteOverride::with_policy(
            raw_l.proxy.as_deref(),
            raw_l.rule.as_deref(),
            raw_l.disallow_private.unwrap_or(false),
        );
        // `0` normalizes to `None` (a literal mark-0 `setsockopt` would match the firewall-exempt wildcard).
        let routing_mark = match spec {
            ListenerSpec::TProxy { .. } | ListenerSpec::WireGuard(_) => {
                if raw_l.routing_mark.is_some() {
                    warn!(
                        "listeners[{}].routing-mark: has no effect on `type: {}` — \
                         only socket listeners with a client-facing bind honour it \
                         (mixed/socks5/http/shadowsocks); ignored",
                        raw_l.name,
                        if is_redir {
                            "redir"
                        } else {
                            raw_l.listener_type.as_str()
                        }
                    );
                }
                None
            }
            _ => raw_l.routing_mark.filter(|m| *m != 0),
        };
        // Match the impls' `cfg`: OHOS has `target_os = "linux"` but omits `SO_MARK`.
        #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
        if routing_mark.is_some() {
            warn!(
                "listeners[{}].routing-mark: SO_MARK is Linux-only — ignored \
                 on this platform; remove it to suppress this warning",
                raw_l.name
            );
        }
        let max_connections = raw_l.max_connections.unwrap_or(global_max_conns);
        let extra_ports: Vec<u16> = match &spec {
            ListenerSpec::Anytls(cfg) => cfg.addresses[1..].iter().map(|a| a.port).collect(),
            ListenerSpec::Vless(cfg) => cfg.addresses[1..].iter().map(|a| a.port).collect(),
            _ => Vec::new(),
        };
        add(
            &raw_l.name,
            spec,
            port,
            &listen,
            max_connections,
            route_override,
            routing_mark,
            client_acl,
            &extra_ports,
        )?;
    }

    Ok(result)
}

pub async fn build_config(
    raw: raw::RawConfig,
    cache_dir: Option<&Path>,
) -> Result<Config, anyhow::Error> {
    dns_parser::validate_node_policy_sources(&raw)?;
    // Snapshot and restore `global_ua` on build error so a rejected config never leaks its UA.
    let previous_ua = meow_common::global_ua();
    meow_common::set_global_ua(validate_global_ua(raw.global_ua.as_deref())?);
    let built = build_config_inner(raw, cache_dir).await;
    if built.is_err() {
        meow_common::set_global_ua(previous_ua.as_deref());
    }
    built
}

async fn build_config_inner(
    mut raw: raw::RawConfig,
    cache_dir: Option<&Path>,
) -> Result<Config, anyhow::Error> {
    // Run pure local validations before any ECH/provider network work.
    let ntp_resolved_for_config = resolve_ntp(&raw)?;
    let tcp_idle_timeout = resolve_tcp_idle_timeout(&raw)?;
    let tcp_keepalive = resolve_tcp_keepalive(&raw)?;
    let _ = resolve_outbound_tcp_keepalive(&raw)?;
    let lan_acl = Arc::new(resolve_lan_acl(&raw)?);
    let (bind_addr, global_tproxy_sni) = listener_bind_inputs(&raw);
    if cfg!(target_os = "linux") && raw.tproxy_port.is_some_and(|p| p != 0) {
        static LINUX_TPROXY_PORT_WARNED: std::sync::Once = std::sync::Once::new();
        LINUX_TPROXY_PORT_WARNED.call_once(|| {
            warn!(
                "tproxy-port: Linux uses a real TPROXY TCP listener \
                 (firewall: false, transparent: true) on {bind_addr}; the \
                 deployer must install TPROXY rules. For the former managed \
                 output-chain REDIRECT, declare a `listeners:` entry with \
                 `type: tproxy` and `firewall: true`"
            );
        });
    }
    let named_listeners = build_named_listeners(&raw, &bind_addr, global_tproxy_sni)?;
    let tun = parse_tun_config_with_dns(raw.tun.as_ref(), raw.max_connections, raw.dns.as_ref())?;
    let sniffer = parse_sniffer_config(&raw, raw.strict.unwrap_or(false))?;
    let auth = Arc::new(
        auth::parse_auth_config(
            raw.authentication.as_deref(),
            raw.skip_auth_prefixes.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?,
    );
    let geodata = geodata::parse_geodata_with_base(&raw, cache_dir)?;
    let mode = match raw.mode.as_deref().unwrap_or("rule").parse::<TunnelMode>() {
        Ok(m) => m,
        Err(e) if raw.strict.unwrap_or(false) => {
            anyhow::bail!("mode: {e} (strict mode)");
        }
        Err(e) => {
            warn!("mode: {e}; defaulting to 'rule'");
            TunnelMode::Rule
        }
    };

    // Validate mux shape before ECH pre-resolution opens sockets.
    proxy_parser::check_mux_shape(&raw, raw.strict.unwrap_or(false))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let module_cache = surge_modules::prepare(&mut raw, cache_dir).await?;
    // Pre-resolve DNS-sourced ECH configs so sync `parse_proxy` can stay synchronous.
    if let Some(ps) = raw.proxies.as_mut() {
        ech_dns::preresolve_ech_with_dns(ps, raw.strict.unwrap_or(false), raw.dns.as_ref())
            .await
            .map_err(|e| anyhow::anyhow!("{e} (strict mode)"))?;
    }

    let log_level = raw.log_level.clone().unwrap_or_else(|| "info".to_string());
    // Normalize mihomo's `'*'` wildcard to `0.0.0.0` (`'::'` stays dual-stack).
    let bind_address = match raw.bind_address.as_deref() {
        None => "127.0.0.1".to_string(),
        Some("*" | "") => "0.0.0.0".to_string(),
        Some(addr) => addr.to_string(),
    };

    let allow_inbound_loopback = effective_allow_inbound_loopback(raw.allow_inbound_loopback);
    let disallow_inbound_private = effective_disallow_inbound_private(raw.disallow_inbound_private);
    let general = GeneralConfig {
        mode,
        log_level,
        ipv6: effective_ipv6(raw.ipv6),
        allow_lan: raw.allow_lan.unwrap_or(false),
        allow_inbound_loopback,
        disallow_inbound_private,
        bind_address,
        connection_notes: raw.connection_notes.unwrap_or(false),
        logbook: raw::RawLogbook::enabled(raw.logbook.as_ref()),
        tcp_idle_timeout,
        tcp_concurrent: effective_tcp_concurrent(raw.tcp_concurrent),
        health_check_lazy: effective_health_check_lazy(raw.health_check_lazy),
        find_process_mode: raw.find_process_mode.unwrap_or_default(),
    };

    let provider_dialer_registry = meow_proxy::dialer::ProxyRegistry::default();
    let provider_dns_cell = meow_dns::new_dns_outbound_cell();
    let direct_policy =
        meow_common::DirectPolicyCell::new(allow_inbound_loopback, disallow_inbound_private);

    let mut dropped_providers = DroppedProviders::default();
    let proxy_providers = if let Some(raw_pp) = raw.proxy_providers.as_ref() {
        if raw_pp.is_empty() {
            HashMap::new()
        } else {
            proxy_provider::load_proxy_providers_within_with_policy(
                raw_pp,
                cache_dir,
                general.ipv6,
                raw.strict.unwrap_or(false),
                &provider_dialer_registry,
                raw.global_client_fingerprint.as_deref(),
                general.health_check_lazy,
                provider_fetch_deadline(),
                Some(&provider_dns_cell),
                Some(&direct_policy),
                &mut dropped_providers,
            )
            .await?
        }
    } else {
        HashMap::new()
    };

    // Single-pass startup: create shared `ResolverSlot` upfront, build proxies/rules once, then swap the built `ResolverGen` in.
    let dialer_registry = meow_proxy::dialer::ProxyRegistry::default();
    let cache_dir_buf = cache_dir.map(Path::to_path_buf);
    let selection_backing = std::sync::Arc::new(meow_proxy::SelectionBacking::new(
        cache_dir_buf
            .as_ref()
            .map(|d| d.join("selector-cache.json")),
    ));
    let resolved_profile = resolve_profile(&raw);
    if !is_offline_validate() {
        selection_backing
            .prepare(resolved_profile.store_selected)
            .await;
    }
    let selector_writer = selection_backing.attach(resolved_profile.store_selected);

    let prefetch_proxies = if prefetch_proxy_layer_needed(&raw, &geodata) {
        prefetch_proxy_layer_async(
            &raw,
            &proxy_providers,
            selector_writer.as_ref(),
            &provider_dialer_registry,
            &provider_dns_cell,
        )
        .await?
    } else {
        None
    };

    let provider_payloads = Arc::new(
        prefetch_rule_provider_payloads_async(
            &raw,
            cache_dir_buf.clone(),
            prefetch_proxies.clone(),
        )
        .await,
    );

    let geo_scan_lines = collect_geo_scan_lines(&raw, &provider_payloads);
    let geo_needs = geo_references(&raw, &geo_scan_lines);
    ensure_geodata(
        &raw,
        &geodata,
        &geo_scan_lines,
        prefetch_proxies.as_deref().map(|p| &p.map),
        &chained_provider_names(&proxy_providers),
    )
    .await;
    drop(geo_scan_lines);
    drop(prefetch_proxies);

    let ctx = build_parser_context_with_geo_async(
        raw.clone(),
        geodata.clone(),
        Arc::clone(&provider_payloads),
    )
    .await?;

    let stub_resolver = Arc::new(meow_dns::Resolver::new_system(
        meow_trie::DomainTrie::new(),
        false,
        general.ipv6,
    ));
    let resolver_slot = meow_dns::new_resolver_slot_state(stub_resolver, false);
    // Bind `provider_dns_cell` upfront so `type: dns` leaves SERVFAIL until DNS populates it.
    *provider_dns_cell.write() = Some(Arc::clone(&resolver_slot));

    let mut res = rebuild_from_raw_impl_async(
        raw.clone(),
        cache_dir_buf.clone(),
        Some(Arc::clone(&resolver_slot)),
        proxy_providers.clone(),
        selector_writer.clone(),
        ctx.clone(),
        Arc::clone(&provider_payloads),
        dialer_registry.clone(),
        provider_dialer_registry.clone(),
        Arc::clone(&provider_dns_cell),
        direct_policy.clone(),
    )
    .await?;
    dropped_providers.take_rule(&mut res.dropped_providers);
    let proxies = res.proxies;
    let rules = res.rules;
    let sub_rules = res.sub_rules;
    let rule_providers = res.rule_providers;
    let tailscale_nodes = res.tailscale_nodes;

    // `dns_proxies` uses weak targets to avoid a `resolver -> DIRECT -> resolver` cycle.
    let dns_proxies = dns_proxy::registry(&proxies, &dialer_registry);
    let mut dns_config = dns_parser::parse_dns(
        &raw,
        geodata.mmdb_path.as_deref(),
        cache_dir,
        &dns_proxies,
        ctx.geosite.clone(),
        &rule_providers,
        None,
    )
    .await?;
    *resolver_slot.write() = meow_dns::ResolverGen {
        resolver: Arc::clone(&dns_config.resolver),
        enabled: dns_config.enabled,
    };
    dns_config.resolver_slot = resolver_slot;

    let listeners = ListenerConfig {
        mixed_port: raw.mixed_port,
        socks_port: raw.socks_port,
        http_port: raw.port,
        bind_address: bind_addr,
        tproxy_port: raw.tproxy_port,
        tproxy_sni: global_tproxy_sni,
        // Normalize `0` to `None` so mark-0 cannot act as an exempt wildcard.
        routing_mark: raw.routing_mark.filter(|m| *m != 0),
        tcp_keepalive,
        lan_acl_slot: meow_common::new_lan_acl_slot(Arc::clone(&lan_acl)),
        lan_acl,
        named: named_listeners,
    };

    validate_external_ui_name(raw.external_ui_name.as_deref())?;
    let external_ui_name = normalize_external_ui_name(raw.external_ui_name.as_deref());
    let external_ui = raw
        .external_ui
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|base| resolve_external_ui_dir(base, cache_dir))
        .transpose()?;
    let external_controller_tls = raw
        .external_controller_tls
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(String::from);
    // Shape-only validation here; PEM parsing and missing files defer to endpoint bind so broken TLS doesn't kill boot.
    let tls_certificate = raw
        .tls
        .as_ref()
        .and_then(|t| t.certificate.as_deref())
        .filter(|s| !s.is_empty())
        .map(String::from);
    let tls_private_key = raw
        .tls
        .as_ref()
        .and_then(|t| t.private_key.as_deref())
        .filter(|s| !s.is_empty())
        .map(String::from);
    if external_controller_tls.is_none() && (tls_certificate.is_some() || tls_private_key.is_some())
    {
        warn!(
            "tls.certificate/tls.private-key set without external-controller-tls; \
             the keys only feed the HTTPS controller listener and are ignored"
        );
    }
    let api = ApiConfig {
        external_controller: parse_optional_socket_addr(
            "external-controller",
            raw.external_controller.as_deref(),
        )?,
        external_controller_tls,
        external_controller_unix: raw
            .external_controller_unix
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(String::from),
        external_controller_pipe: raw
            .external_controller_pipe
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(String::from),
        tls_certificate,
        tls_private_key,
        cors: ApiCorsConfig::from_raw(raw.external_controller_cors.as_ref()),
        secret: raw.secret.clone(),
        external_ui,
        external_ui_name,
        external_ui_url: raw
            .external_ui_url
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(String::from),
    };

    info!(
        "Config loaded: mode={}, proxies={}, rules={}",
        mode,
        proxies.len(),
        rules.len()
    );

    // Publish `store_selected` to un-fence attached `SelectionBacking` writers.
    selection_backing.commit(resolved_profile.store_selected);

    module_cache.commit().await;
    Ok(Config {
        general,
        dns: dns_config,
        proxies,
        proxy_providers,
        provider_dialer_registry,
        provider_dns_cell,
        direct_policy,
        rules,
        https: res.https,
        sub_rules,
        rule_providers,
        dropped_providers,
        dialer_registry,
        selection: selection_backing,
        ntp: ntp_resolved_for_config,
        listeners,
        tun,
        api,
        sniffer,
        auth,
        raw,
        geodata,
        geo_needs,
        tailscale_nodes,
    })
}

/// Extracts health-check specs using last-wins on duplicate group names (even if a non-checkable group supersedes a checkable one).
///
/// Groups that omit `lazy` inherit the built-in default (`true`, matching mihomo).
/// Call [`extract_health_check_specs_with_default`] when honoring top-level `health-check-lazy`.
pub fn extract_health_check_specs(
    raw_groups: &[raw::RawProxyGroup],
) -> Vec<meow_common::HealthCheckSpec> {
    extract_health_check_specs_with_default(raw_groups, effective_health_check_lazy(None))
}

/// Extracts health-check specs using last-wins on duplicate group names, falling back to `default_lazy` when a group omits `lazy`.
pub fn extract_health_check_specs_with_default(
    raw_groups: &[raw::RawProxyGroup],
    default_lazy: bool,
) -> Vec<meow_common::HealthCheckSpec> {
    const DEFAULT_URL: &str = meow_common::DEFAULT_HEALTH_CHECK_URL;
    const DEFAULT_INTERVAL_SECS: u64 = 300;
    let mut last: Vec<&raw::RawProxyGroup> = Vec::new();
    for g in raw_groups {
        match last.iter_mut().find(|prev| prev.name == g.name) {
            Some(prev) => *prev = g,
            None => last.push(g),
        }
    }
    last.iter()
        .filter(|g| {
            matches!(
                g.group_type.as_str(),
                "fallback" | "url-test" | "load-balance"
            )
        })
        .filter_map(|g| {
            // `interval: 0` disables periodic checks (and makes reconcile remove any running task).
            let interval_secs = match g.interval {
                Some(0) => return None,
                Some(i) => i,
                None => DEFAULT_INTERVAL_SECS,
            };
            Some(meow_common::HealthCheckSpec {
                group_name: g.name.clone(),
                url: g.url.as_deref().unwrap_or(DEFAULT_URL).to_string(),
                chain_url: g.chain_url.clone(),
                interval_secs,
                lazy: g.lazy.unwrap_or(default_lazy),
            })
        })
        .collect()
}

#[cfg(test)]
mod lib_tests;
