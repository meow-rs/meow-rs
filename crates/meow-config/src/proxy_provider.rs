use crate::dropped_providers::DroppedProviders;
use crate::proxy_parser;
use crate::raw::{RawHealthCheck, RawProxyProvider};
use crate::subscription_userinfo::{self, SubscriptionUserinfo};
use dashmap::DashMap;
use meow_common::atomic::AtomicU;
use meow_common::logbook::{self, Level};
use meow_common::{ProviderSlot, Proxy};
use meow_proxy::dialer::ProxyRegistry;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};

#[cfg(not(test))]
pub(crate) const BACKGROUND_RETRY_MIN: Duration = Duration::from_secs(5);
#[cfg(test)]
pub(crate) const BACKGROUND_RETRY_MIN: Duration = Duration::from_millis(20);
#[cfg(not(test))]
pub(crate) const BACKGROUND_RETRY_MAX: Duration = Duration::from_secs(300);
#[cfg(test)]
pub(crate) const BACKGROUND_RETRY_MAX: Duration = Duration::from_millis(80);
/// Caps cache revalidation retries (~75 s in prod to outlast VPN startup) before falling back to interval.
pub(crate) const MAX_REVALIDATION_ATTEMPTS: u32 = 5;
const USERINFO_SUFFIX: &str = ".subscription-userinfo";

pub struct HealthCheckConfig {
    /// Trimmed; empty disables periodic and manual probing.
    pub url: String,
    /// Gates only periodic probing; manual healthcheck and API echo ignore this.
    pub enable: bool,
    pub interval: u64,
    pub timeout: u64,
    pub expected_status: String,
    pub lazy: bool,
}

pub struct ProxyProvider {
    pub name: String,
    pub slot: ProviderSlot,
    pub(crate) usage: Option<Arc<meow_proxy::group::ProviderUsage>>,
    pub vehicle_type: &'static str,
    vehicle: Vehicle,
    filter: Option<fancy_regex::Regex>,
    exclude_filter: Option<fancy_regex::Regex>,
    exclude_type: Vec<String>,
    pub health_check: Option<HealthCheckConfig>,
    updated_at: AtomicU,
    /// Name-sorted, repeating name per value (RFC 9110 §5.2).
    header: Vec<(String, String)>,
    ipv6: bool,
    /// Always false for remote HTTP providers so feeds cannot spawn local binaries.
    allow_external_plugin: bool,
    /// Atomic so live reused providers observe `strict` flips across `PUT /configs`.
    strict: AtomicBool,
    /// Baked into parsed nodes; changes force a rebuild in `matches_def`.
    global_client_fingerprint: Option<String>,
    /// Republished live registry so long-lived nodes resolve current routes.
    dialer_registry: ProxyRegistry,
    download_proxy: Option<smol_str::SmolStr>,
    /// Republished live DNS cell so refreshed nodes resolve the current resolver.
    dns_cell: meow_dns::DnsOutboundCell,
    direct_policy: Option<meow_common::DirectPolicyCell>,
    /// Set when `download_proxy` could not resolve at startup; retried post-publish.
    deferred_initial: AtomicBool,
    /// Separate from `deferred_initial` to avoid racing `fetch_source` clearing it.
    background_pending: AtomicBool,
    /// Prevents a queued background attempt from duplicating a straggling startup fetch.
    fetched_remote: AtomicBool,
    /// Wakes health-check sweep on commit (`notify_one` stores a permit before first wait).
    members_changed: tokio::sync::Notify,
    /// True when committed on-lane with deferred ECH DNS; detached fetch must re-parse once.
    ech_pending: AtomicBool,
    declared_dialers: RwLock<Vec<String>>,
    provider_dialer: Option<String>,
    /// Precedence: `override.dialer-proxy` > provider `dialer-proxy` > node `dialer-proxy`.
    override_dialer: Option<String>,
    node_override: NodeOverride,
    /// Serializes refreshes so `slot`, `declared_dialers`, and `derived` stay from one generation.
    refresh_lock: tokio::sync::Mutex<()>,
    /// Weak filtered group views; dead views are pruned on refresh and commit.
    derived: RwLock<Vec<(GroupFilter, WeakSlot)>>,
    /// Normalized by `def_identity` so declaration changes force a rebuild.
    def: RawProxyProvider,
    content_hash: Mutex<Option<(u64, bool)>>,
    last_payload: Mutex<Option<String>>,
    subscription_userinfo: Mutex<Option<SubscriptionUserinfo>>,
}

type WeakSlot = std::sync::Weak<RwLock<Vec<Arc<dyn Proxy>>>>;

/// Group-level filter applied only to provider members (`use:` / `include-all`), never static `proxies:`.
#[derive(Clone, Debug)]
pub struct GroupFilter {
    filter: Option<fancy_regex::Regex>,
    exclude_filter: Option<fancy_regex::Regex>,
    exclude_type: Vec<String>,
}

impl GroupFilter {
    pub fn from_raw_group(raw: &crate::raw::RawProxyGroup) -> Result<Option<Self>, String> {
        let filter = compile_opt_regex(&raw.filter, "filter")?;
        let exclude_filter = compile_opt_regex(&raw.exclude_filter, "exclude-filter")?;
        let exclude_type = split_exclude_types(raw.exclude_type.as_deref());
        if filter.is_none() && exclude_filter.is_none() && exclude_type.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            filter,
            exclude_filter,
            exclude_type,
        }))
    }

    fn keep(&self, proxy: &dyn Proxy) -> bool {
        let name = proxy.name();
        if let Some(re) = &self.filter {
            if !regex_matches(re, name) {
                return false;
            }
        }
        if let Some(re) = &self.exclude_filter {
            if regex_matches(re, name) {
                return false;
            }
        }
        !self
            .exclude_type
            .iter()
            .any(|t| adapter_type_matches(t, proxy.adapter_type()))
    }
}

fn adapter_type_matches(token: &str, adapter_type: meow_common::AdapterType) -> bool {
    if token.eq_ignore_ascii_case(&adapter_type.to_string()) {
        return true;
    }
    matches!(adapter_type, meow_common::AdapterType::Shadowsocks)
        && token.eq_ignore_ascii_case("ss")
}

fn split_exclude_types(raw: Option<&[String]>) -> Vec<String> {
    raw.unwrap_or(&[])
        .iter()
        .flat_map(|s| s.split('|'))
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

enum Vehicle {
    File(PathBuf),
    Http {
        url: String,
        /// `None` fetches to memory only when no cache containment root exists.
        cache_path: Option<PathBuf>,
    },
    /// Pre-parsed inline proxy maps; `hash` is a deterministic digest for dedup.
    Inline {
        maps: Arc<[HashMap<String, serde_json::Value>]>,
        hash: u64,
    },
}

enum FetchedPayload {
    Text(String),
    Inline {
        maps: Arc<[HashMap<String, serde_json::Value>]>,
        hash: u64,
    },
}

impl FetchedPayload {
    fn content_hash(&self) -> u64 {
        match self {
            Self::Text(text) => content_hash(text),
            Self::Inline { hash, .. } => *hash,
        }
    }
}

/// mihomo `override:` node defaults and name affixes, excluding `dialer-proxy`.
#[derive(Default, Debug, Clone)]
struct NodeOverride {
    fields: Vec<(&'static str, serde_json::Value)>,
    prefix: Option<String>,
    suffix: Option<String>,
}

impl NodeOverride {
    const BOOL_FIELDS: [(&'static str, &'static str); 4] = [
        ("tfo", "tfo"),
        ("mptcp", "mptcp"),
        ("udp", "udp"),
        ("skip-cert-verify", "skip-cert-verify"),
    ];
    const STRING_FIELDS: [(&'static str, &'static str); 5] = [
        ("up", "up"),
        ("down", "down"),
        ("name-cert-verify", "name-cert-verify"),
        ("interface-name", "interface-name"),
        ("ip-version", "ip-version"),
    ];

    fn from_raw(provider: &str, raw: &HashMap<String, serde_json::Value>) -> Result<Self, String> {
        let mut out = Self::default();
        for (key, value) in raw {
            match key.as_str() {
                "dialer-proxy" => {}
                "additional-prefix" => {
                    out.prefix = Some(expect_string(provider, key, value)?.to_string());
                }
                "additional-suffix" => {
                    out.suffix = Some(expect_string(provider, key, value)?.to_string());
                }
                "routing-mark" => {
                    let mark = value.as_i64().ok_or_else(|| {
                        format!(
                            "proxy-provider '{provider}': override.routing-mark must be an integer"
                        )
                    })?;
                    out.fields
                        .push(("routing-mark", serde_json::Value::from(mark)));
                }
                "udp-over-tcp" | "proxy-name" | "override-expr" => {
                    warn!(
                        provider = %provider,
                        "proxy-provider override key '{key}' is not supported"
                    );
                }
                other => {
                    if let Some((_, target)) = Self::BOOL_FIELDS
                        .iter()
                        .find(|(source, _)| *source == other)
                    {
                        let flag = value.as_bool().ok_or_else(|| {
                            format!(
                                "proxy-provider '{provider}': override.{other} must be a boolean"
                            )
                        })?;
                        out.fields.push((target, serde_json::Value::Bool(flag)));
                    } else if let Some((_, target)) = Self::STRING_FIELDS
                        .iter()
                        .find(|(source, _)| *source == other)
                    {
                        let text = expect_string(provider, other, value)?;
                        out.fields
                            .push((target, serde_json::Value::String(text.to_string())));
                    } else {
                        warn!(
                            provider = %provider,
                            "proxy-provider override key '{other}' is not supported"
                        );
                    }
                }
            }
        }
        Ok(out)
    }

    fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.prefix.is_none() && self.suffix.is_none()
    }

    fn apply(&self, map: &mut HashMap<String, serde_json::Value>) -> String {
        for (key, value) in &self.fields {
            map.insert((*key).to_string(), value.clone());
        }
        let mut name = map
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        if let Some(prefix) = &self.prefix {
            name = format!("{prefix}{name}");
        }
        if let Some(suffix) = &self.suffix {
            name = format!("{name}{suffix}");
        }
        map.insert("name".to_string(), serde_json::Value::String(name.clone()));
        name
    }
}

fn expect_string<'a>(
    provider: &str,
    key: &str,
    value: &'a serde_json::Value,
) -> Result<&'a str, String> {
    value
        .as_str()
        .ok_or_else(|| format!("proxy-provider '{provider}': override.{key} must be a string"))
}

impl ProxyProvider {
    pub fn new(
        name: &str,
        raw: &RawProxyProvider,
        cache_dir: Option<&Path>,
        ipv6: bool,
        strict: bool,
        dialer_registry: meow_proxy::dialer::ProxyRegistry,
    ) -> Result<Self, String> {
        Self::new_with_client_fingerprint(
            name,
            raw,
            cache_dir,
            ipv6,
            strict,
            dialer_registry,
            None,
            None,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is an independent provider-build input; bundling \
                  them would only rename the same list"
    )]
    pub fn new_with_client_fingerprint(
        name: &str,
        raw: &RawProxyProvider,
        cache_dir: Option<&Path>,
        ipv6: bool,
        strict: bool,
        dialer_registry: meow_proxy::dialer::ProxyRegistry,
        global_client_fingerprint: Option<&str>,
        dns_cell: Option<meow_dns::DnsOutboundCell>,
    ) -> Result<Self, String> {
        Self::new_with_defaults(
            name,
            raw,
            cache_dir,
            ipv6,
            strict,
            dialer_registry,
            global_client_fingerprint,
            crate::effective_health_check_lazy(None),
            dns_cell,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is an independent provider-build input; bundling \
                  them would only rename the same list"
    )]
    pub(crate) fn new_with_defaults(
        name: &str,
        raw: &RawProxyProvider,
        cache_dir: Option<&Path>,
        ipv6: bool,
        strict: bool,
        dialer_registry: meow_proxy::dialer::ProxyRegistry,
        global_client_fingerprint: Option<&str>,
        default_health_check_lazy: bool,
        dns_cell: Option<meow_dns::DnsOutboundCell>,
    ) -> Result<Self, String> {
        // All on-disk paths must remain contained inside `cache_dir`.
        let (vehicle, vehicle_type) = match raw.provider_type.as_str() {
            "file" => {
                let path_str = raw
                    .path
                    .as_deref()
                    .ok_or("file proxy-provider requires 'path'")?;
                let Some(dir) = cache_dir else {
                    return Err(format!(
                        "proxy-provider '{name}': 'path' cannot be used without a provider \
                         cache directory"
                    ));
                };
                let path = crate::safe_path::resolve_contained(dir, Path::new(path_str))
                    .map_err(|e| format!("proxy-provider '{name}': {e}"))?;
                (Vehicle::File(path), "File")
            }
            "http" => {
                let url = raw
                    .url
                    .as_deref()
                    .ok_or("http proxy-provider requires 'url'")?
                    .to_string();
                // Reject unparseable URLs upfront under strict mode instead of registering an empty provider.
                if strict && url::Url::parse(&url).is_err() {
                    return Err(format!(
                        "proxy-provider '{name}': invalid url '{url}' (strict mode)"
                    ));
                }
                let cache_path = match (raw.path.as_deref(), cache_dir) {
                    (Some(p), Some(dir)) => Some(
                        crate::safe_path::resolve_contained(dir, Path::new(p))
                            .map_err(|e| format!("proxy-provider '{name}': {e}"))?,
                    ),
                    (Some(_), None) => {
                        warn!(
                            provider = %name,
                            "ignoring 'path' (no provider cache directory in this context); \
                             fetching to memory without an on-disk cache"
                        );
                        None
                    }
                    (None, Some(dir)) => Some(
                        crate::safe_path::resolve_contained(
                            dir,
                            Path::new(&format!("provider_{name}.yaml")),
                        )
                        .map_err(|e| format!("proxy-provider '{name}': {e}"))?,
                    ),
                    (None, None) => None,
                };
                (Vehicle::Http { url, cache_path }, "HTTP")
            }
            "inline" => {
                if raw.interval.is_some_and(|i| i > 0) {
                    return Err(format!(
                        "proxy-provider '{name}': inline providers cannot refresh; \
                         remove the `interval:` field (Class A per ADR-0002)"
                    ));
                }
                let payload = raw
                    .payload
                    .as_ref()
                    .ok_or("inline proxy-provider requires 'payload'")?;
                if raw.url.is_some() {
                    warn!(
                        provider = %name,
                        "proxy-provider 'url' has no effect on an 'inline' provider"
                    );
                }
                if raw.path.is_some() {
                    warn!(
                        provider = %name,
                        "proxy-provider 'path' has no effect on an 'inline' provider"
                    );
                }
                let maps: Arc<[HashMap<String, serde_json::Value>]> = Arc::from(payload.as_slice());
                let hash = inline_maps_hash(&maps);
                (Vehicle::Inline { maps, hash }, "Inline")
            }
            t => return Err(format!("unknown proxy-provider type '{t}'")),
        };

        if raw.payload.is_some() && raw.provider_type != "inline" {
            warn!(
                provider = %name,
                provider_type = %raw.provider_type,
                "proxy-provider 'payload' is only used with type 'inline' and will be ignored"
            );
        }

        let filter = compile_opt_regex(&raw.filter, "filter")?;
        let exclude_filter = compile_opt_regex(&raw.exclude_filter, "exclude-filter")?;
        let exclude_type = split_exclude_types(raw.exclude_type.as_deref());

        let health_check =
            build_health_check_config(name, raw.health_check.as_ref(), default_health_check_lazy)
                .map_err(|e| format!("proxy-provider '{name}': health-check {e}"))?;
        let header = raw
            .header
            .as_ref()
            .map(crate::raw::flatten_header_map)
            .unwrap_or_default();

        // Reject whitespace-only `proxy:` rather than silently fetching direct.
        let download_proxy = match raw.proxy.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                let name = s.trim();
                if name.eq_ignore_ascii_case("DIRECT") {
                    None
                } else {
                    Some(smol_str::SmolStr::from(name))
                }
            }
            Some("") | None => None,
            Some(_) => {
                return Err(format!(
                    "proxy-provider '{name}': malformed proxy — \
                     expected a proxy/group name"
                ));
            }
        };
        if download_proxy.is_some() && matches!(raw.provider_type.as_str(), "file" | "inline") {
            warn!(
                provider = %name,
                provider_type = %raw.provider_type,
                "proxy-provider 'proxy' has no effect on a '{}' provider — \
                 there is no fetch to chain",
                raw.provider_type
            );
        }

        // Reject whitespace-only `dialer-proxy:` rather than silently dialing direct.
        let provider_dialer = match raw.dialer_proxy.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some("") | None => None,
            Some(_) => {
                return Err(format!(
                    "proxy-provider '{name}': malformed dialer-proxy — \
                     expected a proxy/group name"
                ));
            }
        };

        let mut override_dialer = None;
        let mut node_override = NodeOverride::default();
        if let Some(over) = raw.override_.as_ref() {
            node_override = NodeOverride::from_raw(name, over)?;
            match over.get("dialer-proxy") {
                // Empty string explicitly clears node- and provider-level `dialer-proxy`.
                Some(serde_json::Value::String(s)) if s.is_empty() => {
                    override_dialer = Some(String::new());
                }
                Some(serde_json::Value::String(s)) if !s.trim().is_empty() => {
                    override_dialer = Some(s.trim().to_string());
                }
                // `null` leaves provider/node levels intact; non-string or whitespace fails the build.
                Some(serde_json::Value::Null) | None => {}
                Some(_) => {
                    return Err(format!(
                        "proxy-provider '{name}': malformed override.dialer-proxy — \
                         expected a proxy/group name"
                    ));
                }
            }
        }

        let allow_external_plugin = if matches!(vehicle, Vehicle::Http { .. }) {
            if raw.allow_external_plugin == Some(true) {
                warn!(
                    provider = %name,
                    "proxy-provider '{name}': allow-external-plugin is ignored on remote 'http' providers; external SIP003 executables are permitted only on local 'file' or 'inline' providers"
                );
            }
            false
        } else {
            raw.allow_external_plugin.unwrap_or(false)
        };

        Ok(Self {
            name: name.to_string(),
            slot: Arc::new(RwLock::new(Vec::new())),
            usage: health_check
                .as_ref()
                .filter(|hc| hc.lazy && hc.enable && !hc.url.is_empty())
                .map(|_| Arc::default()),
            vehicle_type,
            vehicle,
            filter,
            exclude_filter,
            exclude_type,
            health_check,
            updated_at: AtomicU::new(0),
            header,
            ipv6,
            allow_external_plugin,
            strict: AtomicBool::new(strict),
            global_client_fingerprint: crate::proxy_parser::normalize_client_fingerprint(
                global_client_fingerprint,
            ),
            dialer_registry,
            download_proxy,
            dns_cell: dns_cell.unwrap_or_else(meow_dns::new_dns_outbound_cell),
            direct_policy: None,
            deferred_initial: AtomicBool::new(false),
            background_pending: AtomicBool::new(false),
            fetched_remote: AtomicBool::new(false),
            members_changed: tokio::sync::Notify::new(),
            ech_pending: AtomicBool::new(false),
            declared_dialers: RwLock::new(Vec::new()),
            provider_dialer,
            override_dialer,
            node_override,
            refresh_lock: tokio::sync::Mutex::new(()),
            derived: RwLock::new(Vec::new()),
            def: Self::def_identity(raw),
            content_hash: Mutex::new(None),
            last_payload: Mutex::new(None),
            subscription_userinfo: Mutex::new(None),
        })
    }

    /// Excludes `interval` (except non-zero on `inline`) so interval-only changes avoid rebuilding.
    fn def_identity(raw: &RawProxyProvider) -> RawProxyProvider {
        let interval = if raw.provider_type == "inline" {
            raw.interval.filter(|&i| i > 0)
        } else {
            None
        };
        RawProxyProvider {
            interval,
            ..raw.clone()
        }
    }

    pub fn with_direct_policy(mut self, policy: Option<meow_common::DirectPolicyCell>) -> Self {
        self.direct_policy = policy;
        self
    }

    pub fn set_strict(&self, strict: bool) {
        self.strict.store(strict, Ordering::Relaxed);
    }

    pub fn matches_def(
        &self,
        def: &RawProxyProvider,
        ipv6: bool,
        global_client_fingerprint: Option<&str>,
    ) -> bool {
        self.matches_def_with_health_check_lazy(
            def,
            ipv6,
            global_client_fingerprint,
            crate::effective_health_check_lazy(None),
        )
    }

    pub fn matches_def_with_health_check_lazy(
        &self,
        def: &RawProxyProvider,
        ipv6: bool,
        global_client_fingerprint: Option<&str>,
        default_health_check_lazy: bool,
    ) -> bool {
        self.ipv6 == ipv6
            && self.global_client_fingerprint.as_deref()
                == crate::proxy_parser::normalize_client_fingerprint(global_client_fingerprint)
                    .as_deref()
            && self.def == Self::def_identity(def)
            && self.health_check.as_ref().map(|hc| hc.lazy)
                == def
                    .health_check
                    .as_ref()
                    .map(|hc| hc.lazy.unwrap_or(default_health_check_lazy))
    }

    /// Like `matches_def` ignoring top-level fingerprint and `health-check-lazy` defaults so rebuilds can inherit `retained_payload`.
    pub fn matches_def_modulo_fingerprint(&self, def: &RawProxyProvider, ipv6: bool) -> bool {
        self.ipv6 == ipv6 && self.def == Self::def_identity(def)
    }

    pub(crate) fn retained_payload(&self) -> Option<String> {
        self.last_payload.lock().clone()
    }

    pub fn derived_slot(&self, filter: &GroupFilter) -> ProviderSlot {
        let seeded: Vec<Arc<dyn Proxy>> = self
            .slot
            .read()
            .iter()
            .filter(|p| filter.keep(p.as_ref()))
            .map(Arc::clone)
            .collect();
        let slot: ProviderSlot = Arc::new(RwLock::new(seeded));
        self.derived
            .write()
            .push((filter.clone(), Arc::downgrade(&slot)));
        slot
    }

    fn update_derived(&self, proxies: &[Arc<dyn Proxy>]) {
        let mut derived = self.derived.write();
        derived.retain(|(filter, weak)| {
            let Some(slot) = weak.upgrade() else {
                return false;
            };
            *slot.write() = proxies
                .iter()
                .filter(|p| filter.keep(p.as_ref()))
                .map(Arc::clone)
                .collect();
            true
        });
    }

    /// Prunes dead weak views left by rejected candidate builds.
    pub fn prune_dead_derived(&self) {
        self.derived
            .write()
            .retain(|(_, weak)| weak.upgrade().is_some());
    }

    /// Fetches raw payload without writing cache; cache is persisted only after parse in `ingest`.
    async fn fetch_source(&self) -> Result<(FetchedPayload, Option<SubscriptionUserinfo>), String> {
        let registry = &self.dialer_registry;
        match &self.vehicle {
            Vehicle::File(path) => tokio::fs::read_to_string(path)
                .await
                .map(|text| (FetchedPayload::Text(text), None))
                .map_err(|e| {
                    format!(
                        "proxy-provider '{}': failed to read {:?}: {}",
                        self.name, path, e
                    )
                }),
            Vehicle::Http { url, .. } => {
                let download_proxy = match crate::internal_http::resolve_download_proxy(
                    registry,
                    self.download_proxy.as_deref(),
                ) {
                    Ok(p) => {
                        self.deferred_initial.store(false, Ordering::Relaxed);
                        p
                    }
                    Err(e) => {
                        // Flag deferred retry (for pre-publish startup) and fail rather than leaking direct.
                        self.deferred_initial.store(true, Ordering::Relaxed);
                        return Err(format!("proxy-provider '{}': {e:#}", self.name));
                    }
                };
                let response = crate::internal_http::fetch_response(
                    url,
                    download_proxy.as_ref(),
                    &self.header,
                )
                .await
                .map_err(|e| e.to_string())?;
                let userinfo = response
                    .header(subscription_userinfo::HEADER)
                    .and_then(SubscriptionUserinfo::parse);
                let text = String::from_utf8(response.body)
                    .map_err(|e| format!("response body is not UTF-8: {e}"))?;
                Ok((FetchedPayload::Text(text), userinfo))
            }
            Vehicle::Inline { maps, hash } => Ok((
                FetchedPayload::Inline {
                    maps: Arc::clone(maps),
                    hash: *hash,
                },
                None,
            )),
        }
    }

    /// Startup acquisition with HTTP cache fallback (unlike `refresh`, which keeps in-memory state on error).
    async fn fetch_content(
        &self,
        record_failure: bool,
    ) -> Result<(FetchedPayload, Source), String> {
        let e = match self.fetch_source().await {
            Ok((payload, userinfo)) => return Ok((payload, Source::Fetched(userinfo))),
            Err(e) => e,
        };
        // Skip logbook failure while `deferred_initial` awaits route publish.
        if record_failure && !self.deferred_initial.load(Ordering::Relaxed) {
            self.logbook_failed(&e);
        }
        match &self.vehicle {
            Vehicle::Http { cache_path, .. } => {
                warn!(provider = %self.name, error = %e, "HTTP provider fetch failed, trying cache");
                read_cache(cache_path.as_deref(), &self.name)
                    .await
                    .map(|text| (FetchedPayload::Text(text), Source::Cache))
            }
            Vehicle::File(_) | Vehicle::Inline { .. } => Err(e),
        }
    }

    async fn write_cache(&self, text: String) {
        if let Vehicle::Http {
            cache_path: Some(cache_path),
            ..
        } = &self.vehicle
        {
            crate::private_file::write_cache(cache_path, text.into_bytes()).await;
        }
    }

    async fn touch_cache(&self, content: String, now: SystemTime) {
        if let Vehicle::Http {
            cache_path: Some(cache_path),
            ..
        } = &self.vehicle
        {
            if !crate::private_file::touch_cache(cache_path, now).await {
                crate::private_file::write_cache(cache_path, content.into_bytes()).await;
            }
        }
    }

    fn set_updated_at(&self, at: SystemTime) {
        if let Ok(age) = at.duration_since(UNIX_EPOCH) {
            self.updated_at.store(
                age.as_secs() as meow_common::atomic::Uint,
                Ordering::Relaxed,
            );
        }
    }

    fn userinfo_path(&self) -> Option<PathBuf> {
        let Vehicle::Http {
            cache_path: Some(cache_path),
            ..
        } = &self.vehicle
        else {
            return None;
        };
        let mut name = cache_path.as_os_str().to_os_string();
        name.push(USERINFO_SUFFIX);
        Some(PathBuf::from(name))
    }

    fn set_userinfo(&self, userinfo: Option<SubscriptionUserinfo>) -> bool {
        std::mem::replace(&mut *self.subscription_userinfo.lock(), userinfo) != userinfo
    }

    async fn persist_userinfo(&self, userinfo: Option<SubscriptionUserinfo>) {
        let Some(path) = self.userinfo_path() else {
            return;
        };
        match userinfo {
            Some(userinfo) => {
                crate::private_file::write_cache(&path, userinfo.to_string().into_bytes()).await;
            }
            None => {
                let _ = tokio::fs::remove_file(&path).await;
            }
        }
    }

    async fn load_cached_userinfo(&self) {
        let Some(path) = self.userinfo_path() else {
            return;
        };
        let userinfo = tokio::fs::read_to_string(&path)
            .await
            .ok()
            .and_then(|text| SubscriptionUserinfo::parse(&text));
        *self.subscription_userinfo.lock() = userinfo;
    }

    async fn ingest(
        &self,
        content: FetchedPayload,
        source: Source,
        ech: EchResolution,
        record: bool,
    ) -> Result<bool, anyhow::Error> {
        let strict = self.strict.load(Ordering::Relaxed);
        let hash = content.content_hash();
        let from_remote = matches!(source, Source::Fetched(_));
        if *self.content_hash.lock() == Some((hash, strict))
            && !self.ech_pending.load(Ordering::Relaxed)
        {
            if let Source::Fetched(userinfo) = source {
                let now = SystemTime::now();
                self.fetched_remote.store(true, Ordering::Relaxed);
                if let FetchedPayload::Text(text) = content {
                    self.touch_cache(text, now).await;
                }
                self.set_updated_at(now);
                if self.set_userinfo(userinfo) {
                    self.persist_userinfo(userinfo).await;
                }
                if record {
                    self.logbook_updated(Payload::Unchanged);
                }
            }
            return Ok(false);
        }
        let (proxies, ech_resolved) = match &content {
            FetchedPayload::Text(text) => self.parse_proxies(text, ech).await?,
            FetchedPayload::Inline { maps, .. } => {
                self.parse_proxy_maps(maps.to_vec(), ech).await?
            }
        };
        match source {
            Source::Fetched(userinfo) => {
                if let FetchedPayload::Text(ref text) = content {
                    self.write_cache(text.clone()).await;
                }
                self.set_userinfo(userinfo);
                self.persist_userinfo(userinfo).await;
            }
            Source::Cache => self.load_cached_userinfo().await,
        }
        let payload = if self.has_content() {
            Payload::Replaced(self.slot.read().len())
        } else {
            Payload::First
        };
        self.commit(proxies);
        *self.content_hash.lock() = Some((hash, strict));
        *self.last_payload.lock() = match content {
            FetchedPayload::Text(text) => Some(text),
            FetchedPayload::Inline { .. } => None,
        };
        self.ech_pending.store(!ech_resolved, Ordering::Relaxed);
        if from_remote {
            if ech_resolved {
                self.fetched_remote.store(true, Ordering::Relaxed);
            }
            if record {
                self.logbook_updated(payload);
            }
        }
        Ok(true)
    }

    fn logbook_updated(&self, payload: Payload) {
        let name = &self.name;
        let recovered = || logbook::failing(logbook::kind::PROXY_PROVIDER_UPDATE, name);
        let count = self.slot.read().len();
        let message = match payload {
            Payload::Replaced(previous) => {
                format!("Updated proxy provider '{name}': {count} proxies (was {previous})")
            }
            Payload::First if recovered() => {
                format!("Updated proxy provider '{name}': {count} proxies")
            }
            Payload::Unchanged if recovered() => {
                format!("Updated proxy provider '{name}': {count} proxies, unchanged")
            }
            Payload::First | Payload::Unchanged => return,
        };
        logbook::event(logbook::kind::PROXY_PROVIDER_UPDATE, Level::Info, message)
            .subject(name.as_str())
            .field("proxies", count)
            .record();
    }

    fn logbook_failed(&self, error: &str) {
        record_failure(&self.name, error);
    }

    fn has_content(&self) -> bool {
        self.content_hash.lock().is_some()
    }

    /// Serves HTTP on-disk cache immediately without network; revalidated asynchronously later.
    async fn load_from_cache(&self) -> bool {
        let Vehicle::Http {
            cache_path: Some(path),
            ..
        } = &self.vehicle
        else {
            return false;
        };
        let _generation = self.refresh_lock.lock().await;
        if self.has_content() {
            return false;
        }
        let content = match tokio::fs::read_to_string(path).await {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(e) => {
                warn!(provider = %self.name, path = ?path, error = %e, "ignoring unreadable provider cache");
                return false;
            }
        };
        if let Err(e) = self
            .ingest(
                FetchedPayload::Text(content),
                Source::Cache,
                EchResolution::Resolve,
                true,
            )
            .await
        {
            warn!(provider = %self.name, path = ?path, error = %e, "ignoring unparseable provider cache");
            return false;
        }
        if let Ok(mtime) = tokio::fs::metadata(path).await.and_then(|m| m.modified()) {
            self.set_updated_at(mtime);
        }
        info!(provider = %self.name, "proxy-provider loaded from cache; refetching in the background");
        true
    }

    pub(crate) fn is_local_vehicle(&self) -> bool {
        matches!(self.vehicle, Vehicle::File(_) | Vehicle::Inline { .. })
    }

    pub(crate) fn is_inline_vehicle(&self) -> bool {
        matches!(self.vehicle, Vehicle::Inline { .. })
    }

    /// False if a local provider previously warn-skipped nodes in lenient mode; prevents unsafe reuse on `strict: true` reload.
    pub(crate) fn is_strictly_validated(&self) -> bool {
        matches!(*self.content_hash.lock(), Some((_, true)))
    }

    /// Startup load without cache: `Err` only for strict defects on local payloads; remote defects degrade to empty + retry.
    async fn initial_load(&self, strict: bool) -> anyhow::Result<bool> {
        self.initial_load_impl(strict, true, EchResolution::Resolve)
            .await
    }

    /// Candidate load without logbook entries or ECH DNS I/O (`EchResolution::Defer`) to keep the mutation lane non-blocking.
    async fn initial_load_unrecorded(&self, strict: bool) -> anyhow::Result<bool> {
        self.initial_load_impl(strict, false, EchResolution::Defer)
            .await
    }

    async fn initial_load_impl(
        &self,
        strict: bool,
        record: bool,
        ech: EchResolution,
    ) -> anyhow::Result<bool> {
        let _generation = self.refresh_lock.lock().await;
        let (content, source) = match self.fetch_content(record).await {
            Ok(fetched) => fetched,
            Err(e) => {
                warn_initial_load_failure(self, &e);
                return Ok(false);
            }
        };
        match self.ingest(content, source, ech, record).await {
            Ok(_) => Ok(true),
            Err(e) => {
                if record {
                    self.logbook_failed(&e.to_string());
                }
                if strict && self.is_local_vehicle() {
                    return Err(anyhow::anyhow!("proxy-provider '{}': {e}", self.name));
                }
                warn_initial_load_failure(self, &e.to_string());
                Ok(false)
            }
        }
    }

    /// Runs `initial_load_unrecorded` on a scoped thread; restricted to local vehicles so the mutation lane never blocks on network.
    pub(crate) fn initial_load_blocking(&self, strict: bool) -> anyhow::Result<bool> {
        debug_assert!(
            self.is_local_vehicle(),
            "initial_load_blocking is the local-vehicle gate; on a remote vehicle it \
             would run a real network fetch on the caller's lane"
        );
        let name = self.name.clone();
        // Propagate caller tracing dispatcher to the scoped thread.
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        std::thread::scope(|s| {
            s.spawn(|| {
                tracing::dispatcher::with_default(&dispatch, || {
                    use anyhow::Context as _;
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .context("building temporary tokio runtime for proxy-provider load")?;
                    rt.block_on(self.initial_load_unrecorded(strict))
                })
            })
            .join()
            .map_err(|payload| {
                anyhow::anyhow!(
                    "proxy-provider '{name}' load thread panicked: {}",
                    crate::rule_provider::panic_message(payload.as_ref())
                )
            })?
        })
    }

    /// Re-parses `retained_payload` as `Source::Cache` + `EchResolution::Defer` for fingerprint-only rebuilds.
    pub(crate) fn adopt_transferred_payload(&self, content: String) -> anyhow::Result<()> {
        let name = self.name.clone();
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        std::thread::scope(|s| {
            s.spawn(|| {
                tracing::dispatcher::with_default(&dispatch, || {
                    use anyhow::Context as _;
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .context("building temporary tokio runtime for proxy-provider load")?;
                    rt.block_on(async {
                        let _generation = self.refresh_lock.lock().await;
                        self.ingest(
                            FetchedPayload::Text(content),
                            Source::Cache,
                            EchResolution::Defer,
                            false,
                        )
                        .await
                        .map(|_| ())
                    })
                })
            })
            .join()
            .map_err(|payload| {
                anyhow::anyhow!(
                    "proxy-provider '{name}' load thread panicked: {}",
                    crate::rule_provider::panic_message(payload.as_ref())
                )
            })?
        })
    }

    /// Single retry without cache fallback; serialized behind `refresh_lock` to avoid duplicating a straggling startup fetch.
    async fn background_attempt(&self) -> Result<(), String> {
        let _generation = self.refresh_lock.lock().await;
        if self.fetched_remote.load(Ordering::Relaxed) {
            return Ok(());
        }
        let result = match self.fetch_source().await {
            Ok((content, userinfo)) => self
                .ingest(
                    content,
                    Source::Fetched(userinfo),
                    EchResolution::Resolve,
                    true,
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        };
        if let Err(e) = &result {
            self.logbook_failed(e);
        }
        result
    }

    /// Spawns detached cache-first load + backoff retry; holds `Weak` so dropped providers stop retrying.
    pub fn spawn_initial_fetch(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(background_fetch_loop(Arc::downgrade(self)))
    }

    /// Document-level defects fail in both modes so bad responses never wipe the last-good slot; `declared_dialers` updates only on commit.
    async fn parse_proxies(
        &self,
        content: &str,
        ech: EchResolution,
    ) -> Result<(Vec<Arc<dyn Proxy>>, bool), anyhow::Error> {
        let proxy_maps = parse_payload_maps(content)?;
        self.parse_proxy_maps(proxy_maps, ech).await
    }

    async fn parse_proxy_maps(
        &self,
        mut proxy_maps: Vec<HashMap<String, serde_json::Value>>,
        ech: EchResolution,
    ) -> Result<(Vec<Arc<dyn Proxy>>, bool), anyhow::Error> {
        let strict = self.strict.load(Ordering::Relaxed);

        // `Defer` checks ECH defects without DNS I/O to avoid blocking the mutation lane.
        let ech_resolved = match ech {
            EchResolution::Resolve => {
                crate::ech_dns::preresolve_ech(&mut proxy_maps, strict)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e} (strict mode)"))?;
                // `-t` skips lookups; report unresolved if ECH DNS is still needed.
                !crate::is_offline_validate() || !crate::ech_dns::needs_ech_dns(&proxy_maps)
            }
            EchResolution::Defer => {
                crate::ech_dns::check_ech_defects(&proxy_maps, strict)
                    .map_err(|e| anyhow::anyhow!("{e} (strict mode)"))?;
                !crate::ech_dns::needs_ech_dns(&proxy_maps)
            }
        };

        let is_remote_http = matches!(self.vehicle, Vehicle::Http { .. });
        let mut declared = Vec::new();
        let mut result = Vec::new();
        for (idx, raw_map) in proxy_maps.iter().enumerate() {
            let raw_name = raw_map.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let raw_type = raw_map
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_lowercase();

            if let Some(ref re) = self.filter {
                if !regex_matches(re, raw_name) {
                    continue;
                }
            }
            if let Some(ref re) = self.exclude_filter {
                if regex_matches(re, raw_name) {
                    continue;
                }
            }
            if self.exclude_type.iter().any(|t| t == &raw_type) {
                continue;
            }

            if is_remote_http && proxy_parser::node_selects_external_plugin(raw_map) {
                let label = if raw_name.is_empty() { "?" } else { raw_name };
                let plugin = raw_map.get("plugin").and_then(|v| v.as_str()).unwrap_or("");
                warn!(
                    provider = %self.name,
                    "proxy-provider '{}' [{}]: dropping ss node '{}' with external SIP003 plugin '{}' — remote HTTP providers cannot run local executables",
                    self.name,
                    idx,
                    label,
                    plugin
                );
                continue;
            }
            if is_remote_http && proxy_parser::node_has_plugin_cert_path(raw_map) {
                warn_dropped_plugin_cert_path(&self.name, idx, raw_name);
                continue;
            }

            // Apply `override:` after name filters so feeds are filtered on published names.
            let overridden = if self.node_override.is_empty() {
                None
            } else {
                let mut map = raw_map.clone();
                self.node_override.apply(&mut map);
                Some(map)
            };
            let node_map = overridden.as_ref().unwrap_or(raw_map);
            let node_name = node_map
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(raw_name);

            if is_remote_http
                && overridden.is_some()
                && proxy_parser::node_selects_external_plugin(node_map)
            {
                let label = if node_name.is_empty() { "?" } else { node_name };
                let plugin = node_map
                    .get("plugin")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                warn!(
                    provider = %self.name,
                    "proxy-provider '{}' [{}]: dropping ss node '{}' with external SIP003 plugin '{}' — remote HTTP providers cannot run local executables",
                    self.name,
                    idx,
                    label,
                    plugin
                );
                continue;
            }
            if is_remote_http
                && overridden.is_some()
                && proxy_parser::node_has_plugin_cert_path(node_map)
            {
                warn_dropped_plugin_cert_path(&self.name, idx, node_name);
                continue;
            }

            match self.parse_node(node_map, node_name, &mut declared) {
                Ok(proxy) => result.push(proxy),
                Err(e) if strict => {
                    return Err(anyhow::anyhow!(
                        "node '{node_name}' failed to parse (strict mode): {e}"
                    ));
                }
                // Keep failed remote nodes as dead placeholders so select/MATCH/dialer-proxy fail closed.
                Err(e) => {
                    if let Some(declared) = proxy_parser::placeholder_adapter_type(node_map) {
                        let label = if node_name.is_empty() {
                            "<unnamed>"
                        } else {
                            node_name
                        };
                        warn!(provider = %self.name, proxy = label, error = %e, "keeping an unavailable node so nothing can dial past it");
                        result.push(crate::unavailable_placeholder(
                            label,
                            e.message(),
                            declared,
                            e.class(),
                        ));
                    } else {
                        warn!(provider = %self.name, proxy = node_name, error = %e, "failed to parse proxy");
                    }
                }
            }
        }
        *self.declared_dialers.write() = declared;

        Ok((result, ech_resolved))
    }

    fn commit(&self, proxies: Vec<Arc<dyn Proxy>>) {
        info!(provider = %self.name, count = proxies.len(), "proxy-provider refreshed");
        *self.slot.write() = proxies;
        self.update_derived(&self.slot.read());
        self.set_updated_at(SystemTime::now());
        self.members_changed.notify_one();
    }

    pub(crate) fn members_changed(&self) -> &tokio::sync::Notify {
        &self.members_changed
    }

    /// Precedence: `override.dialer-proxy` > provider `dialer-proxy` > node `dialer-proxy`; invalid or self-referential values reject the node.
    fn parse_node(
        &self,
        raw_map: &HashMap<String, serde_json::Value>,
        raw_name: &str,
        declared: &mut Vec<String>,
    ) -> Result<Arc<dyn Proxy>, proxy_parser::StaticProxyError> {
        crate::validation::warn_unknown_node_keys(raw_map, Some(&self.name));
        let direct: Arc<dyn meow_proxy::dialer::TcpDialer> =
            Arc::new(meow_proxy::dialer::DirectDialer);
        let node_type = raw_map.get("type").and_then(|v| v.as_str());
        if matches!(
            node_type,
            Some("dns") | Some("reject") | Some("reject-drop")
        ) {
            // Warn on provider/override `dialer-proxy` here since leaf parsing only sees node keys.
            let enforced = self
                .override_dialer
                .as_deref()
                .or(self.provider_dialer.as_deref())
                .filter(|dialer| !dialer.is_empty());
            if let Some(dialer) = enforced {
                let kind = node_type.unwrap_or("?");
                warn!(
                    provider = %self.name,
                    proxy = raw_name,
                    "{kind} node ignores `dialer-proxy` '{dialer}' — \
                     the leaf owns no transport to chain"
                );
            }
            return proxy_parser::parse_proxy_provider_node_with_fp_typed(
                raw_map,
                self.ipv6,
                self.allow_external_plugin,
                &direct,
                self.global_client_fingerprint.as_deref(),
                Some(&self.dns_cell),
                self.direct_policy.as_ref(),
            );
        }
        let node_dialer = match raw_map.get("dialer-proxy") {
            Some(value) => match value.as_str() {
                Some(s) if !s.trim().is_empty() => Some(s.trim()),
                // Treat `""`/`null` (and whitespace on `rematch`/`dns`/`reject`/`reject-drop`) as unset; reject other whitespace to avoid silent direct dial.
                Some("") => None,
                None if value.is_null() => None,
                Some(s)
                    if s.trim().is_empty()
                        && matches!(
                            raw_map.get("type").and_then(|v| v.as_str()),
                            Some("rematch") | Some("dns") | Some("reject") | Some("reject-drop")
                        ) =>
                {
                    None
                }
                _ => {
                    return Err(proxy_parser::StaticProxyError::from(
                        "malformed `dialer-proxy` value — expected a proxy/group name",
                    ));
                }
            },
            None => None,
        };
        let Some(dialer_name) = self
            .override_dialer
            .as_deref()
            .or(self.provider_dialer.as_deref())
            .or(node_dialer)
        else {
            return proxy_parser::parse_proxy_provider_node_with_fp_typed(
                raw_map,
                self.ipv6,
                self.allow_external_plugin,
                &direct,
                self.global_client_fingerprint.as_deref(),
                Some(&self.dns_cell),
                self.direct_policy.as_ref(),
            );
        };
        if dialer_name.is_empty() {
            return proxy_parser::parse_proxy_provider_node_with_fp_typed(
                raw_map,
                self.ipv6,
                self.allow_external_plugin,
                &direct,
                self.global_client_fingerprint.as_deref(),
                Some(&self.dns_cell),
                self.direct_policy.as_ref(),
            );
        }
        // Parse `rematch`/`dns`/`reject`/`reject-drop` bare rather than wrapping in `DialerProxyAdapter`, which hides rematch actions or chains non-dialing leaves.
        let node_type = raw_map.get("type").and_then(|v| v.as_str());
        if matches!(
            node_type,
            Some("rematch") | Some("dns") | Some("reject") | Some("reject-drop")
        ) {
            warn!(
                provider = %self.name,
                proxy = raw_name,
                "{node_type} node ignores `dialer-proxy` '{dialer_name}' — \
                 the leaf owns no transport to chain",
                node_type = node_type.unwrap_or("?")
            );
            return proxy_parser::parse_proxy_provider_node_with_fp_typed(
                raw_map,
                self.ipv6,
                self.allow_external_plugin,
                &direct,
                self.global_client_fingerprint.as_deref(),
                Some(&self.dns_cell),
                self.direct_policy.as_ref(),
            );
        }
        if dialer_name == raw_name {
            return Err(proxy_parser::StaticProxyError::from(
                "`dialer-proxy` points to the node itself",
            ));
        }

        let target = meow_proxy::dialer::DialerTarget::new(dialer_name, &self.dialer_registry);
        let chained: Arc<dyn meow_proxy::dialer::TcpDialer> =
            Arc::new(meow_proxy::dialer::NamedProxyDialer::new(target.clone()).owned_by(raw_name));
        let proxy = match proxy_parser::parse_proxy_provider_node_with_fp_typed(
            raw_map,
            self.ipv6,
            self.allow_external_plugin,
            &chained,
            self.global_client_fingerprint.as_deref(),
            Some(&self.dns_cell),
            self.direct_policy.as_ref(),
        ) {
            Ok(proxy) => proxy,
            Err(e) if e.no_relay_fallback() => return Err(e),
            Err(e) => {
                // Adapter doesn't support dialer injection (or failed); re-parse direct and wrap in `DialerProxyAdapter`.
                let inner = proxy_parser::parse_proxy_provider_node_with_fp_typed(
                    raw_map,
                    self.ipv6,
                    self.allow_external_plugin,
                    &direct,
                    self.global_client_fingerprint.as_deref(),
                    Some(&self.dns_cell),
                    self.direct_policy.as_ref(),
                )?;
                warn!(
                    provider = %self.name,
                    proxy = raw_name,
                    error = %e,
                    "cannot inject dialer-proxy '{dialer_name}'; falling back \
                     to the relay-based wrapper"
                );
                Arc::new(meow_proxy::DialerProxyAdapter::new(inner, target)) as Arc<dyn Proxy>
            }
        };
        // Record only for loaded nodes so filtered/dropped nodes don't emit false unresolved-dialer warnings.
        if !declared.iter().any(|d| d == dialer_name) {
            declared.push(dialer_name.to_string());
        }
        Ok(proxy)
    }

    pub fn declared_dialer_names(&self) -> Vec<String> {
        self.declared_dialers.read().clone()
    }

    /// Fetches fresh payload without cache fallback; keeps last-good slot on any error.
    pub async fn refresh(&self) -> Result<(), String> {
        let _generation = self.refresh_lock.lock().await;
        if self.is_inline_vehicle()
            && self.has_content()
            && !self.ech_pending.load(Ordering::Relaxed)
        {
            return Ok(());
        }
        match self.fetch_source().await {
            Ok((content, userinfo)) => {
                match self
                    .ingest(
                        content,
                        Source::Fetched(userinfo),
                        EchResolution::Resolve,
                        true,
                    )
                    .await
                {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        warn!(provider = %self.name, error = %e, "proxy-provider refresh failed");
                        self.logbook_failed(&e.to_string());
                        Err(e.to_string())
                    }
                }
            }
            Err(e) => {
                warn!(provider = %self.name, error = %e, "proxy-provider refresh failed");
                self.logbook_failed(&e);
                Err(e)
            }
        }
    }

    pub async fn acquire_initial(&self) -> anyhow::Result<()> {
        let _generation = self.refresh_lock.lock().await;
        let (content, source) = self.fetch_content(true).await.map_err(anyhow::Error::msg)?;
        self.ingest(content, source, EchResolution::Resolve, true)
            .await
            .map(|_| ())
            .inspect_err(|e| self.logbook_failed(&e.to_string()))
    }

    /// Consumes both deferred-fetch flags to trigger post-publish initial fetches.
    pub fn take_deferred_initial(&self) -> bool {
        // `|`, not `||`: both flags must be consumed.
        self.deferred_initial.swap(false, Ordering::Relaxed)
            | self.background_pending.swap(false, Ordering::Relaxed)
    }

    pub fn proxies(&self) -> Vec<Arc<dyn Proxy>> {
        self.slot.read().clone()
    }

    #[cfg(test)]
    fn derived_len(&self) -> usize {
        self.derived.read().len()
    }

    pub fn subscription_userinfo(&self) -> Option<SubscriptionUserinfo> {
        *self.subscription_userinfo.lock()
    }

    pub fn updated_at_secs(&self) -> u64 {
        #[allow(
            clippy::useless_conversion,
            reason = "identity on 64-bit; widens u32 on targets without 64-bit atomics"
        )]
        self.updated_at.load(Ordering::Relaxed).into()
    }
}

/// Rejects any provider path resolving outside `cache_dir` upfront.
pub(crate) fn validate_paths(
    raw_map: &HashMap<String, RawProxyProvider>,
    cache_dir: Option<&Path>,
) -> Result<(), String> {
    let Some(dir) = cache_dir else {
        return Ok(());
    };
    for (name, raw) in raw_map {
        let requested = match (raw.provider_type.as_str(), raw.path.as_deref()) {
            ("file" | "http", Some(p)) => PathBuf::from(p),
            // Implicit HTTP cache path uses the YAML map key `name`, which must also be contained.
            ("http", None) => PathBuf::from(format!("provider_{name}.yaml")),
            _ => continue,
        };
        crate::safe_path::resolve_contained(dir, &requested)
            .map_err(|e| format!("proxy-provider '{name}': {e}"))?;
    }
    Ok(())
}

pub async fn load_proxy_providers(
    raw_map: &HashMap<String, RawProxyProvider>,
    cache_dir: Option<&Path>,
    ipv6: bool,
    strict: bool,
    dialer_registry: &meow_proxy::dialer::ProxyRegistry,
) -> Result<HashMap<String, Arc<ProxyProvider>>, anyhow::Error> {
    load_proxy_providers_within(
        raw_map,
        cache_dir,
        ipv6,
        strict,
        dialer_registry,
        None,
        crate::provider_fetch_deadline(),
        None,
        &mut DroppedProviders::default(),
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent config-build input; bundling \
              them would only rename the same list"
)]
pub async fn load_proxy_providers_within(
    raw_map: &HashMap<String, RawProxyProvider>,
    cache_dir: Option<&Path>,
    ipv6: bool,
    strict: bool,
    dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    global_client_fingerprint: Option<&str>,
    deadline: Option<Duration>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
    dropped: &mut DroppedProviders,
) -> Result<HashMap<String, Arc<ProxyProvider>>, anyhow::Error> {
    load_proxy_providers_within_with_policy(
        raw_map,
        cache_dir,
        ipv6,
        strict,
        dialer_registry,
        global_client_fingerprint,
        crate::effective_health_check_lazy(None),
        deadline,
        dns_cell,
        None,
        dropped,
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent config-build input; bundling \
              them would only rename the same list"
)]
pub(crate) async fn load_proxy_providers_within_with_policy(
    raw_map: &HashMap<String, RawProxyProvider>,
    cache_dir: Option<&Path>,
    ipv6: bool,
    strict: bool,
    dialer_registry: &meow_proxy::dialer::ProxyRegistry,
    global_client_fingerprint: Option<&str>,
    default_health_check_lazy: bool,
    deadline: Option<Duration>,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
    direct_policy: Option<&meow_common::DirectPolicyCell>,
    dropped: &mut DroppedProviders,
) -> Result<HashMap<String, Arc<ProxyProvider>>, anyhow::Error> {
    let mut result = HashMap::new();
    let mut fetches = Vec::new();
    for (name, raw) in raw_map {
        let provider = match ProxyProvider::new_with_defaults(
            name,
            raw,
            cache_dir,
            ipv6,
            strict,
            dialer_registry.clone(),
            global_client_fingerprint,
            default_health_check_lazy,
            dns_cell.cloned(),
        ) {
            Ok(provider) => Arc::new(provider.with_direct_policy(direct_policy.cloned())),
            Err(e) if strict => {
                return Err(anyhow::anyhow!(
                    "proxy-provider '{name}' failed to load (strict mode): {e}"
                ));
            }
            Err(e) => {
                warn!(provider = %name, error = %e, "failed to create proxy-provider, skipping");
                dropped.proxy(name, e);
                continue;
            }
        };
        if provider.is_local_vehicle() {
            // Run local vehicles before offline validation check so `-t` and startup apply the same strict rules.
            provider.initial_load(strict).await?;
        } else if crate::is_offline_validate() {
            // Offline validation (`-t`) skips HTTP fetches so unreachable feeds don't hang config checks.
        } else if provider.load_from_cache().await {
            provider.background_pending.store(true, Ordering::Relaxed);
        } else {
            let fetching = Arc::clone(&provider);
            fetches.push((
                name.clone(),
                Arc::clone(&provider),
                tokio::spawn(async move { fetching.initial_load(strict).await }),
            ));
        }
        result.insert(name.clone(), provider);
    }

    let deadline_at = deadline.map(|d| tokio::time::Instant::now() + d);
    for (name, provider, mut fetch) in fetches {
        let outcome = match deadline_at {
            None => Some((&mut fetch).await),
            Some(at) => tokio::time::timeout_at(at, &mut fetch).await.ok(),
        };
        match outcome {
            Some(Ok(Ok(true))) => {}
            Some(Ok(Ok(false))) => provider.background_pending.store(true, Ordering::Relaxed),
            Some(Ok(Err(e))) => return Err(e),
            Some(Err(e)) => {
                warn!(provider = %name, error = %e, "proxy-provider initial fetch task failed");
                provider.background_pending.store(true, Ordering::Relaxed);
            }
            None => {
                // Leave timed-out task running so late payloads still populate the slot.
                warn!(provider = %name,
                    "proxy-provider still fetching at the startup deadline; \
                     starting empty and finishing in the background");
                provider.background_pending.store(true, Ordering::Relaxed);
                tokio::spawn(async move {
                    if let Ok(Err(e)) = fetch.await {
                        warn!(provider = %name, error = %e, "proxy-provider payload rejected");
                    }
                });
            }
        }
    }
    Ok(result)
}

pub fn spawn_deferred_initial_fetches(registry: &DashMap<String, Arc<ProxyProvider>>) {
    for entry in registry {
        if entry.take_deferred_initial() {
            entry.value().spawn_initial_fetch();
        }
    }
}

pub(crate) fn record_failure(name: &str, error: &str) {
    let error = error
        .strip_prefix(&format!("proxy-provider '{name}': "))
        .unwrap_or(error);
    logbook::event(
        logbook::kind::PROXY_PROVIDER_UPDATE,
        Level::Error,
        format!("Updating proxy provider '{name}' failed: {error}"),
    )
    .subject(name)
    .field("error", error)
    .coalesce()
    .record();
}

#[inline(never)]
fn warn_dropped_plugin_cert_path(provider: &str, idx: usize, name: &str) {
    let label = if name.is_empty() { "?" } else { name };
    warn!(
        provider = %provider,
        "proxy-provider '{}' [{}]: dropping ss node '{}' with file-path plugin certificate/private-key — remote HTTP providers may only supply inline PEM",
        provider,
        idx,
        label
    );
}

/// How `ingest` handles DNS-sourced ECH configs; `Defer` skips DNS I/O on the mutation lane and sets `ech_pending`.
#[derive(Clone, Copy)]
enum EchResolution {
    Resolve,
    Defer,
}

#[derive(Clone, Copy)]
enum Source {
    Fetched(Option<SubscriptionUserinfo>),
    Cache,
}

#[derive(Clone, Copy)]
enum Payload {
    First,
    Replaced(usize),
    Unchanged,
}

async fn background_fetch_loop(provider: Weak<ProxyProvider>) {
    // Inline payloads only need background work when `ech_pending` is set.
    if let Some(p) = provider.upgrade() {
        if p.is_inline_vehicle() && !p.ech_pending.load(Ordering::Relaxed) {
            return;
        }
        p.load_from_cache().await;
    }
    let mut delay = BACKGROUND_RETRY_MIN;
    let mut failed_revalidations = 0;
    loop {
        let Some(p) = provider.upgrade() else {
            return;
        };
        let Err(e) = p.background_attempt().await else {
            return;
        };
        if p.is_inline_vehicle() {
            warn!(provider = %p.name, error = %e,
                "inline proxy-provider background resolve failed; not retrying");
            return;
        }
        if p.deferred_initial.load(Ordering::Relaxed) {
            // Unresolvable `proxy:` is a config defect, not transient; next commit will retry.
            warn!(provider = %p.name, error = %e,
                "proxy-provider fetch skipped: its `proxy:` does not resolve");
            return;
        }
        if p.has_content() {
            failed_revalidations += 1;
            if failed_revalidations >= MAX_REVALIDATION_ATTEMPTS {
                warn!(provider = %p.name, error = %e,
                    "proxy-provider refetch failed; keeping the cached nodes until the next refresh");
                return;
            }
        }
        warn!(provider = %p.name, error = %e, retry_in = ?delay, "proxy-provider fetch failed; retrying");
        drop(p);
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(BACKGROUND_RETRY_MAX);
    }
}

fn warn_initial_load_failure(provider: &ProxyProvider, error: &str) {
    if provider.deferred_initial.load(Ordering::Relaxed) {
        warn!(provider = %provider.name, error = %error,
            "initial provider load failed (proxy not resolvable yet); \
             starting empty — will retry once the route map is published");
    } else if provider.is_local_vehicle() {
        warn!(provider = %provider.name, error = %error,
            "initial provider load failed; starting empty until a refresh succeeds");
    } else {
        warn!(provider = %provider.name, error = %error,
            "initial provider load failed; starting empty until a background fetch succeeds");
    }
}

/// Parses YAML (`proxies:` or bare list), falling back to share-link lists only when content looks like `scheme://` links.
fn parse_payload_maps(
    content: &str,
) -> Result<Vec<HashMap<String, serde_json::Value>>, anyhow::Error> {
    let yaml_error = match crate::parse_yaml_value(content) {
        Ok(doc) => {
            if doc.is_null() {
                return Ok(Vec::new());
            }
            if doc.get("proxies").is_some() || doc.is_array() {
                return yaml_proxy_list(doc);
            }
            "provider content is not a proxy list: expected a sequence".to_string()
        }
        Err(e) => format!("provider YAML is malformed: {e}"),
    };
    if !crate::provider_payload::looks_like_share_link_list(content) {
        return Err(anyhow::anyhow!("{yaml_error}"));
    }
    match crate::provider_payload::parse_share_links(content) {
        Ok(maps) => Ok(maps),
        Err(link_error) => Err(anyhow::anyhow!(
            "{yaml_error}; and not a share-link list either: {link_error}"
        )),
    }
}

fn yaml_proxy_list(
    doc: serde_json::Value,
) -> Result<Vec<HashMap<String, serde_json::Value>>, anyhow::Error> {
    let list_val = match doc.get("proxies").cloned().unwrap_or(doc) {
        serde_json::Value::Null => return Ok(Vec::new()),
        value => value,
    };
    if list_val.is_array() {
        serde_json::from_value::<Vec<HashMap<String, serde_json::Value>>>(list_val)
            .map_err(|e| anyhow::anyhow!("provider content is not a proxy list: {e}"))
    } else {
        Err(anyhow::anyhow!(
            "provider content is not a proxy list: expected a sequence"
        ))
    }
}

fn compile_opt_regex(
    pattern: &Option<String>,
    field: &str,
) -> Result<Option<fancy_regex::Regex>, String> {
    match pattern.as_deref() {
        Some(p) => fancy_regex::Regex::new(p)
            .map(Some)
            .map_err(|e| format!("{field} regex error: {e}")),
        None => Ok(None),
    }
}

/// Treats fancy-regex runtime errors (e.g. backtrack limit) as non-match.
fn regex_matches(re: &fancy_regex::Regex, name: &str) -> bool {
    match re.is_match(name) {
        Ok(matched) => matched,
        Err(e) => {
            warn!(error = %e, "filter regex evaluation failed; treating as no match");
            false
        }
    }
}

/// Process-local dedup digest only (SipHash); never persisted.
fn content_hash(content: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    content.hash(&mut h);
    h.finish()
}

/// Deterministic same-process digest sorting object keys so `HashMap` order doesn't defeat dedup.
fn inline_maps_hash(maps: &[HashMap<String, serde_json::Value>]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    maps.len().hash(&mut h);
    for map in maps {
        let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
        keys.sort_unstable();
        keys.len().hash(&mut h);
        for key in keys {
            key.hash(&mut h);
            hash_json_value(&map[key], &mut h);
        }
    }
    h.finish()
}

fn hash_json_value<H: std::hash::Hasher>(value: &serde_json::Value, h: &mut H) {
    use std::hash::Hash;
    match value {
        serde_json::Value::Null => 0u8.hash(h),
        serde_json::Value::Bool(b) => {
            1u8.hash(h);
            b.hash(h);
        }
        serde_json::Value::Number(n) => {
            2u8.hash(h);
            n.hash(h);
        }
        serde_json::Value::String(s) => {
            3u8.hash(h);
            s.hash(h);
        }
        serde_json::Value::Array(items) => {
            4u8.hash(h);
            items.len().hash(h);
            for item in items {
                hash_json_value(item, h);
            }
        }
        serde_json::Value::Object(obj) => {
            5u8.hash(h);
            let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            keys.sort_unstable();
            keys.len().hash(h);
            for key in keys {
                key.hash(h);
                hash_json_value(&obj[key], h);
            }
        }
    }
}

async fn read_cache(path: Option<&Path>, name: &str) -> Result<String, String> {
    let Some(path) = path else {
        return Err(format!(
            "proxy-provider '{name}': fetch failed and no on-disk cache is configured"
        ));
    };
    tokio::fs::read_to_string(path)
        .await
        .map_err(|e| format!("proxy-provider '{name}': no cache at {path:?}: {e}"))
}

fn build_health_check_config(
    name: &str,
    raw: Option<&RawHealthCheck>,
    default_lazy: bool,
) -> Result<Option<HealthCheckConfig>, String> {
    let Some(hc) = raw else { return Ok(None) };
    // Validate `expected-status` even when `enable: false` (mihomo parity).
    if let Some(spec) = hc.expected_status.as_deref() {
        meow_proxy::health::validate_expected_status(spec)?;
    }
    let enable = hc.enable.unwrap_or(false);
    if !enable {
        warn!(
            provider = %name,
            "proxy-provider health-check present but `enable` is not true; \
             members will not be probed periodically"
        );
    }
    // Store trimmed; empty URL disables probing (no default URL).
    let url = hc.url.as_deref().unwrap_or_default().trim().to_string();
    if enable && url.is_empty() {
        warn!(
            provider = %name,
            "proxy-provider health-check `enable` but no `url`; \
             members will not be probed"
        );
    }
    Ok(Some(HealthCheckConfig {
        url,
        enable,
        interval: match hc.interval {
            None | Some(0) => 300,
            Some(v) => v,
        },
        // Map 0 to 5000 ms and clamp to prevent `Instant` overflow.
        timeout: match hc.timeout {
            None | Some(0) => 5000,
            Some(v) => v.min(meow_common::MAX_DURATION_SECS.saturating_mul(1000)),
        },
        expected_status: hc.expected_status.clone().unwrap_or_default(),
        lazy: hc.lazy.unwrap_or(default_lazy),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw::RawProxyProvider;
    use crate::test_support::{eventually, Origin, TestLogbook};

    fn raw_file_provider(path: &str) -> RawProxyProvider {
        RawProxyProvider {
            provider_type: "file".to_string(),
            url: None,
            path: Some(path.to_string()),
            interval: None,
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: None,
            allow_external_plugin: None,
            header: None,
            override_: None,
            payload: None,
            proxy: None,
            dialer_proxy: None,
            extra: Default::default(),
        }
    }

    #[test]
    fn file_provider_new_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let raw = raw_file_provider("proxies.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        assert_eq!(p.name, "test");
        assert_eq!(p.vehicle_type, "File");
        assert!(p.header.is_empty());
    }

    #[test]
    fn file_provider_requires_cache_dir_for_path() {
        let raw = raw_file_provider("/tmp/proxies.yaml");
        let Err(err) = ProxyProvider::new("test", &raw, None, true, false, Default::default())
        else {
            panic!("file path without a cache dir must fail");
        };
        assert!(err.contains("cache directory"), "unexpected: {err}");
    }

    #[test]
    fn file_provider_path_escaping_cache_dir_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for path in ["../../etc/pwned", "/etc/pwned"] {
            let raw = raw_file_provider(path);
            let Err(err) = ProxyProvider::new(
                "test",
                &raw,
                Some(dir.path()),
                true,
                false,
                Default::default(),
            ) else {
                panic!("escaping path {path} must be rejected");
            };
            assert!(err.contains("escapes"), "path {path}: unexpected: {err}");
        }
    }

    #[test]
    fn http_provider_path_escaping_cache_dir_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let raw = RawProxyProvider {
            provider_type: "http".to_string(),
            url: Some("http://127.0.0.1:1/proxies.yaml".to_string()),
            path: Some("/etc/cron.d/pwned".to_string()),
            interval: None,
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: None,
            allow_external_plugin: None,
            header: None,
            override_: None,
            payload: None,
            proxy: None,
            dialer_proxy: None,
            extra: Default::default(),
        };
        let Err(err) = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        ) else {
            panic!("escaping http cache path must be rejected");
        };
        assert!(err.contains("escapes"), "unexpected: {err}");
    }

    #[test]
    fn validate_paths_rejects_escaping_provider_paths() {
        let dir = tempfile::tempdir().unwrap();
        for path in ["../../etc/pwned", "/etc/cron.d/pwned"] {
            let mut map = HashMap::new();
            map.insert("evil".to_string(), raw_file_provider(path));
            let err = validate_paths(&map, Some(dir.path()))
                .expect_err("escaping path must fail validation");
            assert!(err.contains("evil"), "must name the provider: {err}");
            assert!(err.contains("escapes"), "path {path}: unexpected: {err}");
        }
    }

    #[test]
    fn validate_paths_accepts_contained_and_pathless_providers() {
        let dir = tempfile::tempdir().unwrap();
        let mut map = HashMap::new();
        map.insert("f".to_string(), raw_file_provider("sub/proxies.yaml"));
        map.insert(
            "h".to_string(),
            RawProxyProvider {
                provider_type: "http".to_string(),
                url: Some("http://127.0.0.1:1/proxies.yaml".to_string()),
                path: None,
                interval: None,
                filter: None,
                exclude_filter: None,
                exclude_type: None,
                health_check: None,
                allow_external_plugin: None,
                header: None,
                override_: None,
                payload: None,
                proxy: None,
                dialer_proxy: None,
                extra: Default::default(),
            },
        );
        validate_paths(&map, Some(dir.path())).expect("contained paths must validate");
        validate_paths(&map, None).expect("no cache dir means nothing to validate");
    }

    #[test]
    fn http_provider_new_with_custom_headers() {
        let mut headers = HashMap::new();
        headers.insert(
            "X-Token".to_string(),
            crate::raw::StringOrList::Single("secret".to_string()),
        );
        let raw = RawProxyProvider {
            provider_type: "http".to_string(),
            url: Some("https://example.com/proxies.yaml".to_string()),
            path: None,
            interval: None,
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: None,
            allow_external_plugin: None,
            header: Some(headers),
            override_: None,
            payload: None,
            proxy: None,
            dialer_proxy: None,
            extra: Default::default(),
        };
        let p = ProxyProvider::new("airport", &raw, None, true, false, Default::default()).unwrap();
        assert_eq!(p.vehicle_type, "HTTP");
        assert!(p
            .header
            .contains(&("X-Token".to_string(), "secret".to_string())));
    }

    #[test]
    fn http_provider_new_with_multi_value_headers() {
        let mut headers = HashMap::new();
        headers.insert(
            "User-Agent".to_string(),
            crate::raw::StringOrList::List(vec![
                "Clash/v1.18.0".to_string(),
                "mihomo/1.18.3".to_string(),
            ]),
        );
        headers.insert(
            "Authorization".to_string(),
            crate::raw::StringOrList::Single("token 1231231".to_string()),
        );
        let raw = RawProxyProvider {
            provider_type: "http".to_string(),
            url: Some("https://example.com/proxies.yaml".to_string()),
            path: None,
            interval: None,
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: None,
            allow_external_plugin: None,
            header: Some(headers),
            override_: None,
            payload: None,
            proxy: None,
            dialer_proxy: None,
            extra: Default::default(),
        };
        let p = ProxyProvider::new("airport", &raw, None, true, false, Default::default()).unwrap();
        assert_eq!(
            p.header,
            vec![
                ("Authorization".to_string(), "token 1231231".to_string()),
                ("User-Agent".to_string(), "Clash/v1.18.0".to_string()),
                ("User-Agent".to_string(), "mihomo/1.18.3".to_string()),
            ]
        );
    }

    fn hc(
        enable: Option<bool>,
        url: Option<&str>,
        interval: Option<u64>,
        timeout: Option<u64>,
        expected_status: Option<&str>,
        lazy: Option<bool>,
    ) -> crate::raw::RawHealthCheck {
        crate::raw::RawHealthCheck {
            enable,
            url: url.map(str::to_string),
            interval,
            timeout,
            expected_status: expected_status.map(str::to_string),
            lazy,
            extra: Default::default(),
        }
    }

    #[test]
    fn health_check_absent_block_is_none() {
        assert!(build_health_check_config("p", None, true)
            .expect("absent block")
            .is_none());
    }

    #[test]
    fn health_check_disabled_block_still_builds() {
        for enable in [None, Some(false)] {
            let cfg = build_health_check_config(
                "p",
                Some(&hc(
                    enable,
                    Some("https://probe.test/204"),
                    Some(60),
                    None,
                    None,
                    None,
                )),
                true,
            )
            .expect("block must parse")
            .expect("the block is kept, not dropped");
            assert!(!cfg.enable);
            assert_eq!(cfg.url, "https://probe.test/204");
            assert!(cfg.lazy);
        }
    }

    #[test]
    fn health_check_lazy_inherits_default_and_honors_explicit_override() {
        let base = |lazy| {
            hc(
                Some(true),
                Some("https://probe.test/204"),
                None,
                None,
                None,
                lazy,
            )
        };
        assert!(
            build_health_check_config("p", Some(&base(None)), true)
                .unwrap()
                .unwrap()
                .lazy
        );
        assert!(
            !build_health_check_config("p", Some(&base(None)), false)
                .unwrap()
                .unwrap()
                .lazy
        );
        assert!(
            build_health_check_config("p", Some(&base(Some(true))), false)
                .unwrap()
                .unwrap()
                .lazy,
            "explicit lazy: true must override global false"
        );
        assert!(
            !build_health_check_config("p", Some(&base(Some(false))), true)
                .unwrap()
                .unwrap()
                .lazy,
            "explicit lazy: false must override global true"
        );
    }

    #[test]
    fn matches_def_tracks_effective_health_check_lazy_and_usage() {
        let mut inherit_def = raw_file_provider("nodes.yaml");
        inherit_def.health_check = Some(hc(
            Some(true),
            Some("http://127.0.0.1:1/204"),
            Some(60),
            None,
            None,
            None,
        ));
        let dir = tempfile::tempdir().unwrap();
        let p_lazy = ProxyProvider::new_with_defaults(
            "p",
            &inherit_def,
            Some(dir.path()),
            false,
            false,
            Default::default(),
            None,
            true,
            None,
        )
        .unwrap();
        assert!(p_lazy.health_check.as_ref().unwrap().lazy);
        assert!(p_lazy.usage.is_some());
        assert!(p_lazy.matches_def_with_health_check_lazy(&inherit_def, false, None, true));
        assert!(!p_lazy.matches_def_with_health_check_lazy(&inherit_def, false, None, false));
        assert!(p_lazy.matches_def_modulo_fingerprint(&inherit_def, false));

        let p_eager = ProxyProvider::new_with_defaults(
            "p",
            &inherit_def,
            Some(dir.path()),
            false,
            false,
            Default::default(),
            None,
            false,
            None,
        )
        .unwrap();
        assert!(!p_eager.health_check.as_ref().unwrap().lazy);
        assert!(p_eager.usage.is_none());
        assert!(p_eager.matches_def_with_health_check_lazy(&inherit_def, false, None, false));
        assert!(!p_eager.matches_def_with_health_check_lazy(&inherit_def, false, None, true));

        let mut explicit_def = inherit_def;
        explicit_def.health_check.as_mut().unwrap().lazy = Some(true);
        let p_explicit = ProxyProvider::new_with_defaults(
            "p",
            &explicit_def,
            Some(dir.path()),
            false,
            false,
            Default::default(),
            None,
            false,
            None,
        )
        .unwrap();
        assert!(p_explicit.health_check.as_ref().unwrap().lazy);
        assert!(p_explicit.usage.is_some());
        assert!(p_explicit.matches_def_with_health_check_lazy(&explicit_def, false, None, true));
        assert!(p_explicit.matches_def_with_health_check_lazy(&explicit_def, false, None, false));
    }

    #[test]
    fn health_check_zero_values_map_to_defaults() {
        let cfg = build_health_check_config(
            "p",
            Some(&hc(
                Some(true),
                Some("https://probe.test/204"),
                Some(0),
                Some(0),
                None,
                None,
            )),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.interval, 300);
        assert_eq!(cfg.timeout, 5000);
        let cfg = build_health_check_config(
            "p",
            Some(&hc(
                Some(true),
                Some("https://probe.test/204"),
                Some(42),
                Some(250),
                None,
                None,
            )),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.interval, 42);
        assert_eq!(cfg.timeout, 250);
    }

    #[test]
    fn health_check_url_keeps_empty() {
        for url in [None, Some("")] {
            let cfg = build_health_check_config(
                "p",
                Some(&hc(Some(true), url, None, None, None, None)),
                true,
            )
            .unwrap()
            .unwrap();
            assert!(cfg.url.is_empty(), "no implicit probe url: {:?}", cfg.url);
        }
    }

    #[test]
    fn health_check_url_is_trimmed() {
        let cfg = build_health_check_config(
            "p",
            Some(&hc(
                Some(true),
                Some("  https://probe.test/204  "),
                None,
                None,
                None,
                None,
            )),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.url, "https://probe.test/204");
        for url in [Some("   "), Some("\t \n")] {
            let cfg = build_health_check_config(
                "p",
                Some(&hc(Some(true), url, None, None, None, None)),
                true,
            )
            .unwrap()
            .unwrap();
            assert!(
                cfg.url.is_empty(),
                "whitespace-only must normalise to empty: {:?}",
                cfg.url
            );
        }
    }

    #[test]
    fn health_check_expected_status_validates_even_when_disabled() {
        for enable in [None, Some(false), Some(true)] {
            let Err(err) = build_health_check_config(
                "p",
                Some(&hc(
                    enable,
                    Some("https://probe.test/204"),
                    None,
                    None,
                    Some("garbage"),
                    None,
                )),
                true,
            ) else {
                panic!("a malformed expected-status must fail the build")
            };
            assert!(err.contains("expected"), "unexpected: {err}");
        }
        let cfg = build_health_check_config(
            "p",
            Some(&hc(None, None, None, None, Some("200-299"), None)),
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.expected_status, "200-299");
    }

    #[test]
    fn raw_proxy_provider_deserializes_header() {
        let yaml = r#"
type: http
url: "https://example.com/proxies.yaml"
header:
  Authorization: "Bearer token123"
  X-Custom: "value"
"#;
        let raw: RawProxyProvider = serde_saphyr::from_str(yaml).unwrap();
        let headers = raw.header.unwrap();
        assert_eq!(
            headers.get("Authorization"),
            Some(&crate::raw::StringOrList::Single(
                "Bearer token123".to_string()
            ))
        );
        assert_eq!(
            headers.get("X-Custom"),
            Some(&crate::raw::StringOrList::Single("value".to_string()))
        );
    }

    #[test]
    fn raw_proxy_provider_deserializes_list_header() {
        let yaml = r#"
type: http
url: "https://example.com/proxies.yaml"
header:
  User-Agent:
    - "Clash/v1.18.0"
    - "mihomo/1.18.3"
  Authorization:
    - 'token 1231231'
"#;
        let raw: RawProxyProvider = serde_saphyr::from_str(yaml).unwrap();
        let headers = raw.header.unwrap();
        assert_eq!(
            headers.get("User-Agent"),
            Some(&crate::raw::StringOrList::List(vec![
                "Clash/v1.18.0".to_string(),
                "mihomo/1.18.3".to_string(),
            ]))
        );
        assert_eq!(
            headers.get("Authorization"),
            Some(&crate::raw::StringOrList::List(vec![
                "token 1231231".to_string()
            ]))
        );
    }

    #[test]
    fn raw_proxy_provider_no_header_defaults_empty() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = "type: file\npath: proxies.yaml\n";
        let raw: RawProxyProvider = serde_saphyr::from_str(yaml).unwrap();
        assert!(raw.header.is_none());
        let p = ProxyProvider::new("p", &raw, Some(dir.path()), true, false, Default::default())
            .unwrap();
        assert!(p.header.is_empty());
    }

    fn group_filter(
        filter: Option<&str>,
        exclude_filter: Option<&str>,
        exclude_type: Option<&[&str]>,
    ) -> GroupFilter {
        let raw = crate::raw::RawProxyGroup {
            name: "g".to_string(),
            group_type: "select".to_string(),
            filter: filter.map(str::to_string),
            exclude_filter: exclude_filter.map(str::to_string),
            exclude_type: exclude_type.map(|v| v.iter().map(|s| (*s).to_string()).collect()),
            ..Default::default()
        };
        GroupFilter::from_raw_group(&raw).unwrap().unwrap()
    }

    fn write_provider_file(path: &std::path::Path, entries: &[(&str, &str)]) {
        use std::fmt::Write as _;
        let mut yaml = String::from("proxies:\n");
        for (name, ty) in entries {
            writeln!(
                yaml,
                "  - {{name: \"{name}\", type: {ty}, server: 127.0.0.1, port: 443, \
                 cipher: aes-128-gcm, password: pass}}"
            )
            .unwrap();
        }
        std::fs::write(path, yaml).unwrap();
    }

    fn slot_names(slot: &ProviderSlot) -> Vec<String> {
        slot.read().iter().map(|p| p.name().to_string()).collect()
    }

    async fn file_provider(path: &std::path::Path) -> ProxyProvider {
        let raw = raw_file_provider(path.to_str().unwrap());
        let cache_dir = path.parent().expect("temp file has a parent dir");
        let p = ProxyProvider::new(
            "airport",
            &raw,
            Some(cache_dir),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        p
    }

    /// Both links are `ss://` so `ss`-only feature builds can run this test.
    #[tokio::test]
    async fn provider_payload_accepts_base64_share_links() {
        use base64::Engine as _;
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let links = "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n\
                     ss://YWVzLTI1Ni1nY206c2VjcmV0@b.example.com:443#B\n";
        std::fs::write(
            tmp.path(),
            base64::engine::general_purpose::STANDARD.encode(links),
        )
        .unwrap();
        let provider = file_provider(tmp.path()).await;
        assert_eq!(slot_names(&provider.slot), ["A", "B"]);
    }

    #[test]
    fn yaml_merge_error_does_not_harvest_preview_share_link() {
        let yaml = "proxies:\n\
                    - name: real\n\
                      type: ss\n\
                      server: a.example.com\n\
                      port: 8388\n\
                      cipher: aes-128-gcm\n\
                      password: pass\n\
                      dialer-proxy: front\n\
                      <<: *missing\n\
                    preview: |\n\
                      ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n";
        let err = parse_payload_maps(yaml)
            .expect_err("an unresolved merge in a proxies: document must stay a YAML error");
        let msg = err.to_string();
        assert!(
            msg.contains("YAML")
                || msg.contains("malformed")
                || msg.contains("merge")
                || msg.contains("alias"),
            "unexpected error: {msg}"
        );
        assert!(
            !msg.contains("share-link"),
            "must not harvest incidental ss:// lines: {msg}"
        );
    }

    #[test]
    fn yaml_bare_sequence_merge_error_does_not_harvest_preview_share_link() {
        let yaml = "- name: real\n\
                    type: ss\n\
                    server: a.example.com\n\
                    port: 8388\n\
                    cipher: aes-128-gcm\n\
                    password: pass\n\
                    dialer-proxy: front\n\
                    <<: *missing\n\
                    preview: |\n\
                      ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n";
        let err = parse_payload_maps(yaml)
            .expect_err("an unresolved merge in a bare YAML sequence must stay a YAML error");
        let msg = err.to_string();
        assert!(
            msg.contains("YAML")
                || msg.contains("malformed")
                || msg.contains("merge")
                || msg.contains("alias"),
            "unexpected error: {msg}"
        );
        assert!(
            !msg.contains("share-link"),
            "must not harvest incidental ss:// lines: {msg}"
        );
    }

    #[tokio::test]
    async fn yaml_merge_preview_refresh_keeps_last_good() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        write_provider_file(&path, &[("KeepMe", "ss")]);
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "airport",
            &raw,
            Some(dir.path()),
            true,
            true,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(slot_names(&p.slot), ["KeepMe"]);

        std::fs::write(
            &path,
            "proxies:\n\
             - name: real\n\
               type: ss\n\
               server: a.example.com\n\
               port: 8388\n\
               cipher: aes-128-gcm\n\
               password: pass\n\
               dialer-proxy: front\n\
               <<: *missing\n\
             preview: |\n\
               ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n",
        )
        .unwrap();
        p.refresh()
            .await
            .expect_err("malformed YAML with a preview share-link must fail");
        assert_eq!(
            slot_names(&p.slot),
            ["KeepMe"],
            "last-good must survive; the preview link must not be imported"
        );
    }

    #[tokio::test]
    async fn yaml_bare_sequence_preview_refresh_keeps_last_good() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        write_provider_file(&path, &[("KeepMe", "ss")]);
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "airport",
            &raw,
            Some(dir.path()),
            true,
            true,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(slot_names(&p.slot), ["KeepMe"]);

        std::fs::write(
            &path,
            "- name: real\n\
             type: ss\n\
             server: a.example.com\n\
             port: 8388\n\
             cipher: aes-128-gcm\n\
             password: pass\n\
             dialer-proxy: front\n\
             <<: *missing\n\
             preview: |\n\
               ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n",
        )
        .unwrap();
        p.refresh()
            .await
            .expect_err("malformed bare YAML sequence with a preview share-link must fail");
        assert_eq!(
            slot_names(&p.slot),
            ["KeepMe"],
            "last-good must survive; the preview link must not be imported"
        );
    }

    #[test]
    fn yaml_quoted_proxies_anchor_does_not_harvest_preview_share_link() {
        let yaml = "'proxies':\n\
                    - &node\n\
                      name: real\n\
                      type: ss\n\
                      server: a.example.com\n\
                      port: 8388\n\
                      cipher: aes-128-gcm\n\
                      password: pass\n\
                      dialer-proxy: front\n\
                      <<: *missing\n\
                    preview: |\n\
                      ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n";
        let err = parse_payload_maps(yaml)
            .expect_err("an unresolved merge under a quoted proxies: key must stay a YAML error");
        let msg = err.to_string();
        assert!(
            msg.contains("YAML")
                || msg.contains("malformed")
                || msg.contains("merge")
                || msg.contains("alias"),
            "unexpected error: {msg}"
        );
        assert!(
            !msg.contains("share-link"),
            "must not harvest incidental ss:// lines: {msg}"
        );
    }

    #[tokio::test]
    async fn yaml_quoted_proxies_preview_refresh_keeps_last_good_dialer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        std::fs::write(
            &path,
            "proxies:\n\
             \x20 - {name: A, type: ss, server: a.example.com, port: 8388, \
             cipher: aes-128-gcm, password: pass, dialer-proxy: front}\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "airport",
            &raw,
            Some(dir.path()),
            true,
            true,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(slot_names(&p.slot), ["A"]);
        assert_eq!(p.declared_dialer_names(), ["front"]);

        std::fs::write(
            &path,
            "'proxies':\n\
             - &node\n\
               name: real\n\
               type: ss\n\
               server: a.example.com\n\
               port: 8388\n\
               cipher: aes-128-gcm\n\
               password: pass\n\
               dialer-proxy: front\n\
               <<: *missing\n\
             preview: |\n\
               ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n",
        )
        .unwrap();
        p.refresh()
            .await
            .expect_err("malformed quoted-key YAML with a preview share-link must fail");
        assert_eq!(slot_names(&p.slot), ["A"]);
        assert_eq!(
            p.declared_dialer_names(),
            ["front"],
            "last-good must keep dialer-proxy; harvested ss://#A would drop the front hop"
        );
    }

    #[tokio::test]
    async fn strict_refresh_skips_malformed_ss_share_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        std::fs::write(
            &path,
            "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n\
             ss://:@b.example.com:443#Broken\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "airport",
            &raw,
            Some(dir.path()),
            true,
            true,
            Default::default(),
        )
        .unwrap();
        p.refresh()
            .await
            .expect("one broken SS line must not fail the whole payload");
        assert_eq!(slot_names(&p.slot), ["A"]);
    }

    #[tokio::test]
    async fn strict_refresh_skips_empty_trojan_share_link() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        std::fs::write(
            &path,
            "ss://YWVzLTEyOC1nY206cGFzcw==@a.example.com:8388#A\n\
             trojan://@b.example.com:443#Broken\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "airport",
            &raw,
            Some(dir.path()),
            true,
            true,
            Default::default(),
        )
        .unwrap();
        p.refresh()
            .await
            .expect("one empty-password trojan must not fail the whole payload");
        assert_eq!(slot_names(&p.slot), ["A"]);
    }

    fn override_map(value: serde_json::Value) -> HashMap<String, serde_json::Value> {
        serde_json::from_value(value).expect("override object")
    }

    async fn provider_with_override(
        path: &std::path::Path,
        raw: RawProxyProvider,
    ) -> ProxyProvider {
        let cache_dir = path.parent().expect("temp file has a parent dir");
        let p = ProxyProvider::new(
            "car",
            &raw,
            Some(cache_dir),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        p
    }

    #[tokio::test]
    async fn provider_override_applies_fields_and_name_affixes() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_provider_file(tmp.path(), &[("US 1", "ss"), ("US 2", "ss")]);
        let mut raw = raw_file_provider(tmp.path().to_str().unwrap());
        raw.override_ = Some(override_map(serde_json::json!({
            "additional-prefix": "[Car] ",
            "additional-suffix": " ✈",
            "udp": false,
            "skip-cert-verify": true,
            "ip-version": "ipv4"
        })));
        let provider = provider_with_override(tmp.path(), raw).await;
        assert_eq!(slot_names(&provider.slot), ["[Car] US 1 ✈", "[Car] US 2 ✈"]);
    }

    #[tokio::test]
    async fn provider_override_filters_on_the_original_name() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_provider_file(tmp.path(), &[("Car 01", "ss"), ("Other 01", "ss")]);
        let mut raw = raw_file_provider(tmp.path().to_str().unwrap());
        raw.filter = Some("^Car".to_string());
        raw.override_ = Some(override_map(serde_json::json!({
            "additional-prefix": "[X] "
        })));
        let provider = provider_with_override(tmp.path(), raw).await;
        assert_eq!(slot_names(&provider.slot), ["[X] Car 01"]);
    }

    #[test]
    fn provider_override_rejects_wrong_type() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut raw = raw_file_provider(tmp.path().to_str().unwrap());
        raw.override_ = Some(override_map(serde_json::json!({
            "udp": "yes"
        })));
        let cache_dir = tmp.path().parent().expect("temp file has a parent dir");
        let err = ProxyProvider::new(
            "car",
            &raw,
            Some(cache_dir),
            true,
            false,
            Default::default(),
        )
        .err()
        .expect("a wrongly-typed override must fail the build");
        assert!(err.contains("must be a boolean"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn derived_slot_applies_group_filter() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_provider_file(
            tmp.path(),
            &[("US 1", "ss"), ("US 2", "ss"), ("HK 1", "ss")],
        );
        let provider = file_provider(tmp.path()).await;

        let f = group_filter(Some("(?i)us"), Some("2"), None);
        let derived = provider.derived_slot(&f);
        assert_eq!(slot_names(&derived), ["US 1"]);
        assert_eq!(provider.proxies().len(), 3);
    }

    #[tokio::test]
    async fn derived_slot_updates_on_refresh_and_prunes_dropped_views() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_provider_file(tmp.path(), &[("US 1", "ss"), ("HK 1", "ss")]);
        let provider = file_provider(tmp.path()).await;

        let f = group_filter(Some("US"), None, None);
        let derived = provider.derived_slot(&f);
        assert_eq!(slot_names(&derived), ["US 1"]);

        write_provider_file(
            tmp.path(),
            &[("US 1", "ss"), ("US 9", "ss"), ("HK 2", "ss")],
        );
        provider.refresh().await.unwrap();
        assert_eq!(slot_names(&derived), ["US 1", "US 9"]);

        drop(derived);
        // Payload must change to bypass dedup and trigger pruning.
        write_provider_file(tmp.path(), &[("US 1", "ss"), ("HK 3", "ss")]);
        provider.refresh().await.unwrap();
        assert_eq!(provider.derived_len(), 0);
    }

    #[tokio::test]
    async fn derived_slot_exclude_type_accepts_alias_and_display_name() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_provider_file(tmp.path(), &[("US ss", "ss"), ("US direct", "direct")]);
        let provider = file_provider(tmp.path()).await;

        let by_alias = provider.derived_slot(&group_filter(None, None, Some(&["ss"])));
        assert_eq!(slot_names(&by_alias), ["US direct"]);

        let by_display = provider.derived_slot(&group_filter(None, None, Some(&["Shadowsocks"])));
        assert_eq!(slot_names(&by_display), ["US direct"]);

        let piped = provider.derived_slot(&group_filter(None, None, Some(&["ss|direct"])));
        assert!(slot_names(&piped).is_empty());
    }

    #[test]
    fn group_filter_absent_fields_yield_none() {
        let raw = crate::raw::RawProxyGroup {
            name: "g".to_string(),
            group_type: "select".to_string(),
            ..Default::default()
        };
        assert!(GroupFilter::from_raw_group(&raw).unwrap().is_none());
    }

    #[tokio::test]
    async fn group_filter_negative_lookahead_matches_mihomo_semantics() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_provider_file(
            tmp.path(),
            &[
                ("US 1", "ss"),
                ("剩余流量: 10G", "ss"),
                ("到期: 2026", "ss"),
            ],
        );
        let provider = file_provider(tmp.path()).await;

        let f = group_filter(Some("^(?!.*(流量|到期))"), None, None);
        let derived = provider.derived_slot(&f);
        assert_eq!(slot_names(&derived), ["US 1"]);
    }

    #[tokio::test]
    async fn provider_filter_negative_lookahead_filters_payload() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_provider_file(
            tmp.path(),
            &[
                ("US 1", "ss"),
                ("剩余流量: 10G", "ss"),
                ("官网 example.com", "ss"),
            ],
        );
        let mut raw = raw_file_provider(tmp.path().to_str().unwrap());
        raw.filter = Some("^(?!.*(流量|官网))".to_string());
        let cache_dir = tmp.path().parent().expect("temp file has a parent dir");
        let p = ProxyProvider::new(
            "airport",
            &raw,
            Some(cache_dir),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(slot_names(&p.slot), ["US 1"]);
    }

    struct RecordingFront {
        seen: std::sync::Mutex<Vec<meow_common::Metadata>>,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for RecordingFront {
        fn name(&self) -> &str {
            "front"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Socks5
        }
        fn addr(&self) -> &str {
            "127.0.0.1:1080"
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            metadata: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.seen.lock().unwrap().push(metadata.clone());
            Err(meow_common::MeowError::NotSupported(
                "recording front refuses connections".to_string(),
            ))
        }
        async fn dial_udp(
            &self,
            _metadata: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            unimplemented!("test mock has no UDP")
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            static H: std::sync::OnceLock<meow_common::ProxyHealth> = std::sync::OnceLock::new();
            H.get_or_init(meow_common::ProxyHealth::new)
        }
    }

    impl Proxy for RecordingFront {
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
    async fn provider_node_dialer_proxy_chains_through_registry() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            // Loopback + port 1 fails fast if the chain is dropped.
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, \
             port: 1, dialer-proxy: front}\n",
        )
        .unwrap();
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            registry.clone(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let node = p.proxies().into_iter().next().expect("node must parse");
        assert_eq!(p.declared_dialer_names(), ["front"]);

        let front = Arc::new(RecordingFront {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let front_entry = Arc::clone(&front) as Arc<dyn Proxy>;
        let mut map: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        map.insert("front".into(), front_entry);
        registry.publish(Arc::new(map));

        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert!(node.dial_tcp(&meta).await.is_err());
        let seen = front.seen.lock().unwrap();
        let [dial] = seen.as_slice() else {
            panic!("the chained dial must reach the front hop: {seen:?}")
        };
        assert_eq!(dial.dst_ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(dial.dst_port, 1);
        assert_eq!(dial.conn_type, meow_common::ConnType::Inner);
    }

    #[tokio::test]
    async fn provider_node_bad_dialer_proxy_rejects_node() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n\
             \x20 - {name: bad-value, type: socks5, server: 203.0.113.9, port: 1081, dialer-proxy: 7}\n\
             \x20 - {name: self-ref, type: socks5, server: 203.0.113.9, port: 1081, dialer-proxy: self-ref}\n\
             \x20 - {name: ok, type: socks5, server: 203.0.113.9, port: 1081}\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(
            slot_names(&p.slot),
            ["ok"],
            "malformed and self-referencing chains must reject their nodes"
        );
        assert!(p.declared_dialer_names().is_empty());
    }

    #[tokio::test]
    async fn provider_node_unresolvable_dialer_fails_loudly() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: n1, type: socks5, server: 203.0.113.9, \
             port: 1081, dialer-proxy: ghost}\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let node = p.proxies().into_iter().next().expect("node must parse");

        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let err = node.dial_tcp(&meta).await.err().expect("must fail");
        assert!(
            err.to_string().contains("ghost"),
            "the error must name the missing dialer: {err}"
        );
    }

    #[tokio::test]
    async fn provider_node_unthreadable_type_uses_relay_wrapper() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: d1, type: direct, dialer-proxy: front}\n",
        )
        .unwrap();
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            registry.clone(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let node = p.proxies().into_iter().next().expect("node must parse");

        let front = Arc::new(RecordingFront {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let mut map: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        map.insert("front".into(), Arc::clone(&front) as Arc<dyn Proxy>);
        registry.publish(Arc::new(map));

        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert!(node.dial_tcp(&meta).await.is_err());
        let seen = front.seen.lock().unwrap();
        let [dial] = seen.as_slice() else {
            panic!("the relay fallback must reach the front hop: {seen:?}")
        };
        assert_eq!(dial.host, "example.com", "front must see the final target");
        assert_eq!(dial.dst_port, 443);
    }

    #[tokio::test]
    async fn provider_node_dialer_proxy_resolves_a_group() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, \
             port: 1, dialer-proxy: g}\n",
        )
        .unwrap();
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            registry.clone(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let node = p.proxies().into_iter().next().expect("node must parse");

        let front = Arc::new(RecordingFront {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let group: Arc<dyn Proxy> = Arc::new(meow_proxy::SelectorGroup::new(
            "g",
            vec![Arc::clone(&front) as Arc<dyn Proxy>],
        ));
        let mut map: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        map.insert("g".into(), group);
        registry.publish(Arc::new(map));

        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert!(node.dial_tcp(&meta).await.is_err());
        let seen = front.seen.lock().unwrap();
        let [dial] = seen.as_slice() else {
            panic!("the chain must resolve the group's selected member: {seen:?}")
        };
        assert_eq!(dial.dst_ip, Some("127.0.0.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn provider_override_dialer_proxy_applies_to_all_nodes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n\
             \x20 - {name: inherited, type: socks5, server: 203.0.113.9, port: 1081}\n\
             \x20 - {name: own, type: socks5, server: 203.0.113.9, port: 1081, dialer-proxy: other}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.override_ = Some(HashMap::from([(
            "dialer-proxy".to_string(),
            serde_json::Value::String("front".to_string()),
        )]));
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let mut declared = p.declared_dialer_names();
        declared.sort();
        assert_eq!(
            declared,
            ["front"],
            "override wins unconditionally — the node's own dialer-proxy is ignored"
        );
        assert_eq!(slot_names(&p.slot).len(), 2);
    }

    #[tokio::test]
    async fn provider_level_dialer_proxy_overrides_node_level() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n\
             \x20 - {name: inherited, type: socks5, server: 203.0.113.9, port: 1081}\n\
             \x20 - {name: own, type: socks5, server: 203.0.113.9, port: 1081, dialer-proxy: other}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("front".to_string());
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(
            p.declared_dialer_names(),
            ["front"],
            "provider-level dialer-proxy must override node-level fields"
        );
    }

    #[tokio::test]
    async fn provider_override_dialer_proxy_beats_provider_level() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("p-hop".to_string());
        raw.override_ = Some(HashMap::from([(
            "dialer-proxy".to_string(),
            serde_json::Value::String("o-hop".to_string()),
        )]));
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            registry.clone(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(
            p.declared_dialer_names(),
            ["o-hop"],
            "override must outrank the provider-level field"
        );

        let front = Arc::new(RecordingFront {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let mut map: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        map.insert("o-hop".into(), Arc::clone(&front) as Arc<dyn Proxy>);
        registry.publish(Arc::new(map));
        let node = p.proxies().into_iter().next().expect("node must parse");
        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert!(node.dial_tcp(&meta).await.is_err());
        assert_eq!(
            front.seen.lock().unwrap().len(),
            1,
            "the dial must reach the override-named front hop"
        );
    }

    #[tokio::test]
    async fn provider_override_empty_dialer_proxy_clears_chain() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, \
             port: 1, dialer-proxy: node-hop}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("provider-hop".to_string());
        raw.override_ = Some(HashMap::from([(
            "dialer-proxy".to_string(),
            serde_json::Value::String(String::new()),
        )]));
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(
            p.declared_dialer_names(),
            Vec::<String>::new(),
            "a cleared chain declares no dialer names"
        );

        let node = p.proxies().into_iter().next().expect("node must parse");
        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let err = node
            .dial_tcp(&meta)
            .await
            .err()
            .expect("127.0.0.1:1 refuses");
        assert!(
            !err.to_string().contains("hop"),
            "cleared chain must not resolve any dialer name: {err}"
        );
    }

    #[tokio::test]
    async fn provider_node_whitespace_dialer_proxy_rejects_node() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n\
             \x20 - {name: blank, type: socks5, server: 127.0.0.1, port: 1, dialer-proxy: ' '}\n\
             \x20 - {name: empty, type: socks5, server: 127.0.0.1, port: 1, dialer-proxy: ''}\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let names: Vec<String> = p.proxies().iter().map(|n| n.name().to_string()).collect();
        assert_eq!(
            names,
            ["empty"],
            "whitespace dialer-proxy must reject the node; empty stays unset"
        );
    }

    #[tokio::test]
    async fn provider_dialer_never_wraps_rematch_nodes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n\
             \x20 - {name: inspect, type: rematch, target-rematch-name: s}\n\
             \x20 - {name: blank, type: rematch, target-rematch-name: s, dialer-proxy: ' '}\n\
             \x20 - {name: bad, type: rematch, target-rematch-name: s, dialer-proxy: front}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("front".to_string());
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let members = p.proxies();
        let mut names: Vec<String> = members.iter().map(|n| n.name().to_string()).collect();
        names.sort();
        assert_eq!(names, ["blank", "inspect"]);
        for member in &members {
            assert!(
                member.rematch_action().is_some(),
                "{} must keep its rematch action",
                member.name()
            );
        }
    }

    fn hosts_resolver(host: &str, ip: std::net::IpAddr) -> meow_dns::resolver::Resolver {
        let mut hosts = meow_trie::DomainTrie::new();
        hosts.insert(host, meow_dns::HostEntry::Addresses(vec![ip]));
        meow_dns::resolver::Resolver::new(
            Vec::new(),
            Vec::new(),
            meow_common::DnsMode::Normal,
            hosts,
            true,
            true,
        )
    }

    #[tokio::test]
    async fn provider_dns_nodes_parse_bare_and_bind_the_provider_cell() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n\
             \x20 - {name: plain, type: dns}\n\
             \x20 - {name: chained, type: dns, dialer-proxy: front}\n\
             \x20 - {name: malformed, type: dns, dialer-proxy: [a, b]}\n\
             \x20 - {name: endpointish, type: dns, server: 8.8.8.8, port: 53, udp: false}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("front".to_string());
        raw.override_ = Some(HashMap::from([(
            "dialer-proxy".to_string(),
            serde_json::Value::String("enforced".to_string()),
        )]));
        let dns_cell = meow_dns::new_dns_outbound_cell();
        let p = ProxyProvider::new_with_client_fingerprint(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
            None,
            Some(Arc::clone(&dns_cell)),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let members = p.proxies();
        let mut names: Vec<String> = members.iter().map(|n| n.name().to_string()).collect();
        names.sort();
        assert_eq!(names, ["chained", "endpointish", "malformed", "plain"]);
        for member in &members {
            assert_eq!(member.adapter_type(), meow_common::AdapterType::Dns);
            assert!(
                !member
                    .as_any()
                    .is_some_and(<dyn std::any::Any>::is::<meow_proxy::DialerProxyAdapter>),
                "{} must not be chain-wrapped",
                member.name()
            );
        }

        let leaf = members
            .iter()
            .find(|m| m.name() == "plain")
            .expect("the dns leaf lands");
        let metadata = meow_common::Metadata {
            network: meow_common::Network::Tcp,
            host: "example.com".into(),
            dst_port: 53,
            ..Default::default()
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = leaf.dial_tcp(&metadata).await.expect("dial succeeds");
        let query: &[u8] = &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let len = (query.len() as u16).to_be_bytes();
        stream.write_all(&len).await.unwrap();
        stream.write_all(query).await.unwrap();
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(body[3] & 0x0f, 2, "unbound cell → SERVFAIL, not a drop");

        *dns_cell.write() = Some(meow_dns::new_resolver_slot(Arc::new(hosts_resolver(
            "example.com",
            "10.9.9.9".parse().unwrap(),
        ))));
        let mut stream = leaf.dial_tcp(&metadata).await.expect("dial succeeds");
        stream.write_all(&len).await.unwrap();
        stream.write_all(query).await.unwrap();
        stream.read_exact(&mut prefix).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(body[3] & 0x0f, 0, "the installed generation answers");
        assert!(body.windows(4).any(|w| w == [10, 9, 9, 9]));
    }

    #[tokio::test]
    async fn provider_dns_node_unbound_cell_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: dns-out, type: dns}\n",
        )
        .unwrap();
        let p = ProxyProvider::new(
            "test",
            &raw_file_provider("nodes.yaml"),
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let leaf = &p.proxies()[0];
        assert_eq!(leaf.adapter_type(), meow_common::AdapterType::Dns);
        let metadata = meow_common::Metadata::default();
        let conn = leaf.dial_udp(&metadata).await.expect("udp dial succeeds");
        let dst = "9.9.9.9:53".parse().unwrap();
        let query: &[u8] = &[
            0x00, 0x2a, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        conn.write_packet(query, &dst).await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            conn.read_packet(&mut buf),
        )
        .await
        .expect("SERVFAIL still replies")
        .unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, 2);
    }

    #[tokio::test]
    async fn provider_dns_node_dialer_levels_warn() {
        crate::test_support::install_global_discard_subscriber();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: dns-out, type: dns, dialer-proxy: node-front}\n",
        )
        .unwrap();
        let dns_cell = meow_dns::new_dns_outbound_cell();

        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("front".to_string());
        let p = ProxyProvider::new_with_client_fingerprint(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
            None,
            Some(Arc::clone(&dns_cell)),
        )
        .unwrap();
        let cap = crate::test_support::WarnCapture::start();
        p.refresh().await.unwrap();
        let warns = cap.take();
        assert!(
            warns.contains("ignores `dialer-proxy` 'front'"),
            "the provider-level front must warn: {warns}"
        );
        assert!(
            warns.contains("`dialer-proxy` is ignored on type: dns"),
            "the node-level key must warn: {warns}"
        );

        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("front".to_string());
        raw.override_ = Some(HashMap::from([(
            "dialer-proxy".to_string(),
            serde_json::Value::String("enforced".to_string()),
        )]));
        let p = ProxyProvider::new_with_client_fingerprint(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
            None,
            Some(Arc::clone(&dns_cell)),
        )
        .unwrap();
        let cap = crate::test_support::WarnCapture::start();
        p.refresh().await.unwrap();
        let warns = cap.take();
        assert!(
            warns.contains("ignores `dialer-proxy` 'enforced'"),
            "the override front must warn: {warns}"
        );
        assert!(
            !warns.contains("`dialer-proxy` 'front'"),
            "the overridden provider front must not warn: {warns}"
        );

        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("front".to_string());
        raw.override_ = Some(HashMap::from([(
            "dialer-proxy".to_string(),
            serde_json::Value::String(String::new()),
        )]));
        let p = ProxyProvider::new_with_client_fingerprint(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
            None,
            Some(Arc::clone(&dns_cell)),
        )
        .unwrap();
        let cap = crate::test_support::WarnCapture::start();
        p.refresh().await.unwrap();
        let warns = cap.take();
        assert!(
            !warns.contains("ignores `dialer-proxy`"),
            "an empty override must not warn as an enforced front: {warns}"
        );
    }

    #[tokio::test]
    async fn provider_reject_nodes_ignore_dialer_override_and_warn() {
        crate::test_support::install_global_discard_subscriber();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n\
             \x20 - {name: plain-reject, type: reject}\n\
             \x20 - {name: chained-reject, type: reject, dialer-proxy: node-front}\n\
             \x20 - {name: malformed-reject, type: reject, dialer-proxy: [a, b]}\n\
             \x20 - {name: chained-drop, type: reject-drop, dialer-proxy: node-front}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.dialer_proxy = Some("front".to_string());
        raw.override_ = Some(HashMap::from([(
            "dialer-proxy".to_string(),
            serde_json::Value::String("enforced".to_string()),
        )]));
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        let cap = crate::test_support::WarnCapture::start();
        p.refresh().await.unwrap();
        let warns = cap.take();
        assert!(
            warns.contains("reject node ignores `dialer-proxy` 'enforced'"),
            "override dialer-proxy must warn on reject: {warns}"
        );
        assert!(
            warns.contains("reject-drop node ignores `dialer-proxy` 'enforced'"),
            "override dialer-proxy must warn on reject-drop: {warns}"
        );
        assert!(
            warns.contains("`dialer-proxy` is ignored on type: reject"),
            "node-level dialer-proxy must warn on reject: {warns}"
        );
        assert!(
            warns.contains("`dialer-proxy` is ignored on type: reject-drop"),
            "node-level dialer-proxy must warn on reject-drop: {warns}"
        );

        let members = p.proxies();
        let mut names: Vec<String> = members.iter().map(|n| n.name().to_string()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "chained-drop",
                "chained-reject",
                "malformed-reject",
                "plain-reject"
            ]
        );
        for member in &members {
            let expected = if member.name() == "chained-drop" {
                meow_common::AdapterType::RejectDrop
            } else {
                meow_common::AdapterType::Reject
            };
            assert_eq!(member.adapter_type(), expected);
            assert!(
                !member
                    .as_any()
                    .is_some_and(<dyn std::any::Any>::is::<meow_proxy::DialerProxyAdapter>),
                "{} must not be wrapped in DialerProxyAdapter",
                member.name()
            );
        }
    }

    #[tokio::test]
    async fn provider_refresh_dialer_name_change_retargets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        std::fs::write(
            &path,
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, \
             port: 1, dialer-proxy: first}\n",
        )
        .unwrap();
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            registry.clone(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(p.declared_dialer_names(), ["first"]);

        std::fs::write(
            &path,
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, \
             port: 1, dialer-proxy: second}\n",
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(
            p.declared_dialer_names(),
            ["second"],
            "refresh must retarget the chain to the new name"
        );

        let front = Arc::new(RecordingFront {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let mut map: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        map.insert("second".into(), Arc::clone(&front) as Arc<dyn Proxy>);
        registry.publish(Arc::new(map));
        let node = p.proxies().into_iter().next().expect("node must parse");
        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert!(node.dial_tcp(&meta).await.is_err());
        assert_eq!(front.seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn provider_strict_refresh_keeps_last_good_on_bad_dialer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        std::fs::write(
            &path,
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, \
             port: 1, dialer-proxy: front}\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            true,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(p.declared_dialer_names(), ["front"]);

        std::fs::write(
            &path,
            "proxies:\n  - {name: bad, type: socks5, server: 127.0.0.1, \
             port: 1, dialer-proxy: 7}\n",
        )
        .unwrap();
        p.refresh()
            .await
            .expect_err("strict refresh must fail on a malformed dialer-proxy");
        assert_eq!(
            p.proxies().len(),
            1,
            "the last-good slot must survive a strict parse failure"
        );
        assert_eq!(
            p.declared_dialer_names(),
            ["front"],
            "declared names must describe the still-live generation"
        );
    }

    #[tokio::test]
    async fn malformed_override_dialer_proxy_rejects_provider() {
        let dir = tempfile::tempdir().unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.override_ = Some(HashMap::from([(
            "dialer-proxy".to_string(),
            serde_json::Value::Number(42.into()),
        )]));
        let err = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .map(|_| ())
        .expect_err("malformed override.dialer-proxy must fail");
        assert!(
            err.contains("override.dialer-proxy"),
            "error must name the field: {err}"
        );
    }

    #[tokio::test]
    async fn provider_node_merge_key_dialer_proxy_is_honoured() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "chain: &chain\n  dialer-proxy: front\n\
             proxies:\n  - {name: n1, type: socks5, server: 203.0.113.9, \
             port: 1081, <<: *chain}\n",
        )
        .unwrap();
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            registry.clone(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(p.declared_dialer_names(), ["front"]);

        let front = Arc::new(RecordingFront {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let mut map: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        map.insert("front".into(), Arc::clone(&front) as Arc<dyn Proxy>);
        registry.publish(Arc::new(map));

        let node = p.proxies().into_iter().next().expect("node must parse");
        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert!(node.dial_tcp(&meta).await.is_err());
        assert_eq!(
            front.seen.lock().unwrap().len(),
            1,
            "merged dialer-proxy must chain"
        );
    }

    #[tokio::test]
    async fn provider_refresh_reapplies_dialer_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        std::fs::write(
            &path,
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, \
             port: 1, dialer-proxy: front}\n",
        )
        .unwrap();
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            registry.clone(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(p.declared_dialer_names(), ["front"]);

        let front = Arc::new(RecordingFront {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let mut map: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        map.insert("front".into(), Arc::clone(&front) as Arc<dyn Proxy>);
        registry.publish(Arc::new(map));

        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let node = p.proxies().into_iter().next().unwrap();
        assert!(node.dial_tcp(&meta).await.is_err());
        assert_eq!(front.seen.lock().unwrap().len(), 1);

        std::fs::write(
            &path,
            "proxies:\n  - {name: n1, type: socks5, server: 127.0.0.1, port: 1}\n",
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert!(p.declared_dialer_names().is_empty());
        let node = p.proxies().into_iter().next().unwrap();
        assert!(node.dial_tcp(&meta).await.is_err());
        assert_eq!(
            front.seen.lock().unwrap().len(),
            1,
            "a node without dialer-proxy must not touch the front hop"
        );

        std::fs::write(&path, "proxies: [unclosed\n").unwrap();
        p.refresh()
            .await
            .expect_err("a malformed payload must fail the refresh");
        assert_eq!(
            p.proxies().len(),
            1,
            "a torn refresh keeps the last-good set"
        );
    }

    #[tokio::test]
    async fn refresh_skips_unchanged_payload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nodes.yaml");
        std::fs::write(
            &path,
            "proxies:\n  - {name: n1, type: socks5, server: 203.0.113.9, port: 1081}\n",
        )
        .unwrap();
        let stale = SystemTime::now() - Duration::from_secs(600);
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(stale)
            .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let first = p.proxies();
        p.set_updated_at(stale);
        let stale_secs = p.updated_at_secs();

        p.refresh().await.unwrap();
        let second = p.proxies();
        assert!(Arc::ptr_eq(&first[0], &second[0]));
        assert!(p.updated_at_secs() > stale_secs);
        assert_eq!(
            std::fs::metadata(&path)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            stale_secs
        );

        std::fs::write(
            &path,
            "proxies:\n  - {name: n1, type: socks5, server: 203.0.113.9, port: 1081}\n\
             \x20 - {name: n2, type: direct}\n",
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert_eq!(p.proxies().len(), 2);
        assert!(!Arc::ptr_eq(&p.proxies()[0], &first[0]));
    }

    #[tokio::test]
    async fn provider_filtered_dialer_node_declares_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: n1, type: socks5, server: 203.0.113.9, \
             port: 1081, dialer-proxy: front}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.exclude_type = Some(vec!["socks5".to_string()]);
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        assert!(p.proxies().is_empty(), "node must be filtered out");
        assert!(
            p.declared_dialer_names().is_empty(),
            "a filtered node must not declare a dialer target"
        );
    }

    #[tokio::test]
    async fn provider_chained_node_udp_fails_closed_with_missing_front() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: n1, type: socks5, server: 203.0.113.9, \
             port: 1081, udp: true, dialer-proxy: front}\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();
        let node = p.proxies().into_iter().next().expect("node must parse");
        assert!(!node.support_udp(), "chained node must not claim UDP");
        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 53,
            network: meow_common::Network::Udp,
            ..Default::default()
        };
        assert!(
            node.dial_udp(&meta).await.is_err(),
            "UDP over a TCP front-hop chain must fail, not leak direct"
        );
    }

    #[tokio::test]
    async fn provider_injected_leaf_marked_via_chainedproxy() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: n1, type: socks5, server: 203.0.113.9, \
             port: 1081, udp: true, dialer-proxy: front}\n  \
             - {name: n2, type: socks5, server: 203.0.113.10, port: 1081}\n",
        )
        .unwrap();
        let raw = raw_file_provider("nodes.yaml");
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            true,
            false,
            Default::default(),
        )
        .unwrap();
        p.refresh().await.unwrap();

        let node = p
            .proxies()
            .into_iter()
            .find(|n| n.name() == "n1")
            .expect("n1 must parse");
        assert!(
            node.is_dialer_proxy_non_transparent(),
            "the injected leaf must carry the fail-closed marker (issue #969)"
        );
        assert!(
            !node.support_udp(),
            "an unresolvable front still caps the advertisement at false"
        );
        let plain = p
            .proxies()
            .into_iter()
            .find(|n| n.name() == "n2")
            .expect("n2 must parse");
        assert!(
            !plain.is_dialer_proxy_non_transparent(),
            "an unchained node must not bear the marker — mihomo's `continue` stands"
        );
    }

    struct PassthroughProxy {
        seen: std::sync::Mutex<Vec<(String, u16)>>,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for PassthroughProxy {
        fn name(&self) -> &str {
            "front"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            m: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.seen
                .lock()
                .unwrap()
                .push((m.host.to_string(), m.dst_port));
            let stream = tokio::net::TcpStream::connect((m.host.as_str(), m.dst_port))
                .await
                .map_err(meow_common::MeowError::Io)?;
            Ok(Box::new(stream))
        }
        async fn dial_udp(
            &self,
            _m: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            unimplemented!("no udp")
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl Proxy for PassthroughProxy {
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

    async fn spawn_payload_server(body: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut sink = [0u8; 2048];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut sink).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, response.as_bytes()).await;
            }
        });
        format!("http://{addr}/proxies.yaml")
    }

    fn raw_http_provider(url: &str, proxy: Option<&str>) -> RawProxyProvider {
        RawProxyProvider {
            provider_type: "http".to_string(),
            url: Some(url.to_string()),
            path: None,
            interval: None,
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: None,
            allow_external_plugin: None,
            header: None,
            override_: None,
            payload: None,
            proxy: proxy.map(str::to_string),
            dialer_proxy: None,
            extra: Default::default(),
        }
    }

    fn registry_with_front(front: Arc<dyn Proxy>) -> meow_proxy::dialer::ProxyRegistry {
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        registry.publish(Arc::new(HashMap::from([(
            smol_str::SmolStr::from("front"),
            front,
        )])));
        registry
    }

    #[tokio::test]
    async fn unparseable_node_becomes_a_dead_placeholder_not_a_payload_rejection() {
        // `bad` omits `username` so every feature set rejects it.
        let url = spawn_payload_server(
            "proxies:\n  - {name: good, type: direct}\n  - {name: bad, type: trusttunnel, server: vpn.example.test, port: 443, password: test-only}\n",
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let provider = ProxyProvider::new(
            "p",
            &raw_http_provider(&url, None),
            Some(dir.path()),
            false,
            false,
            ProxyRegistry::default(),
        )
        .unwrap();
        provider
            .acquire_initial()
            .await
            .expect("one bad node must not reject the whole payload");

        let nodes = provider.proxies();
        assert_eq!(nodes.len(), 2, "the bad node keeps its slot entry");
        let bad = nodes
            .iter()
            .find(|proxy| proxy.name() == "bad")
            .expect("the unparseable node stays addressable by name");
        assert!(!bad.alive(), "a placeholder must never look usable");
        assert!(
            bad.dial_tcp(&meow_common::Metadata::default())
                .await
                .is_err(),
            "a placeholder must fail the dial instead of leaking it direct"
        );
        let error = bad
            .dial_tcp(&meow_common::Metadata::default())
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("bad"), "{error}");
        assert!(!error.contains("test-only"), "{error}");
    }

    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[tokio::test]
    async fn missing_plugin_node_becomes_a_dead_ss_placeholder_not_a_payload_rejection() {
        let url = spawn_payload_server(
            "proxies:\n  - {name: good, type: direct}\n  - {name: dead-ss, type: ss, server: 1.2.3.4, port: 8388, password: p, cipher: aes-128-gcm, plugin: gost-plugin}\n",
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let provider = ProxyProvider::new(
            "p",
            &raw_http_provider(&url, None),
            Some(dir.path()),
            false,
            false,
            ProxyRegistry::default(),
        )
        .unwrap();
        provider
            .acquire_initial()
            .await
            .expect("a missing-plugin node must not reject the whole payload");

        let nodes = provider.proxies();
        assert_eq!(nodes.len(), 2, "the dead node keeps its slot entry");
        let dead = nodes
            .iter()
            .find(|proxy| proxy.name() == "dead-ss")
            .expect("the unbuildable node stays addressable by name");
        assert!(!dead.alive(), "a placeholder must never look usable");
        assert_eq!(
            dead.adapter_type(),
            meow_common::AdapterType::Shadowsocks,
            "a placeholder must keep the node's own type"
        );
        let error = dead
            .dial_tcp(&meow_common::Metadata::default())
            .await
            .err()
            .expect("a placeholder must fail the dial, not leak it direct")
            .to_string();
        assert!(error.contains("dead-ss"), "{error}");
        assert!(
            error.contains("not compiled into this build"),
            "the placeholder's reason must be the plugin gate error: {error}"
        );
    }

    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[tokio::test]
    async fn missing_plugin_placeholder_survives_a_second_ingest() {
        let url = spawn_payload_server(
            "proxies:\n  - {name: good, type: direct}\n  - {name: dead-ss, type: ss, server: 1.2.3.4, port: 8388, password: p, cipher: aes-128-gcm, plugin: gost-plugin}\n",
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let provider = ProxyProvider::new(
            "p",
            &raw_http_provider(&url, None),
            Some(dir.path()),
            false,
            false,
            ProxyRegistry::default(),
        )
        .unwrap();
        provider
            .acquire_initial()
            .await
            .expect("a missing-plugin node must not reject the whole payload");
        provider
            .refresh()
            .await
            .expect("a refresh re-parsing the same payload must keep succeeding");

        let nodes = provider.proxies();
        assert_eq!(nodes.len(), 2, "the dead node keeps its slot on refresh");
        let dead = nodes
            .iter()
            .find(|proxy| proxy.name() == "dead-ss")
            .expect("the unbuildable node stays addressable after a refresh");
        let error = dead
            .dial_tcp(&meow_common::Metadata::default())
            .await
            .err()
            .expect("the refreshed placeholder must still fail the dial")
            .to_string();
        assert!(
            error.contains("not compiled into this build"),
            "the second ingest binds the same placeholder: {error}"
        );
    }

    #[tokio::test]
    async fn http_provider_proxy_fetches_through_named_hop() {
        let front = Arc::new(PassthroughProxy {
            seen: std::sync::Mutex::new(Vec::new()),
            health: meow_common::ProxyHealth::new(),
        });
        let registry = registry_with_front(Arc::<PassthroughProxy>::clone(&front));
        let url = spawn_payload_server("proxies:\n  - {name: n1, type: direct}\n").await;
        let port = url
            .trim_start_matches("http://")
            .split(':')
            .nth(1)
            .and_then(|rest| rest.split('/').next())
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let raw = raw_http_provider(&url, Some("front"));
        let p = ProxyProvider::new("test", &raw, Some(dir.path()), false, false, registry).unwrap();
        p.acquire_initial().await.expect("fetch through 'front'");
        assert_eq!(p.proxies().len(), 1, "payload must parse");
        let seen = front.seen.lock().unwrap();
        assert_eq!(
            seen.as_slice(),
            &[("127.0.0.1".to_string(), port)],
            "the fetch must dial through the named proxy"
        );
    }

    #[tokio::test]
    async fn http_provider_unresolvable_proxy_defers_then_retries() {
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let url = spawn_payload_server("proxies:\n  - {name: n1, type: direct}\n").await;
        let dir = tempfile::tempdir().unwrap();
        let raw = raw_http_provider(&url, Some("front"));
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            false,
            false,
            registry.clone(),
        )
        .unwrap();

        let err = p
            .acquire_initial()
            .await
            .expect_err("unresolvable proxy must fail the fetch");
        assert!(
            err.to_string().contains("cache") || err.to_string().contains("'front'"),
            "unexpected: {err}"
        );
        assert!(p.proxies().is_empty());
        assert!(
            p.take_deferred_initial(),
            "the failed pre-publish fetch must flag the deferred retry"
        );
        assert!(!p.take_deferred_initial(), "the flag is consumed once");

        let front = Arc::new(PassthroughProxy {
            seen: std::sync::Mutex::new(Vec::new()),
            health: meow_common::ProxyHealth::new(),
        });
        registry.publish(Arc::new(HashMap::from([(
            smol_str::SmolStr::from("front"),
            Arc::<PassthroughProxy>::clone(&front) as Arc<dyn Proxy>,
        )])));
        p.acquire_initial().await.expect("fetch after publish");
        assert_eq!(p.proxies().len(), 1);
        assert!(
            !p.take_deferred_initial(),
            "a resolving fetch clears the flag"
        );
    }

    #[tokio::test]
    async fn provider_proxy_direct_and_file_variants() {
        let dir = tempfile::tempdir().unwrap();
        let url = spawn_payload_server("proxies:\n  - {name: n1, type: direct}\n").await;
        let raw = raw_http_provider(&url, Some("DIRECT"));
        let p = ProxyProvider::new(
            "test",
            &raw,
            Some(dir.path()),
            false,
            false,
            Default::default(),
        )
        .unwrap();
        p.acquire_initial().await.expect("DIRECT fetches directly");
        assert_eq!(p.proxies().len(), 1);
        assert!(!p.take_deferred_initial(), "a direct fetch never defers");

        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: n1, type: direct}\n",
        )
        .unwrap();
        let mut raw = raw_file_provider("nodes.yaml");
        raw.proxy = Some("front".to_string());
        let p = ProxyProvider::new(
            "filep",
            &raw,
            Some(dir.path()),
            false,
            false,
            Default::default(),
        )
        .unwrap();
        p.acquire_initial().await.expect("file load unaffected");
        assert_eq!(p.proxies().len(), 1);
    }

    #[test]
    fn provider_new_rejects_whitespace_proxy_names() {
        let mut raw = raw_http_provider("http://127.0.0.1:1/x", Some("   "));
        let err = ProxyProvider::new("t", &raw, None, false, false, Default::default())
            .err()
            .expect("whitespace proxy: must be rejected");
        assert!(err.contains("malformed proxy"), "{err}");

        raw = raw_http_provider("http://127.0.0.1:1/x", Some(""));
        assert!(
            ProxyProvider::new("t", &raw, None, false, false, Default::default()).is_ok(),
            "empty proxy: means direct"
        );

        raw = raw_http_provider("http://127.0.0.1:1/x", None);
        raw.dialer_proxy = Some(" \t ".to_string());
        let err = ProxyProvider::new("t", &raw, None, false, false, Default::default())
            .err()
            .expect("whitespace dialer-proxy: must be rejected");
        assert!(err.contains("malformed dialer-proxy"), "{err}");
    }

    const ONE_NODE: &str = "proxies:\n  - {name: n1, type: direct}\n";
    const TWO_NODES: &str =
        "proxies:\n  - {name: n1, type: direct}\n  - {name: n2, type: direct}\n";

    async fn load_within(
        providers: &[(&str, &str)],
        dir: &Path,
        deadline: Option<Duration>,
    ) -> HashMap<String, Arc<ProxyProvider>> {
        let raw = providers
            .iter()
            .map(|(name, url)| ((*name).to_string(), raw_http_provider(url, None)))
            .collect();
        load_proxy_providers_within(
            &raw,
            Some(dir),
            false,
            false,
            &Default::default(),
            None,
            deadline,
            None,
            &mut DroppedProviders::default(),
        )
        .await
        .unwrap()
    }

    fn registry_of(
        providers: &HashMap<String, Arc<ProxyProvider>>,
    ) -> DashMap<String, Arc<ProxyProvider>> {
        providers
            .iter()
            .map(|(name, p)| (name.clone(), Arc::clone(p)))
            .collect()
    }

    #[tokio::test]
    async fn startup_serves_cache_without_network_then_revalidates() {
        let origin = Origin::spawn(Some(TWO_NODES), true).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("provider_p.yaml");
        std::fs::write(&cache, ONE_NODE).unwrap();

        let providers = load_within(&[("p", &origin.url)], dir.path(), None).await;
        let p = &providers["p"];
        assert_eq!(p.proxies().len(), 1, "the cached generation is live");
        assert_eq!(
            origin.hits(),
            0,
            "a cached provider must not wait on the network"
        );
        assert!(
            p.updated_at_secs() > 0,
            "updated_at reports the cache's age"
        );

        spawn_deferred_initial_fetches(&registry_of(&providers));
        eventually("the background revalidation", || p.proxies().len() == 2).await;
        assert_eq!(origin.hits(), 1);
        assert_eq!(std::fs::read_to_string(&cache).unwrap(), TWO_NODES);
        assert!(!p.take_deferred_initial(), "the kick consumed the flag");
    }

    #[tokio::test]
    async fn startup_fetch_failure_starts_empty_and_retries_until_it_lands() {
        let origin = Origin::spawn(None, true).await;
        let dir = tempfile::tempdir().unwrap();

        let providers = load_within(&[("p", &origin.url)], dir.path(), None).await;
        let p = &providers["p"];
        assert!(p.proxies().is_empty());
        assert_eq!(origin.hits(), 1);

        spawn_deferred_initial_fetches(&registry_of(&providers));
        eventually("a few failed retries", || origin.hits() >= 3).await;
        assert!(p.proxies().is_empty());
        *origin.body.lock() = Some(ONE_NODE);
        eventually("the retry that lands", || p.proxies().len() == 1).await;
    }

    #[tokio::test]
    async fn startup_fetches_uncached_providers_concurrently() {
        let origin = Origin::spawn(Some(ONE_NODE), false).await;
        let dir = tempfile::tempdir().unwrap();
        let url = origin.url.clone();
        let path = dir.path().to_path_buf();
        let load =
            tokio::spawn(
                async move { load_within(&[("a", &url), ("b", &url)], &path, None).await },
            );

        eventually("both requests in flight", || origin.hits() == 2).await;
        assert!(
            !load.is_finished(),
            "no deadline: startup waits for the fetches"
        );
        origin.gate.send_replace(true);
        let providers = load.await.unwrap();
        assert_eq!(providers["a"].proxies().len(), 1);
        assert_eq!(providers["b"].proxies().len(), 1);
        assert!(
            !providers["a"].take_deferred_initial(),
            "a landed fetch owes nothing"
        );
    }

    #[tokio::test]
    async fn startup_deadline_returns_before_a_stalled_fetch() {
        let origin = Origin::spawn(Some(ONE_NODE), false).await;
        let dir = tempfile::tempdir().unwrap();

        let providers = tokio::time::timeout(
            Duration::from_secs(5),
            load_within(
                &[("p", &origin.url)],
                dir.path(),
                Some(Duration::from_millis(50)),
            ),
        )
        .await
        .expect("the deadline must bound startup");
        let p = &providers["p"];
        assert!(p.proxies().is_empty(), "the straggler has not landed yet");

        spawn_deferred_initial_fetches(&registry_of(&providers));
        origin.gate.send_replace(true);
        eventually("the straggling fetch", || p.proxies().len() == 1).await;
        tokio::time::sleep(BACKGROUND_RETRY_MAX * 2).await;
        assert_eq!(
            origin.hits(),
            1,
            "the background attempt saw the straggler land"
        );
    }

    #[tokio::test]
    async fn spawn_initial_fetch_serves_cache_and_bounds_revalidation() {
        let origin = Origin::spawn(None, true).await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("provider_p.yaml"), ONE_NODE).unwrap();
        let raw = raw_http_provider(&origin.url, None);
        let p = Arc::new(
            ProxyProvider::new(
                "p",
                &raw,
                Some(dir.path()),
                false,
                false,
                Default::default(),
            )
            .unwrap(),
        );

        tokio::time::timeout(Duration::from_secs(5), p.spawn_initial_fetch())
            .await
            .expect("revalidation retries are bounded")
            .unwrap();
        assert_eq!(
            p.proxies().len(),
            1,
            "a failed revalidation keeps the cache"
        );
        assert_eq!(origin.hits(), MAX_REVALIDATION_ATTEMPTS as usize);
    }

    #[tokio::test]
    async fn spawn_initial_fetch_ends_when_the_provider_is_dropped() {
        let origin = Origin::spawn(None, true).await;
        let raw = raw_http_provider(&origin.url, None);
        let p = Arc::new(
            ProxyProvider::new("p", &raw, None, false, false, Default::default()).unwrap(),
        );
        let task = p.spawn_initial_fetch();
        eventually("a failed attempt", || origin.hits() >= 1).await;
        drop(p);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the retry loop must end with its provider")
            .unwrap();
    }

    fn usage(upload: u64, total: u64) -> SubscriptionUserinfo {
        SubscriptionUserinfo {
            upload,
            total,
            ..SubscriptionUserinfo::default()
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn http_cache_and_usage_are_private_on_refresh() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let origin = Origin::spawn(Some(ONE_NODE), true).await;
        *origin.userinfo.lock() = Some("upload=3; total=4");
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("provider_p.yaml");
        let sidecar = dir.path().join("provider_p.yaml.subscription-userinfo");
        let raw = raw_http_provider(&origin.url, None);
        let provider = ProxyProvider::new(
            "p",
            &raw,
            Some(dir.path()),
            false,
            false,
            Default::default(),
        )
        .unwrap();

        provider.refresh().await.unwrap();
        for path in [&cache, &sidecar] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        fs::set_permissions(&cache, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o400)).unwrap();
        *origin.body.lock() = Some(TWO_NODES);
        *origin.userinfo.lock() = Some("upload=7; total=10");
        provider.refresh().await.unwrap();
        assert_eq!(
            fs::metadata(&cache).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&sidecar).unwrap().permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(fs::read_to_string(cache).unwrap(), TWO_NODES);
        assert_eq!(
            fs::read_to_string(sidecar).unwrap(),
            "upload=7; download=0; total=10; expire=0"
        );
    }

    #[tokio::test]
    async fn revalidation_of_an_unchanged_payload_updates_the_usage() {
        let origin = Origin::spawn(Some(ONE_NODE), true).await;
        *origin.userinfo.lock() = Some("upload=8; total=100");
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("provider_p.yaml");
        std::fs::write(&cache, ONE_NODE).unwrap();
        let stale = SystemTime::now() - Duration::from_secs(600);
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(stale)
            .unwrap();
        let sidecar = dir.path().join("provider_p.yaml.subscription-userinfo");
        std::fs::write(&sidecar, "upload=7; total=100").unwrap();

        let providers = load_within(&[("p", &origin.url)], dir.path(), None).await;
        let p = &providers["p"];
        let stale_secs = p.updated_at_secs();
        assert_eq!(origin.hits(), 0);
        assert_eq!(p.subscription_userinfo(), Some(usage(7, 100)));

        spawn_deferred_initial_fetches(&registry_of(&providers));
        eventually("the revalidated usage", || {
            p.subscription_userinfo() == Some(usage(8, 100))
        })
        .await;
        assert!(p.updated_at_secs() > stale_secs);
        assert!(
            std::fs::metadata(&cache)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                > stale_secs
        );
        eventually("the persisted usage", || {
            std::fs::read_to_string(&sidecar).ok().as_deref()
                == Some("upload=8; download=0; total=100; expire=0")
        })
        .await;
    }

    #[tokio::test]
    async fn unchanged_http_refresh_advances_updated_at_and_cache_mtime() {
        let origin = Origin::spawn(Some(ONE_NODE), true).await;
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("provider_p.yaml");
        std::fs::write(&cache, ONE_NODE).unwrap();
        let stale = SystemTime::now() - Duration::from_secs(600);
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(stale)
            .unwrap();

        let providers = load_within(&[("p", &origin.url)], dir.path(), None).await;
        let p = &providers["p"];
        let first = p.proxies();
        let stale_secs = p.updated_at_secs();
        assert_eq!(origin.hits(), 0);

        p.refresh().await.unwrap();
        let refreshed_secs = p.updated_at_secs();
        assert!(Arc::ptr_eq(&first[0], &p.proxies()[0]));
        assert!(refreshed_secs > stale_secs);
        assert_eq!(
            std::fs::metadata(&cache)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            refreshed_secs
        );

        *origin.body.lock() = None;
        p.set_updated_at(stale);
        assert!(p.refresh().await.is_err());
        assert_eq!(p.updated_at_secs(), stale_secs);

        let reloaded = load_within(&[("p", &origin.url)], dir.path(), None).await;
        assert_eq!(reloaded["p"].updated_at_secs(), refreshed_secs);
    }

    #[tokio::test]
    async fn a_cache_write_replaces_the_usage_left_by_an_earlier_payload() {
        let origin = Origin::spawn(Some(ONE_NODE), true).await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("provider_p.yaml"), "proxies: [").unwrap();
        let sidecar = dir.path().join("provider_p.yaml.subscription-userinfo");
        std::fs::write(&sidecar, "upload=1; total=2").unwrap();

        let providers = load_within(&[("p", &origin.url)], dir.path(), None).await;
        let p = &providers["p"];
        assert_eq!(origin.hits(), 1);
        assert_eq!(p.proxies().len(), 1);
        assert_eq!(p.subscription_userinfo(), None);
        assert!(!sidecar.exists(), "the stale usage went with the old cache");

        *origin.userinfo.lock() = Some("upload=3; total=4");
        *origin.body.lock() = Some(TWO_NODES);
        p.refresh().await.unwrap();
        assert_eq!(p.subscription_userinfo(), Some(usage(3, 4)));
        assert_eq!(
            std::fs::read_to_string(&sidecar).unwrap(),
            "upload=3; download=0; total=4; expire=0"
        );

        let raw = raw_http_provider(&origin.url, None);
        let memory = ProxyProvider::new("m", &raw, None, false, false, Default::default()).unwrap();
        memory.refresh().await.unwrap();
        assert_eq!(memory.subscription_userinfo(), Some(usage(3, 4)));
    }

    const BAD_NODE: &str = "proxies:\n  - {name: bad, type: nosuchtype}\n";

    #[tokio::test]
    async fn strict_remote_payload_degrades() {
        let origin = Origin::spawn(Some(BAD_NODE), true).await;
        let dir = tempfile::tempdir().unwrap();
        let raw = HashMap::from([("p".to_string(), raw_http_provider(&origin.url, None))]);
        let providers = load_proxy_providers_within(
            &raw,
            Some(dir.path()),
            false,
            true,
            &Default::default(),
            None,
            None,
            None,
            &mut DroppedProviders::default(),
        )
        .await
        .expect("a remote payload defect must degrade under strict, not fail");
        let p = Arc::clone(&providers["p"]);
        drop(providers);
        assert!(
            p.proxies().is_empty(),
            "the rejected payload registers empty"
        );
        assert!(
            p.take_deferred_initial(),
            "the degraded load owes a background fetch"
        );

        let task = p.spawn_initial_fetch();
        eventually("retried fetches", || origin.hits() >= 2).await;
        drop(p);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the retry loop must end with its provider")
            .unwrap();
    }

    #[tokio::test]
    async fn strict_rejected_remote_bytes_never_write_the_cache() {
        let origin = Origin::spawn(Some(BAD_NODE), true).await;
        let dir = tempfile::tempdir().unwrap();
        let raw = HashMap::from([("p".to_string(), raw_http_provider(&origin.url, None))]);
        let providers = load_proxy_providers_within(
            &raw,
            Some(dir.path()),
            false,
            true,
            &Default::default(),
            None,
            None,
            None,
            &mut DroppedProviders::default(),
        )
        .await
        .unwrap();
        assert!(providers["p"].proxies().is_empty());
        assert!(
            !dir.path().join("provider_p.yaml").exists(),
            "the rejected payload must not be persisted"
        );
    }

    #[tokio::test]
    async fn strict_file_payload_stays_fatal() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nodes.yaml"), BAD_NODE).unwrap();
        let raw = HashMap::from([("f".to_string(), raw_file_provider("nodes.yaml"))]);
        let err = load_proxy_providers_within(
            &raw,
            Some(dir.path()),
            false,
            true,
            &Default::default(),
            None,
            None,
            None,
            &mut DroppedProviders::default(),
        )
        .await
        .err()
        .expect("a strict file payload defect must still fail the load");
        assert!(err.to_string().contains("nosuchtype"), "{err}");
    }

    #[tokio::test]
    async fn strict_missing_file_stays_lenient() {
        let dir = tempfile::tempdir().unwrap();
        let raw = HashMap::from([("f".to_string(), raw_file_provider("gone.yaml"))]);
        let providers = load_proxy_providers_within(
            &raw,
            Some(dir.path()),
            false,
            true,
            &Default::default(),
            None,
            None,
            None,
            &mut DroppedProviders::default(),
        )
        .await
        .expect("a read failure must not fail strict");
        assert!(providers["f"].proxies().is_empty());
    }

    #[test]
    fn initial_load_blocking_runs_off_runtime() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nodes.yaml"), ONE_NODE).unwrap();
        let p = ProxyProvider::new(
            "f",
            &raw_file_provider("nodes.yaml"),
            Some(dir.path()),
            false,
            true,
            Default::default(),
        )
        .unwrap();
        assert!(
            p.initial_load_blocking(true).unwrap(),
            "a valid file payload loads"
        );
        assert_eq!(p.proxies().len(), 1);

        std::fs::write(dir.path().join("bad.yaml"), BAD_NODE).unwrap();
        let p = ProxyProvider::new(
            "b",
            &raw_file_provider("bad.yaml"),
            Some(dir.path()),
            false,
            true,
            Default::default(),
        )
        .unwrap();
        assert!(
            p.initial_load_blocking(true).is_err(),
            "a strict file payload defect fails the candidate"
        );
    }

    #[cfg(feature = "vless")]
    #[test]
    fn global_client_fingerprint_reaches_provider_nodes_and_identity() {
        const REALITY_NODE: &str = "proxies:\n  - {name: v, type: vless, server: example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, reality-opts: {public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo}}\n";
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nodes.yaml"), REALITY_NODE).unwrap();
        let def = raw_file_provider("nodes.yaml");

        let p = ProxyProvider::new(
            "p",
            &def,
            Some(dir.path()),
            false,
            false,
            Default::default(),
        )
        .unwrap();
        assert!(p.initial_load_blocking(false).unwrap());
        assert!(
            p.proxies().is_empty(),
            "without a global fingerprint the REALITY node must drop"
        );

        let p = ProxyProvider::new_with_client_fingerprint(
            "p",
            &def,
            Some(dir.path()),
            false,
            false,
            Default::default(),
            Some("chrome"),
            None,
        )
        .unwrap();
        assert!(p.initial_load_blocking(false).unwrap());
        assert_eq!(
            p.proxies().len(),
            1,
            "the node must inherit the global fingerprint"
        );

        assert!(p.matches_def(&def, false, Some(" Chrome ")));
        assert!(p.matches_def(&def, false, Some("chrome")));
        assert!(
            !p.matches_def(&def, false, Some("firefox")),
            "a changed global fingerprint must rebuild the provider"
        );
        assert!(
            !p.matches_def(&def, false, None),
            "clearing the global fingerprint must rebuild the provider"
        );
    }

    const ECH_NODE: &str =
        "proxies:\n  - {name: n1, type: direct, server: ech.invalid, ech-opts: {enable: true}}\n";

    #[test]
    fn initial_load_blocking_defers_ech_dns() {
        let _serial = crate::test_support::ech_dns_serial().blocking_lock();
        crate::ech_dns::ECH_LOOKUPS.store(0, Ordering::Relaxed);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ech.yaml"), ECH_NODE).unwrap();
        let p = ProxyProvider::new(
            "e",
            &raw_file_provider("ech.yaml"),
            Some(dir.path()),
            false,
            true,
            Default::default(),
        )
        .unwrap();
        assert!(
            p.initial_load_blocking(true).unwrap(),
            "a valid file payload loads"
        );
        assert_eq!(p.proxies().len(), 1, "the committed nodes are served");
        assert_eq!(
            crate::ech_dns::ECH_LOOKUPS.load(Ordering::Relaxed),
            0,
            "the mutation lane must not run the ECH DNS lookup"
        );
        assert!(
            p.ech_pending.load(Ordering::Relaxed),
            "the deferred preresolve stays owed"
        );
    }

    #[tokio::test]
    async fn deferred_ech_resolve_completes_off_lane() {
        let _serial = crate::test_support::ech_dns_serial().lock().await;
        crate::ech_dns::ECH_LOOKUPS.store(0, Ordering::Relaxed);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ech.yaml"), ECH_NODE).unwrap();
        let p = ProxyProvider::new(
            "e",
            &raw_file_provider("ech.yaml"),
            Some(dir.path()),
            false,
            true,
            Default::default(),
        )
        .unwrap();
        assert!(p.initial_load_blocking(true).unwrap());
        assert!(p.ech_pending.load(Ordering::Relaxed));

        tokio::time::timeout(Duration::from_secs(60), p.refresh())
            .await
            .expect("the deferred pass must not hang")
            .expect("the deferred pass succeeds");
        assert_eq!(
            crate::ech_dns::ECH_LOOKUPS.load(Ordering::Relaxed),
            1,
            "the deferred pass ran the lookup the lane skipped"
        );
        assert!(!p.ech_pending.load(Ordering::Relaxed));
        assert!(
            p.fetched_remote.load(Ordering::Relaxed),
            "only a fully resolved payload counts as fetched"
        );
        assert_eq!(p.proxies().len(), 1);

        p.refresh().await.expect("the resolved payload dedups");
        assert_eq!(crate::ech_dns::ECH_LOOKUPS.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn spawn_initial_fetch_completes_the_deferred_ech_resolve() {
        let _serial = crate::test_support::ech_dns_serial().lock().await;
        crate::ech_dns::ECH_LOOKUPS.store(0, Ordering::Relaxed);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ech.yaml"), ECH_NODE).unwrap();
        let p = Arc::new(
            ProxyProvider::new(
                "e",
                &raw_file_provider("ech.yaml"),
                Some(dir.path()),
                false,
                true,
                Default::default(),
            )
            .unwrap(),
        );
        assert!(p.initial_load_blocking(true).unwrap());
        assert!(p.ech_pending.load(Ordering::Relaxed));
        assert!(
            !p.fetched_remote.load(Ordering::Relaxed),
            "a payload still owing its ECH lookup is not fetched"
        );

        tokio::time::timeout(Duration::from_secs(60), p.spawn_initial_fetch())
            .await
            .expect("the detached fetch retires once the resolve lands")
            .unwrap();
        assert_eq!(
            crate::ech_dns::ECH_LOOKUPS.load(Ordering::Relaxed),
            1,
            "the detached fetch ran the lookup the lane skipped"
        );
        assert!(!p.ech_pending.load(Ordering::Relaxed));
        assert!(p.fetched_remote.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn unrecorded_candidate_load_writes_no_logbook_entry() {
        let book = TestLogbook::install();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nodes.yaml"), ONE_NODE).unwrap();
        record_failure("unrecorded-load", "seeded failure");
        let p = ProxyProvider::new(
            "unrecorded-load",
            &raw_file_provider("nodes.yaml"),
            Some(dir.path()),
            false,
            true,
            Default::default(),
        )
        .unwrap();
        assert!(p.initial_load_blocking(true).unwrap());
        let entries = book.entries("unrecorded-load");
        assert_eq!(
            entries.len(),
            1,
            "only the seeded failure may stand — the uncommitted load records nothing: {entries:?}"
        );
        assert_eq!(entries[0].level, Level::Error, "{entries:?}");
    }

    #[tokio::test]
    async fn strict_remote_payload_degrade_records_logbook() {
        let book = TestLogbook::install();
        let origin = Origin::spawn(Some(BAD_NODE), true).await;
        let dir = tempfile::tempdir().unwrap();
        // Subject must be unique because `TestLogbook` is process-global across parallel tests.
        let raw = HashMap::from([(
            "strict-degrade-pp".to_string(),
            raw_http_provider(&origin.url, None),
        )]);
        let providers = load_proxy_providers_within(
            &raw,
            Some(dir.path()),
            false,
            true,
            &Default::default(),
            None,
            None,
            None,
            &mut DroppedProviders::default(),
        )
        .await
        .expect("a remote payload defect must degrade under strict");
        assert!(providers["strict-degrade-pp"].proxies().is_empty());
        let entries = book.entries("strict-degrade-pp");
        let entries: Vec<(Level, &str)> = entries
            .iter()
            .filter(|e| e.kind.as_str() == logbook::kind::PROXY_PROVIDER_UPDATE)
            .map(|e| (e.level, e.message.as_str()))
            .collect();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].0, Level::Error, "{entries:?}");
        assert!(
            entries[0]
                .1
                .starts_with("Updating proxy provider 'strict-degrade-pp' failed: "),
            "unexpected: {}",
            entries[0].1
        );
    }

    #[tokio::test]
    async fn strict_deadline_race_gone() {
        let bad = Origin::spawn(Some(BAD_NODE), true).await;
        let slow = Origin::spawn(Some(ONE_NODE), false).await;
        let dir = tempfile::tempdir().unwrap();
        let raw = HashMap::from([
            ("fast-bad".to_string(), raw_http_provider(&bad.url, None)),
            ("slow".to_string(), raw_http_provider(&slow.url, None)),
        ]);
        let providers = tokio::time::timeout(
            Duration::from_secs(5),
            load_proxy_providers_within(
                &raw,
                Some(dir.path()),
                false,
                true,
                &Default::default(),
                None,
                Some(Duration::from_millis(50)),
                None,
                &mut DroppedProviders::default(),
            ),
        )
        .await
        .expect("the deadline must bound the wait")
        .expect("remote payload defects must not fail strict");
        for name in ["fast-bad", "slow"] {
            let p = &providers[name];
            assert!(
                p.proxies().is_empty(),
                "{name} registers empty regardless of timing"
            );
            assert!(
                p.take_deferred_initial(),
                "{name} owes the same background fetch"
            );
        }
        slow.gate.send_replace(true);
        eventually("the late fetch lands", || {
            providers["slow"].proxies().len() == 1
        })
        .await;
    }

    fn node_map(value: serde_json::Value) -> HashMap<String, serde_json::Value> {
        serde_json::from_value(value).expect("test node must be a JSON object")
    }

    fn raw_inline_provider(
        payload: Option<Vec<HashMap<String, serde_json::Value>>>,
    ) -> RawProxyProvider {
        RawProxyProvider {
            provider_type: "inline".to_string(),
            url: None,
            path: None,
            interval: None,
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: None,
            header: None,
            allow_external_plugin: None,
            override_: None,
            payload,
            proxy: None,
            dialer_proxy: None,
            extra: Default::default(),
        }
    }

    #[tokio::test]
    async fn inline_provider_loads_proxies_and_reports_inline_vehicle() {
        let raw = raw_inline_provider(Some(vec![
            node_map(serde_json::json!({
                "name": "node-a",
                "type": "http",
                "server": "127.0.0.1",
                "port": 8080
            })),
            node_map(serde_json::json!({
                "name": "node-b",
                "type": "socks5",
                "server": "127.0.0.1",
                "port": 1080
            })),
        ]));
        let p = ProxyProvider::new("inline-p", &raw, None, false, true, Default::default())
            .expect("inline provider must construct without cache_dir");
        assert_eq!(p.vehicle_type, "Inline");
        assert!(p.is_local_vehicle());
        assert!(p.is_inline_vehicle());

        assert!(p.initial_load(true).await.unwrap());
        let names: Vec<String> = p.proxies().iter().map(|n| n.name().to_string()).collect();
        assert_eq!(names, vec!["node-a", "node-b"]);

        let before_ts = p.updated_at_secs();
        p.refresh().await.expect("inline refresh must be a no-op");
        assert_eq!(p.updated_at_secs(), before_ts);
        assert_eq!(p.proxies().len(), 2);
    }

    #[test]
    fn inline_provider_requires_payload_and_rejects_nonzero_interval() {
        let missing = raw_inline_provider(None);
        let err = ProxyProvider::new("missing", &missing, None, false, false, Default::default())
            .err()
            .expect("inline provider without payload must fail");
        assert!(err.contains("requires 'payload'"), "unexpected: {err}");

        let mut with_interval = raw_inline_provider(Some(vec![]));
        with_interval.interval = Some(60);
        let err = ProxyProvider::new(
            "bad-interval",
            &with_interval,
            None,
            false,
            false,
            Default::default(),
        )
        .err()
        .expect("inline provider with interval > 0 must hard-error");
        assert!(err.contains("inline providers cannot refresh"), "{err}");

        let mut zero_interval = raw_inline_provider(Some(vec![]));
        zero_interval.interval = Some(0);
        let p = ProxyProvider::new(
            "zero-interval",
            &zero_interval,
            None,
            false,
            true,
            Default::default(),
        )
        .expect("interval: 0 on inline must succeed");
        assert_eq!(p.vehicle_type, "Inline");

        assert!(!p.matches_def(&with_interval, false, None));
    }

    #[tokio::test]
    async fn inline_provider_stray_path_not_containment_checked() {
        let mut raw = raw_inline_provider(Some(vec![node_map(serde_json::json!({
            "name": "n1",
            "type": "http",
            "server": "127.0.0.1",
            "port": 8080
        }))]));
        raw.path = Some("../../etc/passwd".to_string());
        let dir = tempfile::tempdir().unwrap();
        let map = HashMap::from([("inline-p".to_string(), raw)]);
        validate_paths(&map, Some(dir.path()))
            .expect("stray path on inline proxy-provider must not fail containment");
        let loaded = load_proxy_providers(&map, Some(dir.path()), false, true, &Default::default())
            .await
            .expect("inline provider with stray path must load");
        assert_eq!(loaded["inline-p"].proxies().len(), 1);
    }

    #[tokio::test]
    async fn inline_provider_strict_vs_lenient_and_filters_override() {
        let bad = raw_inline_provider(Some(vec![
            node_map(serde_json::json!({
                "name": "ok-node",
                "type": "http",
                "server": "127.0.0.1",
                "port": 8080
            })),
            node_map(serde_json::json!({
                "name": "broken",
                "type": "vless",
                "server": "127.0.0.1",
                "port": 443,
                "uuid": "not-a-uuid"
            })),
        ]));
        let map = HashMap::from([("bad".to_string(), bad.clone())]);
        let err = load_proxy_providers(&map, None, false, true, &Default::default())
            .await
            .err()
            .expect("strict mode must reject malformed inline node");
        assert!(err.to_string().contains("bad"), "{err}");

        let loaded = load_proxy_providers(&map, None, false, false, &Default::default())
            .await
            .expect("lenient mode must tolerate malformed inline node");
        let names: Vec<String> = loaded["bad"]
            .proxies()
            .iter()
            .map(|n| n.name().to_string())
            .collect();
        assert_eq!(names, vec!["ok-node"]);

        let mut filtered = raw_inline_provider(Some(vec![
            node_map(serde_json::json!({
                "name": "keep-me",
                "type": "http",
                "server": "127.0.0.1",
                "port": 8080
            })),
            node_map(serde_json::json!({
                "name": "drop-me",
                "type": "socks5",
                "server": "127.0.0.1",
                "port": 1080
            })),
        ]));
        filtered.filter = Some("^keep".to_string());
        filtered.override_ = Some(HashMap::from([(
            "additional-prefix".to_string(),
            serde_json::json!("[IN] "),
        )]));
        let p = ProxyProvider::new("filt", &filtered, None, false, true, Default::default())
            .expect("filtered inline provider must build");
        assert!(p.initial_load_blocking(true).unwrap());
        let names: Vec<String> = p.proxies().iter().map(|n| n.name().to_string()).collect();
        assert_eq!(names, vec!["[IN] keep-me"]);
    }

    #[tokio::test]
    async fn inline_provider_rejects_scalar_payload_items_at_yaml_parse() {
        for (case, payload_yaml) in [
            (
                "string share-link item",
                "[\"ss://YWVzLTI1Ni1nY206cGFzcw@127.0.0.1:8388#n1\"]",
            ),
            ("integer item", "[123]"),
            ("boolean item", "[true]"),
        ] {
            let yaml = format!(
                "\
mode: rule
proxy-providers:
  bad-inline:
    type: inline
    payload: {payload_yaml}
proxy-groups:
  - name: G
    type: select
    use:
      - bad-inline
rules:
  - MATCH,G
"
            );
            let err = crate::load_config_from_str(&yaml)
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!("{case}: non-mapping inline payload item must fail config parsing")
                });
            let msg = format!("{err:#}");
            assert!(
                msg.contains("line ")
                    && msg.contains("column ")
                    && msg.contains("payload")
                    && (msg.contains("expected mapping")
                        || msg.contains("expected a map")
                        || msg.contains("invalid type")),
                "{case}: expected line:column YAML mapping diagnostic, got: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn inline_provider_background_fetch_exits_without_retrying() {
        let ok_raw = raw_inline_provider(Some(vec![node_map(serde_json::json!({
            "name": "n1",
            "type": "http",
            "server": "127.0.0.1",
            "port": 8080
        }))]));
        let loaded = Arc::new(
            ProxyProvider::new("ok", &ok_raw, None, false, false, Default::default()).unwrap(),
        );
        assert!(loaded.initial_load_blocking(false).unwrap());
        assert!(!loaded.ech_pending.load(Ordering::Relaxed));
        tokio::time::timeout(Duration::from_secs(1), loaded.spawn_initial_fetch())
            .await
            .expect("loaded inline provider with !ech_pending must exit immediately")
            .unwrap();

        let unloaded = Arc::new(
            ProxyProvider::new("unloaded", &ok_raw, None, false, false, Default::default())
                .unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(1), unloaded.spawn_initial_fetch())
            .await
            .expect("unloaded inline provider with !ech_pending must exit immediately")
            .unwrap();

        let _serial = crate::test_support::ech_dns_serial().lock().await;
        crate::ech_dns::ECH_LOOKUPS.store(0, Ordering::Relaxed);
        let failing_ech = raw_inline_provider(Some(vec![
            node_map(serde_json::json!({
                "name": "ech-node",
                "type": "direct",
                "server": "ech.invalid",
                "ech-opts": { "enable": true }
            })),
            node_map(serde_json::json!({
                "name": "broken",
                "type": "vless",
                "server": "127.0.0.1",
                "port": 443,
                "uuid": "not-a-uuid"
            })),
        ]));
        let p = Arc::new(
            ProxyProvider::new(
                "ech-fail",
                &failing_ech,
                None,
                false,
                false,
                Default::default(),
            )
            .unwrap(),
        );
        assert!(p.initial_load_blocking(false).unwrap());
        assert!(p.ech_pending.load(Ordering::Relaxed));
        p.set_strict(true);
        tokio::time::timeout(Duration::from_secs(2), p.spawn_initial_fetch())
            .await
            .expect("failing inline background attempt must exit immediately without backoff sleep")
            .unwrap();
        assert_eq!(
            crate::ech_dns::ECH_LOOKUPS.load(Ordering::Relaxed),
            1,
            "inline background loop must attempt deferred ECH resolve at most once"
        );
    }

    #[test]
    fn inline_maps_hash_is_deterministic_across_map_insertion_order() {
        let mut a = HashMap::new();
        a.insert("name".to_string(), serde_json::json!("n1"));
        a.insert("type".to_string(), serde_json::json!("http"));
        a.insert(
            "opts".to_string(),
            serde_json::json!({ "b": 2, "a": [1, true, null, "x"] }),
        );

        let mut b = HashMap::new();
        b.insert(
            "opts".to_string(),
            serde_json::json!({ "a": [1, true, null, "x"], "b": 2 }),
        );
        b.insert("type".to_string(), serde_json::json!("http"));
        b.insert("name".to_string(), serde_json::json!("n1"));

        assert_eq!(inline_maps_hash(&[a]), inline_maps_hash(&[b]));
    }

    #[tokio::test]
    async fn inline_provider_with_rematch_node_loads_and_warns_on_undeclared_target_sub_rule() {
        let valid_yaml = r#"
mode: rule
proxies:
  - name: exit-a
    type: http
    server: 127.0.0.1
    port: 8080
proxy-providers:
  MODE_HOME:
    type: inline
    payload:
      - name: MODE_HOME_ADAPTER
        type: rematch
        target-sub-rule: HOME_RULES
proxy-groups:
  - name: Mode
    type: select
    proxies:
      - Home
  - name: Home
    type: select
    hidden: true
    proxies: []
    use:
      - MODE_HOME
sub-rules:
  HOME_RULES:
    - MATCH,exit-a
rules:
  - MATCH,Mode
"#;
        let warnings = crate::test_support::WarnCapture::start();
        let cfg = crate::load_config_from_str(valid_yaml)
            .await
            .expect("config with inline rematch proxy-provider must load");
        assert!(cfg.proxy_providers.contains_key("MODE_HOME"));
        assert_eq!(cfg.proxy_providers["MODE_HOME"].vehicle_type, "Inline");
        assert_eq!(cfg.proxy_providers["MODE_HOME"].proxies().len(), 1);
        assert!(cfg.proxies.contains_key("Home"));
        assert!(cfg.proxies.contains_key("Mode"));
        let valid_logs = warnings.take();
        assert!(
            !valid_logs.contains("is not a declared sub-rules block"),
            "declared sub-rules block must not warn; got: {valid_logs}"
        );

        let typo_yaml = r#"
mode: rule
proxies:
  - name: exit-a
    type: http
    server: 127.0.0.1
    port: 8080
proxy-providers:
  MODE_HOME:
    type: inline
    payload:
      - name: MODE_HOME_ADAPTER
        type: rematch
        target-sub-rule: TYPO_RULES
proxy-groups:
  - name: Mode
    type: select
    proxies:
      - Home
  - name: Home
    type: select
    hidden: true
    proxies: []
    use:
      - MODE_HOME
sub-rules:
  HOME_RULES:
    - MATCH,exit-a
rules:
  - MATCH,Mode
"#;
        let _cfg = crate::load_config_from_str(typo_yaml)
            .await
            .expect("typo'd target-sub-rule warns rather than failing load");
        let typo_logs = warnings.take();
        assert!(
            typo_logs.contains("target-sub-rule 'TYPO_RULES' is not a declared sub-rules block"),
            "expected undeclared target-sub-rule warning for inline provider; got: {typo_logs}"
        );
    }

    #[tokio::test]
    async fn http_proxy_provider_strips_external_sip003_plugin_even_when_opted_in_or_strict() {
        let payload = r#"
proxies:
  - name: good-node
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: ext-bin-node
    type: ss
    server: 198.51.100.11
    port: 8388
    cipher: aes-256-gcm
    password: secret
    plugin: /usr/bin/custom-sip003
  - name: plain-ss
    type: ss
    server: 198.51.100.12
    port: 8388
    cipher: aes-256-gcm
    password: secret
"#;
        let origin = crate::test_support::Origin::spawn(Some(payload), true).await;
        let dir = tempfile::tempdir().unwrap();
        let yaml = format!(
            r#"
strict: true
proxy-providers:
  remote-http:
    type: http
    url: '{}'
    path: remote.yaml
    allow-external-plugin: true
  override-http:
    type: http
    url: '{}'
    path: override.yaml
    allow-external-plugin: true
    override:
      additional-prefix: "ov-"
proxy-groups:
  - name: Auto
    type: select
    use:
      - remote-http
      - override-http
rules:
  - MATCH,Auto
"#,
            origin.url, origin.url
        );

        let raw: crate::raw::RawConfig = serde_saphyr::from_str(&yaml).unwrap();
        let warnings = crate::test_support::WarnCapture::start();
        let cfg = crate::build_config(raw, Some(dir.path()))
            .await
            .expect("strict build must drop only external-plugin nodes on http providers");
        let logs = warnings.take();

        assert!(
            logs.contains("allow-external-plugin is ignored on remote 'http' providers"),
            "expected Class-B warning on http allow-external-plugin: {logs}"
        );
        assert!(
            logs.contains("dropping ss node 'ext-bin-node' with external SIP003 plugin"),
            "expected external plugin drop warning: {logs}"
        );
        let remote_names: Vec<String> = cfg.proxy_providers["remote-http"]
            .proxies()
            .iter()
            .map(|p| p.name().to_string())
            .collect();
        assert_eq!(remote_names, vec!["good-node", "plain-ss"]);

        let override_names: Vec<String> = cfg.proxy_providers["override-http"]
            .proxies()
            .iter()
            .map(|p| p.name().to_string())
            .collect();
        assert_eq!(override_names, vec!["ov-good-node", "ov-plain-ss"]);

        if crate::external_plugins_allowed() {
            let inline_yaml = r#"
strict: true
proxy-providers:
  local-inline:
    type: inline
    allow-external-plugin: true
    payload:
      - name: local-ext
        type: ss
        server: 198.51.100.13
        port: 8388
        cipher: aes-256-gcm
        password: secret
        plugin: nonexistent-local-sip003-plugin
"#;
            let inline_raw: crate::raw::RawConfig = serde_saphyr::from_str(inline_yaml).unwrap();
            let err = match crate::build_config(inline_raw, Some(dir.path())).await {
                Ok(_) => panic!("expected nonexistent local plugin spawn error"),
                Err(e) => e.to_string(),
            };
            assert!(
                err.contains("failed to start ss plugin 'nonexistent-local-sip003-plugin'"),
                "local inline provider with allow-external-plugin: true must reach SIP003 spawn path, got: {err}"
            );
        }
    }
}
