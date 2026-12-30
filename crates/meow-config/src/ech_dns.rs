//! DNS-sourced ECH config lookup and pre-resolution pass.
//!
//! Resolves the wire-format `ECHConfigList` from an HTTPS (RR type 65) record
//! before the proxy graph is ready. Queries go through the internal `meow-dns`
//! client so socket creation can be intercepted by host integrations
//! (e.g. Android `protect()`).
//!
//! # Why not the in-process resolver?
//!
//! `meow-dns::Resolver` is built *from* the parsed config, so at parse time
//! it does not yet exist. Static nodes can bootstrap from the profile's
//! direct, IP-literal proxy-server DoH resolvers. Other callers
//! use the built-in DoH resolvers followed by the system nameservers.
//!
//! # Why a separate pre-resolution pass?
//!
//! `parse_proxy` is sync and called from many places (including sync API
//! reload paths and #[test] unit tests). Pushing async DNS into it would
//! force a wide cascade. Instead, callers in async contexts run
//! [`preresolve_ech`] over the proxy YAML map *before* parsing — it walks
//! every proxy with `ech-opts: { enable: true }` and no inline `config:`,
//! does the HTTPS lookup, and writes the result back into the map as
//! base64. The downstream sync parser then sees a fully inline config.
//!
//! upstream: `component/ech/dns.go::QueryECHConfigList`
use base64::Engine;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::rdata::svcb::SvcParamValue;
use hickory_proto::rr::{Name, RData, RecordType};
use meow_dns::DnsClient;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
#[cfg(feature = "dns-encrypted")]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "dns-encrypted")]
const DOH_FALLBACK_HOST: &str = "cloudflare-dns.com";
#[cfg(feature = "dns-encrypted")]
const DOH_FALLBACK_PATH: &str = "/dns-query";
#[cfg(feature = "dns-encrypted")]
const DOH_FALLBACK_IPS: &[IpAddr] = &[
    IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)),
];
#[cfg(feature = "dns-encrypted")]
const DOH_TIMEOUT: Duration = Duration::from_millis(2500);
const UDP_TIMEOUT: Duration = Duration::from_secs(5);
const PRERESOLVE_CONCURRENCY: usize = 8;
const PRERESOLVE_DEADLINE: Duration = Duration::from_secs(15);
const MAX_CNAME_HOPS: usize = 8;

/// Test-only counter of [`fetch_ech_from_dns`] calls — the tripwire that
/// proves the config-mutation lane's candidate load performs no DNS I/O
/// (asserted in `proxy_provider`'s tests).
#[cfg(test)]
pub(crate) static ECH_LOOKUPS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Read the platform's configured recursive resolvers.
///
/// Unix uses meow-dns's backup-aware `/etc/resolv.conf` scan, so a TUN
/// dns-guard hijack never turns ECH bootstrap into a meow self-query. Other
/// platforms (or a scan yielding no addresses) fall back to a short list of
/// well-known public resolvers so ECH lookups still succeed in unconfigured
/// environments.
async fn system_nameservers() -> Vec<SocketAddr> {
    let mut out = meow_dns::resolv_conf_nameservers().await;
    if out.is_empty() {
        // Fallback: well-known public resolvers.
        out.push(SocketAddr::from(([1, 1, 1, 1], 53)));
        out.push(SocketAddr::from(([8, 8, 8, 8], 53)));
    }
    out
}

pub(crate) async fn fetch_ech_from_dns(name: &str) -> Result<Vec<u8>, String> {
    #[cfg(test)]
    ECH_LOOKUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut clients: Vec<Arc<DnsClient>> = Vec::new();
    // Prefer encrypted DoH over plaintext UDP so an on-path MITM cannot poison ECH keys.
    #[cfg(feature = "dns-encrypted")]
    for ip in DOH_FALLBACK_IPS {
        clients.push(Arc::new(
            DnsClient::doh(
                SocketAddr::new(*ip, 443),
                DOH_FALLBACK_HOST,
                DOH_FALLBACK_PATH,
            )
            .with_timeout(DOH_TIMEOUT),
        ));
    }
    for addr in system_nameservers().await {
        clients.push(Arc::new(DnsClient::udp(addr).with_timeout(UDP_TIMEOUT)));
    }

    fetch_ech_from_clients(name, &clients).await
}

fn normalize_dns_name(raw: &str) -> Option<Name> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Name::from_str(&format!("{trimmed}."))
        .ok()
        .map(|n| n.to_lowercase())
}

fn extract_ech_config_list(msg: &hickory_proto::op::Message, query_name: &str) -> Option<Vec<u8>> {
    if msg.metadata.response_code != ResponseCode::NoError {
        return None;
    }
    let mut target = normalize_dns_name(query_name)?;
    for _ in 0..MAX_CNAME_HOPS {
        let next = msg.answers.iter().find_map(|r| match &r.data {
            RData::CNAME(c) if r.name.to_lowercase() == target => Some(c.0.to_lowercase()),
            _ => None,
        });
        match next {
            Some(alias) if alias != target => target = alias,
            _ => break,
        }
    }
    for record in &msg.answers {
        if record.name.to_lowercase() != target {
            continue;
        }
        let svcb = match &record.data {
            RData::HTTPS(https) => &https.0,
            _ => continue,
        };
        // RFC 9460 §2.4.2: priority 0 is AliasMode and must not supply ECH keys.
        if svcb.svc_priority == 0 {
            continue;
        }
        for (_, value) in &svcb.svc_params {
            if let SvcParamValue::EchConfigList(list) = value {
                if !list.0.is_empty() {
                    return Some(list.0.clone());
                }
            }
        }
    }
    None
}

async fn fetch_ech_from_clients(name: &str, clients: &[Arc<DnsClient>]) -> Result<Vec<u8>, String> {
    let mut last_err: Option<String> = None;
    let mut saw_response = false;
    for c in clients {
        match c.query(name, RecordType::HTTPS).await {
            Ok(msg) => {
                saw_response = true;
                if let Some(ech) = extract_ech_config_list(&msg, name) {
                    return Ok(ech);
                }
            }
            Err(e) => last_err = Some(format!("{e}")),
        }
    }
    if saw_response {
        Err(format!(
            "ech-dns: no ECH config (SvcParam key 5) in HTTPS record for {name}"
        ))
    } else {
        #[cfg(feature = "dns-encrypted")]
        let scope = format!("DoH {DOH_FALLBACK_HOST} + system");
        #[cfg(not(feature = "dns-encrypted"))]
        let scope = "system";
        Err(format!(
            "ech-dns: HTTPS lookup for {name} failed via all nameservers ({scope}): {}",
            last_err.unwrap_or_else(|| "no nameservers".to_string())
        ))
    }
}

fn non_empty_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_non_ech_proxy_type(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "dns"
            | "reject"
            | "reject-drop"
            | "pass"
            | "compatible"
            | "wireguard"
            | "tailscale"
            | "snell"
            | "masque"
            | "rematch"
    )
}

#[derive(Clone, Copy)]
enum EchTargetKind {
    TopLevel,
    SsPlugin { sync_ech_config_key: bool },
}

enum EchLookupPlan {
    None,
    MissingQuerySource,
    Resolve {
        query_name: String,
        kind: EchTargetKind,
    },
}

fn inspect_proxy_ech(proxy: &HashMap<String, Value>) -> EchLookupPlan {
    if proxy.contains_key("reality-opts") {
        return EchLookupPlan::None;
    }
    let kind = non_empty_str(proxy.get("type"));
    if let Some(k) = kind {
        if is_non_ech_proxy_type(k) {
            return EchLookupPlan::None;
        }
        if k.eq_ignore_ascii_case("ss") {
            match inspect_ss_plugin_ech(proxy) {
                EchLookupPlan::None => {}
                plan => return plan,
            }
        }
    }
    let Some(ech_map) = proxy.get("ech-opts").and_then(Value::as_object) else {
        return EchLookupPlan::None;
    };
    let enabled = ech_map
        .get("enable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !enabled || non_empty_str(ech_map.get("config")).is_some() {
        return EchLookupPlan::None;
    }
    match non_empty_str(ech_map.get("query-server-name"))
        .or_else(|| non_empty_str(proxy.get("server")))
    {
        Some(q) => EchLookupPlan::Resolve {
            query_name: q.to_string(),
            kind: EchTargetKind::TopLevel,
        },
        None => EchLookupPlan::MissingQuerySource,
    }
}

fn inspect_ss_plugin_ech(proxy: &HashMap<String, Value>) -> EchLookupPlan {
    let Some(plugin) = non_empty_str(proxy.get("plugin")) else {
        return EchLookupPlan::None;
    };
    let plugin_lower = plugin.to_ascii_lowercase();
    let is_ech_tunnel = plugin_lower == "ech-tls-tunnel";
    if !matches!(plugin_lower.as_str(), "v2ray-plugin" | "gost-plugin") && !is_ech_tunnel {
        return EchLookupPlan::None;
    }
    let Some(opts) = proxy.get("plugin-opts").and_then(Value::as_object) else {
        return EchLookupPlan::None;
    };
    if !is_ech_tunnel && !opts.get("tls").and_then(Value::as_bool).unwrap_or(false) {
        return EchLookupPlan::None;
    }
    let Some(ech_map) = opts.get("ech-opts").and_then(Value::as_object) else {
        return EchLookupPlan::None;
    };
    let enabled = ech_map
        .get("enable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !enabled || non_empty_str(ech_map.get("config")).is_some() {
        return EchLookupPlan::None;
    }
    if is_ech_tunnel
        && (non_empty_str(opts.get("ech_config")).is_some()
            || non_empty_str(opts.get("ech-config")).is_some())
    {
        return EchLookupPlan::None;
    }
    fn strip_port(raw: &str) -> &str {
        if let Some((h, p)) = raw.rsplit_once(':') {
            if !h.is_empty() && !h.contains(':') && p.parse::<u16>().is_ok() {
                return h;
            }
        }
        raw
    }
    let plugin_host = if is_ech_tunnel {
        non_empty_str(opts.get("sni")).map(strip_port)
    } else {
        non_empty_str(opts.get("host")).map(strip_port)
    };
    match non_empty_str(ech_map.get("query-server-name"))
        .or(plugin_host)
        .or_else(|| non_empty_str(proxy.get("server")))
    {
        Some(q) => EchLookupPlan::Resolve {
            query_name: q.to_string(),
            kind: EchTargetKind::SsPlugin {
                sync_ech_config_key: is_ech_tunnel,
            },
        },
        None => EchLookupPlan::MissingQuerySource,
    }
}

/// The main resolver and proxy graph do not exist at this point. Never dial
/// a tagged resolver as DIRECT or bootstrap a DoH hostname in plaintext.
#[cfg(feature = "dns-encrypted")]
fn configured_doh(dns: &crate::raw::RawDns) -> Vec<Arc<DnsClient>> {
    use meow_dns::{H3Policy, HostOrIp, NameServerEntry, NameServerUrl};
    if dns.enable != Some(true) {
        return Vec::new();
    }
    dns.proxy_server_nameserver
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|url| {
            if url.contains('#') {
                return None;
            }
            let url = crate::dns_parser::prefer_h3_url(url, dns.prefer_h3.unwrap_or(false));
            let NameServerEntry {
                url:
                    NameServerUrl::Https {
                        addr: HostOrIp::Ip(ip),
                        port,
                        path,
                        sni,
                        h3: H3Policy::Off,
                    },
                proxy: None,
            } = NameServerEntry::parse(&url).ok()?
            else {
                return None;
            };
            Some(Arc::new(
                DnsClient::doh(SocketAddr::new(ip, port), &sni, &path).with_timeout(DOH_TIMEOUT),
            ))
        })
        .collect()
}

/// A slow resolver must not block startup if a second one is reachable.
/// Only query the configured DoH endpoints. Never fall back to UDP on failure.
async fn fetch_configured_ech(name: &str, clients: &[Arc<DnsClient>]) -> Result<Vec<u8>, String> {
    for pair in clients.chunks(2) {
        let mut queries = tokio::task::JoinSet::new();
        for client in pair {
            let client = Arc::clone(client);
            let name = name.to_owned();
            queries.spawn(async move {
                let msg = client.query(&name, RecordType::HTTPS).await.ok()?;
                extract_ech_config_list(&msg, &name)
            });
        }
        while let Some(result) = queries.join_next().await {
            if let Ok(Some(list)) = result {
                return Ok(list);
            }
        }
    }
    Err("ech-dns: configured proxy-server DoH resolvers returned no ECH configuration".into())
}

pub async fn preresolve_ech(
    proxies: &mut [HashMap<String, Value>],
    strict: bool,
) -> Result<(), String> {
    preresolve_ech_with_dns(proxies, strict, None).await
}

/// Resolve static proxy ECH records at startup or on a full config reload.
/// With an eligible proxy-server DoH pool, queries stay in that pool even
/// when every server fails. Other callers can keep using [`preresolve_ech`].
pub async fn preresolve_ech_with_dns(
    proxies: &mut [HashMap<String, Value>],
    strict: bool,
    dns: Option<&crate::raw::RawDns>,
) -> Result<(), String> {
    check_ech_defects(proxies, strict)?;
    if crate::is_offline_validate() {
        return Ok(());
    }
    let mut targets: Vec<(usize, String, EchTargetKind)> = Vec::new();
    let mut unique_names: HashSet<String> = HashSet::new();
    for (idx, proxy) in proxies.iter().enumerate() {
        if let EchLookupPlan::Resolve { query_name, kind } = inspect_proxy_ech(proxy) {
            unique_names.insert(query_name.clone());
            targets.push((idx, query_name, kind));
        }
    }
    if unique_names.is_empty() {
        return Ok(());
    }

    #[cfg(feature = "dns-encrypted")]
    let clients = dns.map(configured_doh).unwrap_or_default();
    #[cfg(not(feature = "dns-encrypted"))]
    let clients = {
        let _ = dns;
        Vec::new()
    };
    let clients = Arc::new(clients);
    let sem = Arc::new(tokio::sync::Semaphore::new(PRERESOLVE_CONCURRENCY));
    let mut handles = Vec::with_capacity(unique_names.len());
    for q in unique_names {
        let sem = Arc::clone(&sem);
        let clients = Arc::clone(&clients);
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let res = if clients.is_empty() {
                fetch_ech_from_dns(&q).await
            } else {
                fetch_configured_ech(&q, &clients).await
            };
            (q, res)
        }));
    }

    let mut resolved: HashMap<String, Result<Vec<u8>, String>> = HashMap::new();
    let deadline = tokio::time::Instant::now() + PRERESOLVE_DEADLINE;
    for h in handles {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            h.abort();
            continue;
        }
        let abort = h.abort_handle();
        match tokio::time::timeout(remaining, h).await {
            Ok(Ok((q, res))) => {
                resolved.insert(q, res);
            }
            Ok(Err(_)) => {}
            Err(_) => abort.abort(),
        }
    }

    for (idx, query_name, kind) in targets {
        let proxy = &mut proxies[idx];
        let proxy_name = non_empty_str(proxy.get("name"))
            .unwrap_or("<unnamed>")
            .to_string();
        match resolved.get(&query_name) {
            Some(Ok(bytes)) => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
                tracing::info!(
                    proxy = %proxy_name,
                    query = %query_name,
                    len = bytes.len(),
                    "ech-opts: fetched ECH config from DNS HTTPS record"
                );
                match kind {
                    EchTargetKind::TopLevel => {
                        if let Some(ech_map) =
                            proxy.get_mut("ech-opts").and_then(Value::as_object_mut)
                        {
                            ech_map.insert("config".to_string(), Value::String(b64));
                        }
                    }
                    EchTargetKind::SsPlugin {
                        sync_ech_config_key,
                    } => {
                        if let Some(opts) =
                            proxy.get_mut("plugin-opts").and_then(Value::as_object_mut)
                        {
                            if let Some(ech_map) =
                                opts.get_mut("ech-opts").and_then(Value::as_object_mut)
                            {
                                ech_map.insert("config".to_string(), Value::String(b64.clone()));
                            }
                            if sync_ech_config_key {
                                opts.insert("ech_config".to_string(), Value::String(b64));
                            }
                        }
                    }
                }
            }
            Some(Err(e)) => {
                tracing::warn!(
                    proxy = %proxy_name,
                    query = %query_name,
                    error = %e,
                    "ech-opts: DNS lookup failed; dials fail closed until config is reloaded with an ECHConfigList"
                );
            }
            None => {
                tracing::warn!(
                    proxy = %proxy_name,
                    query = %query_name,
                    "ech-opts: DNS lookup exceeded total deadline; dials fail closed until config is reloaded with an ECHConfigList"
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn needs_ech_dns(proxies: &[HashMap<String, Value>]) -> bool {
    proxies
        .iter()
        .any(|p| matches!(inspect_proxy_ech(p), EchLookupPlan::Resolve { .. }))
}

pub fn check_ech_defects(proxies: &[HashMap<String, Value>], strict: bool) -> Result<(), String> {
    for proxy in proxies {
        if !matches!(inspect_proxy_ech(proxy), EchLookupPlan::MissingQuerySource) {
            continue;
        }
        let proxy_name = non_empty_str(proxy.get("name"))
            .unwrap_or("<unnamed>")
            .to_string();
        let msg = format!(
            "proxy '{proxy_name}': ech-opts.enable=true with no `config:`, no \
             `query-server-name:`, and no `server:` to fall back on"
        );
        if strict {
            return Err(msg);
        }
        tracing::warn!(
            proxy = %proxy_name,
            "{msg}; dials fail closed until config is reloaded with an ECHConfigList"
        );
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use meow_dns::parse_system_nameserver_token as parse_nameserver_token;

    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn ech_bootstrap_only_uses_unambiguous_direct_doh() {
        let mut dns: crate::raw::RawDns = serde_json::from_value(serde_json::json!({
            "enable": true,
            "proxy-server-nameserver": [
                "https://192.0.2.1/dns-query",
                "https://[2001:db8::1]:8443/dns-query",
                "192.0.2.2",
                "https://resolver.invalid/dns-query",
                "https://192.0.2.3/dns-query#group",
                "https://192.0.2.4/dns-query?proxy=group",
                "https://192.0.2.5/dns-query?h3=true",
                "https://192.0.2.6/dns-query?h3=false"
            ]
        }))
        .unwrap();
        assert_eq!(configured_doh(&dns).len(), 3);
        dns.prefer_h3 = Some(true);
        assert_eq!(configured_doh(&dns).len(), 1);
        dns.enable = Some(false);
        assert!(configured_doh(&dns).is_empty());
    }

    #[cfg(feature = "dns-encrypted")]
    #[tokio::test]
    async fn configured_ech_failure_does_not_use_system_resolvers() {
        let _serial = crate::test_support::ech_dns_serial().lock().await;
        ECH_LOOKUPS.store(0, std::sync::atomic::Ordering::Relaxed);
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/dns-query", server.local_addr().unwrap());
        let dns = serde_json::from_value(serde_json::json!({
            "enable": true, "proxy-server-nameserver": [url],
        }))
        .unwrap();
        let mut nodes: Vec<HashMap<String, Value>> = serde_json::from_value(serde_json::json!([{
            "name": "test", "type": "vless", "server": "node.invalid",
            "ech-opts": {"enable": true}
        }]))
        .unwrap();
        // Refuse TLS after accepting the connection. An empty pool would take
        // the legacy lookup path and increment the counter instead.
        let reject = tokio::spawn(async move {
            drop(server.accept().await.unwrap());
        });
        preresolve_ech_with_dns(&mut nodes, false, Some(&dns))
            .await
            .unwrap();
        assert_eq!(ECH_LOOKUPS.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(nodes[0]["ech-opts"].get("config").is_none());
        tokio::time::timeout(Duration::from_secs(2), reject)
            .await
            .unwrap()
            .unwrap();
    }

    /// Issue #974 review: a `type: dns` node owns no transport — every
    /// option key on it is ignored — so `ech-opts` there is neither a
    /// defect nor worth an HTTPS lookup, even with a `server:` to query.
    #[tokio::test]
    async fn preresolve_and_defects_skip_dns_nodes() {
        let _serial = crate::test_support::ech_dns_serial().lock().await;
        ECH_LOOKUPS.store(0, std::sync::atomic::Ordering::Relaxed);
        let bare: HashMap<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "d",
            "type": "dns",
            "ech-opts": {"enable": true},
        }))
        .unwrap();
        let with_server: HashMap<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "d2",
            "type": "dns",
            "server": "ignored.example",
            "ech-opts": {"enable": true, "query-server-name": "also.ignored"},
        }))
        .unwrap();
        let mut proxies = vec![bare.clone(), with_server.clone()];

        check_ech_defects(&proxies, true).expect("a dns node's ech-opts is ignored, not a defect");
        assert!(!needs_ech_dns(&proxies));
        preresolve_ech(&mut proxies, true).await.unwrap();
        assert_eq!(ECH_LOOKUPS.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(proxies, vec![bare, with_server]);
    }

    #[tokio::test]
    async fn preresolve_skips_reality_proxies() {
        let _serial = crate::test_support::ech_dns_serial().lock().await;
        ECH_LOOKUPS.store(0, std::sync::atomic::Ordering::Relaxed);
        let proxy: HashMap<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "r",
            "server": "example.com",
            "reality-opts": {"public-key": "k"},
            "ech-opts": {"enable": true, "query-server-name": "example.com"},
        }))
        .unwrap();
        let mut proxies = vec![proxy.clone()];

        assert!(!needs_ech_dns(&proxies));
        preresolve_ech(&mut proxies, true).await.unwrap();

        assert_eq!(ECH_LOOKUPS.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(proxies, vec![proxy]);
    }

    #[test]
    fn parses_ipv4_nameserver() {
        let got = parse_nameserver_token("8.8.8.8").unwrap();
        assert_eq!(got, "8.8.8.8:53".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn parses_ipv6_nameserver_without_zone() {
        let got = parse_nameserver_token("2001:4860:4860::8888").unwrap();
        match got {
            SocketAddr::V6(s) => {
                assert_eq!(s.port(), 53);
                assert_eq!(s.scope_id(), 0);
            }
            _ => panic!("expected v6"),
        }
    }

    #[test]
    fn ipv6_named_zone_id_does_not_get_rejected() {
        let loopback = if cfg!(target_os = "linux") {
            "lo"
        } else {
            "lo0"
        };
        let got = parse_nameserver_token(&format!("fe80::1%{loopback}"));
        assert!(
            got.is_some(),
            "a resolvable interface zone must parse, not silently drop"
        );
        match got.unwrap() {
            SocketAddr::V6(s) => {
                assert_eq!(s.port(), 53);
                assert_ne!(s.scope_id(), 0);
            }
            _ => panic!("expected v6"),
        }
        assert!(parse_nameserver_token("fe80::1%missing-interface0").is_none());
    }

    #[test]
    fn ipv6_numeric_zone_id_parses() {
        let got = parse_nameserver_token("fe80::1%4").unwrap();
        match got {
            SocketAddr::V6(s) => assert_eq!(s.scope_id(), 4),
            _ => panic!("expected v6"),
        }
    }

    #[test]
    fn garbage_token_returns_none() {
        assert!(parse_nameserver_token("not-an-ip").is_none());
        assert!(parse_nameserver_token("").is_none());
    }

    #[tokio::test]
    async fn fetch_ech_from_clients_falls_back_past_empty_noerror() {
        check_empty_and_valid_response(false).await;
        check_empty_and_valid_response(true).await;
    }

    async fn check_empty_and_valid_response(concurrent: bool) {
        use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::svcb::{EchConfigList, SvcParamKey, SvcParamValue, SVCB};
        use hickory_proto::rr::rdata::HTTPS;
        use hickory_proto::rr::{Name, Record};
        use std::str::FromStr;

        // First UDP server strips HTTPS RR (returns empty NOERROR).
        let empty_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let empty_addr = empty_sock.local_addr().unwrap();
        let t1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = empty_sock.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                for q in &req.queries {
                    resp.add_query(q.clone());
                }
                let _ = empty_sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        // Second UDP server returns an HTTPS record carrying EchConfigList.
        let ech_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ech_addr = ech_sock.local_addr().unwrap();
        let expected = vec![0xfe, 0x0d, 0x01, 0x02];
        let expected_clone = expected.clone();
        let t2 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = ech_sock.recv_from(&mut buf).await {
                let req = Message::from_vec(&buf[..n]).unwrap();
                let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
                resp.metadata.response_code = ResponseCode::NoError;
                for q in &req.queries {
                    resp.add_query(q.clone());
                }
                let svcb = SVCB::new(
                    1,
                    Name::from_str(".").unwrap(),
                    vec![(
                        SvcParamKey::EchConfigList,
                        SvcParamValue::EchConfigList(EchConfigList(expected_clone)),
                    )],
                );
                resp.add_answer(Record::from_rdata(
                    Name::from_str("example.com.").unwrap(),
                    60,
                    RData::HTTPS(HTTPS(svcb)),
                ));
                let _ = ech_sock.send_to(&resp.to_vec().unwrap(), peer).await;
            }
        });

        let clients = vec![
            Arc::new(DnsClient::udp(empty_addr).with_timeout(Duration::from_secs(2))),
            Arc::new(DnsClient::udp(ech_addr).with_timeout(Duration::from_secs(2))),
        ];
        let got = if concurrent {
            fetch_configured_ech("example.com", &clients).await
        } else {
            fetch_ech_from_clients("example.com", &clients).await
        }
        .expect("must fall back past empty NOERROR to second resolver");
        assert_eq!(got, expected);
        t1.abort();
        t2.abort();
    }

    #[test]
    fn extract_ech_validates_rcode_priority_and_owner_or_cname() {
        use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::svcb::{EchConfigList, SvcParamKey, SvcParamValue, SVCB};
        use hickory_proto::rr::rdata::{CNAME, HTTPS};
        use hickory_proto::rr::Record;

        let make_https = |owner: &str, priority: u16, bytes: Vec<u8>| {
            let svcb = SVCB::new(
                priority,
                Name::from_str(".").unwrap(),
                vec![(
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(bytes)),
                )],
            );
            Record::from_rdata(
                Name::from_str(owner).unwrap(),
                60,
                RData::HTTPS(HTTPS(svcb)),
            )
        };

        // Non-NoError response rejected.
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::ServFail;
        msg.add_answer(make_https("example.com.", 1, vec![1, 2]));
        assert!(extract_ech_config_list(&msg, "example.com").is_none());

        // AliasMode (priority 0) rejected per RFC 9460 §2.4.2.
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        msg.add_answer(make_https("example.com.", 0, vec![1, 2]));
        assert!(extract_ech_config_list(&msg, "example.com").is_none());

        // Unrelated owner name rejected.
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        msg.add_answer(make_https("evil.example.", 1, vec![1, 2]));
        assert!(extract_ech_config_list(&msg, "example.com").is_none());

        // Valid CNAME -> HTTPS chain accepted.
        let mut msg = Message::new(1, MessageType::Response, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NoError;
        msg.add_answer(Record::from_rdata(
            Name::from_str("www.example.com.").unwrap(),
            60,
            RData::CNAME(CNAME(Name::from_str("cdn.example.net.").unwrap())),
        ));
        msg.add_answer(make_https("cdn.example.net.", 1, vec![0xfe, 0x0d]));
        assert_eq!(
            extract_ech_config_list(&msg, "www.example.com"),
            Some(vec![0xfe, 0x0d])
        );
    }

    #[test]
    fn ech_status_handles_empty_strings_non_tls_types_and_ss_plugins() {
        let empty_cfg: HashMap<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "t",
            "type": "trojan",
            "server": "edge.example",
            "ech-opts": {"enable": true, "config": "  ", "query-server-name": ""}
        }))
        .unwrap();
        assert!(needs_ech_dns(&[empty_cfg]));

        let wg: HashMap<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "w",
            "type": "wireguard",
            "server": "1.2.3.4",
            "ech-opts": {"enable": true}
        }))
        .unwrap();
        assert!(!needs_ech_dns(&[wg]));

        let ss_v2ray: HashMap<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "s",
            "type": "ss",
            "server": "1.2.3.4",
            "plugin": "v2ray-plugin",
            "plugin-opts": {
                "tls": true,
                "host": "cdn.example",
                "ech-opts": {"enable": true}
            }
        }))
        .unwrap();
        assert!(needs_ech_dns(&[ss_v2ray]));

        let ss_missing: HashMap<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "s2",
            "type": "ss",
            "plugin": "gost-plugin",
            "plugin-opts": {
                "tls": true,
                "ech-opts": {"enable": true}
            }
        }))
        .unwrap();
        assert!(check_ech_defects(&[ss_missing], true).is_err());

        let ss_no_tls: HashMap<String, Value> = serde_json::from_value(serde_json::json!({
            "name": "s3",
            "type": "ss",
            "server": "1.2.3.4",
            "plugin": "gost-plugin",
            "plugin-opts": {
                "tls": false,
                "ech-opts": {"enable": true}
            }
        }))
        .unwrap();
        assert!(!needs_ech_dns(&[ss_no_tls]));
    }
}
