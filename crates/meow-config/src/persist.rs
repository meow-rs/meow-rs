use crate::raw::{RawConfig, RawDns, RawHosts};
use indexmap::IndexMap;
use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;
use std::path::Path;
use tracing::info;

#[derive(Default)]
pub struct DiskConfigBaseline {
    state: Mutex<Option<TrackedBaseline>>,
}

struct TrackedBaseline {
    memory_base: Box<RawConfig>,
    last_disk_sha256: Option<[u8; 32]>,
    full_replace: bool,
}

impl DiskConfigBaseline {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_loaded(memory_base: RawConfig, disk_sha256: [u8; 32]) -> Self {
        Self {
            state: Mutex::new(Some(TrackedBaseline {
                memory_base: Box::new(memory_base),
                last_disk_sha256: Some(disk_sha256),
                full_replace: false,
            })),
        }
    }

    pub fn reset_from_disk(&self, memory_base: RawConfig, disk_sha256: [u8; 32]) {
        *self.state.lock() = Some(TrackedBaseline {
            memory_base: Box::new(memory_base),
            last_disk_sha256: Some(disk_sha256),
            full_replace: false,
        });
    }

    pub fn mark_full_replace(&self) {
        if let Some(tracked) = self.state.lock().as_mut() {
            tracked.full_replace = true;
            tracked.last_disk_sha256 = None;
        }
    }
}

pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn decode_config_utf8<'a>(
    path: &str,
    bytes: &'a [u8],
) -> Result<&'a str, anyhow::Error> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    std::str::from_utf8(bytes).map_err(|e| {
        anyhow::anyhow!(
            "config file {path} is not valid UTF-8 at byte {}: {e}. Re-save the file with UTF-8 encoding.",
            e.valid_up_to()
        )
    })
}

pub async fn load_raw_config_with_hash(path: &str) -> Result<(RawConfig, [u8; 32]), anyhow::Error> {
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| anyhow::anyhow!("failed to read config file {path}: {e}"))?;
    let digest = sha256_bytes(&bytes);
    let content = decode_config_utf8(path, &bytes)?;
    let raw = crate::parse_raw_yaml(content)?;
    Ok((raw, digest))
}

fn index_map_order_eq<K: PartialEq, V: PartialEq>(a: &IndexMap<K, V>, b: &IndexMap<K, V>) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|((ka, va), (kb, vb))| ka == kb && va == vb)
}

fn opt_index_map_order_eq<K: PartialEq, V: PartialEq>(
    a: &Option<IndexMap<K, V>>,
    b: &Option<IndexMap<K, V>>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(ma), Some(mb)) => index_map_order_eq(ma, mb),
        _ => false,
    }
}

fn raw_hosts_exact_eq(a: &Option<RawHosts>, b: &Option<RawHosts>) -> bool {
    opt_index_map_order_eq(a, b)
}

fn raw_dns_exact_eq(a: &Option<RawDns>, b: &Option<RawDns>) -> bool {
    a == b
        && match (a, b) {
            (Some(da), Some(db)) => {
                opt_index_map_order_eq(&da.nameserver_policy, &db.nameserver_policy)
                    && opt_index_map_order_eq(
                        &da.proxy_server_nameserver_policy,
                        &db.proxy_server_nameserver_policy,
                    )
            }
            _ => true,
        }
}

pub fn raw_config_exact_eq(a: &RawConfig, b: &RawConfig) -> bool {
    a == b && raw_hosts_exact_eq(&a.hosts, &b.hosts) && raw_dns_exact_eq(&a.dns, &b.dns)
}

pub fn merge_raw_config(base: &RawConfig, mut disk: RawConfig, live: &RawConfig) -> RawConfig {
    let RawConfig {
        port,
        socks_port,
        mixed_port,
        allow_lan,
        allow_inbound_loopback,
        disallow_inbound_private,
        bind_address,
        mode,
        log_level,
        ipv6,
        external_controller,
        external_controller_tls,
        external_controller_unix,
        external_controller_pipe,
        external_controller_cors,
        tls,
        external_ui,
        external_ui_name,
        external_ui_url,
        secret,
        dns,
        proxies,
        proxy_groups,
        proxy_providers,
        rules,
        module,
        script,
        mitm,
        rule_providers,
        sub_rules,
        subscriptions,
        strict,
        tproxy_port,
        redir_port,
        tproxy_sni,
        routing_mark,
        interface_name,
        unified_delay,
        health_check_lazy,
        global_client_fingerprint,
        global_ua,
        tcp_connect_timeout,
        tcp_concurrent,
        find_process_mode,
        connection_notes,
        logbook,
        traffic_ledger,
        hosts,
        sniffer,
        listeners,
        authentication,
        skip_auth_prefixes,
        lan_allowed_ips,
        lan_disallowed_ips,
        geodata,
        geox_url,
        geo_auto_update,
        geo_update_interval,
        geodata_mode,
        geodata_loader,
        geosite_matcher,
        tun,
        max_connections,
        tcp_keepalive,
        tcp_keepalive_idle,
        tcp_keepalive_interval,
        tcp_keepalive_probes,
        tcp_idle_timeout,
        firewall,
        udp,
        udp_timeout,
        keep_alive_idle,
        keep_alive_interval,
        disable_keep_alive,
        profile,
        ntp,
        extra,
    } = base;

    macro_rules! apply_diff {
        ($($field:ident),+ $(,)?) => {
            $(
                if &live.$field != $field {
                    disk.$field.clone_from(&live.$field);
                }
            )+
        };
    }

    apply_diff!(
        port,
        socks_port,
        mixed_port,
        allow_lan,
        allow_inbound_loopback,
        disallow_inbound_private,
        bind_address,
        mode,
        log_level,
        ipv6,
        external_controller,
        external_controller_tls,
        external_controller_unix,
        external_controller_pipe,
        external_controller_cors,
        tls,
        external_ui,
        external_ui_name,
        external_ui_url,
        secret,
        proxies,
        proxy_groups,
        proxy_providers,
        rules,
        module,
        script,
        mitm,
        rule_providers,
        sub_rules,
        subscriptions,
        strict,
        tproxy_port,
        redir_port,
        tproxy_sni,
        routing_mark,
        interface_name,
        unified_delay,
        health_check_lazy,
        global_client_fingerprint,
        global_ua,
        tcp_connect_timeout,
        tcp_concurrent,
        find_process_mode,
        connection_notes,
        logbook,
        traffic_ledger,
        sniffer,
        listeners,
        authentication,
        skip_auth_prefixes,
        lan_allowed_ips,
        lan_disallowed_ips,
        geodata,
        geox_url,
        geo_auto_update,
        geo_update_interval,
        geodata_mode,
        geodata_loader,
        geosite_matcher,
        tun,
        max_connections,
        tcp_keepalive,
        tcp_keepalive_idle,
        tcp_keepalive_interval,
        tcp_keepalive_probes,
        tcp_idle_timeout,
        firewall,
        udp,
        udp_timeout,
        keep_alive_idle,
        keep_alive_interval,
        disable_keep_alive,
        profile,
        ntp,
    );

    if !raw_dns_exact_eq(&live.dns, dns) {
        disk.dns.clone_from(&live.dns);
    }
    if !raw_hosts_exact_eq(&live.hosts, hosts) {
        disk.hosts.clone_from(&live.hosts);
    }

    for (k, base_val) in extra {
        match live.extra.get(k) {
            Some(live_val) if live_val == base_val => {}
            Some(live_val) => {
                disk.extra.insert(k.clone(), live_val.clone());
            }
            None => {
                disk.extra.remove(k);
            }
        }
    }
    for (k, live_val) in &live.extra {
        if !extra.contains_key(k) {
            disk.extra.insert(k.clone(), live_val.clone());
        }
    }

    disk
}

pub async fn persist_raw_config_async(
    path: &str,
    live: &RawConfig,
    baseline: &DiskConfigBaseline,
) -> Result<(), anyhow::Error> {
    let prior = {
        let guard = baseline.state.lock();
        guard
            .as_ref()
            .filter(|t| !t.full_replace)
            .map(|t| ((*t.memory_base).clone(), t.last_disk_sha256))
    };

    let mut expected = None;
    let (to_write, matches_live) = if let Some((memory_base, last_disk_sha256)) = prior {
        match tokio::fs::read(path).await {
            Ok(bytes) => {
                let disk_hash = sha256_bytes(&bytes);
                expected = Some(disk_hash);
                if last_disk_sha256 == Some(disk_hash) {
                    (Cow::Borrowed(live), true)
                } else {
                    let content = decode_config_utf8(path, &bytes)?;
                    let disk_now = crate::parse_raw_yaml(content)?;
                    let merged = merge_raw_config(&memory_base, disk_now, live);
                    let exact = raw_config_exact_eq(&merged, live);
                    (Cow::Owned(merged), exact)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Cow::Borrowed(live), true),
            Err(e) => return Err(anyhow::anyhow!("failed to read config file {path}: {e}")),
        }
    } else {
        (Cow::Borrowed(live), true)
    };

    let yaml = serde_saphyr::to_string_with_options(to_write.as_ref(), crate::yaml_ser_options())?;
    let written_hash = matches_live.then(|| sha256_bytes(yaml.as_bytes()));
    crate::private_file::save_config_async(Path::new(path), yaml, expected).await?;

    *baseline.state.lock() = Some(TrackedBaseline {
        memory_base: Box::new(live.clone()),
        last_disk_sha256: written_hash,
        full_replace: false,
    });

    info!("Config saved to {}", path);
    Ok(())
}
