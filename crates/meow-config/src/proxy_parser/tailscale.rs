//! `type: tailscale` proxy parser and state-file path normalization.

#[cfg(feature = "tailscale")]
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
#[cfg(feature = "tailscale")]
use std::sync::Arc;

#[cfg(feature = "tailscale")]
use meow_common::{NodeDialerOpts, Proxy, TailscaleControlHandle, TailscaleRegistry};
#[cfg(feature = "tailscale")]
use meow_proxy::dialer::{DirectDialer, TcpDialer};
#[cfg(feature = "tailscale")]
use meow_proxy::{
    TailscaleAdapter, TailscaleConfig, TailscaleDialers, TailscaleMutablePrefs, TailscaleNode,
};

#[cfg(feature = "tailscale")]
use super::{json_shape, parse_endpoint_port, wrap_leaf, StaticProxyError};

#[cfg(feature = "tailscale")]
type TailscaleCommitHook = Box<dyn FnOnce() + Send>;

#[cfg(feature = "tailscale")]
pub(crate) type BuiltTailscaleLeaf = (
    Arc<dyn Proxy>,
    Arc<dyn TailscaleControlHandle>,
    Option<TailscaleCommitHook>,
);

fn sanitize_tailscale_state_stem(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized.trim_matches('.').is_empty() {
        String::from("node")
    } else {
        sanitized
    }
}

fn resolve_tailscale_path_under_base(
    name: &str,
    key: &str,
    raw: &str,
    base: &Path,
) -> std::result::Result<PathBuf, String> {
    let rel = Path::new(raw);
    if rel.is_absolute() {
        return Ok(normalize_lexical_path(rel));
    }
    let mut depth = 0usize;
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(format!(
                        "tailscale '{name}': {key} '{raw}' must not traverse above the config home directory"
                    ));
                }
                depth -= 1;
            }
        }
    }
    Ok(normalize_lexical_path(&base.join(rel)))
}

/// Purely lexical `state-file` / mihomo `state-dir` resolution (zero filesystem
/// calls so `meow -t` and candidate config builds never touch disk).
pub(crate) fn resolve_tailscale_state_file(
    name: &str,
    raw_state_file: Option<&str>,
    raw_state_dir: Option<&str>,
    base_dir: Option<&Path>,
) -> std::result::Result<PathBuf, String> {
    let base = base_dir.map_or_else(meow_common::xdg_home_dir, Path::to_path_buf);
    let raw_file = raw_state_file.map_or("", str::trim);
    let raw_dir = raw_state_dir.map_or("", str::trim);
    if !raw_file.is_empty() && !raw_dir.is_empty() {
        return Err(format!(
            "tailscale '{name}': cannot specify both `state-file` and `state-dir`"
        ));
    }
    let candidate = if !raw_file.is_empty() {
        resolve_tailscale_path_under_base(name, "state-file", raw_file, &base)?
    } else if !raw_dir.is_empty() {
        let stem = sanitize_tailscale_state_stem(name);
        resolve_tailscale_path_under_base(name, "state-dir", raw_dir, &base)?
            .join(format!("{stem}.json"))
    } else {
        let stem = sanitize_tailscale_state_stem(name);
        base.join("tailscale").join(format!("{stem}.json"))
    };
    Ok(normalize_lexical_path(&candidate))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(feature = "tailscale")]
fn opt_bool(
    config: &HashMap<String, serde_json::Value>,
    key: &str,
    name: &str,
) -> std::result::Result<Option<bool>, String> {
    match config.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Bool(b)) => Ok(Some(*b)),
        Some(other) => Err(format!(
            "tailscale '{name}': `{key}` must be a boolean, got {}",
            json_shape(other)
        )),
    }
}

#[cfg(feature = "tailscale")]
fn opt_string(
    config: &HashMap<String, serde_json::Value>,
    key: &str,
    name: &str,
) -> std::result::Result<Option<String>, String> {
    match config.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.trim().to_owned())),
        Some(other) => Err(format!(
            "tailscale '{name}': `{key}` must be a string, got {}",
            json_shape(other)
        )),
    }
}

#[cfg(feature = "tailscale")]
fn opt_string_list(
    config: &HashMap<String, serde_json::Value>,
    key: &str,
    name: &str,
) -> std::result::Result<Vec<String>, String> {
    match config.get(key) {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    format!(
                        "tailscale '{name}': `{key}[{idx}]` must be a string, got {}",
                        json_shape(item)
                    )
                })?;
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
            }
            Ok(out)
        }
        Some(other) => Err(format!(
            "tailscale '{name}': `{key}` must be a list of strings, got {}",
            json_shape(other)
        )),
    }
}

#[cfg(feature = "tailscale")]
pub(crate) fn parse_tailscale_config(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    node_opts: NodeDialerOpts,
    detour_chain_names: [String; 3],
    base_dir: Option<&Path>,
) -> std::result::Result<TailscaleConfig, String> {
    let control_url_primary = opt_string(config, "control-url", name)?;
    let login_server_alias = opt_string(config, "login-server", name)?;
    let control_url = match (
        control_url_primary.as_deref().filter(|s| !s.is_empty()),
        login_server_alias.as_deref().filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) if a != b => {
            return Err(format!(
                "tailscale '{name}': `control-url` ('{a}') conflicts with `login-server` ('{b}')"
            ));
        }
        (Some(a), _) => a.to_owned(),
        (None, Some(b)) => b.to_owned(),
        (None, None) => String::new(),
    };

    // Validate control-url scheme & host:port shape eagerly (Class A per §6.2).
    let _ = meow_proxy::tailscale::control::ControlEndpoint::parse(&control_url)
        .map_err(|e| format!("tailscale '{name}': `control-url` invalid: {e}"))?;

    let raw_state = opt_string(config, "state-file", name)?;
    let raw_state_dir = opt_string(config, "state-dir", name)?;
    let state_file = resolve_tailscale_state_file(
        name,
        raw_state.as_deref(),
        raw_state_dir.as_deref(),
        base_dir,
    )?;

    let auth_key = opt_string(config, "auth-key", name)?.filter(|s| !s.is_empty());
    let oauth_client_secret =
        opt_string(config, "oauth-client-secret", name)?.filter(|s| !s.is_empty());
    let hostname = opt_string(config, "hostname", name)?.unwrap_or_default();
    let ephemeral = opt_bool(config, "ephemeral", name)?.unwrap_or(false);

    let advertise_tags = opt_string_list(config, "advertise-tags", name)?;
    for tag in &advertise_tags {
        if !tag.starts_with("tag:") || tag.len() <= 4 {
            return Err(format!(
                "tailscale '{name}': `advertise-tags` entry '{tag}' must start with 'tag:'"
            ));
        }
    }

    let listen_port = match config.get("listen-port").or_else(|| config.get("port")) {
        None | Some(serde_json::Value::Null) => 0,
        Some(v) => parse_endpoint_port(v, &format!("tailscale '{name}' listen-port"))?,
    };

    let mtu = match config.get("mtu") {
        None | Some(serde_json::Value::Null) => 1280u16,
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                format!(
                    "tailscale '{name}': `mtu` must be an integer in 576..=1500, got {}",
                    json_shape(v)
                )
            })?;
            if !(576..=1500).contains(&raw) {
                return Err(format!(
                    "tailscale '{name}': `mtu` {raw} out of range (must be in 576..=1500)"
                ));
            }
            raw as u16
        }
    };

    let raw_routes = opt_string_list(config, "advertise-routes", name)?;
    let mut advertise_routes = Vec::with_capacity(raw_routes.len());
    for cidr in &raw_routes {
        let net: ipnet::IpNet = cidr.parse().map_err(|e| {
            format!("tailscale '{name}': invalid CIDR '{cidr}' in `advertise-routes`: {e}")
        })?;
        advertise_routes.push(net.trunc());
    }

    let udp = opt_bool(config, "udp", name)?.unwrap_or(true);
    let ipv6 = opt_bool(config, "ipv6", name)?.unwrap_or(true);
    let accept_routes = opt_bool(config, "accept-routes", name)?.unwrap_or(true);
    let magic_dns = opt_bool(config, "magic-dns", name)?.unwrap_or(true);
    let accept_search_domain = opt_bool(config, "accept-search-domain", name)?.unwrap_or(true);
    let inbound = opt_bool(config, "inbound", name)?.unwrap_or(false);
    let on_demand = opt_bool(config, "on-demand", name)?.unwrap_or(false);
    let skip_cert_verify = opt_bool(config, "skip-cert-verify", name)?.unwrap_or(false);
    let allow_loopback_endpoints =
        opt_bool(config, "allow-loopback-endpoints", name)?.unwrap_or(false);

    let exit_node = opt_string(config, "exit-node", name)?.unwrap_or_default();
    let exit_node_allow_lan_access =
        opt_bool(config, "exit-node-allow-lan-access", name)?.unwrap_or(false);
    let advertise_exit_node = opt_bool(config, "advertise-exit-node", name)?.unwrap_or(false);
    let allow_inbound_lan = opt_bool(config, "allow-inbound-lan", name)?.unwrap_or(false);
    let allow_inbound_loopback = opt_bool(config, "allow-inbound-loopback", name)?.unwrap_or(false);

    Ok(TailscaleConfig {
        name: name.to_owned(),
        state_file,
        control_url,
        auth_key,
        oauth_client_secret,
        hostname,
        ephemeral,
        advertise_tags,
        listen_port,
        mtu,
        udp,
        ipv6,
        accept_routes,
        magic_dns,
        accept_search_domain,
        inbound,
        on_demand,
        skip_cert_verify,
        allow_loopback_endpoints,
        node_dialer_opts: node_opts,
        detour_chain_names,
        prefs: TailscaleMutablePrefs {
            exit_node,
            exit_node_allow_lan_access,
            advertise_routes,
            advertise_exit_node,
            allow_inbound_lan,
            allow_inbound_loopback,
        },
    })
}

/// Standalone `parse_proxy` / `parse_proxy_with_dialer` constructor (no global
/// registry mutation, zero disk/network I/O).
#[cfg(feature = "tailscale")]
pub(super) fn parse_tailscale_standalone(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    dialer: &Arc<dyn TcpDialer>,
    node_opts: NodeDialerOpts,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<Arc<dyn Proxy>, StaticProxyError> {
    let base_detour = config
        .get("dialer-proxy")
        .and_then(serde_json::Value::as_str)
        .map_or("", str::trim)
        .to_owned();
    let detours = [base_detour.clone(), base_detour, String::new()];
    let cfg = parse_tailscale_config(name, config, node_opts.clone(), detours, None)
        .map_err(StaticProxyError::unchainable)?;
    let direct: Arc<dyn TcpDialer> = Arc::new(DirectDialer);
    let dialers = TailscaleDialers {
        control: Arc::clone(dialer),
        derp: Arc::clone(dialer),
        wg: direct,
    };
    let node = TailscaleNode::new(cfg, dialers).map_err(StaticProxyError::unchainable)?;
    let mut adapter = TailscaleAdapter::new(node);
    if let Some(cell) = dns_cell {
        adapter = adapter.with_destination_dns_cell(Arc::clone(cell));
    }
    Ok(wrap_leaf(Box::new(adapter), node_opts, dialer))
}

/// Config-layer builder supporting 3-way split dialers (`control-dialer-proxy`,
/// `derp-dialer-proxy`, `wg-dialer-proxy`), candidate `TailscaleRegistry`
/// registration, and transactional live `TailscaleNode` reuse on hot-reload.
#[cfg(feature = "tailscale")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_tailscale_for_layer(
    name: &str,
    config: &HashMap<String, serde_json::Value>,
    base_dialer: &Arc<dyn TcpDialer>,
    split_dialers: [Option<Arc<dyn TcpDialer>>; 3],
    detour_chain_names: [String; 3],
    base_dir: Option<&Path>,
    candidate_registry: &TailscaleRegistry,
    allow_live_reuse: bool,
    dns_cell: Option<&meow_dns::DnsOutboundCell>,
) -> std::result::Result<BuiltTailscaleLeaf, StaticProxyError> {
    let node_opts =
        super::parse_node_dialer_opts(config, name).map_err(StaticProxyError::unchainable)?;
    let cfg = parse_tailscale_config(
        name,
        config,
        node_opts.clone(),
        detour_chain_names,
        base_dir,
    )
    .map_err(StaticProxyError::unchainable)?;

    let control_ep = meow_proxy::tailscale::control::ControlEndpoint::parse(&cfg.control_url)
        .map_err(StaticProxyError::unchainable)?;
    let fp = cfg.identity_fingerprint_with_url(&control_ep.canonical_url);

    let reused_node: Option<Arc<TailscaleNode>> = if allow_live_reuse {
        meow_common::active_tailscale_registry()
            .get_matching(name, &fp)
            .and_then(|handle| {
                let any_arc: Arc<dyn std::any::Any + Send + Sync> = handle;
                Arc::downcast::<TailscaleNode>(any_arc).ok()
            })
    } else {
        None
    };

    let [ctrl_override, derp_override, wg_override] = split_dialers;
    let first_proxy_dialer = if base_dialer.is_proxy() {
        Some(Arc::clone(base_dialer))
    } else {
        ctrl_override
            .as_ref()
            .filter(|d| d.is_proxy())
            .cloned()
            .or_else(|| derp_override.as_ref().filter(|d| d.is_proxy()).cloned())
            .or_else(|| wg_override.as_ref().filter(|d| d.is_proxy()).cloned())
    };

    let (node, on_commit): (Arc<TailscaleNode>, Option<TailscaleCommitHook>) =
        if let Some(existing) = reused_node {
            let commit_target = Arc::clone(&existing);
            let next_cfg = cfg;
            let hook: TailscaleCommitHook = Box::new(move || {
                commit_target.apply_reloaded_config_sync(&next_cfg);
            });
            (existing, Some(hook))
        } else {
            let direct: Arc<dyn TcpDialer> = Arc::new(DirectDialer);
            let dialers = TailscaleDialers {
                control: ctrl_override.unwrap_or_else(|| Arc::clone(base_dialer)),
                derp: derp_override.unwrap_or_else(|| Arc::clone(base_dialer)),
                wg: wg_override.unwrap_or(direct),
            };
            let route_handle = candidate_registry.route_handle_for(name);
            let fresh = TailscaleNode::with_route_handle(cfg, dialers, route_handle)
                .map_err(StaticProxyError::unchainable)?;
            (fresh, None)
        };

    let ctrl_handle: Arc<dyn TailscaleControlHandle> = Arc::clone(&node) as _;
    let _ = candidate_registry.upsert(Arc::clone(&ctrl_handle));

    let direct_hop: Arc<dyn TcpDialer> = Arc::new(DirectDialer);
    let hop_dialer = first_proxy_dialer.as_ref().unwrap_or(&direct_hop);
    let mut adapter = TailscaleAdapter::new(node);
    if let Some(cell) = dns_cell {
        adapter = adapter.with_destination_dns_cell(Arc::clone(cell));
    }
    let proxy = wrap_leaf(Box::new(adapter), node_opts, hop_dialer);
    Ok((proxy, ctrl_handle, on_commit))
}
