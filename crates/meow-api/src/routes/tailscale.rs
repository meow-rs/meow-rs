//! REST API handlers (`/tailscale/*`) and per-[`meow_tunnel::Tunnel`] generation-keyed
//! runtime lifecycle supervisor for Tailscale nodes and inbound AnyIP
//! responders.

#[cfg(not(feature = "tailscale"))]
pub fn commit_tailscale_generation(
    _tunnel: &meow_tunnel::Tunnel,
    _raw: &meow_config::raw::RawConfig,
    _staged: meow_common::StagedTailscaleNodes,
) {
}

#[cfg(not(feature = "tailscale"))]
pub async fn shutdown_tailscale_runtime(_tunnel: &meow_tunnel::Tunnel) {}

#[cfg(feature = "tailscale")]
mod enabled {
    #[cfg(feature = "listener-tailscale")]
    use std::collections::HashMap;
    use std::sync::Arc;

    use axum::{
        extract::{Path, State},
        http::StatusCode,
        response::{IntoResponse, Json, Response},
    };
    use meow_common::{
        StagedTailscaleNodes, TailscaleControlHandle, TailscaleExitNodeRequest,
        TailscalePingRequest, TailscaleRegistry,
    };
    use meow_config::raw::RawConfig;
    use meow_tunnel::Tunnel;
    use serde_json::json;
    use tracing::warn;

    use super::super::{msg_err, AppState};

    fn lookup_node(
        registry: &TailscaleRegistry,
        name: &str,
    ) -> Result<Arc<dyn TailscaleControlHandle>, Box<Response>> {
        registry.get(name).ok_or_else(|| {
            Box::new(msg_err(
                StatusCode::NOT_FOUND,
                &format!("tailscale node '{name}' not found"),
            ))
        })
    }

    /// `GET /tailscale` — list summaries of all active Tailscale nodes.
    pub async fn list_nodes(State(state): State<Arc<AppState>>) -> Response {
        let nodes = state.tunnel.tailscale_registry().list_summaries();
        Json(json!({ "nodes": nodes })).into_response()
    }

    /// `GET /tailscale/{name}` — detailed status and peer table for one node.
    pub async fn get_node(
        State(state): State<Arc<AppState>>,
        Path(name): Path<String>,
    ) -> Response {
        match lookup_node(state.tunnel.tailscale_registry(), &name) {
            Ok(node) => Json(node.detail()).into_response(),
            Err(resp) => *resp,
        }
    }

    /// `POST /tailscale/{name}/login` — trigger interactive login / return `auth_url`.
    pub async fn login_node(
        State(state): State<Arc<AppState>>,
        Path(name): Path<String>,
    ) -> Response {
        let node = match lookup_node(state.tunnel.tailscale_registry(), &name) {
            Ok(n) => n,
            Err(resp) => return *resp,
        };
        match node.login().await {
            Ok(resp) => Json(resp).into_response(),
            Err(e) => msg_err(StatusCode::BAD_GATEWAY, &e),
        }
    }

    /// `POST /tailscale/{name}/logout` — expire/rotate node key and disconnect.
    pub async fn logout_node(
        State(state): State<Arc<AppState>>,
        Path(name): Path<String>,
    ) -> Response {
        let node = match lookup_node(state.tunnel.tailscale_registry(), &name) {
            Ok(n) => n,
            Err(resp) => return *resp,
        };
        match node.logout().await {
            Ok(resp) => Json(resp).into_response(),
            Err(e) => msg_err(StatusCode::BAD_GATEWAY, &e),
        }
    }

    /// `PUT /tailscale/{name}/exit-node` — switch or clear (`""`) the active exit node.
    pub async fn put_exit_node(
        State(state): State<Arc<AppState>>,
        Path(name): Path<String>,
        Json(req): Json<TailscaleExitNodeRequest>,
    ) -> Response {
        let node = match lookup_node(state.tunnel.tailscale_registry(), &name) {
            Ok(n) => n,
            Err(resp) => return *resp,
        };
        match node.set_exit_node(req.exit_node.trim()).await {
            Ok(summary) => Json(summary).into_response(),
            Err(e) => msg_err(StatusCode::BAD_REQUEST, &e),
        }
    }

    /// `POST /tailscale/{name}/ping` — send a DISCO ping to a peer IP or hostname.
    pub async fn ping_peer(
        State(state): State<Arc<AppState>>,
        Path(name): Path<String>,
        Json(req): Json<TailscalePingRequest>,
    ) -> Response {
        let node = match lookup_node(state.tunnel.tailscale_registry(), &name) {
            Ok(n) => n,
            Err(resp) => return *resp,
        };
        let target = req.target.trim();
        if target.is_empty() {
            return msg_err(StatusCode::BAD_REQUEST, "ping target must not be empty");
        }
        match node.ping(target).await {
            Ok(res) => Json(res).into_response(),
            Err(e) if e.contains("timed out") => msg_err(StatusCode::GATEWAY_TIMEOUT, &e),
            Err(e) => msg_err(StatusCode::BAD_GATEWAY, &e),
        }
    }

    #[cfg(feature = "listener-tailscale")]
    #[derive(Clone, PartialEq, Eq)]
    struct InboundResponderKey {
        fingerprint: [u8; 32],
        listener_name: String,
        mtu: u16,
        udp: bool,
        udp_timeout: u64,
        max_connections: usize,
        route_override: Option<Arc<meow_common::InboundRouteOverride>>,
    }

    #[cfg(feature = "listener-tailscale")]
    struct ActiveInboundResponder {
        key: InboundResponderKey,
        handle: Arc<dyn TailscaleControlHandle>,
        guard: meow_listener::TailscaleListenerGuard,
    }

    #[cfg(feature = "listener-tailscale")]
    type InboundResponderMap = HashMap<String, ActiveInboundResponder>;

    #[cfg(feature = "listener-tailscale")]
    fn with_active_inbounds<R>(
        tunnel: &Tunnel,
        f: impl FnOnce(&mut InboundResponderMap) -> R,
    ) -> R {
        let mut slot = tunnel.tailscale_inbounds().lock();
        let boxed = slot.get_or_insert_with(|| Box::new(InboundResponderMap::new()));
        let map = boxed
            .downcast_mut::<InboundResponderMap>()
            .expect("Tunnel::tailscale_inbounds owns InboundResponderMap");
        f(map)
    }

    #[cfg(feature = "listener-tailscale")]
    fn reconcile_inbound_responders(tunnel: &Tunnel, raw: &RawConfig) {
        let registry = tunnel.tailscale_registry();
        let sniffer = meow_config::sniffer_config_from_raw(raw)
            .ok()
            .map(|cfg| Arc::new(meow_listener::SnifferRuntime::new(cfg)));

        let global_max_conns = raw.max_connections.unwrap_or(256);
        let mut desired: HashMap<String, (InboundResponderKey, Arc<dyn TailscaleControlHandle>)> =
            HashMap::new();

        if let Ok(named_list) = meow_config::resolve_named_listeners(raw) {
            for nl in named_list {
                if let meow_config::ListenerSpec::Tailscale(ts_cfg) = nl.spec {
                    if let Some(handle) = registry.get(&ts_cfg.proxy_node) {
                        let key = InboundResponderKey {
                            fingerprint: handle.identity_fingerprint(),
                            listener_name: nl.name,
                            mtu: ts_cfg.mtu,
                            udp: ts_cfg.udp,
                            udp_timeout: ts_cfg.udp_timeout,
                            max_connections: nl.max_connections,
                            route_override: nl.route_override.map(Arc::new),
                        };
                        desired.insert(ts_cfg.proxy_node, (key, handle));
                    }
                }
            }
        }

        for summary in registry.list_summaries() {
            if desired.contains_key(&summary.name) {
                continue;
            }
            if let Some(handle) = registry.get(&summary.name) {
                if let Some((mtu, udp)) = handle.inline_inbound_config() {
                    let key = InboundResponderKey {
                        fingerprint: handle.identity_fingerprint(),
                        listener_name: summary.name.clone(),
                        mtu,
                        udp,
                        udp_timeout: 300,
                        max_connections: global_max_conns,
                        route_override: None,
                    };
                    desired.insert(summary.name, (key, handle));
                }
            }
        }

        let retired_guards = with_active_inbounds(tunnel, |active| {
            let mut retired = Vec::new();
            let stale_keys: Vec<String> = active
                .iter()
                .filter_map(|(node_name, entry)| match desired.get(node_name) {
                    Some((want_key, want_handle))
                        if &entry.key == want_key && Arc::ptr_eq(&entry.handle, want_handle) =>
                    {
                        None
                    }
                    _ => Some(node_name.clone()),
                })
                .collect();

            for node_name in stale_keys {
                if let Some(old) = active.remove(&node_name) {
                    old.handle.detach_inbound();
                    retired.push(old.guard);
                }
            }

            for (node_name, (want_key, handle)) in desired {
                if active.contains_key(&node_name) {
                    continue;
                }
                let spec = meow_listener::TailscaleListenerSpec {
                    mtu: want_key.mtu,
                    udp: want_key.udp,
                    udp_timeout: std::time::Duration::from_secs(want_key.udp_timeout),
                };
                let listener = meow_listener::TailscaleListener::new(
                    tunnel.clone(),
                    Arc::clone(&handle),
                    spec,
                )
                .with_name(want_key.listener_name.clone())
                .with_max_connections(want_key.max_connections)
                .with_sniffer(sniffer.clone())
                .with_route_override(want_key.route_override.clone());

                match listener.spawn() {
                    Ok(guard) => {
                        active.insert(
                            node_name,
                            ActiveInboundResponder {
                                key: want_key,
                                handle,
                                guard,
                            },
                        );
                    }
                    Err(e) => {
                        warn!(
                            "tailscale listener '{}': failed to attach inbound responder: {e}",
                            want_key.listener_name
                        );
                    }
                }
            }
            retired
        });

        if !retired_guards.is_empty() {
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn_blocking(move || drop(retired_guards));
            } else {
                drop(retired_guards);
            }
        }
    }

    /// Commit a staged Tailscale node generation into `tunnel.tailscale_registry()`,
    /// reconcile inbound AnyIP responders, eagerly start non-`on-demand` nodes, and
    /// asynchronously shut down retired nodes.
    pub fn commit_tailscale_generation(
        tunnel: &Tunnel,
        raw: &RawConfig,
        staged: StagedTailscaleNodes,
    ) {
        #[cfg(not(feature = "listener-tailscale"))]
        let _ = raw;

        let registry = tunnel.tailscale_registry();
        let retired = staged.commit_into(registry);

        #[cfg(feature = "listener-tailscale")]
        reconcile_inbound_responders(tunnel, raw);

        let eager_nodes: Vec<Arc<dyn TailscaleControlHandle>> = registry
            .list_summaries()
            .into_iter()
            .filter_map(|s| registry.get(&s.name))
            .filter(|n| !n.is_on_demand())
            .collect();

        if eager_nodes.is_empty() && retired.is_empty() {
            return;
        }

        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                for old in retired {
                    old.shutdown().await;
                }
                for node in eager_nodes {
                    if let Err(e) = node.start_background().await {
                        warn!(
                            "tailscale '{}': background startup deferred: {e}",
                            node.name()
                        );
                    }
                }
            });
        }
    }

    /// Stop all active Tailscale inbound responder actors and shut down every
    /// registered `TailscaleNode` on `tunnel` cleanly before daemon exit.
    pub async fn shutdown_tailscale_runtime(tunnel: &Tunnel) {
        #[cfg(feature = "listener-tailscale")]
        {
            let guards: Vec<meow_listener::TailscaleListenerGuard> =
                with_active_inbounds(tunnel, |active| {
                    active
                        .drain()
                        .map(|(_, entry)| {
                            entry.handle.detach_inbound();
                            entry.guard
                        })
                        .collect()
                });
            if !guards.is_empty() {
                let _ = tokio::task::spawn_blocking(move || drop(guards)).await;
            }
        }

        let nodes = tunnel.tailscale_registry().reconcile(Vec::new());
        for node in nodes {
            node.shutdown().await;
        }
    }
}

#[cfg(feature = "tailscale")]
pub use enabled::*;
