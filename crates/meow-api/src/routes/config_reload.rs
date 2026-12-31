use super::*;

// PUT /configs diverges from upstream: `payload` must be base64, and YAML syntax errors always 400 even with force=true.

/// Spawns TUN and awaits readiness using the candidate `setup_resolver` (not yet live).
#[cfg(feature = "listener-tun")]
pub(super) async fn spawn_tun_from_raw(
    tunnel: &Tunnel,
    raw: &RawConfig,
    binding: Option<OutboundBinding>,
    setup_resolver: &meow_dns::Resolver,
) -> Result<Option<meow_tunnel::TunHandle>, String> {
    let tun_cfg = match meow_config::parse_tun_config_with_dns(
        raw.tun.as_ref(),
        raw.max_connections,
        raw.dns.as_ref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            return Err(format!("tun config parse error: {e}"));
        }
    };
    if !tun_cfg.enable {
        return Ok(None);
    }

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut listener = TunListener::new(
        tunnel.clone(),
        crate::tun_config_to_listener_config(&tun_cfg),
        "meow-tun".to_string(),
    )
    .with_readiness_signal(ready_tx)
    .with_tcp_dns_hijack(tun_cfg.dns_hijack)
    .with_setup_resolver(Some(setup_resolver));
    let sniffer_cfg = match meow_config::sniffer_config_from_raw(raw) {
        Ok(c) => c,
        Err(e) => {
            return Err(format!("sniffer config parse error: {e}"));
        }
    };
    listener = listener.with_sniffer(Arc::new(meow_listener::SnifferRuntime::new(sniffer_cfg)));
    if let Some(binding) = binding {
        listener = listener.with_outbound_binding(binding);
    }

    let handle = tokio::spawn(async move {
        if let Err(e) = listener.run().await {
            tracing::error!("TUN listener error: {e}");
        }
    });

    let (core_done, udp_flows) =
        match tokio::time::timeout(crate::TUN_STARTUP_TIMEOUT, ready_rx).await {
            Ok(Ok(meow_listener::TunReady::Ready {
                core_done,
                udp_flows,
            })) => (core_done, udp_flows),
            Ok(Ok(meow_listener::TunReady::Failed(msg))) => {
                tracing::error!(
                    "TUN listener failed to start: {msg} \
                 (check permissions / admin / CAP_NET_ADMIN)"
                );
                handle.abort();
                // Reap before returning so rollback commits after the device is actually gone.
                let _ = handle.await;
                return Err(msg);
            }
            Ok(Err(_)) => {
                tracing::error!("TUN listener readiness signal dropped unexpectedly");
                handle.abort();
                let _ = handle.await;
                return Err("TUN listener readiness signal dropped unexpectedly".into());
            }
            Err(_) => {
                let msg = format!(
                    "TUN listener startup timed out after {} s",
                    crate::TUN_STARTUP_TIMEOUT.as_secs()
                );
                tracing::error!("{msg}");
                handle.abort();
                let _ = handle.await;
                return Err(msg);
            }
        };

    Ok(Some(meow_tunnel::TunHandle {
        task: handle,
        owner: meow_tunnel::TunOwner::TopLevel,
        core_done: Some(core_done),
        udp_flows,
    }))
}

#[cfg(not(feature = "listener-tun"))]
pub(super) async fn spawn_tun_from_raw(
    _tunnel: &Tunnel,
    raw: &RawConfig,
    _binding: Option<OutboundBinding>,
    _setup_resolver: &meow_dns::Resolver,
) -> Result<Option<meow_tunnel::TunHandle>, String> {
    if raw.tun.as_ref().is_some_and(|t| t.enable) {
        // Return Err so off->on reconcile rolls `tun.enable` back instead of claiming TUN is active.
        return Err("this build lacks the 'listener-tun' feature".into());
    }
    Ok(None)
}

pub fn tun_fake_ip_changed(prior: &meow_dns::Resolver, current: &meow_dns::Resolver) -> bool {
    prior.fake_ip_v4_net() != current.fake_ip_v4_net()
        || prior.fake_ip_v4_gateway() != current.fake_ip_v4_gateway()
        || prior.fake_ip_v6_net() != current.fake_ip_v6_net()
}

/// Mirrors `TunListener::run_inner`'s Windows `local_dns::bind` gate for `:53` handoff detection.
#[cfg(feature = "listener-tun")]
pub(super) fn tun_wants_local_dns_bind(
    raw: &RawConfig,
    setup_resolver: &meow_dns::Resolver,
) -> bool {
    let Ok(tun_cfg) = meow_config::parse_tun_config_with_dns(
        raw.tun.as_ref(),
        raw.max_connections,
        raw.dns.as_ref(),
    ) else {
        return false;
    };
    tun_cfg.dns_hijack && tun_cfg.auto_route && setup_resolver.fake_ip_v4_gateway().is_some()
}

#[cfg(not(feature = "listener-tun"))]
pub(super) fn tun_wants_local_dns_bind(
    _raw: &RawConfig,
    _setup_resolver: &meow_dns::Resolver,
) -> bool {
    false
}

/// Pre-built state published synchronously inside a single `raw_config` write lock (no `.await`s).
#[derive(Default)]
pub(super) struct PendingPublish {
    pub(super) routing: Option<PendingRouting>,
    pub(super) dns: Option<meow_config::DnsConfig>,
    pub(super) lan_acl: Option<Arc<meow_common::LanAcl>>,
}

pub(super) struct PendingRouting {
    pub(super) https: meow_common::conn::HttpsPolicy,
    pub(super) proxies: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    pub(super) rules: Vec<Box<dyn meow_common::Rule>>,
    pub(super) sub_rules: meow_config::sub_rules_parser::SubRuleBlocks,
    pub(super) dialer_registry: meow_proxy::dialer::ProxyRegistry,
    pub(super) rule_providers: HashMap<String, Arc<RuleProvider>>,
    pub(super) proxy_providers: HashMap<String, Arc<ProxyProvider>>,
    pub(super) dropped_providers: meow_config::DroppedProviders,
    pub(super) connection_notes: bool,
    pub(super) nftset: Option<meow_common::nftset::NftsetConfig>,
    pub(super) tcp_idle_timeout: Option<Duration>,
    /// Committed with the route epoch flip before new group writers go live.
    pub(super) store_selected: bool,
    pub(super) strict: bool,
    pub(super) raw_proxy_providers: Option<HashMap<String, meow_config::raw::RawProxyProvider>>,
    pub(super) tailscale_nodes: meow_common::StagedTailscaleNodes,
    pub(super) install: RouteInstall,
}

pub(super) enum RouteInstall {
    KeepTrackedTcp,
    CancelTrackedTcp { mode: Option<TunnelMode> },
}

pub(super) struct PublishReceipt {
    pub(super) dropped: usize,
    pub(super) tun: Result<(), String>,
}

/// Runs `work` on a spawned task while holding `CONFIG_MUTATION` so client disconnect cannot cancel mid-commit.
pub(super) async fn run_owned_mutation<T, Fut>(
    state: &Arc<AppState>,
    lane: tokio::sync::MutexGuard<'static, ()>,
    work: impl FnOnce(Arc<AppState>) -> Fut + Send + 'static,
) -> (tokio::sync::MutexGuard<'static, ()>, T)
where
    Fut: Future<Output = T> + Send,
    T: Send + 'static,
{
    let state = Arc::clone(state);
    let task = tokio::spawn(async move { (lane, work(state).await) });
    task.await.expect("config commit task panicked")
}

/// Atomically commits `candidate` and reconciles TUN; `preinstalled` is adopted on spawn or dropped to restore the prior binding, and `rollback_doc` (PATCH) reverts non-TUN fields if TUN spawn fails.
pub(super) async fn swap_config_and_reconcile_tun(
    state: &Arc<AppState>,
    mut candidate: RawConfig,
    publish: PendingPublish,
    prior_resolver: Arc<meow_dns::Resolver>,
    mut preinstalled: PreinstalledBinding,
    tracked_tcp: TrackedTcp,
    rollback_doc: Option<RawConfig>,
) -> Result<PublishReceipt, (StatusCode, String)> {
    debug_assert!(
        CONFIG_MUTATION.try_lock().is_err(),
        "caller must hold the CONFIG_MUTATION lane"
    );
    let new_enable = candidate.tun.as_ref().is_some_and(|t| t.enable);
    // Nothing inside this block may .await; all fallible awaits settle before commit.
    let (
        old_enable,
        tun_changed,
        specs,
        new_log_level,
        logbook_enable,
        geo_schedule_changed,
        controller_changed,
        listeners_changed,
    ) = {
        let guard = state.raw_config.read();
        let old = guard.tun.as_ref().is_some_and(|t| t.enable);
        // Semantic diff of parsed TunConfigs so no-op respellings or ignored fields don't restart TUN.
        let tun_changed = tun_reconcile_differs(&guard, &candidate);
        let specs = meow_config::extract_health_check_specs_with_default(
            candidate.proxy_groups.as_deref().unwrap_or(&[]),
            meow_config::effective_health_check_lazy(candidate.health_check_lazy),
        );
        // Gated on change so warm mutations (which clone raw_config) don't clobber a RUST_LOG override.
        let new_log_level =
            (guard.log_level != candidate.log_level).then(|| candidate.log_level.clone());
        let logbook_enable = meow_config::raw::RawLogbook::enabled(candidate.logbook.as_ref());
        let geo_schedule_changed = meow_config::geodata::update_schedule(&guard)
            != meow_config::geodata::update_schedule(&candidate);
        let controller_changed = guard.external_controller != candidate.external_controller
            || guard.external_controller_tls != candidate.external_controller_tls
            || guard.external_controller_unix != candidate.external_controller_unix
            || guard.external_controller_pipe != candidate.external_controller_pipe
            || guard.external_controller_cors != candidate.external_controller_cors
            || guard.tls != candidate.tls;
        // Compare resolved listeners + keepalive posture so inherited defaults (allow-lan, sniffer, etc.) still warn.
        let listeners_changed = {
            let effective_keepalive = |raw: &meow_config::raw::RawConfig| {
                raw.tcp_keepalive.unwrap_or(true).then(|| {
                    (
                        raw.tcp_keepalive_idle
                            .unwrap_or(meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_IDLE_SECS),
                        raw.tcp_keepalive_interval
                            .unwrap_or(meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS),
                        raw.tcp_keepalive_probes
                            .unwrap_or(meow_common::tcp_opts::DEFAULT_TCP_KEEPALIVE_PROBES),
                    )
                })
            };
            let has_top_level_tcp_inbound = |raw: &meow_config::raw::RawConfig| {
                raw.port.unwrap_or(0) != 0
                    || raw.socks_port.unwrap_or(0) != 0
                    || raw.mixed_port.unwrap_or(0) != 0
                    || raw.redir_port.unwrap_or(0) != 0
                    || raw.tproxy_port.unwrap_or(0) != 0
            };
            let projection = |raw: &meow_config::raw::RawConfig| {
                let mut list = meow_config::resolve_named_listeners(raw).ok()?;
                if cfg!(feature = "listener-tailscale") {
                    list.retain(|l| !matches!(l.spec, meow_config::ListenerSpec::Tailscale(_)));
                }
                let has_tcp_listener = has_top_level_tcp_inbound(raw)
                    || list.iter().any(|l| {
                        !matches!(
                            l.spec,
                            meow_config::ListenerSpec::WireGuard(_)
                                | meow_config::ListenerSpec::Tun(_)
                                | meow_config::ListenerSpec::Tailscale(_)
                        )
                    });
                let keepalive = has_tcp_listener.then(|| effective_keepalive(raw));
                Some((list, keepalive))
            };
            projection(&guard) != projection(&candidate)
        };
        (
            old,
            tun_changed,
            specs,
            new_log_level,
            logbook_enable,
            geo_schedule_changed,
            controller_changed,
            listeners_changed,
        )
    };

    // Compare against prior_resolver/publish.dns because the candidate resolver is not installed yet.
    let fake_ip_changed = publish
        .dns
        .as_ref()
        .is_some_and(|dns| tun_fake_ip_changed(&prior_resolver, &dns.resolver));
    let setup_resolver = publish
        .dns
        .as_ref()
        .map_or_else(|| state.tunnel.resolver(), |dns| Arc::clone(&dns.resolver));

    // Check actual pools even if a forced reload kept the old resolver.
    let tun_will_spawn = new_enable && (!old_enable || fake_ip_changed || tun_changed);
    if tun_will_spawn
        && candidate
            .tun
            .as_ref()
            .is_some_and(|t| t.route_exclude_address.is_some())
    {
        if let Ok(tun) = meow_config::parse_tun_config(
            candidate.tun.as_ref(),
            candidate.max_connections,
            candidate.fake_ip_range(),
        ) {
            tun.check_resolver_exclusions(&setup_resolver)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("tun config error: {e}")))?;
        }
    }

    // Bind dns.listen before touching TUN or committing so bind failures abort cleanly.
    let dns_plan = match &publish.dns {
        Some(dns) => Some(plan_dns_listen(&state.dns_server, dns).await),
        None => None,
    };
    if let Some(DnsListenPlan::BindFailed { addr, error }) = dns_plan {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            format!("dns.listen {addr} bind failed: {error}"),
        ));
    }

    // On Windows, drain a retiring/moving standalone :53 socket before spawning TUN so local_dns::bind doesn't EADDRINUSE.
    let windows_local_dns =
        cfg!(target_os = "windows") && tun_wants_local_dns_bind(&candidate, &setup_resolver);
    let held_listen = state.dns_server.read().as_ref().map(|h| h.listen);
    if dns_retire_conflicts_with_tun_bind(&dns_plan, tun_will_spawn, windows_local_dns, held_listen)
    {
        release_standalone_dns_for_tun(&state.dns_server).await;
    }

    let mut tun_handle: Option<meow_tunnel::TunHandle> = None;
    let mut adopted_binding: Option<bool> = None;
    let tun_result = if old_enable == new_enable {
        // No has_tun() gate: dead-but-enabled listeners also attempt respawn (and roll back on failure).
        if old_enable && (fake_ip_changed || tun_changed) {
            state.tunnel.stop_tun().await;
            let binding = preinstalled.take_binding();
            let adopted = binding.is_some();
            match spawn_tun_from_raw(&state.tunnel, &candidate, binding, setup_resolver.as_ref())
                .await
            {
                Ok(Some(handle)) => {
                    tun_handle = Some(handle);
                    adopted_binding = adopted.then(|| preinstalled.interface_changed());
                    info!(
                        fake_ip_changed,
                        tun_changed, "TUN listener restarted via config reload"
                    );
                    Ok(())
                }
                Ok(None) => {
                    warn!("TUN listener restart returned no handle (config rolled back)");
                    if let Some(ref mut tun) = candidate.tun {
                        tun.enable = false;
                    }
                    Err("TUN did not restart and was turned off".into())
                }
                Err(e) => {
                    warn!("TUN listener failed to restart: {e} (config rolled back)");
                    let message = format!("TUN failed to restart and was turned off: {e}");
                    tun_failed(message.clone());
                    if let Some(ref mut tun) = candidate.tun {
                        tun.enable = false;
                    }
                    Err(message)
                }
            }
        } else {
            Ok(())
        }
    } else if new_enable {
        // Stop any lingering handle first so a second lwIP core never stacks over a live one.
        state.tunnel.stop_tun().await;
        let binding = preinstalled.take_binding();
        let adopted = binding.is_some();
        match spawn_tun_from_raw(&state.tunnel, &candidate, binding, setup_resolver.as_ref()).await
        {
            Ok(Some(handle)) => {
                tun_handle = Some(handle);
                adopted_binding = adopted.then(|| preinstalled.interface_changed());
                info!("TUN listener started via config reload");
                Ok(())
            }
            Ok(None) => {
                warn!("TUN listener spawn returned no handle on off→on (config rolled back)");
                if let Some(ref mut tun) = candidate.tun {
                    tun.enable = false;
                }
                Err("TUN did not start and was turned off".into())
            }
            Err(e) => {
                warn!("TUN listener failed to start: {e} (config rolled back)");
                let message = format!("TUN failed to start and was turned off: {e}");
                tun_failed(message.clone());
                if let Some(ref mut tun) = candidate.tun {
                    tun.enable = false;
                }
                Err(message)
            }
        }
    } else {
        state.tunnel.stop_tun().await;
        info!("TUN listener stopped via config reload");
        Ok(())
    };

    let final_doc = if tun_result.is_err() {
        rollback_doc
            .map(|mut doc| {
                doc.tun = candidate.tun.take();
                doc
            })
            .unwrap_or(candidate)
    } else {
        candidate
    };
    let keepalive = match meow_config::resolve_outbound_tcp_keepalive(&final_doc) {
        Ok(ka) => Some(ka),
        Err(e) => {
            warn!("outbound keepalive resolution failed at commit: {e}");
            None
        }
    };
    let ntp_resolved = meow_config::resolve_ntp(&final_doc);
    if shutdown_requested() {
        if let Some(handle) = tun_handle {
            state.tunnel.teardown_tun_handle(handle).await;
        }
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "server is shutting down".to_string(),
        ));
    }

    // Synchronous commit point (no .await): installs document, globals, DNS, routes, providers, and TUN together.
    let PendingPublish {
        routing,
        dns,
        lan_acl,
    } = publish;
    let dns = dns.zip(dns_plan);
    let mut dropped = 0;
    {
        let mut guard = state.raw_config.write();
        meow_proxy::health::set_unified_delay(final_doc.unified_delay.unwrap_or(false));
        meow_common::set_routing_mark(final_doc.routing_mark);
        meow_common::set_global_interface_name(final_doc.interface_name.as_deref());
        meow_common::set_global_ua(final_doc.global_ua.as_deref());
        meow_common::dial::set_tcp_concurrent(meow_config::effective_tcp_concurrent(
            final_doc.tcp_concurrent,
        ));
        state
            .tunnel
            .set_process_lookup_mode(final_doc.find_process_mode.unwrap_or_default());
        state
            .tunnel
            .set_allow_inbound_loopback(meow_config::effective_allow_inbound_loopback(
                final_doc.allow_inbound_loopback,
            ));
        state
            .tunnel
            .set_disallow_inbound_private(meow_config::effective_disallow_inbound_private(
                final_doc.disallow_inbound_private,
            ));
        if let Some(lan_acl) = lan_acl {
            *state.lan_acl_slot.write() = lan_acl;
        }
        if let Some(ka) = keepalive {
            meow_common::set_outbound_tcp_keepalive(ka);
        }
        // Install DNS before route swap (so #name upstreams stay valid), but publish respect-rules only after route swap.
        let dns = if let Some((dns, plan)) = dns {
            install_dns_publish(&state.tunnel, &state.dns_server, &dns, plan);
            Some(dns)
        } else {
            None
        };
        if let Some(routing) = routing {
            // Flip selection epoch before route swap exposes new groups.
            state
                .tunnel
                .selection_backing()
                .commit(routing.store_selected);
            dropped = match routing.install {
                RouteInstall::KeepTrackedTcp => {
                    state.tunnel.update_routing_with_https(
                        routing.proxies,
                        routing.rules,
                        routing.sub_rules,
                        routing.dialer_registry,
                        routing.https,
                    );
                    0
                }
                RouteInstall::CancelTrackedTcp { mode } => {
                    let n = state.tunnel.reload_routing_with_https(
                        routing.proxies,
                        routing.rules,
                        routing.sub_rules,
                        mode,
                        routing.dialer_registry,
                        routing.https,
                    );
                    if n > 0 {
                        tracing::warn!(
                            connections_dropped = n,
                            "connection closure requested for cold reload"
                        );
                    }
                    n
                }
            };
            if let Some(dns) = &dns {
                publish_respect_rules(dns, &state.tunnel);
            }
            state.tunnel.set_connection_notes(routing.connection_notes);
            meow_tunnel::nftset::install(&state.tunnel, routing.nftset);
            state.tunnel.set_tcp_idle_timeout(routing.tcp_idle_timeout);
            state
                .rule_provider_refresh
                .commit_registry(&state.rule_providers, routing.rule_providers);
            commit_proxy_providers(
                &state.proxy_providers,
                &routing.proxy_providers,
                routing.strict,
                routing.raw_proxy_providers.as_ref(),
                &state.proxy_provider_refresh,
            );
            routing.dropped_providers.record();
            super::tailscale::commit_tailscale_generation(
                &state.tunnel,
                &final_doc,
                routing.tailscale_nodes,
            );
        } else if let Some(dns) = &dns {
            publish_respect_rules(dns, &state.tunnel);
        }
        // Replaced handle tears down detached since this write-lock section cannot await.
        if let Some(handle) = tun_handle {
            if let Some(prev) = state.tunnel.install_tun_handle(handle) {
                let tunnel = state.tunnel.clone();
                tokio::spawn(async move {
                    tunnel.teardown_tun_handle(prev).await;
                });
            }
        }
        // Flush pre-binding sessions after provider registries commit so member roots resolve.
        if let Some(interface_changed) = adopted_binding {
            outbound_binding_adopted(state, interface_changed, tracked_tcp);
        }
        *guard = final_doc;
        state.tunnel.reconcile_health_checks(&specs);
        // Reconcile NTP last so its worker never dials a half-published commit.
        if let Some(reconcile) = &state.ntp_reconcile {
            match ntp_resolved {
                Ok(cfg) => reconcile(cfg),
                Err(e) => warn!("ntp resolution failed at commit: {e}"),
            }
        }
    }

    if geo_schedule_changed {
        warn!(
            "geodata update schedule changed (geo-auto-update / geo-update-interval / \
             geodata.auto-update*): the running schedule is a startup snapshot — \
             restart meow to apply it"
        );
    }
    if controller_changed {
        warn!(
            "external-controller* / external-controller-cors / tls changed: the \
             controller listener surface is a startup snapshot — restart meow to \
             rebind or re-apply it"
        );
    }
    if listeners_changed {
        warn!(
            "listeners: changed (mixed/socks5/http/tproxy/shadowsocks/wireguard/\
             anytls/tun entries): inbounds are a startup snapshot — restart meow \
             to apply the committed listener set"
        );
    }
    logbook::reconfigure(logbook_enable);

    if let Some(new_log_level) = new_log_level {
        let level = new_log_level.as_deref().unwrap_or("info");
        if crate::log_stream::is_valid_log_level(level) {
            if let Err(e) = crate::log_stream::reload_log_level(level) {
                warn!("failed to apply log-level '{level}': {e}");
            }
        } else {
            warn!(
                "unknown log-level '{level}' in PUT /configs — keeping current \
                 filter (expected one of: debug, info, warning, warn, error, silent)"
            );
        }
    }

    // Hold the mutation lane until SQLite reconfigure finishes so 204 doesn't race the old ledger.
    let ledger = {
        let guard = state.raw_config.read();
        let raw = guard.traffic_ledger.as_ref();
        (
            meow_config::raw::RawTrafficLedger::enabled(raw),
            meow_config::raw::RawTrafficLedger::options(raw),
        )
    };
    let _ = tokio::task::spawn_blocking(move || {
        meow_common::traffic_ledger::reconfigure(ledger.0, ledger.1);
    })
    .await;
    Ok(PublishReceipt {
        dropped,
        tun: tun_result,
    })
}

pub fn tun_failed(message: String) {
    logbook::event(logbook::kind::LISTENER_START, Level::Error, message)
        .subject("tun")
        .record();
}

/// Flushes pre-binding sessions (including unreferenced provider members, collected before locking).
pub(super) fn outbound_binding_adopted(
    state: &AppState,
    interface_changed: bool,
    tracked_tcp: TrackedTcp,
) -> Option<meow_tunnel::OutboundFlush> {
    if !interface_changed {
        return None;
    }
    let provider_members: Vec<Arc<dyn meow_common::Proxy>> = state
        .proxy_providers
        .iter()
        .flat_map(|entry| entry.value().proxies())
        .collect();
    Some(
        state
            .tunnel
            .flush_for_outbound_interface_change(tracked_tcp, provider_members),
    )
}

#[derive(Deserialize)]
pub(super) struct PutConfigsBody {
    path: Option<String>,
    payload: Option<String>,
}

pub(super) const MAX_API_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// Resolves `requested` inside safe roots or an exact canonical match to startup `config_path`, with a uniform error to avoid path-existence oracles.
pub(super) fn resolve_api_config_path(
    requested: &str,
    current_config_path: Option<&str>,
) -> Result<std::path::PathBuf, String> {
    let req_path = std::path::Path::new(requested);
    // Check startup config_path before resolve_home_contained so relative -f paths don't get joined onto home_dir.
    if let Some(current) = current_config_path.filter(|s| !s.is_empty()) {
        if let (Ok(canon_req), Ok(canon_cur)) = (
            std::fs::canonicalize(req_path),
            std::fs::canonicalize(current),
        ) {
            if canon_req == canon_cur {
                return Ok(canon_req);
            }
        }
    }
    if let Ok(resolved) = meow_config::resolve_home_contained(req_path) {
        return Ok(resolved);
    }
    // Re-check canonicalized paths in case home_dir or requested contains symlinks (e.g. macOS /tmp -> /private/tmp).
    if req_path.is_absolute() {
        if let (Ok(canon_req), Ok(canon_home)) = (
            std::fs::canonicalize(req_path),
            std::fs::canonicalize(meow_common::resolved_home_dir()),
        ) {
            if canon_req.starts_with(&canon_home) {
                return Ok(canon_req);
            }
        }
    }
    Err("config path escapes the configured safe roots".to_string())
}

pub(super) fn read_regular_config_file(
    path: &std::path::Path,
) -> Result<(String, [u8; 32]), String> {
    use std::io::Read as _;

    // Pre-stat (avoids FIFO block and gives clean error on Windows dirs), then O_NONBLOCK open + fstat to close TOCTOU.
    let pre_meta = std::fs::metadata(path).map_err(|e| format!("cannot stat config file: {e}"))?;
    if !pre_meta.is_file() {
        return Err("config path must be a regular file".to_string());
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("cannot open config file: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat config file: {e}"))?;
    if !meta.is_file() {
        return Err("config path must be a regular file".to_string());
    }
    let mut bytes = Vec::new();
    file.take(MAX_API_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read config file: {e}"))?;
    if bytes.len() as u64 > MAX_API_CONFIG_BYTES {
        return Err(format!(
            "config file exceeds maximum size of {MAX_API_CONFIG_BYTES} bytes"
        ));
    }
    let sha256 = meow_config::sha256_bytes(&bytes);
    let slice = bytes
        .strip_prefix(b"\xEF\xBB\xBF")
        .unwrap_or(bytes.as_slice());
    std::str::from_utf8(slice)
        .map(|s| (s.to_owned(), sha256))
        .map_err(|_| "config file is not valid UTF-8".to_string())
}

pub(super) fn reject_api_external_plugins(raw: &RawConfig) -> Result<(), String> {
    for node in raw.proxies.as_deref().unwrap_or(&[]) {
        if meow_config::proxy_parser::node_selects_external_plugin(node) {
            let name = node.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let plugin = node.get("plugin").and_then(|v| v.as_str()).unwrap_or("");
            return Err(format!(
                "ss[{name}]: external SIP003 plugin '{plugin}' is not allowed via PUT /configs; \
                 configure external plugins in the local startup config file instead"
            ));
        }
    }
    if let Some(providers) = &raw.proxy_providers {
        for (name, provider) in providers {
            if provider.allow_external_plugin == Some(true) {
                return Err(format!(
                    "proxy-provider '{name}': allow-external-plugin is not allowed via PUT /configs"
                ));
            }
        }
    }
    Ok(())
}

pub(super) async fn put_configs(
    State(state): State<Arc<AppState>>,
    Query(params): Query<HashMap<String, String>>,
    Json(body): Json<PutConfigsBody>,
) -> Response {
    let force = params.get("force").is_some_and(|v| v == "true");

    let current_config_path = state.config_path.clone();
    let parsed = match (body.path, body.payload) {
        (Some(p), _) => {
            tokio::task::spawn_blocking(move || {
                let resolved = resolve_api_config_path(&p, current_config_path.as_deref())?;
                let (yaml, sha256) = read_regular_config_file(&resolved)?;
                let same_backing = current_config_path
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .and_then(|cur| std::fs::canonicalize(cur).ok())
                    .is_some_and(|canon_cur| canon_cur == resolved);
                let raw = meow_config::parse_raw_yaml(&yaml)
                    .map_err(|e| format!("config parse error: {e}"))?;
                Ok((raw, same_backing.then_some(sha256)))
            })
            .await
        }
        (_, Some(b64)) => {
            tokio::task::spawn_blocking(move || {
                use base64::engine::general_purpose::STANDARD;
                use base64::Engine as _;
                let bytes = STANDARD
                    .decode(&b64)
                    .map_err(|_| "payload is not valid base64".to_string())?;
                if bytes.len() as u64 > MAX_API_CONFIG_BYTES {
                    return Err(format!(
                        "payload exceeds maximum size of {MAX_API_CONFIG_BYTES} bytes"
                    ));
                }
                let slice = bytes
                    .strip_prefix(b"\xEF\xBB\xBF")
                    .unwrap_or(bytes.as_slice());
                let yaml = std::str::from_utf8(slice)
                    .map_err(|_| "payload is not valid UTF-8".to_string())?;
                let raw = meow_config::parse_raw_yaml(yaml)
                    .map_err(|e| format!("config parse error: {e}"))?;
                Ok((raw, None))
            })
            .await
        }
        _ => {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                "request body must contain 'path' or 'payload'",
            )
        }
    };

    // YAML syntax errors always 400 even with force=true.
    let (mut raw_config, source_disk_sha256): (RawConfig, Option<[u8; 32]>) = match parsed {
        Ok(Ok(c)) => c,
        Ok(Err(msg)) => return reload_rejected(StatusCode::BAD_REQUEST, &msg),
        Err(join) => {
            return reload_rejected(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("config parse task failed: {join}"),
            )
        }
    };

    let reload_cache_dir = state
        .config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(meow_config::resource_cache_dir_for_config_path);
    if let Err(msg) = reject_api_external_plugins(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    if let Err(e) = meow_config::validate_external_ui_name(raw_config.external_ui_name.as_deref()) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }
    if let Err(e) = meow_config::validate_external_ui_path(
        raw_config.external_ui.as_deref(),
        reload_cache_dir.as_deref(),
    ) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }

    // Reject duplicate subscription names even under force=true (splits contribution tracking and fails next boot).
    {
        let mut seen = std::collections::HashSet::new();
        if raw_config
            .subscriptions
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|s| !seen.insert(s.name.as_str()))
        {
            return reload_rejected(StatusCode::BAD_REQUEST, "duplicate subscription name");
        }
    }

    // Hold mutation lane before ECH pre-resolution so global-route outbound binding covers candidate dials.
    let mutation = CONFIG_MUTATION.lock().await;
    if shutdown_requested() {
        return reload_rejected(StatusCode::SERVICE_UNAVAILABLE, "server is shutting down");
    }
    // Compare YAML fields so startup --secret overrides don't block reloads.
    let secret_changed = {
        let live = state.raw_config.read();
        raw_config.secret.as_deref().unwrap_or_default()
            != live.secret.as_deref().unwrap_or_default()
    };
    if secret_changed {
        return reload_rejected(
            StatusCode::BAD_REQUEST,
            "changing the controller secret requires a restart",
        );
    }

    if let Some(msg) = routing_mark_change_refused(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    if let Some(msg) = named_tun_enable_blocked(&state, &raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    // Unbypassable document-shape gates must run before force fallbacks so malformed config never persists.
    let resolved_lan_acl = match meow_config::resolve_lan_acl(&raw_config) {
        Ok(acl) => Arc::new(acl),
        Err(e) => {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                &format!("lan ACL config error: {e}"),
            );
        }
    };
    let named_listeners = match meow_config::resolve_named_listeners(&raw_config) {
        Ok(named) => named,
        Err(e) => {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                &format!("listeners config error: {e}"),
            )
        }
    };
    // AnyTLS/VLESS/SS missing-feature checks are hard even under force because startup rejects them.
    let gate = state.listener_gate();
    if let Some(l) = named_listeners.iter().find(|l| {
        matches!(
            l.spec,
            meow_config::ListenerSpec::Anytls(_)
                | meow_config::ListenerSpec::Vless(_)
                | meow_config::ListenerSpec::Shadowsocks(_)
        ) && gate(&l.spec).is_some()
    }) {
        let feature = gate(&l.spec).expect("find() already selected a missing feature");
        return reload_rejected(
            StatusCode::BAD_REQUEST,
            &format!(
                "listener '{}' (type {}) requires cargo feature '{feature}', \
                 which this build lacks — refusing to persist a config the next \
                 startup could not serve",
                l.name,
                l.spec.type_name()
            ),
        );
    }
    for l in &named_listeners {
        if let meow_config::ListenerSpec::Vless(cfg) = &l.spec {
            if let Err(e) = meow_config::validate_vless_security_identity(&cfg.security) {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!("listener '{}': invalid vless security: {e}", l.name),
                );
            }
        }
    }
    if let Err(e) = (crate::listener_validator())(&named_listeners) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }
    // Reject listener proxy targets absent from the document even under force (provider members are not valid targets).
    if let Some(msg) = meow_config::listener_proxy_target_shape_err(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    let mut forced: Vec<String> = Vec::new();

    // Local shape/range gates run before ECH network I/O and before force fallbacks.
    let mut disk_parsed_base = source_disk_sha256.map(|_| raw_config.clone());
    let tcp_idle_timeout = match resolve_tcp_idle_timeout(&raw_config) {
        Ok(timeout) => timeout,
        Err(msg) => {
            if force {
                tracing::error!("config reload forced despite {msg}");
                forced.push(msg);
                let running = state.tunnel.inner().tcp_idle_timeout();
                // Normalize to running bound so later warm mutations don't fail re-validating it.
                raw_config.tcp_idle_timeout = Some(running.map_or(0, |d| d.as_secs()));
                running
            } else {
                return reload_rejected(StatusCode::BAD_REQUEST, &msg);
            }
        }
    };

    if let Err(e) = meow_config::resolve_tcp_keepalive(&raw_config) {
        if force {
            tracing::error!("config reload forced despite {e}");
            forced.push(e.to_string());
        } else {
            return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
        }
    }

    if let Err(e) = meow_config::resolve_outbound_tcp_keepalive(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }

    if let Err(e) = meow_config::resolve_ntp(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &format!("ntp config error: {e}"));
    }

    if let Err(e) = meow_config::validate_global_ua(raw_config.global_ua.as_deref()) {
        if force {
            tracing::error!("config reload forced despite {e}");
            forced.push(e.to_string());
            // Normalize invalid global-ua to live value under force so warm mutations don't latch on 400.
            raw_config.global_ua = meow_common::global_ua().map(|ua| ua.to_string());
        } else {
            return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
        }
    }

    if let Err(e) =
        meow_config::geodata::parse_geodata_with_base(&raw_config, reload_cache_dir.as_deref())
    {
        return reload_rejected(
            StatusCode::BAD_REQUEST,
            &format!("geodata config error: {e}"),
        );
    }

    if let Err(e) = meow_config::parse_tun_config_with_dns(
        raw_config.tun.as_ref(),
        raw_config.max_connections,
        raw_config.dns.as_ref(),
    ) {
        if force {
            tracing::error!("config reload forced despite tun config error: {e}");
            forced.push(format!("tun config error: {e}"));
        } else {
            return reload_rejected(StatusCode::BAD_REQUEST, &format!("tun config error: {e}"));
        }
    }

    let preinstalled = preinstall_global_route_binding(
        &raw_config,
        PreinstallScope::Mutation {
            named_tun_running: matches!(
                state.tunnel.tun_owner(),
                Some(meow_tunnel::TunOwner::Named(_))
            ),
        },
    );
    if let Err(e) = meow_config::proxy_parser::check_mux_shape(
        &raw_config,
        raw_config.strict.unwrap_or(false) && !force,
    ) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e);
    }
    if let Some(ps) = raw_config.proxies.as_mut() {
        let dns = raw_config.dns.as_ref();
        if let Err(e) = meow_config::ech_dns::preresolve_ech_with_dns(
            ps,
            raw_config.strict.unwrap_or(false),
            dns,
        )
        .await
        {
            if !force {
                return reload_rejected(StatusCode::BAD_REQUEST, &format!("{e} (strict mode)"));
            }
            tracing::warn!("config reload: {e}; retrying ECH preresolve leniently under force");
            forced.push(e.to_string());
            let _ = meow_config::ech_dns::preresolve_ech_with_dns(ps, false, dns).await;
        }
        if let Some(base) = disk_parsed_base.as_mut() {
            base.proxies = Some(ps.clone());
        }
    }

    // Inherit applied-* only for unchanged (name, url) subscriptions; never trust document-supplied claims.
    let prior_rules = {
        let live = state.raw_config.read();
        let live_subs = live.subscriptions.as_deref().unwrap_or(&[]);
        if let Some(new_subs) = raw_config.subscriptions.as_mut() {
            for new in new_subs.iter_mut() {
                match live_subs
                    .iter()
                    .find(|o| o.name == new.name && o.url == new.url)
                {
                    Some(old) => {
                        new.applied_proxies = old.applied_proxies.clone();
                        new.applied_groups = old.applied_groups.clone();
                        new.applied_rules = old.applied_rules.clone();
                    }
                    None => {
                        new.applied_proxies.clear();
                        new.applied_groups.clear();
                        new.applied_rules.clear();
                    }
                }
            }
        }
        live.rules.clone().unwrap_or_default()
    };
    // Clamp claims to surviving entries and drop ambiguous duplicates so feed leniency doesn't leak.
    meow_config::subscription::reconcile_contribution_claims(&mut raw_config, &prior_rules);

    let module_cache =
        match meow_config::surge_modules::prepare(&mut raw_config, reload_cache_dir.as_deref())
            .await
        {
            Ok(cache) => cache,
            Err(e) => return reload_rejected(StatusCode::BAD_REQUEST, &format!("{e:#}")),
        };

    let resolver_slot = state.tunnel.resolver_slot();
    let providers: std::collections::HashMap<_, _> = state
        .proxy_providers
        .iter()
        .map(|entry| (entry.key().clone(), Arc::clone(entry.value())))
        .collect();
    let cache_dir = state
        .config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(meow_config::resource_cache_dir_for_config_path);
    // If strict rebuild fails and force retries leniently, DNS must parse with the same lenient strictness.
    let mut dns_raw: Option<RawConfig> = None;
    let result = match rebuild_from_raw_runtime_async(
        raw_config.clone(),
        Arc::clone(&resolver_slot),
        providers.clone(),
        cache_dir.clone(),
        state.provider_dialer_registry.clone(),
        state.tunnel.selection_backing(),
        state.tunnel.dns_outbound_cell(),
        state.tunnel.direct_policy_cell(),
        Arc::clone(state.tunnel.tailscale_registry()),
        None,
    )
    .await
    {
        Ok(r) => Some(r),
        Err(e) => {
            if force {
                tracing::error!(
                    "config reload: rebuild failed ({e}); retrying leniently under force"
                );
                // Force never bypasses rule-admission policy; validate independently before lenient retry.
                let admission_raw = raw_config.clone();
                let admission_cache_dir = cache_dir.clone();
                let admission = match tokio::task::spawn_blocking(move || {
                    meow_config::validate_rule_admission_candidate(
                        &admission_raw,
                        admission_cache_dir.as_deref(),
                    )
                })
                .await
                {
                    Ok(admission) => admission,
                    Err(join) => {
                        return reload_rejected(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("rule admission validation task failed: {join}"),
                        );
                    }
                };
                if let Err(rule_err) = admission {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!("forced config violates rule admission policy: {rule_err}"),
                    );
                }
                forced.push(e.to_string());
                let mut lenient = raw_config.clone();
                lenient.strict = Some(false);
                match rebuild_from_raw_runtime_async(
                    lenient.clone(),
                    resolver_slot,
                    providers,
                    cache_dir.clone(),
                    state.provider_dialer_registry.clone(),
                    state.tunnel.selection_backing(),
                    state.tunnel.dns_outbound_cell(),
                    state.tunnel.direct_policy_cell(),
                    Arc::clone(state.tunnel.tailscale_registry()),
                    Some(meow_config::RuleAdmissionOverride {
                        strict: meow_config::effective_rule_strict(raw_config.strict),
                        strict_key_present: raw_config.strict.is_some(),
                    }),
                )
                .await
                {
                    Ok(r) => {
                        dns_raw = Some(lenient);
                        Some(r)
                    }
                    Err(e2) => {
                        tracing::error!(
                            "forced config reload still failed: {e2}; keeping previous routing"
                        );
                        // Lenient build failure on ntp.dialer-proxy or rule admission is authoritative even under force.
                        if e2.chain().any(
                            <dyn std::error::Error + 'static>::is::<
                                meow_config::NtpDialerTargetRejection,
                            >,
                        ) {
                            return reload_rejected(
                                StatusCode::BAD_REQUEST,
                                &format!(
                                    "config validation failed under force, and the failure \
                                     is the candidate's ntp.dialer-proxy gate — a document \
                                     the build itself rejected there cannot be committed \
                                     verbatim: {e2}"
                                ),
                            );
                        }
                        if e2.chain().any(
                            <dyn std::error::Error + 'static>::is::<
                                meow_config::RuleAdmissionRejection,
                            >,
                        ) {
                            return reload_rejected(
                                StatusCode::BAD_REQUEST,
                                &format!(
                                    "config validation failed under force, and the failure                                      is the candidate's rule admission — a document the                                      build itself rejected there cannot be committed                                      verbatim: {e2}"
                                ),
                            );
                        }
                        forced.push(e2.to_string());
                        None
                    }
                }
            } else {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!("config validation error: {e}"),
                );
            }
        }
    };
    let Some(result) = result else {
        // Force fallback keeps prior routing/DNS; reject if candidate changes live-applied policies it can't rebuild.
        let ntp_candidate = {
            let committed = state.raw_config.read();
            if committed.mitm != raw_config.mitm
                || committed.module != raw_config.module
                || committed.script != raw_config.script
            {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    "forced fallback cannot publish module changes without routing",
                );
            }
            // Equal declarations can point to different file contents. Keep
            // the snapshots and refresh timers that belong to the live route.
            raw_config.mitm.clone_from(&committed.mitm);
            raw_config.module.clone_from(&committed.module);
            let profile_changed = meow_config::resolve_profile(&committed)
                != meow_config::resolve_profile(&raw_config);
            let keepalive_changed = match (
                meow_config::resolve_outbound_tcp_keepalive(&committed),
                meow_config::resolve_outbound_tcp_keepalive(&raw_config),
            ) {
                (Ok(old), Ok(new)) => old != new,
                _ => true,
            };
            let ntp_changed = match (
                meow_config::resolve_ntp(&committed),
                meow_config::resolve_ntp(&raw_config),
            ) {
                (Ok(old), Ok(new)) => old.enable.then_some(old) != new.enable.then_some(new),
                _ => true,
            };
            let tun_changed = tun_transition_pending(&committed, &raw_config);
            let fpm_changed = committed.find_process_mode.unwrap_or_default()
                != raw_config.find_process_mode.unwrap_or_default();
            if profile_changed || keepalive_changed || ntp_changed || tun_changed || fpm_changed {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    "config validation failed under force, and the candidate \
                     changes an effective profile/ntp/outbound-keepalive/tun/\
                     find-process-mode policy — the fallback would claim a \
                     switch it cannot apply; fix the defect and retry",
                );
            }
            meow_config::resolve_ntp(&raw_config).ok()
        };
        // Validate structural rules/nodes even under force verbatim fallback so next boot won't hard-fail.
        let stand_ins: meow_rules::RuleSets = raw_config
            .rule_providers
            .as_ref()
            .map(|providers| {
                providers
                    .keys()
                    .map(|name| {
                        let set: Arc<dyn meow_rules::RuleSet> =
                            Arc::from(meow_rules::build_rule_set(
                                meow_rules::RuleSetBehavior::Classical,
                                &[],
                                &meow_rules::ParserContext::empty(),
                            ));
                        (name.clone(), set)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let shape_ctx = meow_rules::ParserContext {
            geoip: Some(Arc::new(meow_rules::country_index::CountryIndex::default())),
            asn: Some(Arc::new(meow_rules::asn_index::AsnIndex::default())),
            geosite: None,
        };
        let empty_sub_map = HashMap::new();
        let shape_blocks = match meow_config::sub_rules_parser::check_sub_rules_shape(
            raw_config.rules.as_deref().unwrap_or(&[]),
            raw_config.sub_rules.as_ref().unwrap_or(&empty_sub_map),
            &stand_ins,
            &shape_ctx,
        ) {
            Ok(blocks) => blocks,
            Err(e) => {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "config validation failed under force, and the candidate's \
                              sub-rules are structurally unsafe to commit verbatim: {e}"
                    ),
                );
            }
        };
        for node in raw_config.proxies.as_deref().unwrap_or(&[]) {
            if node.get("type").and_then(|v| v.as_str()) == Some("rematch") {
                if let Err(e) = meow_config::proxy_parser::check_rematch_node(node) {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "config validation failed under force, and the candidate's \
                             rematch nodes are structurally unsafe to commit verbatim: {e}"
                        ),
                    );
                }
            }
        }
        for node in raw_config.proxies.as_deref().unwrap_or(&[]) {
            if node.get("type").and_then(|v| v.as_str()) == Some("dns") {
                if let Err(e) = meow_config::proxy_parser::check_dns_node(node) {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "config validation failed under force, and the candidate's \
                             dns nodes are structurally unsafe to commit verbatim: {e}"
                        ),
                    );
                }
            }
        }
        let rematch_names =
            meow_config::declared_rematch_names(raw_config.proxies.as_deref().unwrap_or(&[]));
        let dns_names =
            meow_config::declared_dns_names(raw_config.proxies.as_deref().unwrap_or(&[]));
        let non_transport_names =
            |name: &str| rematch_names.contains(name) || dns_names.contains(name);
        match meow_config::declared_dialer_edges(raw_config.proxies.as_deref().unwrap_or(&[])) {
            Ok(edges) => {
                for (_, dialer) in edges {
                    if non_transport_names(dialer.as_str()) {
                        return reload_rejected(
                            StatusCode::BAD_REQUEST,
                            &format!(
                                "config validation failed under force, and the candidate's \
                                 dialer-proxy edges are structurally unsafe to commit verbatim: \
                                 dialer-proxy '{dialer}' is a control/resolver leaf",
                            ),
                        );
                    }
                }
            }
            Err(e) => {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "config validation failed under force, and the candidate's \
                         dialer-proxy edges are structurally unsafe to commit verbatim: {e}"
                    ),
                );
            }
        }
        for group in raw_config.proxy_groups.as_deref().unwrap_or(&[]) {
            if group.group_type != "relay" {
                continue;
            }
            for member in group.proxies.as_deref().unwrap_or(&[]) {
                if non_transport_names(member.as_str()) {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "config validation failed under force, and the candidate's \
                             relay groups are structurally unsafe to commit verbatim: \
                             relay group '{}' member '{member}' is a control/resolver \
                             leaf",
                            group.name,
                        ),
                    );
                }
            }
            if group.include_all_proxies.unwrap_or(false) {
                let leaf = rematch_names.iter().chain(dns_names.iter()).next();
                if let Some(leaf) = leaf {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        &format!(
                            "config validation failed under force, and the candidate's \
                             relay groups are structurally unsafe to commit verbatim: \
                             relay group '{}' include-all-proxies supplies \
                             control/resolver leaf '{leaf}'",
                            group.name,
                        ),
                    );
                }
            }
        }
        for line in raw_config.rules.as_deref().unwrap_or(&[]) {
            if !meow_rules::line_mentions_rematch_name(line) {
                continue;
            }
            if let Err(e) = meow_config::rule_parser::parse_one_rule_or_subrule(
                line,
                &stand_ins,
                &shape_ctx,
                &shape_blocks,
            ) {
                return reload_rejected(
                    StatusCode::BAD_REQUEST,
                    &format!(
                        "config validation failed under force, and the candidate's \
                         REMATCH-NAME rules are structurally unsafe to commit verbatim: {e}"
                    ),
                );
            }
        }
        // Run declared group/NTP checks on blocking pool (reads safe paths).
        {
            let raw = raw_config.clone();
            let dir = cache_dir.clone();
            let checked = tokio::task::spawn_blocking(move || {
                meow_config::check_declared_group_name_conflicts(&raw)?;
                if let Some(ntp) = ntp_candidate {
                    meow_config::check_ntp_dialer_target_declared(&ntp, &raw, dir.as_deref())?;
                }
                Ok::<(), anyhow::Error>(())
            })
            .await;
            match checked {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
                }
                Err(e) => {
                    return reload_rejected(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &format!("declared document checks failed: {e}"),
                    );
                }
            }
        }
        let prior_resolver = state.tunnel.resolver();
        // Still reconcile dns: on verbatim fallback (e.g. dns.enable: false) against the kept route table.
        let verbatim_dns = {
            let live_route = state.tunnel.route_snapshot();
            // Clone before await to avoid deadlocking commit_registry.
            let rule_providers = state.rule_providers.read().clone();
            match reconcile_dns_config(
                &state.raw_config,
                &raw_config,
                state.config_path.as_deref(),
                live_route.proxies.as_ref(),
                Some(&rule_providers),
                None,
                Some(Arc::clone(&prior_resolver)),
                Some(&live_route.dialer_registry),
            )
            .await
            {
                Ok(dns) => dns,
                Err((code, msg)) => return reload_rejected(code, &msg),
            }
        };
        let (_lane, receipt) = run_owned_mutation(&state, mutation, |state| async move {
            swap_config_and_reconcile_tun(
                &state,
                raw_config,
                PendingPublish {
                    routing: None,
                    dns: verbatim_dns,
                    lan_acl: Some(resolved_lan_acl),
                },
                prior_resolver,
                preinstalled,
                TrackedTcp::Cancel,
                None,
            )
            .await
        })
        .await;
        if let Err((status, msg)) = receipt {
            return reload_rejected(status, &msg);
        }
        if let Some((base, sha256)) = disk_parsed_base.zip(source_disk_sha256) {
            state.disk_baseline.reset_from_disk(base, sha256);
        } else {
            state.disk_baseline.mark_full_replace();
        }
        logbook::event(
            logbook::kind::CONFIG_RELOAD,
            Level::Error,
            format!(
                "Saved the forced config, but nothing in it built; kept the previous routing: {}",
                forced.join("; ")
            ),
        )
        .field("error", forced.join("; "))
        .record();
        return StatusCode::NO_CONTENT.into_response();
    };
    let meow_config::RebuildResult {
        https,
        proxies,
        rules,
        sub_rules,
        dialer_registry,
        rule_providers,
        proxy_providers,
        prefetched_payloads,
        dropped_providers,
        tailscale_nodes,
    } = result;

    if let Err(e) = meow_config::sniffer_config_from_raw(&raw_config) {
        if force {
            tracing::error!("config reload forced despite sniffer config error: {e}");
            forced.push(format!("sniffer config error: {e}"));
        } else {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                &format!("sniffer config error: {e}"),
            );
        }
    }

    if let Err(e) = crate::ensure_listeners_supported(&named_listeners, state.listener_gate()) {
        if force {
            tracing::error!("config reload forced despite listeners config error: {e}");
            forced.push(format!("listeners config error: {e}"));
        } else {
            return reload_rejected(
                StatusCode::BAD_REQUEST,
                &format!("listeners config error: {e}"),
            );
        }
    }

    // Ensure candidate and still-running listeners' proxy/rule refs exist in the new map.
    if let Err((status, msg)) = listener_route_deps_guard(
        &state.listeners,
        &raw_config,
        &proxies,
        &sub_rules,
        &proxy_providers,
    ) {
        return reload_rejected(status, &msg);
    }

    let dns = match reconcile_dns_config(
        &state.raw_config,
        dns_raw.as_ref().unwrap_or(&raw_config),
        state.config_path.as_deref(),
        &proxies,
        Some(&rule_providers),
        Some(&prefetched_payloads),
        Some(state.tunnel.resolver()),
        Some(&dialer_registry),
    )
    .await
    {
        Ok(d) => d,
        Err((status, msg)) => {
            if force {
                tracing::error!("config reload forced despite dns rebuild error: {msg}");
                forced.push(msg.clone());
                // Don't keep an old resolver holding #name/rule-set refs to the dropped route table.
                let kept = if dns_uses_runtime_refs(&state.raw_config.read()) {
                    let mut stripped = dns_raw.clone().unwrap_or_else(|| raw_config.clone());
                    stripped.dns = None;
                    stripped.strict = Some(false);
                    reconcile_dns_config(
                        &state.raw_config,
                        &stripped,
                        state.config_path.as_deref(),
                        &proxies,
                        Some(&rule_providers),
                        Some(&prefetched_payloads),
                        Some(state.tunnel.resolver()),
                        Some(&dialer_registry),
                    )
                    .await
                    .unwrap_or_else(|(status2, msg2)| {
                        tracing::error!(
                            "dns-stripped reconcile failed ({status2}: {msg2}); \
                             keeping previous resolver"
                        );
                        None
                    })
                } else {
                    None
                };
                // Reject if keeping old resolver while candidate flips store-fake-ip or triggers a TUN transition.
                let resolver_kept = kept.is_none();
                if resolver_kept
                    && meow_config::resolve_profile(&state.raw_config.read()).store_fake_ip
                        != meow_config::resolve_profile(&raw_config).store_fake_ip
                {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        "config validation failed under force, and the candidate \
                         changes the effective store-fake-ip flag while the \
                         kept resolver still implements the old one — \
                         fix the defect and retry",
                    );
                }
                if resolver_kept && tun_transition_pending(&state.raw_config.read(), &raw_config) {
                    return reload_rejected(
                        StatusCode::BAD_REQUEST,
                        "config validation failed under force, and the candidate \
                         fires a tun transition while the kept resolver still \
                         implements the old fake-IP geometry — fix the defect \
                         and retry",
                    );
                }
                kept
            } else {
                return reload_rejected(status, &msg);
            }
        }
    };

    let mode = raw_config
        .mode
        .as_deref()
        .and_then(|mode| mode.parse().ok());
    let prior_resolver = state.tunnel.resolver();
    if let Some(dns) = &dns {
        if let Err((status, msg)) = named_tun_fake_ip_guard(&state, &prior_resolver, dns) {
            return reload_rejected(status, &msg);
        }
    }
    let reload_counts = (
        raw_config.proxies.as_ref().map_or(0, Vec::len),
        raw_config.proxy_groups.as_ref().map_or(0, Vec::len),
        raw_config.rules.as_ref().map_or(0, Vec::len),
    );
    let publish = PendingPublish {
        routing: Some(PendingRouting {
            https,
            proxies,
            rules,
            sub_rules,
            dialer_registry,
            rule_providers,
            proxy_providers,
            dropped_providers,
            connection_notes: raw_config.connection_notes.unwrap_or(false),
            nftset: raw_config
                .dns
                .as_ref()
                .and_then(|d| d.nftset.as_ref())
                .and_then(|n| n.parse().ok().flatten()),
            tcp_idle_timeout,
            store_selected: meow_config::resolve_profile(&raw_config).store_selected,
            strict: raw_config.strict.unwrap_or(false),
            raw_proxy_providers: raw_config.proxy_providers.clone(),
            tailscale_nodes,
            install: RouteInstall::CancelTrackedTcp { mode },
        }),
        dns,
        lan_acl: Some(resolved_lan_acl),
    };
    let (_lane, receipt) = run_owned_mutation(&state, mutation, |state| async move {
        let result = swap_config_and_reconcile_tun(
            &state,
            raw_config,
            publish,
            prior_resolver,
            preinstalled,
            TrackedTcp::AlreadyCancelled,
            None,
        )
        .await;
        if result.is_ok() {
            module_cache.commit().await;
            CONFIG_RELOADED.notify_waiters();
        }
        result
    })
    .await;
    let receipt = match receipt {
        Ok(receipt) => receipt,
        Err((status, msg)) => return reload_rejected(status, &msg),
    };
    if let Some((base, sha256)) = disk_parsed_base.zip(source_disk_sha256) {
        state.disk_baseline.reset_from_disk(base, sha256);
    } else {
        state.disk_baseline.mark_full_replace();
    }
    let reloaded = reload_succeeded(reload_counts, &forced, receipt.dropped);
    reloaded.record();

    StatusCode::NO_CONTENT.into_response()
}

pub(super) fn reload_rejected(status: StatusCode, message: &str) -> Response {
    logbook::event(
        logbook::kind::CONFIG_RELOAD,
        Level::Error,
        format!("Reloading the config failed: {message}"),
    )
    .field("error", message)
    .record();
    (status, Json(serde_json::json!({ "message": message }))).into_response()
}

pub(super) fn reload_succeeded(
    (proxies, groups, rules): (usize, usize, usize),
    forced: &[String],
    dropped: usize,
) -> logbook::Event {
    let counts = format!("{proxies} proxies, {groups} groups, {rules} rules");
    let event = if forced.is_empty() {
        logbook::event(
            logbook::kind::CONFIG_RELOAD,
            Level::Info,
            format!("Reloaded the config: {counts}"),
        )
    } else {
        logbook::event(
            logbook::kind::CONFIG_RELOAD,
            Level::Warning,
            format!(
                "Reloaded the config past errors (force): {counts}; {}",
                forced.join("; ")
            ),
        )
        .field("error", forced.join("; "))
    };
    event
        .field("proxies", proxies)
        .field("groups", groups)
        .field("rules", rules)
        .field("connectionsClosed", dropped)
}
