use super::*;

// ── Config reload (M1.G-10) ──────────────────────────────────────────
// upstream: hub/server.go::patchConfig
// Class B per ADR-0002: payload must be base64 — a deliberate divergence
// from upstream, which consistently takes raw YAML bytes in `payload`;
// YAML parse errors always return 400 even with force=true; NOT upstream
// silent broken-config apply.

/// Spawn a TUN listener from a raw config and wait for device readiness.
/// Returns `Ok(Some(handle))` on success — the [`TunHandle`] carries the
/// lwIP core's done signal so `stop_tun` can await real teardown
/// (issue #514) — `Ok(None)` when `tun.enable` is false, or `Err(msg)`
/// when startup fails: an unparsable `tun:` or `sniffer:` section (the
/// listener carries the parsed `SnifferConfig`; review #887), permission
/// denied, device-name conflict, timeout, or the `listener-tun` feature
/// not compiled in.
///
/// `binding` is the global-route binding the mutation pre-installed for
/// `raw` ([`preinstall_global_route_binding`], issue #695); the listener
/// adopts it, so it stays in effect from the mutation's first dial through
/// the listener's lifetime. On any failure it is dropped with the listener,
/// which hands the binding back to an older live owner or clears it.
///
/// `setup_resolver` is the *candidate* generation's resolver — the
/// device gateway and fake-IP routes must be built from the fake-IP
/// geometry being committed, not the live resolver the previous
/// generation still owns (Codex review; the candidate is not published
/// until the commit section runs).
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
    // A broken `sniffer:` section is a parse error like `tun:`'s above,
    // not a warn-and-continue — silently spawning a snifferless TUN while
    // the API still reports success hides the defect (review #887).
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

    // Await the readiness signal so we don't store a dead JoinHandle when
    // device creation fails (e.g. os error 5 / permission denied). The
    // timeout guards against a genuinely stuck startup path; immediate
    // failures are reported through `TunReady::Failed` without delay.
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
                // Reap so the rollback commits while the device is truly
                // gone — not merely scheduled to die.
                let _ = handle.await;
                return Err(msg);
            }
            Ok(Err(_)) => {
                // Should not happen with ReadyNotifier, but handle defensively.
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
        // Err (not Ok(None)) so the off→on reconcile path rolls
        // `tun.enable` back — otherwise the stored config would claim TUN
        // is enabled while nothing can ever run.
        return Err("this build lacks the 'listener-tun' feature".into());
    }
    Ok(None)
}

pub fn tun_fake_ip_changed(prior: &meow_dns::Resolver, current: &meow_dns::Resolver) -> bool {
    prior.fake_ip_v4_net() != current.fake_ip_v4_net()
        || prior.fake_ip_v4_gateway() != current.fake_ip_v4_gateway()
        || prior.fake_ip_v6_net() != current.fake_ip_v6_net()
}

/// Whether the candidate's TUN selection makes a spawned listener call
/// `local_dns::bind` — `dns-hijack && auto-route` with a fake-IP v4
/// gateway, the gate `TunListener::run_inner` applies (the bind itself
/// is Windows-only). `setup_resolver` is the candidate generation the
/// spawn reads its geometry from. An unparseable `tun:` section fails
/// the spawn on the same error — nothing to hand off, answer `false`.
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

/// Commit `candidate` as the new raw config and reconcile the TUN listener
/// against the `tun:` diff: an `enable` transition starts/stops it, and an
/// unchanged `enable: true` with any other parameter change (or changed
/// fake-IP inputs) restarts it so the running stack matches the committed
/// raw (issue #543). The whole sequence runs inside the
/// `CONFIG_MUTATION` lane every caller already holds, so two concurrent
/// mutations cannot interleave their TUN start/stop operations — without
/// that a disable→stop could run before a sibling enable→start has stored
/// its handle, leaving a running device behind an `enable=false` config.
///
/// On an off→on transition, if the TUN listener fails to start the stored
/// config is rolled back (`tun.enable` set to `false`) to prevent state
/// inconsistency (the HTTP API would report TUN as enabled but nothing is
/// actually running); a failed restart rolls back the same way. The error
/// is logged, recorded, and returned: `PUT /configs` and the warm
/// mutations still answer success, since the rest of their document is
/// committed, while `PATCH /configs`, whose `tun` change is the request,
/// answers it with an error.
///
/// Everything a mutation's commit section publishes atomically with the
/// document — assembled candidate-side and carried unpublished so the
/// whole install fits inside one `raw_config` write guard with no
/// `await` between its steps (issue #974 review).
#[derive(Default)]
pub(super) struct PendingPublish {
    /// The rebuilt route table plus the provider registries its rules
    /// reference — `None` on lanes with no routing publish (PATCH, the
    /// forced verbatim fallback).
    pub(super) routing: Option<PendingRouting>,
    /// The rebuilt DNS runtime — `None` when `dns:`/`hosts:`/`ipv6:`/
    /// `geodata:` inputs did not move.
    pub(super) dns: Option<meow_config::DnsConfig>,
    pub(super) lan_acl: Option<Arc<meow_common::LanAcl>>,
}

/// The route-table halves a rebuild produced plus everything that must
/// publish with them.
pub(super) struct PendingRouting {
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
    /// `profile.store-selected` resolved from the candidate — committed
    /// with the epoch flip, before the new group writers go live.
    pub(super) store_selected: bool,
    pub(super) strict: bool,
    pub(super) raw_proxy_providers: Option<HashMap<String, meow_config::raw::RawProxyProvider>>,
    pub(super) install: RouteInstall,
}

/// Which routing publish the commit section runs.
pub(super) enum RouteInstall {
    /// `update_routing` — keeps tracked TCP flows (warm mutations).
    KeepTrackedTcp,
    /// `reload_routing` — cancels tracked TCP and may install `mode`
    /// (the `PUT /configs` cold path).
    CancelTrackedTcp { mode: Option<TunnelMode> },
}

/// What a [`swap_config_and_reconcile_tun`] call settled.
pub(super) struct PublishReceipt {
    /// Tracked TCP flows the routing publish closed — 0 on lanes that
    /// publish no routing or keep tracked TCP.
    pub(super) dropped: usize,
    /// The TUN reconcile outcome — `Err` means the candidate's
    /// `tun.enable` was rolled back inside the committed document.
    pub(super) tun: Result<(), String>,
}

/// Run `work` to completion detached from the request's cancellation:
/// the `CONFIG_MUTATION` guard moves into the spawned task, keeps the
/// lane continuously held for the whole operation, and comes back
/// through the JoinHandle. Cancelling the handler future can no longer
/// interrupt a commit halfway — once `work` starts it always lands
/// before the lane lets a sibling in (issue #974, Codex review).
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

/// `dns`/`prior_resolver` carry the rebuilt DNS runtime and the resolver
/// generation it replaces — the fake-IP comparison must read its inputs,
/// not `tunnel.resolver()` (nothing has installed the candidate yet, so
/// the live slot still serves the old generation — issue #533 review).
///
/// `preinstalled` is the candidate's global-route binding, installed by
/// the caller under this lane before the mutation's first dial
/// ([`preinstall_global_route_binding`], issue #695). A (re)spawned
/// listener adopts it, so the binding never lapses across `stop_tun` →
/// spawn — the old listener's teardown cannot clear an owner installed
/// after it. Without a spawn it is dropped on return, handing the binding
/// back to the running listener (or clearing it when none runs).
///
/// `tracked_tcp` says whether the publish payload's routing install
/// already cancels every tracked TCP flow after the binding was installed
/// (`reload_routing`), for [`outbound_binding_adopted`]'s flush.
///
/// `rollback_doc` is the document to commit when the TUN reconcile fails
/// — PATCH supplies the pre-patch document so the rejected request
/// publishes nothing of the candidate's riding fields; `None` (PUT and
/// warm lanes) keeps the candidate with `tun.enable` rolled back.
///
/// An error here rejects the whole candidate before touching the live
/// listener or publishing any of its fields. A later spawn failure is a
/// committed rollback and is reported separately in the receipt.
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
    // Read the committed document for the old-side diffs — a read guard
    // only: `CONFIG_MUTATION` is the sole writer lane, so these stay true
    // through the candidate-stage settles below. Nothing here may await:
    // every settle is hoisted above the publish so a cancelled request
    // never leaves a committed document whose tail (the keepalive install
    // and `ntp:` reconcile) never ran.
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
        // Semantic diff (issue #543): compare the PARSED `TunConfig`s so
        // any real listener-parameter change (`mtu`, `auto-route`,
        // `dns-hijack`, addresses, `stack`, inherited `max-connections`,
        // …) restarts a running listener while no-op respellings
        // (`auto-route: true` vs `fake-ip`, explicit defaults, `stack`
        // spellings that parse to the same `TunStack`) and warn-only
        // ignored fields (`strict-route`, `auto-detect-interface`, …)
        // do not. Shared with the forced-commit fallbacks above as
        // [`tun_reconcile_differs`].
        let tun_changed = tun_reconcile_differs(&guard, &candidate);
        // Extract health-check specs straight from the candidate — no
        // second read of `raw_config` and no deep clone of the group
        // section (issue #514 review).
        let specs = meow_config::extract_health_check_specs(
            candidate.proxy_groups.as_deref().unwrap_or(&[]),
        );
        // Same for `log-level`: a full-config PUT commits raw.log_level
        // (GET /configs echoes it) — apply it so reported and effective
        // level can't diverge (issue #729). PATCH semantics: an explicit
        // PUT is an operator override, so RUST_LOG does not gate it.
        // Gated on the value actually changing: the warm-mutation callers
        // (rules/groups/subscriptions) clone the committed raw and can
        // never alter log_level, so they must not re-assert it — that
        // would silently undo a RUST_LOG override mid-session (issue #729
        // review).
        let new_log_level =
            (guard.log_level != candidate.log_level).then(|| candidate.log_level.clone());
        let logbook_enable = meow_config::raw::RawLogbook::enabled(candidate.logbook.as_ref());
        // The geo update schedule is a startup snapshot (`auto_update_loop`
        // captured it at boot) — a committed change lands on restart; flag
        // that to the operator rather than letting it sit silently stale.
        let geo_schedule_changed = meow_config::geodata::update_schedule(&guard)
            != meow_config::geodata::update_schedule(&candidate);
        // The controller listener surface — addresses, CORS, the `tls:`
        // identity — is a startup snapshot like the geo schedule: the PUT
        // commits the raw document but listeners/CORS only re-evaluate on
        // restart, so flag it rather than let it sit silently stale
        // (issue #974).
        let controller_changed = guard.external_controller != candidate.external_controller
            || guard.external_controller_tls != candidate.external_controller_tls
            || guard.external_controller_unix != candidate.external_controller_unix
            || guard.external_controller_pipe != candidate.external_controller_pipe
            || guard.external_controller_cors != candidate.external_controller_cors
            || guard.tls != candidate.tls;
        // `listeners:` is likewise a startup snapshot — but the EFFECTIVE
        // set is what `resolve_named_listeners` produces, and a raw
        // `listeners:` array that did not change can still resolve
        // differently when shared inputs move: the `allow-lan`/bind
        // default, global `max-connections`, `sniffer:` (which deadens
        // `tproxy-sni` synthesis), proxy names behind `listeners[].proxy`,
        // `rule:` overrides, `routing-mark` — none live under the
        // `listeners:` key (F18). Compare the resolved lists both ways:
        // a raw diff that resolves identically is a respelling (no warn),
        // an inherited change still warns. A failed old-side resolve
        // counts as "changed" — conservative, since the committed doc
        // already built once.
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
                let list = meow_config::resolve_named_listeners(raw).ok()?;
                let has_tcp_listener = has_top_level_tcp_inbound(raw)
                    || list.iter().any(|l| {
                        !matches!(
                            l.spec,
                            meow_config::ListenerSpec::WireGuard(_)
                                | meow_config::ListenerSpec::Tun(_)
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

    // The TUN listener snapshots both fake-IP pool prefixes, the v4 gateway
    // and DnsGuard when the stack is built; after a resolver swap those are
    // stale — restart it so either fake-ip range or enhanced-mode changes
    // take effect instead of blackholing the new pool (issue #514).
    // Nothing is installed yet: the fake-IP inputs of the resolver being
    // replaced come from `prior_resolver`, the candidate's from the
    // publish payload's `dns.resolver` (issue #533 review).
    let fake_ip_changed = publish
        .dns
        .as_ref()
        .is_some_and(|dns| tun_fake_ip_changed(&prior_resolver, &dns.resolver));
    // The resolver the (re)spawn derives its device gateway and fake-IP
    // routes from — the candidate generation, unpublished until the
    // commit section. Without a DNS publish there is no new resolver
    // generation, so the live one already is the candidate's (Codex
    // review: snapshotting `tunnel.resolver()` inside the listener used
    // the OLD geometry whenever `publish.dns` carried a new pool).
    let setup_resolver = publish
        .dns
        .as_ref()
        .map_or_else(|| state.tunnel.resolver(), |dns| Arc::clone(&dns.resolver));

    // A forced reload can commit new DNS inputs but keep the old
    // resolver. PATCH and later PUTs with identical inputs then reuse
    // that resolver. Check the actual pools before releasing either
    // listener. Unparseable TUN sections retain their force semantics.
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

    // The standalone `dns.listen` bind — fallible socket I/O — belongs
    // to the candidate-side await phase like every other settle; the
    // handle itself installs inside the commit section. If the requested
    // listener cannot bind, abort before touching TUN or committing the
    // candidate so the active document, resolver, and old listener stay
    // consistent (issue #1056).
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

    // Windows DNS→TUN `:53` handoff (Codex review): a `Remove` plan
    // retires the standalone `dns.listen` socket only inside the commit
    // section — after the spawn — while a spawning TUN whose hijack
    // shape calls `local_dns::bind` claims `127.0.0.1:53`/`[::1]:53`
    // first and fails `EADDRINUSE`; the rollback then turns `tun.enable`
    // off while the document still drops `dns.listen` — neither
    // listener. A `Bound` plan (a `dns.listen` move — the replacement is
    // already bound to its new addr) retires the old socket at the same
    // point, so it needs the identical release. Retire + drain the held
    // socket BEFORE the spawn when the sets collide, so the one PUT
    // hands the port over. On every other target `local_dns::bind` is
    // compiled out — the netstack answers `:53` internally — so nothing
    // collides.
    let windows_local_dns =
        cfg!(target_os = "windows") && tun_wants_local_dns_bind(&candidate, &setup_resolver);
    let held_listen = state.dns_server.read().as_ref().map(|h| h.listen);
    if dns_retire_conflicts_with_tun_bind(&dns_plan, tun_will_spawn, windows_local_dns, held_listen)
    {
        release_standalone_dns_for_tun(&state.dns_server).await;
    }

    // The TUN transition is the last candidate-stage settle: `stop_tun`
    // tears the previous listener down and a (re)spawn brings its device
    // up, so both must resolve — and may fail — before the commit. A
    // failed (re)spawn rolls `tun.enable` back inside the candidate, so
    // the committed document lands exactly like the old in-place rollback.
    // The spawned listener's handle is only stored inside the commit
    // section (`install_tun_handle` is synchronous; `stop_tun`/`spawn`
    // are not); `tun_result` picks `final_doc` and the receipt below.
    let mut tun_handle: Option<meow_tunnel::TunHandle> = None;
    // Whether the (re)spawned listener adopted the pre-installed global
    // binding — the commit section then flushes sessions opened before
    // its interface went live.
    let mut adopted_binding: Option<bool> = None;
    let tun_result = if old_enable == new_enable {
        // on → on with changed fake-IP inputs or any real `tun:` parameter
        // change: restart the listener so the running stack matches the
        // committed raw (issue #543). No `has_tun()` gate — a dead
        // but-enabled listener must attempt a respawn too, and a failed
        // one rolls `enable` back so it self-limits to one attempt.
        if old_enable && (fake_ip_changed || tun_changed) {
            // The candidate's binding (if global) is already in effect, so
            // the stop → spawn gap below is covered (issue #695).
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
                // Unreachable like the off→on arm — `enable` is still true
                // in the candidate. Roll back the same way rather than
                // persist `enable: true` with nothing running.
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
        // off → on. Defensive: if a handle somehow outlives a raw config
        // that already says `enable: false`, stop it first — the new
        // listener must never build a second lwIP core over a live one
        // (its PREVIOUS_CORE gate hard-fails the spawn after a 10 s
        // teardown timeout rather than stack two generations).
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
                // Unreachable today — `spawn_tun_from_raw` only yields
                // `Ok(None)` when `tun.enable` is false and this arm only
                // runs for off→on. Roll back like the `Err` arm rather
                // than persist `enable: true` with nothing running.
                warn!("TUN listener spawn returned no handle on off→on (config rolled back)");
                if let Some(ref mut tun) = candidate.tun {
                    tun.enable = false;
                }
                Err("TUN did not start and was turned off".into())
            }
            Err(e) => {
                // TUN failed to start — roll back tun.enable to false so
                // nyanpasu / the dashboard don't show TUN as active when
                // nothing is actually running.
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
        // on → off
        state.tunnel.stop_tun().await;
        info!("TUN listener stopped via config reload");
        Ok(())
    };

    // The document the commit actually installs: on a failed TUN
    // transition it is the caller's rollback document (the pre-patch
    // one for PATCH — its riding fields never publish at all) or the
    // candidate with `tun.enable` rolled back (PUT/warm lanes keep the
    // rest of the committed edit). `keep-alive-*` and `ntp:` resolve
    // from the same document that lands, so a failed PATCH cannot leak
    // the rejected posture even transiently (issue #974, Codex review).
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
    // `ntp:` resolved against the same final document and reconciled once
    // the commit below settles (issue #974 — the worker must never dial
    // through a half-published commit, and the keepalive install above
    // lands before it).
    let ntp_resolved = meow_config::resolve_ntp(&final_doc);

    // Commit point: a rejected candidate never reaches here. ONE
    // synchronous section inside the write guard — no awaits — installs
    // the document, the riding dial globals, the keepalive posture, the
    // selection epoch, the resolver + DNS listener, the route table, the
    // provider registries, the TUN handle and the binding flush together,
    // so a request cancelled anywhere above leaves zero live change and
    // no reader can observe a new document against stale globals or old
    // routes (issue #974 review).
    let PendingPublish {
        routing,
        dns,
        lan_acl,
    } = publish;
    let dns = dns.zip(dns_plan);
    let mut dropped = 0;
    {
        let mut guard = state.raw_config.write();
        // (mihomo re-applies `routing-mark` on every load); a change
        // under pinned managed rules was refused before this.
        meow_proxy::health::set_unified_delay(final_doc.unified_delay.unwrap_or(false));
        meow_common::set_routing_mark(final_doc.routing_mark);
        // `interface-name` re-applies on every load the same way
        // (issue #974); the setter normalizes — trimmed, empty meaning
        // unset.
        meow_common::set_global_interface_name(final_doc.interface_name.as_deref());
        // `global-ua` likewise re-applies on every committed load — only
        // here, after the candidate passed every gate, so a rejected
        // rebuild never mutates the live override (issue #974).
        meow_common::set_global_ua(final_doc.global_ua.as_deref());
        // `tcp-concurrent` on the same lane: the accepted candidate's
        // value (omission resets to the meow-rs default `true`); candidate
        // fetches ran under the previous live policy — only the next
        // candidate run sees this.
        meow_common::dial::set_tcp_concurrent(meow_config::effective_tcp_concurrent(
            final_doc.tcp_concurrent,
        ));
        // `find-process-mode` on the same lane: the accepted candidate's
        // value (omission resets to the upstream default `strict`); flows
        // already mid-resolution keep the mode they read (issue #974).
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
        // DNS install stays ahead of the route swap (a retained `#name`
        // upstream must not outlive its registry cell), but the generation is
        // kept: `dns.respect-rules` is published only *after* the route swap
        // (`publish_respect_rules`), so a dial in between fails closed instead
        // of dialling the new upstreams through the old rule table.
        let dns = if let Some((dns, plan)) = dns {
            install_dns_publish(&state.tunnel, &state.dns_server, &dns, plan);
            Some(dns)
        } else {
            None
        };
        if let Some(routing) = routing {
            // Selection-persistence commit BEFORE the route swap exposes
            // the candidate's groups (issue #974 review): the epoch flip
            // must land before any live `select` can reach the new
            // writers — an off→on select admitted in the gap would be
            // acknowledged but fenced (in-memory only, lost on restart),
            // and an on→off stale writer could still flush to the file.
            // The pending store's adoption rides the same call.
            state
                .tunnel
                .selection_backing()
                .commit(routing.store_selected);
            // The resolver swap precedes the route publish: the swap
            // drops the old `RouteTable` and its dialer-registry cell, so
            // every consumer — the tunnel slot, the host hook, a live
            // `dns.listen` server, every `type: dns` outbound reading the
            // shared cell — must already serve the new generation or
            // chained `#name` upstreams fail closed in between
            // (issue #533 review). The `else` arm covers the lanes that
            // keep the previous route table — PATCH and the forced
            // verbatim fallback — where the committed document's `dns:`
            // verdict (enabled bit included) must still land or a
            // verbatim `dns.enable: false` commit leaves the old enabled
            // generation answering (issue #974 review).
            dropped = match routing.install {
                RouteInstall::KeepTrackedTcp => {
                    state.tunnel.update_routing(
                        routing.proxies,
                        routing.rules,
                        routing.sub_rules,
                        routing.dialer_registry,
                    );
                    0
                }
                RouteInstall::CancelTrackedTcp { mode } => {
                    let n = state.tunnel.reload_routing(
                        routing.proxies,
                        routing.rules,
                        routing.sub_rules,
                        mode,
                        routing.dialer_registry,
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
            // Route table published: the rule-routed dialer can now read a
            // generation that matches the resolver that was just installed.
            if let Some(dns) = &dns {
                publish_respect_rules(dns, &state.tunnel);
            }
            state.tunnel.set_connection_notes(routing.connection_notes);
            meow_tunnel::nftset::install(&state.tunnel, routing.nftset);
            state.tunnel.set_tcp_idle_timeout(routing.tcp_idle_timeout);
            // The candidate's provider sets become the live registries —
            // the rules and DNS `rule-set:` matchers installed above
            // already reference these Arcs (issue #533 review).
            // `commit_registry` publishes the map *and* reconciles the
            // interval refresh loops so providers added, removed, or
            // re-intervalled by this commit gain/lose their task
            // (issue #543).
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
        } else if let Some(dns) = &dns {
            // No route swap: the live table already matches this generation.
            publish_respect_rules(dns, &state.tunnel);
        }
        // The (re)spawned listener's device already runs — its handle
        // joins the published runtime; a replaced straggler tears down
        // on a detached task since nothing here may await it.
        if let Some(handle) = tun_handle {
            if let Some(prev) = state.tunnel.install_tun_handle(handle) {
                let tunnel = state.tunnel.clone();
                tokio::spawn(async move {
                    tunnel.teardown_tun_handle(prev).await;
                });
            }
        }
        // The adopted binding's flush closes the sessions that predate
        // its interface — after the provider registries so provider
        // member roots resolve against the committed set.
        if let Some(interface_changed) = adopted_binding {
            outbound_binding_adopted(state, interface_changed, tracked_tcp);
        }
        // `profile.store-selected` committed above with the route
        // publish; lanes that reach here without one (the verbatim
        // fallback, a knobs-only PATCH) never carry a flag diff, so
        // nothing remains to retire.
        *guard = final_doc;
        // Reconcile health-check tasks with the committed proxy-group
        // section — groups added get a check, removed abort, changed
        // specs respawn (issue #514). Sync; spawns under the lane lock
        // are cheap.
        state.tunnel.reconcile_health_checks(&specs);
        // `ntp:` reconciles last — after the route publish, DNS install,
        // dial globals, the keepalive posture, and the TUN transition
        // (or its rollback) settle, so the worker never dials a
        // half-published commit (issue #974). The supervisor sees every
        // committed document's resolved service config and restarts
        // only on a real change; a disabled/unchanged section never
        // re-schedules.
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

    // The ledger's sqlite open/close cannot join the synchronous section
    // — it waits on its database — so it runs on the blocking pool, but
    // the lane must hold until the apply lands: answering first would let
    // a 204 acknowledge a `traffic-ledger` switch the old policy has not
    // handed off yet (Codex review). The tuple is re-read from the
    // COMMITTED document rather than a captured candidate, and this lane
    // still holds it — the apply matches the document just installed.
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

/// Record a TUN listener that did not (re)start, at startup or on a config
/// reload, and was turned off.
pub fn tun_failed(message: String) {
    logbook::event(logbook::kind::LISTENER_START, Level::Error, message)
        .subject("tun")
        .record();
}

/// A committed mutation's TUN listener came up with the global-route binding
/// the mutation pre-installed ([`preinstall_global_route_binding`]) — the
/// binding is now the configuration's, for as long as the listener runs.
///
/// When the binding changed the interface in effect (`interface_changed`:
/// the `None → Some(Y)` / `Some(X) → Some(Y ≠ X)` transition read under the
/// lane before the install), sessions opened before it — UDP NAT and
/// listener flows, DNS upstream pools, pooled QUIC/mux/smux sessions of
/// adapters retained across the reload, tracked TCP unless `tracked_tcp`
/// says the routing publish already cancelled it — are not bound to `Y` and
/// would loop into the TUN, so they are flushed
/// ([`Tunnel::flush_for_outbound_interface_change`], issue #695). Proxy
/// provider members are passed as extra roots: a provider no group `use:`s
/// is not reachable from the route table. Nothing opened within this
/// mutation predates the binding — it was installed before the mutation's
/// first dial — and what the flush closes redials bound.
///
/// Runs only after a successful (re)spawn: a rejected mutation or failed
/// spawn leaves no global routes of this configuration for an old session
/// to loop on. Not reached when the pre-install itself failed (the
/// listener's own install then binds only what it dials) or on
/// `Some(X) → None` (global → off removes the routes that could loop).
pub(super) fn outbound_binding_adopted(
    state: &AppState,
    interface_changed: bool,
    tracked_tcp: TrackedTcp,
) -> Option<meow_tunnel::OutboundFlush> {
    if !interface_changed {
        return None;
    }
    // Collected first: no DashMap shard lock is held across the flush.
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

/// Cap on config YAML read via `PUT /configs` (path or base64 payload) so a
/// huge file or special device cannot OOM the daemon.
pub(super) const MAX_API_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// Resolve a `PUT /configs` `path` inside the configured safe roots (home dir
/// or `SAFE_PATHS`), or permit an exact canonical match to the daemon's own
/// startup `config_path` (e.g. `-f /etc/meow/config.yaml`). Returns a uniform
/// error on rejection so outside paths cannot be probed as an existence oracle.
pub(super) fn resolve_api_config_path(
    requested: &str,
    current_config_path: Option<&str>,
) -> Result<std::path::PathBuf, String> {
    let req_path = std::path::Path::new(requested);
    // Check an exact canonical match to the daemon's own startup config path
    // BEFORE `resolve_home_contained`: when `-f config.yaml` was relative to
    // cwd (without `-d`), `resolve_home_contained("config.yaml")` would join it
    // onto home dir instead of matching the active startup file.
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
    // Symlinked home roots (e.g. macOS `/tmp` -> `/private/tmp` or a symlinked
    // `~/.config`) can fail `resolve_home_contained`'s lexical prefix check when
    // the caller passes the canonical spelling (or vice versa). Re-check
    // canonicalized absolute paths against the canonicalized home directory.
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

    // Pre-check via `stat` (never blocks on FIFOs) so directories on Windows
    // report the clean "must be a regular file" error instead of OS error 5,
    // then re-verify via `fstat` on the O_NONBLOCK-opened fd to close TOCTOU.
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

/// Reject configs submitted over the REST API that request external SIP003
/// executables — matching the untrusted-input gate already enforced for
/// `proxy-providers` and `subscriptions`. Built-in in-process plugins stay
/// allowed.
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

    // Read (with containment, O_NONBLOCK, regular-file check, and size cap)
    // and parse YAML off the async worker threads.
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

    // YAML syntax check — always 400 even with force=true (per spec).
    // `parse_raw_yaml` applies the nesting-depth guard and merge-key
    // expansion the file-load path gets (issue #648 review).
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

    if let Err(msg) = reject_api_external_plugins(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    if let Err(e) = meow_config::validate_external_ui_name(raw_config.external_ui_name.as_deref()) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }

    // Duplicate `subscriptions:` names must never commit — not even under
    // `?force=true`: they split `applied-*` contribution bookkeeping
    // between same-named entries, and the persisted file would then fail
    // the next boot's rebuild-time dup check (issue #640 review).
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

    // Enter the mutation lane before the first network I/O this candidate
    // triggers — the ECH pre-resolution below — so its global-route binding
    // can be installed first (issue #695): a candidate that turns on, or
    // re-targets, `tun.auto-route: global` must have every socket it
    // creates bound, and the registry may only be touched in the lane. The
    // cost is that a slow ECH lookup now also queues sibling mutations;
    // this cold path already holds the lane across the rebuild's provider
    // fetches, which dominate it. (The warm-path writers — subscription
    // add/refresh — keep resolving before the lane: they never change
    // `tun:`, so the running listener's binding already covers them.)
    let mutation = CONFIG_MUTATION.lock().await;
    // Compare YAML fields to preserve reloads with a startup secret override.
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

    // Dropped on every rejection below, restoring the running listener's
    // binding; a TUN (re)spawn in the reconcile adopts it instead.
    if let Some(msg) = routing_mark_change_refused(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    // One effective TUN, unbypassable by `force` like the lan-ACL gate:
    // a candidate enabling `tun:` while a named `type: tun` device holds
    // the slot — or whose own document stages one — must not bind,
    // mutate, or persist.
    if let Some(msg) = named_tun_enable_blocked(&state, &raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    // Document-shape admission, unbypassable by `?force` and placed
    // BEFORE the rebuild's force early-return (which commits `raw_config`
    // when nothing builds — a check after that arm could not gate the
    // persisted document): the lan ACL and the `listeners:` shape —
    // duplicate names/ports, `rule:` blocks, the one-TUN checks —
    // are properties of the document itself, so they must never be
    // committed malformed the way an environment failure may. Feature
    // gates are split below: gates that only decide whether this build can
    // bind right now stay degradable, while anytls/vless are hard-rejected
    // because persisting an unservable entry breaks the next startup.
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
    // The `type: anytls`/`type: vless`/`type: shadowsocks` feature gates are
    // unbypassable, unlike the degradable gate below: a persisted entry this
    // build cannot serve fails the NEXT boot's `ensure_inbounds_supported`
    // hard-check, so committing it is a Class-A defect like malformed shape —
    // reject it identically even under `?force`.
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
    // VLESS security identity is a startup snapshot too: validate the same
    // certificate/key pair and REALITY parameters before commit, without
    // binding sockets or contacting the cover. `force` cannot waive this —
    // unlike an environment failure, a bad identity can never boot as written.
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
    // Run the embedder-supplied offline listener construction validator
    // (SS cipher/key material, AnyTLS/VLESS PEM validation) so `PUT /configs`
    // matches `meow -t` before persisting.
    if let Err(e) = (crate::listener_validator())(&named_listeners) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }
    // A `listeners[].proxy` target the document itself never declares —
    // not a `proxies:`/`proxy-groups:` name or a built-in — is a
    // document-shape defect too: provider members are not registry keys,
    // so the name can never resolve no matter how the build goes. Refused
    // even when `force` would otherwise commit a candidate nothing builds
    // (the map-level check inside the rebuild gates declared names that
    // merely failed to build — that failure is environment, not shape).
    if let Some(msg) = meow_config::listener_proxy_target_shape_err(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &msg);
    }
    // Errors `force` pushed past, for the logbook.
    let mut forced: Vec<String> = Vec::new();

    // Local shape/range gates BEFORE the first candidate network work
    // (issue #974): the ECH pre-resolution below opens sockets — a
    // defect these resolvers would catch must reject the request before
    // that, not after. Each gate also has to land before the rebuild's
    // force early-return, which commits `raw_config` when nothing
    // builds — a check placed after that arm could not gate the
    // persisted document.
    //
    // `tcp-idle-timeout`: the rebuild never sees general fields, so its
    // ceiling must gate persistence here — committed unchecked, the next
    // boot's `build_config` would hard-error on a value this PUT
    // accepted. `force` keeps the running bound, the same degrade the
    // dns arm applies below — AND normalizes the committed field to that
    // bound: the warm-path commits (`commit_raw_candidate` →
    // `apply_raw_to_tunnel`) re-resolve this field on every mutation, so
    // persisting the invalid value would make every later unrelated
    // PATCH fail with this same error.
    let mut disk_parsed_base = source_disk_sha256.map(|_| raw_config.clone());
    let tcp_idle_timeout = match resolve_tcp_idle_timeout(&raw_config) {
        Ok(timeout) => timeout,
        Err(msg) => {
            if force {
                tracing::error!("config reload forced despite {msg}");
                forced.push(msg);
                let running = state.tunnel.inner().tcp_idle_timeout();
                // Rewrite the invalid value to what is actually running —
                // semantically equivalent for the next boot's
                // `build_config` (0 = disabled) and boot-valid by
                // construction.
                raw_config.tcp_idle_timeout = Some(running.map_or(0, |d| d.as_secs()));
                running
            } else {
                return reload_rejected(StatusCode::BAD_REQUEST, &msg);
            }
        }
    };

    // `tcp-keepalive*`: same boot-validity contract. The resolved posture
    // is a startup snapshot like `listeners:` (no hot-apply), so under
    // `force` there is no running value to keep — the degrade is warn +
    // commit, matching the listeners arm. Unlike `tcp-idle-timeout` the
    // committed value is NOT normalized (nothing running to normalize
    // to): a forced bad value can still reach `save_config` and
    // hard-error the next boot, the same exposure `listeners:`/`tun:`
    // already carry.
    if let Err(e) = meow_config::resolve_tcp_keepalive(&raw_config) {
        if force {
            tracing::error!("config reload forced despite {e}");
            forced.push(e.to_string());
        } else {
            return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
        }
    }

    // `keep-alive-*` semantic admission — unbypassable by `?force` like
    // the document-shape gates: the outbound socket policy is installed
    // at commit, so a candidate that cannot resolve it must never
    // persist. `keep-alive-idle`/`-interval` hold 0–32767 s even under
    // `disable-keep-alive` (negative values already failed raw parse).
    if let Err(e) = meow_config::resolve_outbound_tcp_keepalive(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
    }

    // `ntp:` semantic admission on the same unbypassable footing
    // (issue #974): ranges and server shape are validated even when the
    // section is disabled, and the supervisor is reconciled at commit,
    // so a candidate that cannot resolve must never persist. The named
    // `dialer-proxy` target additionally resolves against the built
    // candidate inside `rebuild_from_raw_impl` — under the verbatim
    // fallback below the change-gate refuses an `ntp:` diff instead.
    if let Err(e) = meow_config::resolve_ntp(&raw_config) {
        return reload_rejected(StatusCode::BAD_REQUEST, &format!("ntp config error: {e}"));
    }

    // `global-ua`: it is validated inside `rebuild_from_raw_impl`, but
    // under `force` a candidate whose strict and lenient rebuilds both
    // fail commits `raw_config` verbatim — and the value is re-validated
    // on every warm mutation (`commit_raw_candidate` →
    // `apply_raw_to_tunnel`) and on the next boot's `build_config`, so
    // persisting an invalid UA would latch every later mutation to a 400
    // and fail the reload. Under `force`, rewrite it to the live
    // override — boot-valid by construction (None clears, matching
    // `set_global_ua`'s own normalization).
    if let Err(e) = meow_config::validate_global_ua(raw_config.global_ua.as_deref()) {
        if force {
            tracing::error!("config reload forced despite {e}");
            forced.push(e.to_string());
            raw_config.global_ua = meow_common::global_ua().map(|ua| ua.to_string());
        } else {
            return reload_rejected(StatusCode::BAD_REQUEST, &e.to_string());
        }
    }

    // The geo schedule resolves inside `parse_geodata`, which the rebuild
    // reaches only when it gets that far — a forced fallback would commit
    // the verbatim poison and the next boot's `build_config` hard-errors
    // on it. So the gate is unconditional (like duplicate subscription
    // names): `force` cannot push an invalid effective interval through.
    if let Err(e) = meow_config::geodata::parse_geodata(&raw_config) {
        return reload_rejected(
            StatusCode::BAD_REQUEST,
            &format!("geodata config error: {e}"),
        );
    }

    // A `tun:` section the listener cannot parse must be rejected before
    // commit (issue #543): admitted unchecked, the reconcile's restart
    // would tear down a healthy listener and only then fail the spawn-side
    // parse — leaving TUN down on a 204. `force` degrades to an error log
    // like the dns arm below; the restart's rollback still prevents a
    // false `enable`. This is a raw-level gate (section + `max-connections`
    // + DNS pool settings — no built artifacts), so it runs with the other
    // local gates BEFORE the ECH pre-resolution opens sockets.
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
    // `smux:`/`mux:` blocks on the static leaves are the last local
    // shape check before candidate network work — a malformed one must
    // reject here, before the ECH pre-resolution opens sockets
    // (issue #974 review). The gate mirrors the parse's strictness: a
    // bad block is a node-level defect, so only `strict` rejects the
    // document — and under `?force` it degrades leniently like every
    // other strict defect class (the ECH retry just below): the lenient
    // rebuild binds the node dead and the PUT commits.
    if let Err(e) = meow_config::proxy_parser::check_mux_shape(
        &raw_config,
        raw_config.strict.unwrap_or(false) && !force,
    ) {
        return reload_rejected(StatusCode::BAD_REQUEST, &e);
    }
    // Pre-resolve any DNS-sourced ECH configs into inline base64. Under
    // `force`, a strict-ECH defect is retried leniently so it degrades the
    // same way as every other strict defect class (issue #533 review).
    if let Some(ps) = raw_config.proxies.as_mut() {
        if let Err(e) =
            meow_config::ech_dns::preresolve_ech(ps, raw_config.strict.unwrap_or(false)).await
        {
            if !force {
                return reload_rejected(StatusCode::BAD_REQUEST, &format!("{e} (strict mode)"));
            }
            tracing::warn!("config reload: {e}; retrying ECH preresolve leniently under force");
            forced.push(e.to_string());
            let _ = meow_config::ech_dns::preresolve_ech(ps, false).await;
        }
        if let Some(base) = disk_parsed_base.as_mut() {
            base.proxies = Some(ps.clone());
        }
    }

    // Contribution tracking is authoritative, never document-trusted
    // (issue #640 review): subscriptions the PUT document keeps (same
    // name + same URL) inherit the live `applied-*` sets — without this
    // a PUT that omits the bookkeeping fields would orphan tracking and
    // remote-dropped nodes could never be removed again. Entries whose
    // URL changed are a different feed: their claims start empty —
    // trusting document-supplied sets there would let a stale or crafted
    // `applied-*` mark user content for removal.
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
    // The document may rewrite the sections independently of the
    // subscriptions it keeps — clamp claims to entries that actually
    // made it into the PUT, and invalidate claims whose surviving copies
    // can no longer be proven feed-owned (issue #1062 review: deleting
    // one occurrence of a feed/operator duplicate must not transfer the
    // feed's leniency to whichever copy survives).
    meow_config::subscription::reconcile_contribution_claims(&mut raw_config, &prior_rules);

    // Semantic rebuild (proxy/rule parsing). Share the tunnel's resolver
    // slot so the rebuilt map's DIRECT adapter tracks later
    // `set_resolver` swaps (issue #514).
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
    // When the strict rebuild fails and `force` retries leniently, the
    // DNS reconcile below must parse with the SAME effective strictness —
    // a `#name` reference to a proxy the lenient build dropped is a hard
    // error under `strict: true` but resolvable under the mode that
    // actually built `proxies` (issue #533 review).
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
        None,
    )
    .await
    {
        Ok(r) => Some(r),
        Err(e) => {
            if force {
                // `force` overrides `strict`: retry the rebuild leniently so
                // a strict-only defect doesn't wipe routing with an empty
                // `Default` result (issue #533 review). The retry prefetches
                // rule-provider payloads a second time — the failed build's
                // snapshot is discarded with it, so "one fetch per commit"
                // holds per *build*, not per request (issue #543 review).
                tracing::error!(
                    "config reload: rebuild failed ({e}); retrying leniently under force"
                );
                // Force degrades unrelated sections, never the rule-admission
                // policy the document will persist. Validate that policy
                // independently before the retry: the rebuild may stop on a
                // proxy/DNS defect before it ever reaches rule parsing, and
                // the verbatim fallback below must not become a persistence
                // bypass (issue #1062).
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
                        // The lenient build is the most permissive one the
                        // next startup can run, so when its failure IS the
                        // built-map `ntp.dialer-proxy` gate the verdict is
                        // authoritative: the document can never boot as
                        // written. The verbatim fallback cannot re-judge it —
                        // its mirror parses with external plugin spawns
                        // suppressed, so a node dead only because its plugin
                        // never started constructs fine there and the gate
                        // would pass a startup-fatal document (codex r3).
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
                        // Same authoritative-verdict treatment for rule
                        // admission (issue #1062 review): the retry parsed
                        // the candidate's rules under the policy the document
                        // will persist, so this failure re-occurs verbatim at
                        // the next boot — it is not an unrelated defect force
                        // may degrade, and the fallback must not launder it
                        // into a commit. The pre-retry admission validation
                        // already judges the same policy; this is the
                        // defense-in-depth backstop for any divergence.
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
        // The force contract accepts the config even when nothing in it
        // builds — persist the raw config but keep the previous routing,
        // resolver, and provider registries untouched. One limit (issue
        // #974): the verbatim commit installs live policy from the
        // candidate, so a fallback that would *change* an effective
        // profile/NTP/outbound-keepalive knob claims a switch it never
        // earned — reject rather than publish.
        let ntp_candidate = {
            let committed = state.raw_config.read();
            let profile_changed = meow_config::resolve_profile(&committed)
                != meow_config::resolve_profile(&raw_config);
            let keepalive_changed = match (
                meow_config::resolve_outbound_tcp_keepalive(&committed),
                meow_config::resolve_outbound_tcp_keepalive(&raw_config),
            ) {
                (Ok(old), Ok(new)) => old != new,
                _ => true,
            };
            // `ntp:` on the same footing — compared on its effective
            // service config (`enable` gates the rest), the shape the
            // supervisor's reconcile actually sees.
            let ntp_changed = match (
                meow_config::resolve_ntp(&committed),
                meow_config::resolve_ntp(&raw_config),
            ) {
                (Ok(old), Ok(new)) => old.enable.then_some(old) != new.enable.then_some(new),
                _ => true,
            };
            // And the TUN reconcile: the verbatim commit below still runs
            // `swap_config_and_reconcile_tun`, but with the PREVIOUS
            // routing and resolver — an `enable` flip or a restart-worthy
            // `tun:`/`fake-ip-range` diff would (re)spawn the device on a
            // document whose pool geometry the kept resolver does not
            // implement. The raw-checkable listener-dep half is already
            // gated unconditionally above (`listener_proxy_target_shape_err`
            // + `resolve_named_listeners`); the live-state half cannot be
            // proven without a built candidate, so refuse it (issue #974).
            let tun_changed = tun_transition_pending(&committed, &raw_config);
            // `find-process-mode` is the same class: the commit installs
            // the candidate's mode on the tunnel's live policy (issue
            // #974 review).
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
        // `sub-rules:` has no lenient arm — every block parse is strict,
        // so a structurally broken section committed verbatim would fail
        // the next boot and every warm mutation until then. Gate it like
        // the other document checks; declared rule-provider names stand
        // in for sets the failed builds could not produce (their
        // availability is environment, not shape) — issue #974 review.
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
        // Run unconditionally — the rebuild's undefined-block gate does
        // too (a `SUB-RULE` reference with no `sub-rules:` section fails
        // the next boot the same way). The resolved blocks also feed the
        // REMATCH-NAME check below, whose conditional
        // `SUB-RULE,(cond),<name>` lines only parse block-aware
        // (issue #974).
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
        // The rematch pair is strict in both modes the same way — a
        // malformed `type: rematch` action or `REMATCH-NAME` predicate
        // committed verbatim would hard-fail the next boot. Check them
        // with or without a `sub-rules:` section; rule lines go through
        // the build's block-aware parser, so a `(cond)` inside
        // `SUB-RULE` and the legs inside logic groups get the same
        // verdict as the build did (issue #974).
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
        // `type: dns` carries the same verbatim-commit obligation: the
        // force path never ran the build's structural gate, so a dns node
        // missing `name` must be refused here — everything else the type
        // tolerates by contract (issue #974).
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
        // The name set the edges are judged against is the map the build
        // produces — last-wins and built-in shadows included — not every
        // raw `type: rematch` declaration: a rematch shadowed by a later
        // same-named transport never becomes the leaf a member or
        // `dialer-proxy` binds (issue #974).
        let rematch_names =
            meow_config::declared_rematch_names(raw_config.proxies.as_deref().unwrap_or(&[]));
        // `type: dns` leaves fail the same two contracts a rematch does —
        // neither can front a `dialer-proxy` hop nor carry a relay leg
        // (issue #974) — so the edge/membership sweeps judge the union.
        let dns_names =
            meow_config::declared_dns_names(raw_config.proxies.as_deref().unwrap_or(&[]));
        let non_transport_names =
            |name: &str| rematch_names.contains(name) || dns_names.contains(name);
        // The reverse edge is the same hard defect the build's
        // `apply_dialer_proxies_validate` reports: a `dialer-proxy`
        // naming a statically known rematch leaf can never carry the
        // hop — a rematch re-enters routing, it does not dial. Judge the
        // edges that will actually bind — last-wins dedupe, built-in
        // shadows and rematch nodes skipped like the build does — not
        // every raw `dialer-proxy` key (issue #974).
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
        // Relay membership is the same hard defect the build reports at
        // `rebuild_from_raw`: a relay hop must dial and a rematch leaf
        // never does — both a static `proxies:` member and an
        // `include-all-proxies` expansion picking a declared leaf.
        // A *group* member's dynamic rematch pick is the probe's
        // business instead, exactly as in the build (issue #974).
        for group in raw_config.proxy_groups.as_deref().unwrap_or(&[]) {
            if group.group_type != "relay" {
                continue;
            }
            for member in group.proxies.as_deref().unwrap_or(&[]) {
                // Untrimmed like the build's `proxies.get(member)` — a
                // padded member name the registry never binds must not
                // collide with a leaf it never becomes.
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
        // The leaf/group duplicate-name gate is the same hard defect the
        // build reports: a failed static leaf still occupies its name as a
        // placeholder, so a same-named group collides with it at startup
        // exactly as a live leaf does. With no built candidate the mirror
        // predicts occupancy from the candidate's own declarations — a
        // document it rejects can never start up cleanly (codex review r1:
        // the fallback committed it, and the next config-save persisted a
        // startup-fatal document). Same blocking-pool discipline as the
        // NTP mirror below: the prediction runs constructor dry-runs.
        // An unchanged `ntp:` block escapes the diff gate even when
        // the candidate deleted the dialer target itself — committing
        // it verbatim would persist a reference the next startup's
        // built-map check hard-fails. With no built candidate the
        // name can only be proven against the candidate's own
        // declared proxies/groups (issue #974 review). The declared
        // provider mirror canonicalizes safe paths — real filesystem
        // reads — so it runs on the blocking pool, after the raw read
        // guard above has dropped.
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
        // The committed document's `dns:` verdict must still land on the
        // verbatim lane: it keeps the previous route table but a skipped
        // publish leaves the old resolver generation — `dns.enable: false`
        // in particular — answering forever, and a later same-inputs PUT
        // short-circuits on `dns_inputs_equal` so it can never reconcile
        // (issue #974 review). Rebuild against the KEPT proxies, provider
        // map and the live route table's own dialer-registry cell; a
        // rebuild failure rejects rather than committing a `dns:` section
        // nothing can serve.
        let verbatim_dns = {
            let live_route = state.tunnel.route_snapshot();
            // Cloned rather than holding the read guard across the await —
            // the commit's `commit_registry` write would deadlock on it.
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
        // No `reload_routing` ran, so tracked TCP predating the binding
        // is still live. A TUN that fails to come up is rolled back and
        // recorded there; the document is committed, so the PUT succeeds.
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
        proxies,
        rules,
        sub_rules,
        dialer_registry,
        rule_providers,
        proxy_providers,
        prefetched_payloads,
        dropped_providers,
    } = result;

    // Same admission contract for `sniffer:` (review #887): the TUN
    // carries the parsed `SnifferConfig` it was spawned with, and a
    // section `spawn_tun_from_raw` cannot parse fails the same restart a
    // sniffer diff triggers — tearing a healthy listener down on a 204
    // exactly as an unparsable `tun:` did before its gate. `force`
    // degrades the same way; the restart's rollback still prevents a
    // false `enable`. The rebuild never sees this section either, so it
    // must gate here — committed unchecked, the next boot's
    // `build_config` would hard-error on a value this PUT accepted.
    // Still ahead of `reconcile_dns_config` so a doomed PUT cannot
    // trigger that path's provider-registry side effects.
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

    // The listener *shape* was already gated unconditionally above; what
    // remains is the feature gate — whether THIS build serves a declared
    // type (e.g. `type: shadowsocks` without `listener-shadowsocks`), an
    // environment property `force` degrades like the other rebuild
    // failures. Listeners are still a startup snapshot (no hot-reload),
    // this only gates persistence.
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

    // The prospective-route dependency sweep — hard even under `force`:
    // the candidate's own `listeners[].proxy`/`rule` references and every
    // still-running listener's overrides must resolve against this map,
    // or publishing would strand a live inbound (a PUT removing both the
    // listener AND its dependency still has the running listener holding
    // the reference). Before the DNS rebuild dials and before
    // `reload_routing` publishes.
    if let Err((status, msg)) = listener_route_deps_guard(
        &state.listeners,
        &raw_config,
        &proxies,
        &sub_rules,
        &proxy_providers,
    ) {
        return reload_rejected(status, &msg);
    }

    // Issue #514: rebuild the DNS runtime too when its inputs changed —
    // failing here rejects the PUT before `reload_routing` publishes
    // anything (under `force` a broken dns section degrades to warn +
    // fallback, matching how force tolerates proxy errors).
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
                // Keeping the old resolver is only safe when it references
                // no runtime objects — `#name`/`rule-set:` adapters capture
                // refs whose registry/provider generation dies with the
                // route swap below. In that case fall back to a dns-less
                // candidate: a default resolver beats a dead one under the
                // force contract (issue #533 review).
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
                // A `None` keeps the previous resolver — whose fake-IP pool
                // implements the COMMITTED document's persistence flag. When
                // the candidate changed the effective flag
                // (`profile.store-fake-ip` > `dns.store-fake-ip` > false),
                // committing would claim a posture the kept pool never
                // implements — reject instead (issue #974). A `Some` carries
                // the dns-less build above: no fake-IP pool, nothing to
                // diverge.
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
                // Same exposure for the TUN reconcile (issue #974): with
                // the previous resolver kept, `swap_config_and_reconcile_tun`
                // below would still fire an `enable` flip or a `tun:`-tuple
                // restart — respawning the device on a document whose
                // fake-IP geometry (`fake-ip-range` feeds both the device
                // address and the pool) the kept generation does not
                // implement.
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

    // Prepare routing before the synchronous admission/cancellation boundary.
    // No old-policy setup can register after this cold reload completes.
    let mode = raw_config
        .mode
        .as_deref()
        .and_then(|mode| mode.parse().ok());
    // Snapshot the resolver being replaced before the commit — the swap
    // compares its fake-IP inputs against the publish payload's new
    // generation (issue #533 review).
    let prior_resolver = state.tunnel.resolver();
    // The named-TUN fake-IP pin gates first — unbypassable by `force`,
    // like the enable check above. Nothing else installs until the
    // swap's synchronous commit section (issue #974 review).
    if let Some(dns) = &dns {
        if let Err((status, msg)) = named_tun_fake_ip_guard(&state, &prior_resolver, dns) {
            return reload_rejected(status, &msg);
        }
    }
    // The logbook event's section counts — the document moves into the
    // swap before the publish's drop count is known.
    let reload_counts = (
        raw_config.proxies.as_ref().map_or(0, Vec::len),
        raw_config.proxy_groups.as_ref().map_or(0, Vec::len),
        raw_config.rules.as_ref().map_or(0, Vec::len),
    );
    let publish = PendingPublish {
        routing: Some(PendingRouting {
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
            install: RouteInstall::CancelTrackedTcp { mode },
        }),
        dns,
        lan_acl: Some(resolved_lan_acl),
    };
    // `reload_routing` inside the commit section cancels every tracked
    // TCP flow; any admitted since dialled under the binding. A TUN
    // that fails to come up is rolled back and recorded there; the
    // document is committed, so the PUT succeeds.
    let (_lane, receipt) = run_owned_mutation(&state, mutation, |state| async move {
        swap_config_and_reconcile_tun(
            &state,
            raw_config,
            publish,
            prior_resolver,
            preinstalled,
            TrackedTcp::AlreadyCancelled,
            None,
        )
        .await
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

/// Answer a rejected `PUT /configs`, recording the failure in the logbook.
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

/// The logbook event of a committed `PUT /configs`; a warning when `force`
/// pushed past errors.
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
