//! Background subscription auto-refresh loop.
//!
//! Extracted from `main.rs` so downstream FFI callers that build a `Tunnel`
//! directly can wire the same auto-refresh behavior in without
//! reimplementing it.

use meow_config::proxy_provider::ProxyProvider;
use meow_config::raw::RawConfig;
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use std::sync::Arc;
use tracing::{debug, error, info, warn};

/// Poll subscriptions in `raw_config` every 60s; for each subscription whose
/// `interval` has elapsed (or which has never been fetched), download the
/// remote config, merge its proxies/groups/rules contribution (issue #640 —
/// local entries and sibling subscriptions survive), rebuild the tunnel, and
/// persist back to `config_path`. Runs forever; spawn as a background task.
///
/// The loop captures the tunnel weakly (issue #514): an embedder that drops
/// every `Tunnel` handle stops this loop instead of leaving it mutating a
/// dead tunnel's route table forever.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a shared handle wired at startup; grouping \
              them would only rename the same list"
)]
pub async fn run_loop(
    raw_config: Arc<RwLock<RawConfig>>,
    tunnel: Tunnel,
    // Backing config file for write-back — `None` under `--config-string`
    // (refreshes still apply in-memory; the persist step is skipped with a
    // warning rather than writing a phantom `./config.yaml`, issue #717).
    config_path: Option<String>,
    disk_baseline: Arc<meow_config::DiskConfigBaseline>,
    dns_server: Arc<RwLock<Option<meow_api::routes::DnsServerHandle>>>,
    rule_providers: Arc<
        RwLock<std::collections::HashMap<String, Arc<meow_config::rule_provider::RuleProvider>>>,
    >,
    // The live proxy-provider registry — `materialize_proxy_providers`
    // reuses its entries for still-declared names so committed groups
    // keep the live provider's slot, health state, and fetched content
    // instead of rebinding a freshly loaded (initially empty) provider.
    proxy_providers: Arc<dashmap::DashMap<String, Arc<ProxyProvider>>>,
    // The live provider-dialer cell (`Config::provider_dialer_registry`) —
    // providers a commit materializes for newly declared defs share the
    // registry the tunnel republishes (issue #489).
    provider_dialer_registry: meow_proxy::dialer::ProxyRegistry,
    // Shared supervisor — reconciled after each committed registry swap so
    // provider additions/removals/interval changes gain/lose their refresh
    // task without a restart (issue #543).
    rule_provider_refresh: Arc<meow_config::rule_provider_refresh::RefreshSupervisor>,
    // Shared supervisor for the proxy-provider `interval` tasks —
    // `commit_proxy_providers` reconciles it against the committed
    // declarations after each registry swap (issue #625).
    proxy_provider_refresh: Arc<
        meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor,
    >,
    // The running named listeners (startup snapshot — refreshes never
    // rebind them): their `proxy:`/`rule:` overrides gate every route
    // the loop would publish.
    running_listeners: Vec<meow_config::NamedListener>,
) {
    // Same provider-cache directory `load_config` used at startup — trusted
    // rebuilds of the daemon's own config must keep resolving relative
    // rule-provider paths the same way, not hard-fail with `cache_dir: None`
    // (issue #429 follow-up). A `--config-string` run has no backing file —
    // `None` reproduces startup's strictness instead of inventing a root
    // (issue #717).
    let cache_dir = config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(meow_config::resource_cache_dir_for_config_path);
    let weak = tunnel.weak_inner();
    drop(tunnel);
    loop {
        // Pin the tunnel for one pass only — between passes it may be
        // dropped, in which case this loop exits.
        let Some(inner) = weak.upgrade() else {
            info!("tunnel dropped; stopping subscription refresh loop");
            return;
        };
        let tunnel = Tunnel::from_inner(inner);
        let subs_to_refresh: Vec<(String, String, Option<String>)> = {
            let raw = raw_config.read();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            raw.subscriptions
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .filter(|s| match (s.interval, s.last_updated) {
                    (_, None) => true,
                    // Clamp before the i64 cast: `u64::MAX as i64` wraps
                    // negative, which would retrigger a refresh every poll
                    // (issue #648 review).
                    (Some(interval), Some(last)) => {
                        now.saturating_sub(last)
                            >= interval.min(meow_common::MAX_DURATION_SECS) as i64
                    }
                    (None, Some(_)) => false,
                })
                .map(|s| (s.name.clone(), s.url.clone(), s.proxy.clone()))
                .collect()
        };

        for (name, url, proxy_name) in subs_to_refresh {
            info!("Auto-refreshing subscription '{}'", name);
            // `strict` is a property of the daemon's live config, not the
            // fetched subscription payload — it gates both payload shape
            // errors in the parser and ECH pre-resolution below. A remote
            // payload defect (`PayloadDefect`) degrades: the iteration
            // stamps `last_updated`, retains the previously applied
            // contribution, and retries at `interval` — never a
            // daemon-wide kill switch over third-party bytes.
            let strict = raw_config.read().strict.unwrap_or(false);
            // `proxy:` resolves against the route map published into the
            // provider dialer registry — a name a rebuild removed stays
            // unresolvable until the next pass (treated like a transport
            // failure: `last_updated` is not stamped, so the retry honors
            // the loop cadence, issue #625).
            let download_proxy = match meow_config::internal_http::resolve_download_proxy(
                &provider_dialer_registry,
                proxy_name.as_deref(),
            ) {
                Ok(p) => p,
                Err(e) => {
                    warn!("subscription '{name}': {e:#}");
                    meow_api::routes::subscription_failed(&name, &format!("{e:#}"));
                    continue;
                }
            };
            match meow_config::subscription::fetch_subscription(
                &url,
                strict,
                download_proxy.as_ref(),
            )
            .await
            {
                Ok(mut fetched) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;

                    // Pre-resolve any DNS-sourced ECH configs before taking the
                    // mutation lane — preresolve_ech is async network I/O and
                    // must not serialize other config commits.
                    if let Err(e) =
                        meow_config::ech_dns::preresolve_ech(&mut fetched.proxies, strict).await
                    {
                        warn!(
                            "subscription '{}': ECH pre-resolution failed (strict mode): {}; \
                             skipping refresh",
                            name, e
                        );
                        meow_api::routes::subscription_failed(
                            &name,
                            &format!("ECH pre-resolution failed: {e}"),
                        );
                        // Same stamping as the rebuild-error arms below —
                        // a statically-defective payload shouldn't
                        // re-download every 60 s either (issue #533 review).
                        // In-lane so a sibling commit's clone→write can't
                        // silently drop the stamp.
                        let _lane = meow_api::routes::CONFIG_MUTATION.lock().await;
                        stamp_last_updated(&raw_config, &name, &url, now);
                        continue;
                    }

                    // Issue #514: the commit runs inside the same
                    // `CONFIG_MUTATION` lane every API mutation uses, and
                    // builds the candidate on a CLONE — `raw_config` is only
                    // written after the rebuild succeeds. Previously the
                    // fetched payload was written into the live raw config
                    // first, so a failed rebuild left `GET /configs` and the
                    // next cold start carrying a rejected config while the
                    // running routing stayed old.
                    let _lane = meow_api::routes::CONFIG_MUTATION.lock().await;
                    let candidate = {
                        let mut c = raw_config.read().clone();

                        // A `DELETE /api/subscriptions/{name}` landing while
                        // the fetch was in flight removes the entry under
                        // this lane — re-verify inside it so the fetched
                        // payload cannot resurrect a deleted subscription
                        // (same guard the manual refresh endpoint runs,
                        // issue #543 review).
                        // A same-name re-add or rewrite with a different
                        // URL is likewise stale — the fetched payload came
                        // from the old source (issue #543 review).
                        let Some(sub) = c.subscriptions.as_mut().and_then(|subs| {
                            subs.iter_mut().find(|s| s.name == name && s.url == url)
                        }) else {
                            info!(
                                "subscription '{name}' removed or changed while its \
                                 refresh was in flight; discarding fetched payload"
                            );
                            continue;
                        };
                        sub.last_updated = Some(now);

                        // Contribution merge (issue #640): the payload
                        // replaces only this subscription's tracked entries
                        // — local proxies/groups/rules and sibling
                        // subscriptions' content survive the refresh.
                        let counts =
                            meow_config::subscription::apply_subscription(&mut c, &name, fetched)
                                .expect("the subscription entry was just re-verified");
                        debug!(
                            "subscription '{name}': committed \
                             {} proxies / {} groups / {} rules (merged totals)",
                            counts.proxies, counts.proxy_groups, counts.rules
                        );
                        c
                    };

                    let resolver = tunnel.resolver_slot();
                    // Rebuild against the live provider slots and the global
                    // selector store — the empty-providers variant would
                    // strand `use:`/`include-all` group members (and the
                    // dialer chains provider nodes declare, issue #489) on
                    // every subscription commit.
                    let rebuild = tokio::task::spawn_blocking({
                        let candidate = candidate.clone();
                        let cache_dir = cache_dir.clone();
                        let provider_dialer_registry = provider_dialer_registry.clone();
                        // Snapshot inside the mutation lane so the rebuild
                        // resolves `use:` against the committed provider set.
                        let proxy_providers: std::collections::HashMap<_, _> = proxy_providers
                            .iter()
                            .map(|e| (e.key().clone(), Arc::clone(e.value())))
                            .collect();
                        let selection = tunnel.selection_backing();
                        let dns_cell = tunnel.dns_outbound_cell();
                        let direct_policy = tunnel.direct_policy_cell();
                        move || {
                            // The runtime variant attaches the tunnel's
                            // selection backing so a `select` group in the
                            // fetched config keeps the user's persisted
                            // choice — the plain resolver variant would
                            // reset every selector to its first member on
                            // each refresh (issue #543). The candidate's
                            // provider set still loads fresh and is swapped
                            // into the live registry only once validated
                            // (issue #533).
                            meow_config::rebuild_from_raw_runtime_with_policy(
                                &candidate,
                                Some(&resolver),
                                &proxy_providers,
                                cache_dir.as_deref(),
                                &provider_dialer_registry,
                                &selection,
                                &dns_cell,
                                Some(&direct_policy),
                                None,
                            )
                        }
                    })
                    .await;

                    match rebuild {
                        Ok(Ok(result)) => {
                            let meow_config::RebuildResult {
                                proxies: new_proxies,
                                rules: new_rules,
                                sub_rules: new_sub_rules,
                                https,
                                dialer_registry: new_registry,
                                rule_providers: new_rule_providers,
                                proxy_providers: new_proxy_providers,
                                prefetched_payloads: new_prefetched_payloads,
                                dropped_providers,
                                tailscale_nodes,
                            } = result;
                            // Same guard as `apply_raw_to_tunnel`: a group
                            // warn-dropped under lenient parsing must not
                            // commit silently — rules still reference it
                            // and would dead-route (issue #543 review).
                            if let Some(missing) = candidate
                                .proxy_groups
                                .as_deref()
                                .unwrap_or_default()
                                .iter()
                                .map(|group| group.name.clone())
                                .find(|name| !new_proxies.contains_key(name.as_str()))
                            {
                                warn!(
                                    "subscription '{name}': proxy group '{missing}' \
                                     failed validation; NOT committing"
                                );
                                meow_api::routes::subscription_failed(
                                    &name,
                                    &format!("proxy group '{missing}' failed validation"),
                                );
                                stamp_last_updated(&raw_config, &name, &url, now);
                                continue;
                            }
                            // Same prospective-route sweep as
                            // `apply_raw_to_tunnel`: a refresh that drops a
                            // running listener's forced proxy or selected
                            // block must not publish — the inbound cannot
                            // be re-pointed without a restart.
                            if let Err((_status, msg)) = meow_api::routes::listener_route_deps_guard(
                                &running_listeners,
                                &candidate,
                                &new_proxies,
                                &new_sub_rules,
                                &new_proxy_providers,
                            ) {
                                warn!("subscription '{name}': {msg}; NOT committing");
                                meow_api::routes::subscription_failed(&name, &msg);
                                stamp_last_updated(&raw_config, &name, &url, now);
                                continue;
                            }
                            // A swapped proxy set changes the objects a
                            // `#name` nameserver or `rule-set:` policy key
                            // references — reconcile BEFORE the raw write so
                            // the old-vs-candidate comparison still sees the
                            // previous raw (issue #514 review).
                            let dns = match meow_api::routes::reconcile_dns_config(
                                &raw_config,
                                &candidate,
                                config_path.as_deref(),
                                &new_proxies,
                                Some(&new_rule_providers),
                                Some(&new_prefetched_payloads),
                                Some(tunnel.resolver()),
                                Some(&new_registry),
                            )
                            .await
                            {
                                Ok(dns) => dns,
                                Err((_status, msg)) => {
                                    // reconcile_dns_config's contract: Err
                                    // rejects the whole mutation. Committing
                                    // anyway would swap routing while the
                                    // retained resolver's `#name` adapters
                                    // lose their registry cell — dead refs
                                    // that fail closed forever (issue #533
                                    // review). Skip the commit entirely; the
                                    // next interval retries.
                                    warn!(
                                        "subscription '{name}': dns reconcile failed; \
                                         NOT committing: {msg}"
                                    );
                                    meow_api::routes::subscription_failed(
                                        &name,
                                        &format!("DNS reconcile failed: {msg}"),
                                    );
                                    stamp_last_updated(&raw_config, &name, &url, now);
                                    continue;
                                }
                            };

                            // The named-TUN fake-IP guard from
                            // `commit_raw_candidate`: a refresh moving the
                            // pool under a running named device strands
                            // its pinned range — refuse before anything
                            // publishes (the next interval retries).
                            if let (Some(dns), Some(meow_tunnel::TunOwner::Named(tun_name))) =
                                (&dns, tunnel.tun_owner())
                            {
                                if meow_api::routes::tun_fake_ip_changed(
                                    &tunnel.resolver(),
                                    &dns.resolver,
                                ) {
                                    let msg = format!(
                                        "resolver change moves the fake-IP pool while \
                                         named `type: tun` listener '{tun_name}' is running \
                                         — the device pins the pool it started with; \
                                         restart meow to apply it"
                                    );
                                    warn!("subscription '{name}': {msg}; NOT committing");
                                    meow_api::routes::subscription_failed(&name, &msg);
                                    stamp_last_updated(&raw_config, &name, &url, now);
                                    continue;
                                }
                            }
                            if meow_api::routes::shutdown_requested() {
                                info!(
                                    "Skipping subscription '{}' commit: server is shutting down",
                                    name
                                );
                                continue;
                            }
                            // Publish the rebuilt resolver to every
                            // consumer before the route swap drops the old
                            // registry cell — a `#name` upstream resolving
                            // through the standalone DNS server's or host
                            // hook's OLD resolver would fail closed until
                            // `publish_dns` runs (issue #533).
                            if let Some(dns) = &dns {
                                meow_api::routes::install_resolver_everywhere(
                                    &tunnel,
                                    dns_server.as_ref(),
                                    dns,
                                );
                            }
                            tunnel.update_routing_with_https(
                                new_proxies,
                                new_rules,
                                new_sub_rules,
                                new_registry,
                                https,
                            );
                            // `dns.respect-rules`: publish after the route
                            // swap so a rule-routed upstream dial can never
                            // read the new resolver against the old table.
                            if let Some(dns) = &dns {
                                meow_api::routes::publish_respect_rules(dns, &tunnel);
                            }
                            // Commit point: the candidate's provider sets —
                            // already referenced by the rules and DNS
                            // `rule-set:` matchers — become the live
                            // registries (issue #533 review); the interval
                            // refresh loops follow the committed set
                            // (issue #543).
                            rule_provider_refresh
                                .commit_registry(&rule_providers, new_rule_providers);
                            meow_api::routes::commit_proxy_providers(
                                &proxy_providers,
                                &new_proxy_providers,
                                candidate.strict.unwrap_or(false),
                                candidate.proxy_providers.as_ref(),
                                &proxy_provider_refresh,
                            );
                            dropped_providers.record();
                            meow_api::routes::tailscale::commit_tailscale_generation(
                                &tunnel,
                                &candidate,
                                tailscale_nodes,
                            );
                            // Commit raw + routing together inside the lane:
                            // the on-disk/dashboard view and the running
                            // router can no longer diverge on failure.
                            // NB: this bypasses `swap_config_and_reconcile_tun`
                            // — sound only because a fetched subscription can
                            // never alter `tun:`/`dns:`/`max-connections`, so
                            // no TUN/DNS reconcile can be owed. If a future
                            // merge widens the candidate's sections, route it
                            // through the reconcile instead (issue #543
                            // review).
                            let update = meow_api::routes::subscription_update(
                                &raw_config.read(),
                                &candidate,
                                &name,
                            );
                            *raw_config.write() = candidate.clone();
                            if let Some(dns) = dns {
                                meow_api::routes::publish_dns(&tunnel, dns_server.as_ref(), &dns)
                                    .await;
                            }
                            // Health-check tasks follow the new group set
                            // (issue #514).
                            tunnel.reconcile_health_checks(
                                &meow_config::extract_health_check_specs_with_default(
                                    candidate.proxy_groups.as_deref().unwrap_or(&[]),
                                    meow_config::effective_health_check_lazy(
                                        candidate.health_check_lazy,
                                    ),
                                ),
                            );
                            info!("Subscription '{}' refreshed successfully", name);
                            if let Some(update) = update {
                                update.record();
                            }
                            // Save while still in the lane: every other
                            // writer serializes its rename under
                            // `CONFIG_MUTATION`, so the file's last writer
                            // must follow commit order — otherwise an older
                            // candidate's rename can land last and
                            // resurrect stale state on restart (issue #543
                            // review). A `--config-string` run has no
                            // backing file — keep the in-memory refresh and
                            // skip the write instead of inventing
                            // `./config.yaml` (issue #717).
                            match config_path.as_deref().filter(|p| !p.is_empty()) {
                                Some(path) => {
                                    if let Err(e) = meow_config::persist_raw_config_async(
                                        path,
                                        &candidate,
                                        &disk_baseline,
                                    )
                                    .await
                                    {
                                        // Runtime and raw committed — disk may
                                        // diverge until the next successful save.
                                        warn!("auto-save after refreshing '{name}' failed: {e}");
                                    }
                                }
                                None => warn!(
                                    "subscription '{name}' refreshed but not persisted — \
                                     no backing config file (--config-string)"
                                ),
                            }
                        }
                        Ok(Err(e)) => {
                            error!("Failed to rebuild after refreshing '{}': {}", name, e);
                            meow_api::routes::subscription_failed(&name, &format!("{e:#}"));
                            // Still stamp `last_updated` on the live raw —
                            // without it the next 60 s pass re-downloads and
                            // re-fails forever instead of honoring
                            // `interval` (issue #514 review).
                            stamp_last_updated(&raw_config, &name, &url, now);
                        }
                        Err(e) => {
                            error!(
                                "Failed to join rebuild task after refreshing '{}': {}",
                                name, e
                            );
                            meow_api::routes::subscription_failed(
                                &name,
                                &format!("the rebuild task failed: {e}"),
                            );
                            // Same stamping as the rebuild-error arm — a
                            // panicking task shouldn't re-download every
                            // 60 s either.
                            stamp_last_updated(&raw_config, &name, &url, now);
                        }
                    }
                }
                Err(e) => {
                    error!("Failed to refresh subscription '{}': {}", name, e);
                    meow_api::routes::subscription_failed(&name, &format!("{e:#}"));
                    // A payload defect is permanent until the publisher fixes
                    // it — stamp `last_updated` so the pass honors `interval`
                    // rather than re-downloading the same garbled body every
                    // 60 s (issue #533 review). Transport failures stay
                    // unstamped so a flaky network retries next pass.
                    if e.downcast_ref::<meow_config::subscription::PayloadDefect>()
                        .is_some()
                    {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs() as i64;
                        // In-lane so a sibling commit's clone→write can't
                        // silently drop the stamp.
                        let _lane = meow_api::routes::CONFIG_MUTATION.lock().await;
                        stamp_last_updated(&raw_config, &name, &url, now);
                    }
                }
            }
        }

        drop(tunnel);
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

/// Stamp `last_updated` on the live subscription entry only when BOTH `name`
/// and `url` still match what the refresh fetched — if the operator concurrently
/// re-pointed the subscription at a new URL (or deleted and re-added it), the
/// failed attempt against the old URL must not suppress refreshing the new URL
/// for a full interval.
fn stamp_last_updated(raw_config: &RwLock<RawConfig>, name: &str, url: &str, now: i64) {
    let mut live = raw_config.write();
    if let Some(sub) = live
        .subscriptions
        .as_mut()
        .and_then(|subs| subs.iter_mut().find(|s| s.name == name && s.url == url))
    {
        sub.last_updated = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_config::raw::RawSubscription;

    fn sub(name: &str, url: &str) -> RawSubscription {
        RawSubscription {
            name: name.to_string(),
            url: url.to_string(),
            interval: Some(3600),
            last_updated: None,
            proxy: None,
            prepend_rules: None,
            applied_proxies: Vec::new(),
            applied_groups: Vec::new(),
            applied_rules: Vec::new(),
            extra: Default::default(),
        }
    }

    #[test]
    fn stamp_last_updated_requires_matching_name_and_url() {
        let raw = RwLock::new(RawConfig {
            subscriptions: Some(vec![sub("provider", "https://example.com/v2")]),
            ..Default::default()
        });

        // A stale failure from the old URL must not suppress the new URL.
        stamp_last_updated(&raw, "provider", "https://example.com/v1", 1000);
        assert_eq!(
            raw.read().subscriptions.as_ref().unwrap()[0].last_updated,
            None
        );

        // Matching name and URL stamps as expected.
        stamp_last_updated(&raw, "provider", "https://example.com/v2", 2000);
        assert_eq!(
            raw.read().subscriptions.as_ref().unwrap()[0].last_updated,
            Some(2000)
        );
    }
}
