//! Refresh remote modules and scripts. Validate each download against the
//! live profile before publishing the new rules, HTTPS policy and cache.

use dashmap::DashMap;
use meow_config::proxy_provider::ProxyProvider;
use meow_config::raw::RawConfig;
use meow_config::rule_provider::RuleProvider;
use meow_config::surge_modules::Refresh;
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

pub async fn run_loop(
    raw: Arc<RwLock<RawConfig>>,
    tunnel: Tunnel,
    dir: Option<PathBuf>,
    providers: Arc<DashMap<String, Arc<ProxyProvider>>>,
    rule_providers: Arc<RwLock<HashMap<String, Arc<RuleProvider>>>>,
) {
    let weak = tunnel.weak_inner();
    drop(tunnel);
    loop {
        // Subscribe before taking the snapshot to cover a concurrent PUT.
        // Profiles without periodic modules sleep until the next reload.
        let reloaded = meow_api::routes::CONFIG_RELOADED.notified();
        let (next, due) = Refresh::poll(&raw.read());
        if weak.strong_count() == 0 {
            return;
        }
        if due.is_empty() {
            tokio::select! {
                () = reloaded => {},
                () = tokio::time::sleep(next), if next != Duration::MAX => {},
            }
            continue;
        }
        for entry in due {
            let mut candidate = raw.read().clone();
            if !entry.current(&candidate) {
                continue;
            }
            let pending = match entry.download(&mut candidate, dir.as_deref()).await {
                Ok(update) => update,
                Err(error) => {
                    warn!("module or script refresh failed: {error:#}");
                    continue;
                }
            };

            // Re-read inside the same mutation lane as PUT /configs. A new
            // generation supersedes any in-flight download for the old one.
            let _lane = meow_api::routes::CONFIG_MUTATION.lock().await;
            let Some(inner) = weak.upgrade() else {
                return;
            };
            if !entry.current(&raw.read()) {
                continue;
            }
            let Some(pending) = pending else {
                if let Err(error) = entry.touch_cache(dir.as_deref()).await {
                    warn!("module or script cache touch failed: {error:#}");
                }
                continue;
            };
            let tunnel = Tunnel::from_inner(inner);
            let mut snapshot = raw.read().clone();
            snapshot.module = candidate.module;
            snapshot.mitm = candidate.mitm;
            let resolver = tunnel.resolver_slot();
            let selection = tunnel.selection_backing();
            let proxies = providers
                .iter()
                .map(|p| (p.key().clone(), Arc::clone(p.value())))
                .collect();
            let live_rulesets = rule_providers.read().clone();
            let root = dir.clone();
            let ts_registry = Arc::clone(tunnel.tailscale_registry());
            let result = tokio::task::spawn_blocking(move || {
                meow_common::with_tailscale_registry_scope(&ts_registry, || {
                    let rebuilt = meow_config::rebuild_from_raw_with_resolver(
                        &snapshot,
                        Some(&resolver),
                        root.as_deref(),
                        &proxies,
                        Some(live_rulesets),
                        &selection,
                    )?;
                    Ok::<_, anyhow::Error>((snapshot.module, snapshot.mitm, rebuilt))
                })
            })
            .await;
            match result {
                Ok(Ok((modules, mitm, rebuilt))) => {
                    {
                        let mut live = raw.write();
                        live.module = modules;
                        live.mitm = mitm;
                        tunnel.update_rules_with_https(
                            rebuilt.rules,
                            rebuilt.sub_rules,
                            rebuilt.https,
                        );
                    }
                    pending.commit().await;
                    info!("module or script policy updated");
                }
                Ok(Err(error)) => {
                    warn!("module or script refresh rejected: {error:#}");
                }
                Err(error) => warn!("module or script refresh task failed: {error}"),
            }
        }
    }
}
