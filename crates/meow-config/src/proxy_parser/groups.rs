use super::*;

pub fn parse_proxy_group(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        true,
        providers,
        None,
    )
}

/// Variant of [`parse_proxy_group`] that wires a persistent [`meow_proxy::SelectorStore`]
/// into any `type: select` group it builds, so user picks survive restart.
pub fn parse_proxy_group_with_store(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
    store: Option<&meow_proxy::SelectorWriter>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        true,
        providers,
        store,
    )
}

/// Lenient variant: unknown members are warned and skipped rather than
/// erroring out. The multi-pass group resolver uses the corresponding
/// with-store variant when strict resolution stalls and every declared group
/// dependency has been built, and again on its final fallback when no further
/// progress is possible. This preserves meow-rs's existing missing-member
/// behavior; mihomo instead rejects a group whose static member name is
/// missing.
pub fn parse_proxy_group_lenient(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        false,
        providers,
        None,
    )
}

/// Lenient variant with persistent-selector wiring; see
/// [`parse_proxy_group_lenient`].
pub fn parse_proxy_group_lenient_with_store(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
    store: Option<&meow_proxy::SelectorWriter>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    parse_proxy_group_inner(
        config,
        existing_proxies,
        include_all_proxies,
        false,
        providers,
        store,
    )
}

fn parse_proxy_group_inner(
    config: &crate::raw::RawProxyGroup,
    existing_proxies: &HashMap<SmolStr, Arc<dyn Proxy>>,
    include_all_proxies: &[Arc<dyn Proxy>],
    strict: bool,
    providers: &HashMap<String, Arc<crate::proxy_provider::ProxyProvider>>,
    selector_store: Option<&meow_proxy::SelectorWriter>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    let mut proxies: Vec<Arc<dyn Proxy>> = Vec::new();

    // Match mihomo: include only top-level `proxies:` entries, not built-ins
    // or proxy groups that happen to have entered the registry already.
    if config.include_all_proxies.unwrap_or(false) {
        for p in include_all_proxies {
            proxies.push(Arc::clone(p));
        }
    }

    let proxy_names = config.proxies.as_deref().unwrap_or(&[]);
    for name in proxy_names {
        match existing_proxies.get(name.as_str()) {
            Some(proxy) => proxies.push(Arc::clone(proxy)),
            None if strict => {
                return Err(format!(
                    "group '{}' references unknown proxy '{}'",
                    config.name, name
                ));
            }
            None => {
                tracing::warn!(
                    "Proxy '{}' not found for group '{}', skipping",
                    name,
                    config.name
                );
            }
        }
    }

    // Group-level filter/exclude-filter/exclude-type (issue #358): applies to
    // provider-sourced members only, mirroring mihomo (static `proxies:`
    // members bypass it — upstream never filters compatible providers).
    let group_filter = crate::proxy_provider::GroupFilter::from_raw_group(config)
        .map_err(|e| format!("group '{}': {e}", config.name))?;
    // Collect usage before filtering: even a view with no matching members
    // touches its source provider on a real dial (mihomo GroupBase).
    let mut usage = Vec::new();
    let mut provider_slot = |p: &Arc<crate::proxy_provider::ProxyProvider>| {
        usage.extend(p.usage.iter().cloned());
        match &group_filter {
            Some(f) => p.derived_slot(f),
            None => Arc::clone(&p.slot),
        }
    };

    // Collect provider slots: include_all wires every provider; use: wires
    // specific ones. include-all iterates the map sorted by provider name so
    // the slot order — which defines a load-balance pick space and a
    // selector's default member — is stable across restarts/rebuilds
    // instead of following HashMap iteration order.
    let include_all_providers =
        config.include_all.unwrap_or(false) || config.include_all_providers.unwrap_or(false);
    let slots: Vec<meow_common::ProviderSlot> = if include_all_providers {
        let mut names: Vec<&str> = providers.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
            .into_iter()
            .map(|name| provider_slot(&providers[name]))
            .collect()
    } else {
        // Dedupe `use:` entries: listing the same provider twice would
        // double-count its members in a load-balance pick space (and show
        // them twice in `members()` for every group type). Static `proxies:`
        // duplicates keep their double weight — matching upstream.
        let mut seen = std::collections::HashSet::new();
        let mut slots = Vec::new();
        for pname in config.use_providers.as_deref().unwrap_or(&[]) {
            if !seen.insert(pname.as_str()) {
                continue;
            }
            match providers.get(pname.as_str()) {
                Some(p) => slots.push(provider_slot(p)),
                // Relay drops provider slots below anyway — an unknown
                // `use:` name there is inert, not a defect (issue #533).
                None if strict && config.group_type != "relay" => {
                    return Err(format!(
                        "group '{}' references unknown provider '{}'",
                        config.name, pname
                    ));
                }
                None => {
                    tracing::warn!(
                        "proxy-provider '{}' not found for group '{}', skipping",
                        pname,
                        config.name
                    );
                }
            }
        }
        slots
    };

    if proxies.is_empty() && slots.is_empty() {
        return Err(format!(
            "group '{}' has no valid proxies or providers",
            config.name
        ));
    }

    match config.group_type.as_str() {
        "select" => {
            // Class B (ADR-0002): `select` never runs a health-check loop —
            // upstream sweeps its static members since mihomo 90bf158, so
            // warn on the inert probe fields instead of ignoring silently.
            warn_inert_health_fields("select", &config.name, config);
            let mut group = SelectorGroup::new_with_providers(&config.name, proxies, slots)
                .with_provider_usage(usage)
                .with_display(group_display(config));
            if let Some(store) = selector_store {
                group = group.with_store(store.clone());
            }
            Ok(Arc::new(group))
        }
        "url-test" => {
            validate_group_chain_url(config)?;
            let tolerance = config.tolerance.unwrap_or(150);
            let group = UrlTestGroup::new_with_providers(&config.name, proxies, tolerance, slots)
                .with_runtime_options(
                    config
                        .url
                        .clone()
                        .unwrap_or_else(|| meow_common::DEFAULT_HEALTH_CHECK_URL.to_string()),
                    config.expected_status.clone().unwrap_or_default(),
                    selector_store.cloned(),
                )
                .with_chain_url(config.chain_url.clone())
                .with_provider_usage(usage)
                .with_display(group_display(config));
            Ok(Arc::new(group))
        }
        "fallback" => {
            validate_group_chain_url(config)?;
            let group = FallbackGroup::new_with_providers(&config.name, proxies, slots)
                .with_runtime_options(
                    config
                        .url
                        .clone()
                        .unwrap_or_else(|| meow_common::DEFAULT_HEALTH_CHECK_URL.to_string()),
                    config.expected_status.clone().unwrap_or_default(),
                    selector_store.cloned(),
                )
                .with_chain_url(config.chain_url.clone())
                .with_provider_usage(usage)
                .with_display(group_display(config));
            Ok(Arc::new(group))
        }
        "load-balance" => {
            validate_group_chain_url(config)?;
            let strategy = parse_lb_strategy(config.strategy.as_deref())?;
            Ok(Arc::new(
                LoadBalanceGroup::new_with_providers(&config.name, proxies, strategy, slots)
                    .with_test_url(
                        config
                            .url
                            .clone()
                            .unwrap_or_else(|| meow_common::DEFAULT_HEALTH_CHECK_URL.to_string()),
                    )
                    .with_chain_url(config.chain_url.clone())
                    .with_expected_status(config.expected_status.clone().unwrap_or_default())
                    .with_provider_usage(usage)
                    .with_display(group_display(config)),
            ))
        }
        "relay" => {
            // Relay is a fixed static chain — `use:`/`include-all` provider
            // members are dropped here (upstream accepts provider members;
            // `RelayGroup` here is static-only). `parse_relay_group` warns
            // per dropped config field.
            parse_relay_group(&config.name, proxies, config)
        }
        _ => Err(format!("unsupported group type: {}", config.group_type)),
    }
}

fn validate_group_chain_url(config: &crate::raw::RawProxyGroup) -> std::result::Result<(), String> {
    if let Some(chain_url) = config.chain_url.as_deref() {
        if !meow_proxy::health::is_valid_probe_url(chain_url) {
            return Err(format!(
                "group '{}': invalid chain-url '{chain_url}' (expected http:// or https:// URL)",
                config.name
            ));
        }
    }
    Ok(())
}

/// Warn-once for each health-check field present on a group type that
/// never runs probes (`select`, `relay`).
///
/// Since mihomo `90bf158` (v1.18.4) upstream health-checks the static
/// members of *every* group type; meow sweeps only `fallback`,
/// `url-test`, and `load-balance` — so `url`/`interval`/`lazy`/
/// `tolerance`/`expected-status` are inert here.  Warn rather than
/// silently ignore (Class B, ADR-0002); full parity is tracked in #555.
/// (`tolerance` is `url-test`-only even upstream, so its "sweeps all
/// group types" note refers to the probe loop, not that field.)
fn warn_inert_health_fields(group_type: &str, name: &str, config: &crate::raw::RawProxyGroup) {
    for (field, present) in [
        ("url", config.url.is_some()),
        ("chain-url", config.chain_url.is_some()),
        ("interval", config.interval.is_some()),
        ("lazy", config.lazy.is_some()),
        ("tolerance", config.tolerance.is_some()),
        ("expected-status", config.expected_status.is_some()),
    ] {
        if present {
            let note = match field {
                "tolerance" => " (upstream: `tolerance` is a `url-test`-only field)",
                "chain-url" => " (only automatic groups acting as a dialer-proxy probe chains)",
                _ => {
                    " (upstream: sweeps static members of all group types since \
                     mihomo 90bf158; meow does not — Class B ADR-0002)"
                }
            };
            tracing::warn!(
                group = name,
                "{group_type}: '{field}' is not used by {group_type} groups and will be \
                 ignored.{note}"
            );
        }
    }
}

/// `(field, present)` pairs for the provider-member fields a
/// `RawProxyGroup` can carry — shared by `warn_dropped_provider_fields`
/// and `parse_relay_group`'s empty-`proxies` diagnostic so the list
/// cannot drift between the warn and the error path.
fn provider_member_fields(config: &crate::raw::RawProxyGroup) -> [(&'static str, bool); 6] {
    [
        (
            "use",
            config
                .use_providers
                .as_deref()
                .is_some_and(|u| !u.is_empty()),
        ),
        ("include-all", config.include_all.unwrap_or(false)),
        (
            "include-all-providers",
            config.include_all_providers.unwrap_or(false),
        ),
        ("filter", config.filter.is_some()),
        ("exclude-filter", config.exclude_filter.is_some()),
        ("exclude-type", config.exclude_type.is_some()),
    ]
}

/// Warn-once for each provider-member field present on a group type that
/// never consumes provider slots (currently only `relay` — upstream
/// `NewRelay` takes providers; `RelayGroup` here is static-only).
/// `filter`/`exclude-*` act on provider members only on every group type,
/// so they are inert wherever no provider can supply members.
fn warn_dropped_provider_fields(group_type: &str, name: &str, config: &crate::raw::RawProxyGroup) {
    for (field, present) in provider_member_fields(config) {
        if present {
            tracing::warn!(
                group = name,
                "{group_type}: '{field}' is not used by {group_type} groups and will be \
                 ignored; {group_type} members come from 'proxies'/'include-all-proxies' \
                 only. (upstream: {group_type} accepts provider members — Class B ADR-0002)"
            );
        }
    }
}

/// Parse a `type: relay` group config block into a `RelayGroup`.
///
/// # Hard errors (Class A per ADR-0002)
///
/// - `proxies` is empty — upstream panics; we hard-error.
/// - `proxies` has length 1 — upstream silently acts as passthrough; we
///   hard-error with a diagnostic pointing to the correct group type.
///
/// # Warn-once (Class B per ADR-0002)
///
/// - `url`/`interval`/`lazy`/`tolerance`/`expected-status` present —
///   ignored; relay has no health-check loop.
/// - `use`/`include-all`/`include-all-providers`/`filter`/`exclude-filter`/
///   `exclude-type` present — ignored; upstream relay accepts provider
///   members, ours is static-only.
///
/// upstream: adapter/outbound/relay.go
fn parse_relay_group(
    name: &str,
    proxies: Vec<Arc<dyn Proxy>>,
    config: &crate::raw::RawProxyGroup,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    // Hard-error: empty proxies list. upstream panics. NOT panic. Class A.
    // A `use:`/`include-all`-only relay reaches here on provider slots
    // alone — name the dropped fields so the user sees why the list is
    // empty instead of a bare "no proxies" error.
    if proxies.is_empty() {
        let provider_hint = if provider_member_fields(config)
            .iter()
            .any(|(_, present)| *present)
        {
            " Provider fields ('use'/'include-all*') do not supply relay \
             members — relay chains come from 'proxies'/'include-all-proxies' \
             only."
        } else {
            ""
        };
        return Err(format!(
            "relay group '{name}': proxies list is empty; \
             relay requires at least 2 proxies.{provider_hint} \
             (upstream: panics; we reject — Class A ADR-0002)"
        ));
    }

    // Hard-error: single proxy. upstream silently acts as passthrough. Class A.
    if proxies.len() < 2 {
        return Err(format!(
            "relay group '{}': requires at least 2 proxies, got {}; \
             use `type: selector` or `type: direct` for a single proxy. \
             (upstream: silently acts as passthrough; we reject — Class A ADR-0002)",
            name,
            proxies.len()
        ));
    }

    // Hard-error: a statically declared `type: rematch` hop can never
    // carry the chain — the leaf's only action is a routing re-entry,
    // not a dial (issue #974: "Rematch is not a meow relay transport
    // hop; reject statically known uses"). A *group* member's dynamic
    // rematch pick is the probe's business: `RelayGroup::unwrap_proxy`
    // surfaces it so the scan transitions, and the cycle guard then
    // closes the loop fail-closed.
    if let Some(hop) = proxies.iter().find(|p| p.rematch_action().is_some()) {
        return Err(format!(
            "relay group '{name}': member '{}' is a rematch control outbound — \
             it cannot be a relay transport hop",
            hop.name()
        ));
    }

    // Warn-once on inert fields (Class B — relay has no probe loop and
    // consumes no provider slots).
    warn_inert_health_fields("relay", name, config);
    warn_dropped_provider_fields("relay", name, config);

    Ok(Arc::new(
        RelayGroup::new(name, proxies).with_display(group_display(config)),
    ))
}

/// A group's `hidden:` / `icon:` keys, defaulting to shown with no icon.
fn group_display(config: &crate::raw::RawProxyGroup) -> GroupDisplay {
    GroupDisplay {
        hidden: config.hidden.unwrap_or(false),
        icon: config.icon.as_deref().unwrap_or_default().into(),
    }
}
