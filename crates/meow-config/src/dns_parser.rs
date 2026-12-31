use crate::raw::{RawConfig, RawHosts};
use crate::rule_provider::RuleProvider;
use crate::DnsConfig;
use meow_common::{DnsMode, Rule};
use meow_dns::fakeip::{
    DomainMatcher, FileStore, MemoryStore, Pool, Skipper, SkipperAction, SkipperMode, SkipperRule,
    Store,
};
use meow_dns::resolver::{
    FallbackFilter, HostEntry, NameserverPolicy, NameserverPolicyMatcher, PolicyEntry,
};
use meow_dns::upstream::{NameServerEntry, NameServerUrl};
use meow_dns::{DnsClient, Resolver, SystemHosts};
use meow_rules::{DomainKeyDefect, RuleSet, RuleSetBehavior};
use meow_trie::DomainTrie;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tracing::warn;

static MIHOMO_PROXY_TAGS: std::sync::OnceLock<()> = std::sync::OnceLock::new();

/// Opt in at process startup, before validation or loading any profiles.
/// A subscription or an API reload cannot change the fragment dialect.
pub fn enable_mihomo_proxy_tags() {
    MIHOMO_PROXY_TAGS.get_or_init(|| ());
}

/// Upstream Go mihomo default for v4 fake-IP CIDR. Used when
/// `enhanced-mode: fake-ip` is set but `fake-ip-range` is omitted.
pub(crate) const DEFAULT_FAKE_IP_RANGE_V4: &str = "198.18.0.1/16";

/// `prior` is the resolver generation being replaced (config reload); its
/// fake-IP pool is carried over when the configured range and store
/// identity (in-memory vs the same backing file) are unchanged, so clients
/// holding earlier `host → fake-ip` answers keep a valid reverse mapping.
/// Pass `None` on cold start.
pub async fn parse_dns(
    raw: &RawConfig,
    mmdb_path: Option<&std::path::Path>,
    cache_dir: Option<&std::path::Path>,
    proxy_registry: &HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    geosite: Option<Arc<meow_rules::geosite::GeositeDB>>,
    rule_providers: &HashMap<String, Arc<RuleProvider>>,
    prior: Option<&Resolver>,
) -> Result<DnsConfig, anyhow::Error> {
    // Box the inner future so `parse_dns` does not embed a second full copy
    // of `parse_dns_with_system_hosts`'s state machine on the caller's stack.
    Box::pin(parse_dns_with_system_hosts(
        raw,
        mmdb_path,
        cache_dir,
        proxy_registry,
        geosite,
        rule_providers,
        prior,
        None,
    ))
    .await
}

#[allow(clippy::too_many_arguments)]
async fn parse_dns_with_system_hosts(
    raw: &RawConfig,
    mmdb_path: Option<&std::path::Path>,
    cache_dir: Option<&std::path::Path>,
    proxy_registry: &HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    geosite: Option<Arc<meow_rules::geosite::GeositeDB>>,
    rule_providers: &HashMap<String, Arc<RuleProvider>>,
    prior: Option<&Resolver>,
    system_hosts_override: Option<Arc<SystemHosts>>,
) -> Result<DnsConfig, anyhow::Error> {
    validate_node_policy_sources(raw)?;
    // `strict` (top-level `strict: true`, issue #533): static config defects
    // become hard errors; transient resolution failures stay lenient.
    let strict = raw.strict.unwrap_or(false);
    if let Some(n) = raw.dns.as_ref().and_then(|d| d.nftset.as_ref()) {
        n.parse().map_err(|e| anyhow::anyhow!("dns.{e}"))?;
    }
    let dns = match &raw.dns {
        Some(dns) if dns.enable.unwrap_or(false) => dns,
        _ => {
            if raw.dns.as_ref().is_some_and(|d| d.listen.is_some()) {
                warn!("dns.listen is set but dns.enable is false — no DNS listener is started");
            }
            let hosts = build_hosts_trie(raw.hosts.as_ref(), strict)?;
            let use_hosts = raw.dns.as_ref().and_then(|d| d.use_hosts).unwrap_or(true);
            let dns_ipv6 = raw
                .dns
                .as_ref()
                .and_then(|d| d.ipv6)
                .unwrap_or_else(|| crate::effective_ipv6(raw.ipv6));
            let resolver = Resolver::new_system(hosts, use_hosts, dns_ipv6);
            let resolver = Arc::new(resolver);
            return Ok(DnsConfig {
                // Disabled is published on the generation itself: a
                // `type: dns` leaf serves SERVFAIL on it rather than
                // dialling this stub's fallback upstream (issue #974).
                resolver_slot: meow_dns::new_resolver_slot_state(Arc::clone(&resolver), false),
                resolver,
                listen_addr: None,
                enabled: false,
                proxy_resolver: None,
                respect_rules_cell: None,
                respect_rules_bootstrap: None,
            });
        }
    };

    let exclusive = dns.nameserver_policy_exclusive.unwrap_or(true);
    let use_hosts = dns.use_hosts.unwrap_or(true);
    let use_system_hosts = dns.use_system_hosts.unwrap_or(true);
    let dns_ipv6 = dns.ipv6.unwrap_or_else(|| crate::effective_ipv6(raw.ipv6));

    // mihomo `prefer-h3`: applied to every `https://` entry before parsing,
    // so an entry that spells its own `?h3=` keeps the last word.
    let prefer_h3 = dns.prefer_h3.unwrap_or(false);
    let rewrite = |url: &mut String| {
        if MIHOMO_PROXY_TAGS.get().is_some() {
            apply_mihomo_proxy_tag(url, |name| proxy_registry.contains_key(name))?;
        }
        Ok::<_, anyhow::Error>(())
    };
    // Rewrite only the normal DNS pools, before the capability checks,
    // bootstrap planning and respect-rules tagging see the entries.
    let parse_pool = |pool: &[String]| {
        let mut urls = prefer_h3_list(pool, prefer_h3);
        urls.iter_mut().try_for_each(rewrite)?;
        parse_nameserver_entries(&urls)
    };
    let main_urls = parse_pool(dns.nameserver.as_deref().unwrap_or_default())?;
    let fallback_urls = parse_pool(dns.fallback.as_deref().unwrap_or_default())?;
    let default_ns_urls = parse_nameserver_entries(&prefer_h3_list(
        dns.default_nameserver.as_deref().unwrap_or(&[]),
        prefer_h3,
    ))?;
    let proxy_ns_urls = parse_nameserver_entries(&prefer_h3_list(
        dns.proxy_server_nameserver.as_deref().unwrap_or(&[]),
        prefer_h3,
    ))?;
    let direct_ns_urls = parse_pool(dns.direct_nameserver.as_deref().unwrap_or_default())?;

    // The same `prefer-h3` rewrite for `nameserver-policy` values, which are
    // URL strings until the policy builder parses them. Computed *before* the
    // capability guard below: a policy-only config (`prefer-h3` with every DoH
    // upstream under `nameserver-policy`) is exactly the case the raw strings
    // would miss.
    let mut effective_policy = dns
        .nameserver_policy
        .as_ref()
        .map(|map| prefer_h3_policy_map(map, prefer_h3));
    if let Some(policy) = &mut effective_policy {
        for value in policy.values_mut() {
            match value {
                crate::raw::RawNspValue::One(url) => rewrite(url)?,
                crate::raw::RawNspValue::Many(urls) => urls.iter_mut().try_for_each(rewrite)?,
            }
        }
    }
    // The global `prefer-h3` does NOT apply to the node policy: proxy
    // hostname resolution is latency-sensitive and a silent H3→H2 fallback
    // would just time out. An explicit `?h3=` entry still works and
    // is still capability-gated below.
    let effective_proxy_policy = active_node_policy(raw).cloned();

    // Pre-parse policy entries once for all static validation scans below
    // (H3 capability gate, reserved tag check, respect-rules bootstrap check,
    // and proxied QUIC hostname check). Unparseable entries fail inside
    // `build_nameserver_policy`.
    let parsed_main_policy_entries: Vec<NameServerEntry> = effective_policy
        .iter()
        .flat_map(|map| map.values())
        .flat_map(|v| v.as_urls())
        .filter_map(|raw| NameServerEntry::parse(raw).ok())
        .collect();
    let parsed_proxy_policy_entries: Vec<NameServerEntry> = effective_proxy_policy
        .iter()
        .flat_map(|map| map.values())
        .flat_map(|v| v.as_urls())
        .filter_map(|raw| NameServerEntry::parse(raw).ok())
        .collect();

    // A `prefer-h3` / `?h3=` entry needs a build that can speak QUIC. Reject
    // the config here — client construction would otherwise panic, which is a
    // process abort rather than a config error (ADR-0002 Class A).
    if !cfg!(feature = "dns-quic") {
        let asks_h3 = |entries: &[NameServerEntry]| {
            entries.iter().any(
                |e| matches!(&e.url, meow_dns::NameServerUrl::Https { h3, .. } if h3.is_enabled()),
            )
        };
        if asks_h3(&main_urls)
            || asks_h3(&fallback_urls)
            || asks_h3(&default_ns_urls)
            || asks_h3(&proxy_ns_urls)
            || asks_h3(&direct_ns_urls)
            || asks_h3(&parsed_main_policy_entries)
            || asks_h3(&parsed_proxy_policy_entries)
        {
            anyhow::bail!(
                "dns.prefer-h3 / '?h3=' asks for DNS over HTTP/3, which requires a build \
                 with the 'dns-quic' feature; this binary was built without it"
            );
        }
    }

    let ts_lists = [
        &main_urls[..],
        &fallback_urls[..],
        &default_ns_urls[..],
        &proxy_ns_urls[..],
        &direct_ns_urls[..],
        &parsed_main_policy_entries[..],
        &parsed_proxy_policy_entries[..],
    ];
    for list in ts_lists {
        for entry in list {
            if let meow_dns::NameServerUrl::Tailscale { node } = &entry.url {
                #[cfg(not(feature = "tailscale"))]
                anyhow::bail!(
                    "ts nameserver '{node}' requires a build with the 'tailscale' feature; \
                     this binary was built without it"
                );
                #[cfg(feature = "tailscale")]
                if proxy_registry.contains_key("DIRECT") {
                    match proxy_registry.get(node.as_str()) {
                        Some(p) if p.adapter_type() == meow_common::AdapterType::Tailscale => {}
                        Some(_) => anyhow::bail!(
                            "ts nameserver references '{node}', which is not a `type: tailscale` proxy"
                        ),
                        None => anyhow::bail!(
                            "ts nameserver references unknown Tailscale node '{node}'"
                        ),
                    }
                }
            }
        }
    }

    // mihomo `respect-rules`: route each untagged upstream's *own dial*
    // through the tunnel's rule engine (see `RawDns::respect_rules`). The
    // rule engine lives in the tunnel, which does not exist yet at this
    // point, so the resolver carries a forwarding cell and the owning
    // application publishes the real dialer afterwards.
    //
    // Tagging runs *before* the QUIC checks below on purpose: an explicitly
    // tagged hostname `quic://`/`h3=true` upstream is refused at load (the
    // QUIC peer is needed before the handshake, and a remote-resolution proxy
    // cannot know it), while the rule-routed sentinel is exempt — its dialer
    // bootstraps the hostname locally before the handshake. Tagging is pure —
    // nothing here builds clients — so this ordering carries no panic risk.
    let respect_rules = dns.respect_rules.unwrap_or(false);
    let respect_rules_cell: Option<meow_dns::RespectRulesCell> = if respect_rules {
        // mihomo parity: the bootstrap resolver for proxy server hostnames is
        // mandatory — it is what stops a rule-routed DNS dial from re-entering
        // itself. Everything below it (`proxy-server-nameserver`,
        // `direct-nameserver`, the node policy) stays outside the rule-routed
        // set for the same reason.
        if proxy_ns_urls.is_empty() {
            anyhow::bail!(
                "dns.respect-rules is on but 'proxy-server-nameserver' is empty; mihomo requires \
                 a bootstrap resolver for proxy server hostnames — add e.g. \
                 'proxy-server-nameserver: [223.5.5.5]'"
            );
        }
        if proxy_registry.contains_key(meow_dns::RESPECT_RULES_PROXY) {
            anyhow::bail!(
                "a proxy is named '{}', which collides with the reserved dns.respect-rules \
                 routing entry; rename the proxy",
                meow_dns::RESPECT_RULES_PROXY
            );
        }
        // A nameserver *tag* naming the sentinel would pull a bootstrap
        // resolver into the rule engine — the recursion the key must not
        // have — and `circular_proxy_tags` cannot see it (the sentinel is not
        // a real node). Reject it wherever a tag can appear.
        for (entries, key) in [
            (&main_urls, "dns.nameserver"),
            (&fallback_urls, "dns.fallback"),
            (&default_ns_urls, "dns.default-nameserver"),
            (&proxy_ns_urls, "dns.proxy-server-nameserver"),
            (&direct_ns_urls, "dns.direct-nameserver"),
            (&parsed_main_policy_entries, "dns.nameserver-policy"),
            (&parsed_proxy_policy_entries, "dns.nameserver-policy"),
        ] {
            reject_reserved_proxy_tag(entries, key)?;
        }
        // Fail closed (mihomo parity — config.go hard-requires
        // default-nameserver for any dns.enable): without a
        // default-nameserver there is no controlled bootstrap view, and a
        // rule-routed hostname upstream would have nothing to resolve
        // through at dial time. Falling back to system DNS is NOT an
        // option here: the resolution happens at dial time, when meow's own
        // listener may already be the system resolver — the bootstrap query
        // would re-enter the live listener and recurse — and respect-rules
        // exists precisely to control what system DNS would answer
        // uncontrolled. IP-literal-only configs need no bootstrap and stay
        // valid; entries with an explicit proxy tag resolve remotely.
        if default_ns_urls.is_empty() {
            let mut offender: Option<(&'static str, String)> = None;
            // A tag exempts an entry only when it actually resolves to a
            // proxy: the lenient policy builder degrades an unknown tag to
            // `None` — the entry then joins the rule-routed set and keeps
            // its hostname, exactly like an untagged entry, so it needs the
            // bootstrap this scan enforces. Main/fallback unknown tags are
            // hard errors elsewhere, so the same check there only decides
            // which failure fires first. A hostname entry skipped only
            // because its geosite matcher is not yet loaded still counts as
            // needing bootstrap here — the skip is not permanent (a geo-DB
            // refresh rebuilds the matchers), and mihomo hard-requires
            // default-nameserver for any DNS configuration, so the
            // conservative rejection is correct.
            let tag_resolves = |entry: &NameServerEntry| {
                entry
                    .proxy
                    .as_deref()
                    .is_some_and(|name| proxy_registry.get(name).is_some())
            };
            let mut scan = |entries: &[NameServerEntry], key: &'static str| {
                for entry in entries {
                    if !tag_resolves(entry) && offender.is_none() {
                        if let Some(host) = entry.url.needs_bootstrap() {
                            offender = Some((key, host.to_string()));
                        }
                    }
                }
            };
            scan(&main_urls, "dns.nameserver");
            scan(&fallback_urls, "dns.fallback");
            scan(&parsed_main_policy_entries, "dns.nameserver-policy");
            if let Some((key, host)) = offender {
                anyhow::bail!(
                    "dns.respect-rules is on and '{key}' carries hostname upstream '{host}' \
                     but 'default-nameserver' is empty: rule-routed hostname upstreams are \
                     bootstrapped per dial through the default-nameserver resolver, so there \
                     is nothing to resolve them through — add an IP-literal \
                     'default-nameserver' (e.g. [223.5.5.5]), tag the entry with an explicit \
                     proxy, or use an IP-literal upstream"
                );
            }
        }
        Some(meow_dns::new_respect_rules_cell())
    } else {
        None
    };
    // Bootstrap roots stay outside the rule-routed set, as in mihomo: only
    // `default-nameserver` may bootstrap a policy/proxy-server hostname.
    // Falling back to `nameserver`/`fallback` here would send *direct*
    // bootstrap queries to an upstream the rules exist to route — and the
    // entries are about to be tagged, so the pool would shrink anyway.
    let policy_bootstrap_clients: Vec<Arc<DnsClient>> = if respect_rules {
        if default_ns_urls.is_empty() {
            warn!(
                "dns.respect-rules: no 'default-nameserver' — untagged hostname entries in \
                 the nameserver policies cannot be bootstrapped and are skipped, while an \
                 untagged hostname in proxy-server-nameserver itself falls back to system \
                 DNS at build time or fails resolution (a validly tagged entry resolves \
                 remotely and needs neither); add an IP-literal default-nameserver \
                 (rule-routed hostname upstreams already failed validation at load)"
            );
        }
        build_policy_bootstrap_clients(&default_ns_urls, &[])
    } else {
        build_policy_bootstrap_clients(&default_ns_urls, &main_urls)
    };
    let respect_registry = respect_rules_cell.as_ref().map(|cell| {
        let mut registry = proxy_registry.clone();
        registry.insert(
            smol_str::SmolStr::new(meow_dns::RESPECT_RULES_PROXY),
            Arc::new(meow_dns::RespectRulesProxy::new(Arc::clone(cell)))
                as Arc<dyn meow_common::Proxy>,
        );
        registry
    });
    let proxy_registry: &HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> =
        respect_registry.as_ref().unwrap_or(proxy_registry);
    let (main_urls, fallback_urls) = if respect_rules {
        (
            apply_respect_rules(main_urls),
            apply_respect_rules(fallback_urls),
        )
    } else {
        (main_urls, fallback_urls)
    };

    // QUIC needs the peer address before the handshake, so a proxied QUIC
    // upstream cannot be resolved remotely by the adapter — refuse it at load
    // rather than hanging every query on an unanswerable handshake.
    for entry in main_urls
        .iter()
        .chain(fallback_urls.iter())
        .chain(default_ns_urls.iter())
        .chain(proxy_ns_urls.iter())
        .chain(direct_ns_urls.iter())
        .chain(parsed_main_policy_entries.iter())
        .chain(parsed_proxy_policy_entries.iter())
    {
        reject_proxied_quic_hostname(entry)?;
    }

    let mode = match dns.enhanced_mode.as_deref() {
        Some("fake-ip") => DnsMode::FakeIp,
        Some("redir-host") => DnsMode::Mapping,
        Some(other) if strict => {
            anyhow::bail!("dns.enhanced-mode: unknown value '{other}' (strict mode)");
        }
        Some(other) => {
            warn!("dns.enhanced-mode: unknown value '{other}'; using the default resolver mode");
            DnsMode::Normal
        }
        _ => DnsMode::Normal,
    };

    let listen_addr = crate::parse_optional_socket_addr("dns.listen", dns.listen.as_deref())?;
    let hosts = Arc::new(build_hosts_trie(raw.hosts.as_ref(), strict)?);

    // One shared runtime system-hosts store for the entire config generation
    // so main, proxy-server, respect-rules bootstrap, and direct resolvers
    // share the 5-second refresh throttle and observe updates together.
    let system_hosts = (use_hosts && use_system_hosts)
        .then(|| system_hosts_override.unwrap_or_else(|| Arc::new(SystemHosts::new())));

    // mihomo `proxy-server-nameserver`: a dedicated resolver used only for
    // proxy server hostnames (dns.Config.ProxyServer → ProxyServerHostResolver).
    // Normal mode — proxy server domains must never get fake IPs — and no
    // fallback; its dedicated policy never affects ordinary queries.
    // Hostname URLs bootstrap via default-nameserver exactly
    // like the main list. Hosts entries still apply (mihomo checks its global
    // hosts table before consulting any resolver), sharing the built hosts trie
    // via `Arc`.
    let proxy_resolver = if proxy_ns_urls.is_empty() {
        None
    } else {
        for (nameserver, proxy) in circular_proxy_tags(&proxy_ns_urls, proxy_registry) {
            warn!(
                "dns.proxy-server-nameserver '{nameserver}' references proxy '{proxy}', but \
                 '{proxy}' is itself reached by hostname — resolving that hostname is what \
                 this nameserver exists to do, so the lookup re-enters the resolver, is \
                 fenced to unproxied bootstrap upstreams, and falls through to the system \
                 resolver on a miss. Pin the node's server in hosts:, give it an IP-literal \
                 server:, or drop the proxy tag."
            );
        }
        let proxy_policy = if let Some(map) = &effective_proxy_policy {
            validate_node_policy_proxy_tags(map, proxy_registry)?;
            let bootstrap = policy_bootstrap_clients.clone();
            Some(
                build_nameserver_policy(
                    map,
                    geosite.as_ref(),
                    &bootstrap,
                    proxy_registry,
                    rule_providers,
                    strict,
                    false,
                )
                .await?
                // Same exclusive flag as the main policy: it is a
                // matched-entry semantic (the dedicated upstream owns the
                // query, no fall-through on failure) — a policy MISS always
                // falls through to `proxy_server_nameserver` regardless, so
                // propagating the flag cannot strand uncovered hostnames.
                .with_exclusive(exclusive),
            )
        } else {
            None
        };
        let mut proxy_resolver = Resolver::new_with_bootstrap_with_proxies(
            proxy_ns_urls,
            vec![],
            default_ns_urls.clone(),
            DnsMode::Normal,
            Arc::clone(&hosts),
            use_hosts,
            dns_ipv6,
            proxy_policy,
            None,
            proxy_registry,
            crate::is_offline_validate(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("proxy-server-nameserver: {e}"))?;
        proxy_resolver.set_system_hosts(system_hosts.clone());
        Some(Arc::new(proxy_resolver))
    };

    // mihomo `respect-rules` bootstrap parity: the dial-time resolution of a
    // rule-routed *upstream* hostname runs on the `default-nameserver`
    // resolver — in mihomo every list's clients are `transform`ed with the
    // one `defaultResolver` (dns/resolver.go), so main, fallback and policy
    // upstreams all share its DNS view. `proxy-server-nameserver` is a
    // different view (it exists for *node* hostnames), and using it here can
    // pick a different route — or fail outright on split-horizon views.
    // `None` when the flag is off or the list is empty — in the empty case
    // validation above already failed the load for any config that could
    // need this resolver (a rule-routed hostname upstream), so a missing
    // resolver here can never be reached by one.
    let respect_rules_bootstrap = if respect_rules && !default_ns_urls.is_empty() {
        let mut bootstrap = Resolver::new_with_bootstrap_with_proxies(
            default_ns_urls.clone(),
            vec![],
            vec![],
            DnsMode::Normal,
            Arc::clone(&hosts),
            use_hosts,
            // Deliberately dual-stack, ignoring the user `ipv6`
            // preference — the repo invariant for DNS-infrastructure
            // bootstrap (resolver.rs): a hostname upstream whose name
            // only has AAAA records must stay dialable. The `ipv6` flag
            // governs resolution for proxied/direct traffic, not DNS
            // infrastructure connectivity, and this resolver only ever
            // serves upstream bootstrap.
            true,
            None,
            None,
            proxy_registry,
            crate::is_offline_validate(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("default-nameserver: {e}"))?;
        bootstrap.set_system_hosts(system_hosts.clone());
        Some(Arc::new(bootstrap))
    } else {
        None
    };

    // Build nameserver-policy if configured.
    let policy = if let Some(nsp_map) = &effective_policy {
        if nsp_map.is_empty() {
            None
        } else {
            let bootstrap_clients = policy_bootstrap_clients.clone();
            let policy = build_nameserver_policy(
                nsp_map,
                geosite.as_ref(),
                &bootstrap_clients,
                proxy_registry,
                rule_providers,
                strict,
                respect_rules,
            )
            .await?;
            Some(policy.with_exclusive(exclusive))
        }
    } else {
        None
    };

    // mihomo `direct-nameserver`: the resolver `DIRECT` outbounds use for
    // their destination hostnames (dns.Config.DirectServer →
    // DirectHostResolver). Built like the proxy-server resolver — Normal
    // mode, no fallback, own hosts trie, bootstrapped via
    // default-nameserver — except `direct-nameserver-follow-policy` lets it
    // share the main nameserver-policy (its own copy: policy clients are
    // owned per resolver).
    let direct_resolver = if direct_ns_urls.is_empty() {
        None
    } else {
        let direct_policy = match &effective_policy {
            Some(nsp_map)
                if !nsp_map.is_empty() && dns.direct_nameserver_follow_policy.unwrap_or(false) =>
            {
                let bootstrap_clients = policy_bootstrap_clients.clone();
                // `direct-nameserver-follow-policy` reuses the *main* policy,
                // so it keeps the main policy's rule routing: the exemption
                // covers the `direct-nameserver` list itself, not the
                // upstreams its policy borrows (mihomo hands the direct
                // resolver the same `[]Policy` slice under
                // `DirectFollowPolicy`).
                let policy = build_nameserver_policy(
                    nsp_map,
                    geosite.as_ref(),
                    &bootstrap_clients,
                    proxy_registry,
                    rule_providers,
                    strict,
                    respect_rules,
                )
                .await?;
                Some(policy.with_exclusive(exclusive))
            }
            _ => None,
        };
        let mut direct = Resolver::new_with_bootstrap_with_proxies(
            direct_ns_urls,
            vec![],
            default_ns_urls.clone(),
            DnsMode::Normal,
            Arc::clone(&hosts),
            use_hosts,
            dns_ipv6,
            direct_policy,
            None,
            proxy_registry,
            crate::is_offline_validate(),
        )
        .await
        .map_err(|e| anyhow::anyhow!("direct-nameserver: {e}"))?;
        direct.set_system_hosts(system_hosts.clone());
        Some(Arc::new(direct))
    };

    // Build fallback-filter only when fallback nameservers are configured.
    let fallback_filter = if fallback_urls.is_empty() {
        None
    } else {
        let raw_filter = dns.fallback_filter.clone();
        let mmdb_path = mmdb_path.map(std::path::Path::to_path_buf);
        Some(
            crate::spawn_blocking_with_current_dispatcher(move || {
                build_fallback_filter(raw_filter.as_ref(), mmdb_path.as_deref(), strict)
            })
            .await
            .map_err(|e| anyhow::anyhow!("fallback-filter build task failed: {e}"))??,
        )
    };

    let mut resolver = Resolver::new_with_bootstrap_with_proxies(
        main_urls,
        fallback_urls,
        default_ns_urls,
        mode,
        hosts,
        use_hosts,
        dns_ipv6,
        policy,
        fallback_filter,
        proxy_registry,
        crate::is_offline_validate(),
    )
    .await
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    resolver.set_system_hosts(system_hosts);

    // Fake-IP wiring: only when enhanced-mode == fake-ip. Errors here are
    // fatal (Class A per ADR-0002) — a misconfigured fake-IP range would
    // silently fall back to the upstream resolver, which is a user-surprising
    // privacy regression.
    if mode == DnsMode::FakeIp {
        // `profile.store-fake-ip` > `dns.store-fake-ip` > false — resolved
        // once for both family pools so a spelling flip can't leave v4/v6
        // disagreeing about persistence (issue #974).
        let persist = crate::resolve_profile(raw).store_fake_ip;
        let skipper = build_fakeip_skipper(dns, geosite.as_ref(), rule_providers, strict)?;
        install_fakeip(&mut resolver, dns, cache_dir, prior, persist).await?;
        if let Some(range) = &dns.fake_ip_range6 {
            let prefix: ipnet::Ipv6Net = range.parse().map_err(|e| {
                anyhow::anyhow!("dns.fake-ip-range6 '{range}' is not a valid IPv6 CIDR: {e}")
            })?;
            if !dns_ipv6 {
                warn!(
                    "dns.fake-ip-range6 is set but 'ipv6' is disabled — the \
                     pool installs yet AAAA queries never consult it"
                );
            }
            let mut v6 = dns.clone();
            v6.fake_ip_range = Some(prefix.to_string());
            install_fakeip(&mut resolver, &v6, cache_dir, prior, persist).await?;
        }
        resolver.set_fakeip_skipper(skipper);
    } else {
        // Dead-key observability for the fake-IP ranges: a user who pairs
        // them with `enhanced-mode: redir-host` (or a typo) otherwise gets a
        // silently inert block of config.
        for (key, set) in [
            ("fake-ip-range", dns.fake_ip_range.is_some()),
            ("fake-ip-range6", dns.fake_ip_range6.is_some()),
        ] {
            if set {
                warn!("dns.{key} is set but enhanced-mode is not 'fake-ip' — ignored");
            }
        }
    }
    let response_rules = crate::dns_response_rules::build(
        dns.response_rules.as_deref().unwrap_or(&[]),
        geosite.as_ref(),
        rule_providers,
    )?;
    resolver
        .set_response_rules(response_rules)
        .map_err(anyhow::Error::msg)?;
    if let Some(direct) = direct_resolver {
        resolver.set_direct_resolver(direct);
    }

    let resolver = Arc::new(resolver);
    Ok(DnsConfig {
        resolver_slot: meow_dns::new_resolver_slot(Arc::clone(&resolver)),
        resolver,
        listen_addr,
        enabled: true,
        proxy_resolver,
        respect_rules_cell,
        respect_rules_bootstrap,
    })
}

/// Build the fake-IP skipper: in `blacklist`/`whitelist` mode, plain domain
/// patterns feed the trie while `rule-set:` / `geosite:` entries compile into
/// matcher closures (mihomo `parseDomain` parity); in `rule` mode, ordered
/// Clash domain rules + `MATCH` evaluate top-to-bottom selecting `fake-ip` or
/// `real-ip` (mihomo `parseFakeIPRules` parity).
fn build_fakeip_skipper(
    dns: &crate::raw::RawDns,
    geosite: Option<&Arc<meow_rules::geosite::GeositeDB>>,
    rule_providers: &HashMap<String, Arc<RuleProvider>>,
    strict: bool,
) -> Result<Skipper, anyhow::Error> {
    let patterns = dns.fake_ip_filter.as_deref().unwrap_or(&[]);
    let skipper_mode = parse_fakeip_filter_mode(dns.fake_ip_filter_mode.as_deref())?;
    if skipper_mode == SkipperMode::Rule {
        return build_fakeip_rule_skipper(patterns, geosite, rule_providers, strict);
    }

    let mut domain_patterns = Vec::new();
    let mut matchers: Vec<DomainMatcher> = Vec::new();
    let mut warned_missing_geosite = false;
    let mut warned_unsupported_prefix = false;
    for raw in patterns {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.starts_with("rule-set:") || lower.starts_with("geosite:") {
            let expanded_keys = expand_policy_keys(raw);
            if expanded_keys.is_empty() {
                if strict {
                    anyhow::bail!(
                        "dns.fake-ip-filter: '{raw}' has no domain-set names (strict mode)"
                    );
                }
                warn!("dns.fake-ip-filter: '{raw}' has no domain-set names; skipping");
                continue;
            }
            for expanded in expanded_keys {
                let expanded_lower = expanded.to_ascii_lowercase();
                if expanded_lower.starts_with("geosite:") {
                    let category = expanded["geosite:".len()..].trim();
                    // `geosite:@cn` has no base category, so `resolve_keys`
                    // reports it as an absent bucket. That is a config defect,
                    // not a DB gap — surface it instead of silently no-matching.
                    let base = category.split('@').next().unwrap_or("").trim();
                    if base.is_empty() {
                        if strict {
                            anyhow::bail!(
                                "dns.fake-ip-filter: 'geosite:{category}' has an empty \
                                 category (strict mode)"
                            );
                        }
                        warn!(
                            "dns.fake-ip-filter: 'geosite:{category}' has an empty category; \
                             skipping"
                        );
                        matchers.push(Arc::new(|_| false));
                        continue;
                    }
                    let Some(db) = geosite else {
                        if strict {
                            anyhow::bail!(
                                "dns.fake-ip-filter: 'geosite:{category}' requires a loaded \
                                 geosite DB (strict mode); set `geodata:` / fix the database \
                                 files, or drop the entry"
                            );
                        }
                        if !warned_missing_geosite {
                            warn!(
                                "dns.fake-ip-filter: geosite: entries require a loaded geosite \
                                 DB; skipping geosite entries"
                            );
                            warned_missing_geosite = true;
                            // An unloaded DB no-matches every `geosite:` entry.
                            // Keep that as a configured-but-never-matching
                            // filter entry: a whitelist whose only entries are
                            // unloaded buckets must stay "matches nothing", not
                            // collapse into an empty filter that fakes every
                            // host until the background retry lands the DB.
                            matchers.push(Arc::new(|_| false));
                        }
                        continue;
                    };
                    let category_lower = category.to_ascii_lowercase();
                    let Some(keys) = db.resolve_keys(&category_lower) else {
                        // A valid entry naming a bucket absent from the DB can
                        // never match, but it still counts as a configured
                        // filter entry for whitelist-mode emptiness checks.
                        matchers.push(Arc::new(|_| false));
                        continue;
                    };
                    let db = Arc::clone(db);
                    matchers.push(Arc::new(move |domain: &str| {
                        keys.iter().all(|key| db.lookup_resolved(key, domain))
                    }));
                    continue;
                }

                // Provider names are case-sensitive — extract from the
                // original-case expanded key, not `expanded_lower`.
                let name = expanded["rule-set:".len()..].trim();
                let provider = rule_providers.get(name).ok_or_else(|| {
                    anyhow::anyhow!("dns.fake-ip-filter: not found rule-set: {name}")
                })?;
                match provider.behavior {
                    RuleSetBehavior::IpCidr => {
                        anyhow::bail!(
                            "dns.fake-ip-filter: rule-set '{name}' behavior is IpCidr, \
                             expected domain or classical"
                        );
                    }
                    RuleSetBehavior::Classical => {
                        warn!(
                            "dns.fake-ip-filter: rule-set '{name}' is classical; \
                             only domain rules within it will be matched"
                        );
                    }
                    RuleSetBehavior::Domain => {}
                }
                let provider = Arc::clone(provider);
                matchers.push(Arc::new(move |domain: &str| {
                    provider.matches_domain(domain)
                }));
            }
            continue;
        }
        if lower.contains(':') {
            // A misspelled or unsupported prefix would otherwise land in the
            // trie as a dead literal hostname; mirror `nameserver-policy`.
            if strict {
                anyhow::bail!(
                    "dns.fake-ip-filter: unsupported prefixed key '{raw}' (strict mode); \
                     supported prefixes: geosite:, rule-set:"
                );
            }
            if !warned_unsupported_prefix {
                warn!(
                    "dns.fake-ip-filter: unsupported prefixed patterns containing ':' \
                     will be skipped"
                );
                warned_unsupported_prefix = true;
            }
            continue;
        }
        // Dead trie keys by the same shape as `hosts:` — an empty label
        // strands an unreachable node, and an all-dots/prefix-only body is
        // refused by `Skipper`'s own insert (issue #822 shape). Surface
        // both rather than let the entry sit silently dead.
        check_domain_key("dns.fake-ip-filter", raw, strict)?;
        domain_patterns.push(raw.clone());
    }

    Ok(Skipper::with_matchers(
        &domain_patterns,
        skipper_mode,
        matchers,
    ))
}

fn parse_fakeip_filter_mode(raw: Option<&str>) -> Result<SkipperMode, anyhow::Error> {
    let Some(raw) = raw else {
        return Ok(SkipperMode::BlackList);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "blacklist" | "black-list" => Ok(SkipperMode::BlackList),
        "whitelist" | "white-list" => Ok(SkipperMode::WhiteList),
        "rule" => Ok(SkipperMode::Rule),
        _ => anyhow::bail!(
            "dns.fake-ip-filter-mode '{raw}' is invalid; expected 'blacklist', 'whitelist', or 'rule'"
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FakeIpRuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    DomainWildcard,
    GeoSite,
    RuleSet,
    Match,
}

fn parse_fakeip_rule_kind(raw_type: &str) -> Option<FakeIpRuleKind> {
    let trimmed = raw_type.trim();
    let canonical = match meow_common::RuleType::from_mihomo_name(trimmed) {
        Some(t) => t.as_str(),
        None => trimmed,
    };
    if canonical.eq_ignore_ascii_case("DOMAIN") {
        Some(FakeIpRuleKind::Domain)
    } else if canonical.eq_ignore_ascii_case("DOMAIN-SUFFIX") {
        Some(FakeIpRuleKind::DomainSuffix)
    } else if canonical.eq_ignore_ascii_case("DOMAIN-KEYWORD") {
        Some(FakeIpRuleKind::DomainKeyword)
    } else if canonical.eq_ignore_ascii_case("DOMAIN-REGEX") {
        Some(FakeIpRuleKind::DomainRegex)
    } else if canonical.eq_ignore_ascii_case("DOMAIN-WILDCARD") {
        Some(FakeIpRuleKind::DomainWildcard)
    } else if canonical.eq_ignore_ascii_case("GEOSITE") {
        Some(FakeIpRuleKind::GeoSite)
    } else if canonical.eq_ignore_ascii_case("RULE-SET") {
        Some(FakeIpRuleKind::RuleSet)
    } else if canonical.eq_ignore_ascii_case("MATCH") {
        Some(FakeIpRuleKind::Match)
    } else {
        None
    }
}

fn parse_fakeip_action(raw: &str, idx: usize, line: &str) -> Result<SkipperAction, anyhow::Error> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fake-ip" => Ok(SkipperAction::FakeIp),
        "real-ip" => Ok(SkipperAction::RealIp),
        other => anyhow::bail!(
            "dns.fake-ip-filter[{idx}] [{line}]: invalid action '{other}', \
             must be 'fake-ip' or 'real-ip'"
        ),
    }
}

/// Compile `fake-ip-filter` entries for `fake-ip-filter-mode: rule`, matching
/// upstream mihomo's `parseFakeIPRules`: ordered top-to-bottom evaluation of
/// domain-based rules (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`,
/// `DOMAIN-REGEX`, `DOMAIN-WILDCARD`, `GEOSITE`, `RULE-SET`) plus `MATCH`,
/// with actions restricted to `fake-ip` and `real-ip`.
fn build_fakeip_rule_skipper(
    entries: &[String],
    geosite: Option<&Arc<meow_rules::geosite::GeositeDB>>,
    rule_providers: &HashMap<String, Arc<RuleProvider>>,
    strict: bool,
) -> Result<Skipper, anyhow::Error> {
    let mut rules = Vec::with_capacity(entries.len());
    let mut warned_missing_geosite = false;

    for (idx, line) in entries.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            anyhow::bail!("dns.fake-ip-filter[{idx}]: empty rule entry");
        }
        let Some((raw_type, rest)) = trimmed.split_once(',') else {
            anyhow::bail!(
                "dns.fake-ip-filter[{idx}] [{line}]: invalid rule format in 'rule' mode; \
                 expected 'TYPE,payload,fake-ip|real-ip' or 'MATCH,fake-ip|real-ip'"
            );
        };
        let Some(kind) = parse_fakeip_rule_kind(raw_type) else {
            anyhow::bail!(
                "dns.fake-ip-filter[{idx}] [{line}]: rule type '{}' is not supported; \
                 only DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-REGEX, DOMAIN-WILDCARD, \
                 GEOSITE, RULE-SET, and MATCH are allowed",
                raw_type.trim()
            );
        };

        if kind == FakeIpRuleKind::Match {
            if rest.contains(',') {
                anyhow::bail!(
                    "dns.fake-ip-filter[{idx}] [{line}]: MATCH expects 2 comma-separated fields \
                     (MATCH,fake-ip|real-ip)"
                );
            }
            let action = parse_fakeip_action(rest, idx, line)?;
            rules.push(SkipperRule {
                matcher: Arc::new(|_| true),
                action,
            });
            continue;
        }

        if kind == FakeIpRuleKind::DomainRegex {
            // Comma-protected like upstream `ParseRulePayload` and `rules:` —
            // the action is the final comma field so regexes like `a{1,3}`
            // stay intact.
            let Some((raw_pattern, raw_action)) = rest.rsplit_once(',') else {
                anyhow::bail!(
                    "dns.fake-ip-filter[{idx}] [{line}]: DOMAIN-REGEX expects \
                     'DOMAIN-REGEX,pattern,fake-ip|real-ip'"
                );
            };
            let pattern = raw_pattern.trim();
            if pattern.is_empty() {
                anyhow::bail!("dns.fake-ip-filter[{idx}] [{line}]: missing payload");
            }
            let action = parse_fakeip_action(raw_action, idx, line)?;
            let compiled =
                meow_rules::domain_regex::DomainRegexRule::new(pattern, "").map_err(|e| {
                    anyhow::anyhow!("dns.fake-ip-filter[{idx}] [{line}]: invalid regex: {e}")
                })?;
            rules.push(SkipperRule {
                matcher: Arc::new(move |domain: &str| {
                    !domain.is_empty() && compiled.match_domain(domain) == Some(true)
                }),
                action,
            });
            continue;
        }

        let mut parts = rest.split(',').map(str::trim);
        let payload = parts.next().unwrap_or("");
        if payload.is_empty() {
            anyhow::bail!("dns.fake-ip-filter[{idx}] [{line}]: missing payload");
        }
        let Some(raw_action) = parts.next() else {
            anyhow::bail!(
                "dns.fake-ip-filter[{idx}] [{line}]: rule expects at least 3 comma-separated \
                 fields (TYPE,payload,fake-ip|real-ip)"
            );
        };
        let action = parse_fakeip_action(raw_action, idx, line)?;
        for extra in parts {
            if !extra.eq_ignore_ascii_case("no-resolve") {
                anyhow::bail!(
                    "dns.fake-ip-filter[{idx}] [{line}]: unsupported trailing parameter '{extra}'"
                );
            }
        }

        let matcher: DomainMatcher = match kind {
            FakeIpRuleKind::Domain => {
                let rule = meow_rules::domain::DomainRule::new(payload, "");
                Arc::new(move |domain: &str| {
                    !domain.is_empty() && rule.match_domain(domain) == Some(true)
                })
            }
            FakeIpRuleKind::DomainSuffix => {
                let rule = meow_rules::domain_suffix::DomainSuffixRule::new(payload, "");
                Arc::new(move |domain: &str| {
                    !domain.is_empty() && rule.match_domain(domain) == Some(true)
                })
            }
            FakeIpRuleKind::DomainKeyword => {
                let rule = meow_rules::domain_keyword::DomainKeywordRule::new(payload, "");
                Arc::new(move |domain: &str| {
                    !domain.is_empty() && rule.match_domain(domain) == Some(true)
                })
            }
            FakeIpRuleKind::DomainWildcard => {
                let rule = meow_rules::domain_wildcard::DomainWildcardRule::new(payload, "")
                    .map_err(|e| anyhow::anyhow!("dns.fake-ip-filter[{idx}] [{line}]: {e}"))?;
                Arc::new(move |domain: &str| {
                    !domain.is_empty() && rule.match_domain(domain) == Some(true)
                })
            }
            FakeIpRuleKind::GeoSite => {
                let base = payload.split('@').next().unwrap_or("").trim();
                if base.is_empty() {
                    anyhow::bail!(
                        "dns.fake-ip-filter[{idx}] [{line}]: GEOSITE '{payload}' has an empty category"
                    );
                }
                if let Some(db) = geosite {
                    let category_lower = payload.to_ascii_lowercase();
                    match db.resolve_keys(&category_lower) {
                        Some(keys) => {
                            let db = Arc::clone(db);
                            Arc::new(move |domain: &str| {
                                !domain.is_empty()
                                    && keys.iter().all(|key| db.lookup_resolved(key, domain))
                            })
                        }
                        None => Arc::new(|_| false),
                    }
                } else if strict {
                    anyhow::bail!(
                        "dns.fake-ip-filter[{idx}] [{line}]: GEOSITE '{payload}' requires a \
                         loaded geosite DB (strict mode); set `geodata:` / fix the database \
                         files, or drop the entry"
                    );
                } else {
                    if !warned_missing_geosite {
                        warn!(
                            "dns.fake-ip-filter: GEOSITE entries require a loaded geosite DB; \
                             skipping geosite entries"
                        );
                        warned_missing_geosite = true;
                    }
                    Arc::new(|_| false)
                }
            }
            FakeIpRuleKind::RuleSet => {
                let provider = rule_providers.get(payload).ok_or_else(|| {
                    anyhow::anyhow!(
                        "dns.fake-ip-filter[{idx}] [{line}]: not found rule-set: {payload}"
                    )
                })?;
                match provider.behavior {
                    RuleSetBehavior::IpCidr => {
                        anyhow::bail!(
                            "dns.fake-ip-filter[{idx}] [{line}]: rule-set '{payload}' behavior is \
                             IpCidr, expected domain or classical"
                        );
                    }
                    RuleSetBehavior::Classical => {
                        warn!(
                            "dns.fake-ip-filter: rule-set '{payload}' is classical; \
                             only domain rules within it will be matched"
                        );
                    }
                    RuleSetBehavior::Domain => {}
                }
                let provider = Arc::clone(provider);
                Arc::new(move |domain: &str| !domain.is_empty() && provider.matches_domain(domain))
            }
            FakeIpRuleKind::Match | FakeIpRuleKind::DomainRegex => unreachable!(),
        };

        rules.push(SkipperRule { matcher, action });
    }

    Ok(Skipper::from_rules(rules))
}

async fn install_fakeip(
    resolver: &mut Resolver,
    dns: &crate::raw::RawDns,
    cache_dir: Option<&std::path::Path>,
    prior: Option<&Resolver>,
    // The profile-resolved persistence flag — `profile.store-fake-ip`
    // already folded over `dns.store-fake-ip` by the caller (issue #974).
    persist: bool,
) -> Result<(), anyhow::Error> {
    let range_str = dns
        .fake_ip_range
        .as_deref()
        .unwrap_or(DEFAULT_FAKE_IP_RANGE_V4);
    let prefix: ipnet::IpNet = range_str
        .parse()
        .map_err(|e| anyhow::anyhow!("dns.fake-ip-range '{range_str}' is not a valid CIDR: {e}"))?;

    // The file this generation would bind to, when persisting. Computed
    // before the reuse check so the check can compare store identity, not
    // just store kind. A `-t` validation run takes the memory path like
    // `persist: false` — `FileStore::open_async` would both touch the
    // cache dir and spawn a debounce flush task, two side effects an
    // offline candidate must not run (issue #974).
    let wanted_store_path = (persist && !crate::is_offline_validate()).then(|| {
        // `cache_dir` is `None` for a `--config-string` run — the launch
        // CWD is not the daemon's to write into, so persist under the
        // resolved home (same base geodata defaults use) instead of
        // `./fakeip-*.json` (issue #717).
        let base =
            cache_dir.map_or_else(meow_common::resolved_home_dir, std::path::Path::to_path_buf);
        let suffix = match &prefix {
            ipnet::IpNet::V4(_) => "v4",
            ipnet::IpNet::V6(_) => "v6",
        };
        base.join(format!("fakeip-{suffix}.json"))
    });

    // Carry the live pool into the rebuilt resolver when the range and the
    // store identity are unchanged. The pool's store IS the fake-IP state:
    // a fresh MemoryStore strands clients still holding `host → fake-ip`
    // answers and resets the allocation cursor, which then reissues the
    // same addresses to other hosts — `pre_handle_metadata` would
    // reverse-map in-flight connections to the wrong target (issue #514
    // review follow-up). Reuse also keeps `store-fake-ip` reloads on ONE
    // FileStore instead of running two persist writers over the same file.
    // `store_path` comparison covers both the persist→memory flip (None vs
    // Some) and the persistent case where `cache_dir` moved: a pool bound
    // to the old file must not be carried into a generation configured
    // for a new one.
    let pool = match prior
        .and_then(|r| r.fakeip_pool_over(prefix))
        .filter(|p| same_store(p.store_path(), wanted_store_path.as_deref()))
    {
        Some(pool) => pool,
        None => {
            let store: Arc<dyn Store> = match wanted_store_path {
                Some(path) => {
                    let p = FileStore::open_deferred_async(path.clone())
                        .await
                        .map_err(|e| {
                            let disp = path.display();
                            anyhow::anyhow!("cannot open fakeip store {disp}: {e}")
                        })?;
                    Arc::new(p)
                }
                None => {
                    // Capacity bounded by prefix size, but cap at a sensible
                    // upper bound so a /8 doesn't allocate 16M cache slots
                    // up front.
                    Arc::new(MemoryStore::new(1 << 20))
                }
            };

            let pool = Pool::new(prefix, store)
                .map_err(|e| anyhow::anyhow!("cannot build fakeip pool: {e}"))?;
            Arc::new(pool)
        }
    };

    match &prefix {
        ipnet::IpNet::V4(_) => resolver.set_fakeip_v4(pool),
        ipnet::IpNet::V6(_) => resolver.set_fakeip_v6(pool),
    }
    Ok(())
}

/// Do the existing pool's store and the store this generation would build
/// hold the same fake-IP state? `None`/`None` = both in-memory → same
/// kind, reusable. `Some`/`Some` = same backing file — compared after
/// `canonicalize` so two spellings of one file (`cache/` vs `./cache/`, a
/// symlinked dir) still count as identical — reusing is then REQUIRED to
/// avoid running a second `FileStore` writer over the same snapshot.
/// Canonicalisation failure (file not yet created) falls back to lexical
/// equality: unprovable-but-different spellings take the safe path
/// (rebuild), never a wrong reuse.
fn same_store(existing: Option<&std::path::Path>, wanted: Option<&std::path::Path>) -> bool {
    match (existing, wanted) {
        (None, None) => true,
        (Some(existing), Some(wanted)) => match (existing.canonicalize(), wanted.canonicalize()) {
            (Ok(existing), Ok(wanted)) => existing == wanted,
            _ => existing == wanted,
        },
        _ => false,
    }
}

/// Proxy-tagged (`#PROXY` / `?proxy=`) `dns.proxy-server-nameserver` entries
/// whose proxy cannot be dialled without this very resolver, as
/// `(nameserver, proxy name)` pairs.
///
/// A tag here is legitimate when the named node has an IP-literal `server:` —
/// `meow_common::resolve_addrs` short-circuits literals, so the hook is never
/// re-entered and the nameserver is genuinely reached through the proxy. It is
/// circular when the node is reached by hostname: resolving *that* hostname
/// routes back into this resolver, trips the re-entrancy fence, and uses only
/// the bootstrap-safe unproxied tier pass before a silent system-resolver
/// fallback on a miss. Groups report an empty `addr()` because the member is
/// only chosen at dial time, so they count as circular too.
///
/// Unknown proxy names are skipped — `Resolver::new_with_bootstrap_with_proxies`
/// already rejects those with `BootstrapError::UnknownProxy`.
fn circular_proxy_tags(
    entries: &[NameServerEntry],
    proxy_registry: &HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
) -> Vec<(String, String)> {
    entries
        .iter()
        .filter_map(|entry| {
            let name = entry.proxy.as_deref()?;
            let proxy = proxy_registry.get(name)?;
            if is_ip_literal_addr(proxy.addr()) {
                return None;
            }
            Some((entry.url.to_string(), name.to_string()))
        })
        .collect()
}

/// True when a `ProxyAdapter::addr()` string (`"<server>:<port>"`) carries an
/// IP literal rather than a hostname. Anything unparseable is treated as a
/// literal so a shape we do not recognise cannot manufacture a false warning.
fn is_ip_literal_addr(addr: &str) -> bool {
    if addr.is_empty() {
        // Groups: member — and therefore its server — unknown until dial time.
        return false;
    }
    if addr.parse::<SocketAddr>().is_ok() || addr.parse::<IpAddr>().is_ok() {
        return true;
    }
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    let host = host.strip_prefix('[').unwrap_or(host);
    let host = host.strip_suffix(']').unwrap_or(host);
    host.parse::<IpAddr>().is_ok()
}

/// Refuse a `?proxy=`-tagged QUIC entry whose server is a hostname.
///
/// A proxied hostname upstream is resolved by the adapter, so the QUIC peer
/// address is unknown until after the handshake — but quiche must know it
/// before, and drops packets from a path it did not dial. The failure mode is
/// a hung query, so the config is refused instead.
fn reject_proxied_quic_hostname(entry: &NameServerEntry) -> Result<(), anyhow::Error> {
    if entry.proxy.is_none() || entry.url.needs_bootstrap().is_none() {
        return Ok(());
    }
    // The respect-rules sentinel is exempt: its dialer resolves the hostname
    // *locally* before the rule scan and pins writes to the answer, so the
    // QUIC peer is known before the handshake — the shape mihomo's
    // `dns/doq.go` relies on (bootstrap first, original hostname kept for
    // TLS). An explicit `#PROXY` tag is remote resolution, still refused.
    if entry.proxy.as_deref() == Some(meow_dns::RESPECT_RULES_PROXY) {
        return Ok(());
    }
    let quic = match &entry.url {
        meow_dns::NameServerUrl::Quic { .. } => true,
        meow_dns::NameServerUrl::Https { h3, .. } => h3.is_enabled(),
        _ => false,
    };
    if !quic {
        return Ok(());
    }
    anyhow::bail!(
        "nameserver '{}': a QUIC upstream (quic:// or ?h3=) dialed through a proxy needs \
         an IP-literal server address — the QUIC peer must be known before the handshake, \
         and a proxied hostname is resolved by the adapter. Use the IP, or drop the proxy \
         tag",
        entry.url
    )
}

/// Translate an exact, known fragment into the existing parameter grammar.
/// Unknown fragments stay SNI. The on-disk YAML and raw reload snapshot
/// keep the original URL, so a reload consults the new proxy registry.
fn apply_mihomo_proxy_tag(url: &mut String, known: impl Fn(&str) -> bool) -> anyhow::Result<()> {
    let Some((base, tag)) = url.trim().split_once('#') else {
        return Ok(());
    };
    if !["https://", "tls://", "quic://"]
        .iter()
        .any(|p| base.starts_with(p))
        || tag.is_empty()
        || !known(tag)
    {
        return Ok(());
    }
    anyhow::ensure!(
        tag.trim() == tag && !tag.contains(['&', '?', '#', '=']),
        "ambiguous mihomo DNS proxy fragment, use an explicit ?proxy= parameter"
    );
    anyhow::ensure!(
        !base
            .split('?')
            .skip(1)
            .flat_map(|s| s.split('&'))
            .any(|kv| {
                kv.split_once('=')
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("proxy"))
            }),
        "duplicate DNS proxy tag: choose either ?proxy= or a mihomo #fragment"
    );
    let separator = parameter_separator(base);
    // The query parser decodes percent escapes once. The registry key is
    // already literal, including any embedded percent sequence.
    *url = format!("{base}{separator}proxy={}", tag.replace('%', "%25"));
    Ok(())
}

fn parameter_separator(head: &str) -> char {
    match head.rfind('?') {
        Some(idx) if head[idx + 1..].split('&').any(is_param_key_segment) => '&',
        _ => '?',
    }
}

/// Append `?h3=prefer` to one nameserver URL when `prefer_h3` is on.
///
/// Only `https://` entries are touched, and only when the entry does not
/// already carry an `h3=` decision of its own — the same "global flag, local
/// override" rule mihomo applies, expressed **before** parsing so
/// `nameserver-policy` values (still strings at that point) get it too.
pub(crate) fn prefer_h3_url(raw: &str, prefer_h3: bool) -> String {
    if !prefer_h3 {
        return raw.to_string();
    }
    let trimmed = raw.trim();
    if !trimmed.starts_with("https://") || has_h3_parameter(trimmed) {
        return raw.to_string();
    }
    // Keep the `#sni` fragment last: the parameter section belongs to the
    // URL, the fragment to meow-rs's SNI override.
    let (head, fragment) = match trimmed.find('#') {
        Some(idx) => (&trimmed[..idx], &trimmed[idx..]),
        None => (trimmed, ""),
    };
    // Extend an existing parameter section, or open one.
    let separator = parameter_separator(head);
    format!("{head}{separator}h3=prefer{fragment}")
}

/// `true` when any `?` section of `url` already sets an `h3` key.
fn has_h3_parameter(url: &str) -> bool {
    url.split('?')
        .skip(1)
        .flat_map(|section| section.split('&'))
        .filter_map(|kv| kv.split_once('='))
        .any(|(k, _)| k.trim().eq_ignore_ascii_case("h3"))
}

/// A `k=v` segment names a nameserver parameter key (`proxy` / `h3`).
fn is_param_key_segment(kv: &str) -> bool {
    kv.split_once('=').is_some_and(|(k, _)| {
        let k = k.trim();
        k.eq_ignore_ascii_case("proxy") || k.eq_ignore_ascii_case("h3")
    })
}

fn prefer_h3_list(servers: &[String], prefer_h3: bool) -> Vec<String> {
    servers
        .iter()
        .map(|s| prefer_h3_url(s, prefer_h3))
        .collect()
}

fn prefer_h3_policy_map(
    map: &crate::raw::RawNameserverPolicy,
    prefer_h3: bool,
) -> crate::raw::RawNameserverPolicy {
    if !prefer_h3 {
        return map.clone();
    }
    map.iter()
        .map(|(key, value)| {
            let value = match value {
                crate::raw::RawNspValue::One(s) => {
                    crate::raw::RawNspValue::One(prefer_h3_url(s, true))
                }
                crate::raw::RawNspValue::Many(list) => crate::raw::RawNspValue::Many(
                    list.iter().map(|s| prefer_h3_url(s, true)).collect(),
                ),
            };
            (key.clone(), value)
        })
        .collect()
}

/// Parse nameserver strings into `NameServerEntry`s — every entry must
/// parse or load fails. No silent warn-and-drop.
fn parse_nameserver_entries(servers: &[String]) -> Result<Vec<NameServerEntry>, anyhow::Error> {
    servers
        .iter()
        .map(|s| {
            let entry = NameServerEntry::parse(s)
                .map_err(|e| anyhow::anyhow!("failed to parse nameserver '{s}': {e}"))?;
            if !cfg!(feature = "tailscale")
                && matches!(entry.url, NameServerUrl::Tailscale { .. })
            {
                anyhow::bail!(
                    "failed to parse nameserver '{s}': ts nameserver requires the 'tailscale' feature"
                );
            }
            Ok(entry)
        })
        .collect()
}

/// Pre-`NameServerEntry` shim kept for the existing tests below that build
/// raw `NameServerUrl`s and compare against the result. New code should use
/// [`parse_nameserver_entries`].
#[cfg(test)]
fn parse_nameserver_urls(servers: &[String]) -> Result<Vec<NameServerUrl>, anyhow::Error> {
    parse_nameserver_entries(servers).map(|v| v.into_iter().map(|e| e.url).collect())
}

/// `true` when the raw `dns:` section references at least one `rule-set`
/// (`nameserver-policy`, `proxy-server-nameserver-policy`, `response-rules`,
/// or active `fake-ip-filter` in either domain-set or `rule` mode). Used by
/// reload paths to decide whether the resolver build must load the candidate's
/// rule-providers rather than a possibly-stale live registry (issue #514).
pub fn dns_needs_rule_providers(raw: &crate::raw::RawConfig) -> bool {
    dns_policy_keys(raw)
        .flat_map(expand_policy_keys)
        .any(|key| key.to_ascii_lowercase().starts_with("rule-set:"))
        || active_fake_ip_filter_rule_entries(raw).any(|line| {
            line.trim()
                .split_once(',')
                .is_some_and(|(ty, _)| parse_fakeip_rule_kind(ty) == Some(FakeIpRuleKind::RuleSet))
        })
}

/// Domain conditions that require candidate-generation provider/geosite state
/// (`nameserver-policy`, `proxy-server-nameserver-policy`, `response-rules`,
/// and active non-rule-mode `fake-ip-filter` domain-set imports).
pub(crate) fn dns_policy_keys(raw: &crate::raw::RawConfig) -> impl Iterator<Item = &str> {
    let rule_mode = is_fake_ip_filter_rule_mode(raw);
    raw.dns.iter().flat_map(move |dns| {
        dns.nameserver_policy
            .iter()
            .chain(active_node_policy(raw))
            .flat_map(|map| map.keys().map(String::as_str))
            .chain(
                dns.response_rules
                    .iter()
                    .flatten()
                    .map(|rule| rule.matcher.as_str()),
            )
            .chain(
                (!rule_mode)
                    .then(|| active_fake_ip_filter(raw))
                    .flatten()
                    .into_iter()
                    .flatten()
                    .map(String::as_str),
            )
    })
}

fn is_fake_ip_filter_rule_mode(raw: &RawConfig) -> bool {
    raw.dns
        .as_ref()
        .and_then(|dns| dns.fake_ip_filter_mode.as_deref())
        .is_some_and(|mode| mode.trim().eq_ignore_ascii_case("rule"))
}

fn active_fake_ip_filter_rule_entries(raw: &RawConfig) -> impl Iterator<Item = &str> {
    is_fake_ip_filter_rule_mode(raw)
        .then(|| active_fake_ip_filter(raw))
        .flatten()
        .into_iter()
        .flatten()
        .map(String::as_str)
}

/// Payloads of active `GEOSITE,<category>[@attr],<action>` rows in
/// `fake-ip-filter-mode: rule`, used for geosite DB discovery and selective
/// category loading.
pub(crate) fn active_fake_ip_filter_rule_geosite_payloads(
    raw: &RawConfig,
) -> impl Iterator<Item = &str> {
    active_fake_ip_filter_rule_entries(raw).filter_map(|line| {
        let (ty, rest) = line.trim().split_once(',')?;
        if parse_fakeip_rule_kind(ty) != Some(FakeIpRuleKind::GeoSite) {
            return None;
        }
        let payload = rest.split(',').next()?.trim();
        Some(payload)
    })
}

/// `fake-ip-filter` is only built when DNS is enabled and the resolver runs in
/// fake-IP mode; in every other mode its domain-set imports and rules are dead
/// config and must not trigger provider/geosite discovery or resolver rebuilds.
fn active_fake_ip_filter(raw: &RawConfig) -> Option<&[String]> {
    let dns = raw.dns.as_ref()?;
    if !dns.enable.unwrap_or(false) || dns.enhanced_mode.as_deref() != Some("fake-ip") {
        return None;
    }
    dns.fake_ip_filter.as_deref()
}

/// Like mihomo, this map is inert without an enabled, dedicated node resolver.
fn active_node_policy(raw: &RawConfig) -> Option<&crate::raw::RawNameserverPolicy> {
    let dns = raw.dns.as_ref()?;
    if !dns.enable.unwrap_or(false)
        || dns
            .proxy_server_nameserver
            .as_deref()
            .unwrap_or(&[])
            .is_empty()
    {
        return None;
    }
    dns.proxy_server_nameserver_policy.as_ref()
}

/// Run before provider fetching at startup and reload. A remote condition
/// cannot depend on the node resolver whose policy it is needed to construct.
/// Inline/file providers are independent. Remote providers may redirect to a
/// hostname or route through a node even from an IP-literal URL, so they cannot
/// prove this property yet. A cached payload does not waive the refresh risk.
pub(crate) fn validate_node_policy_sources(raw: &RawConfig) -> anyhow::Result<()> {
    let Some(map) = active_node_policy(raw) else {
        return Ok(());
    };
    for key in map.keys().flat_map(|key| expand_policy_keys(key)) {
        if !key.to_ascii_lowercase().starts_with("rule-set:") {
            continue;
        }
        let name = key["rule-set:".len()..].trim();
        let Some(provider) = raw
            .rule_providers
            .as_ref()
            .and_then(|providers| providers.get(name))
        else {
            continue; // The shared policy builder reports missing providers.
        };
        // Allowlist, not denylist: only provider types proven independent of
        // the node resolver may feed its policy. Any new remote type must
        // re-justify itself here before it is allowed through.
        anyhow::ensure!(
            provider.provider_type.eq_ignore_ascii_case("file")
                || provider.provider_type.eq_ignore_ascii_case("inline"),
            "dns.proxy-server-nameserver-policy: rule-set '{name}' needs independent bootstrap; use an inline or file provider (remote fetches can redirect or route via a node that re-enters this node resolver)"
        );
    }
    Ok(())
}

/// New node policies fail closed on a proxy whose endpoint resolution can
/// re-enter this very resolver. Keep the legacy base-list warning unchanged.
fn validate_node_policy_proxy_tags(
    map: &crate::raw::RawNameserverPolicy,
    registry: &HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
) -> anyhow::Result<()> {
    for value in map.values() {
        for url in value.as_urls() {
            let entry = NameServerEntry::parse(url)
                .map_err(|error| anyhow::anyhow!("dns.proxy-server-nameserver-policy: {error}"))?;
            if let Some(name) = entry.proxy {
                let proxy = registry.get(name.as_str()).ok_or_else(|| {
                    anyhow::anyhow!("dns.proxy-server-nameserver-policy: unknown proxy '{name}'")
                })?;
                // A selected REJECT/PASS has no live carrier, but changing
                // that selection cannot waive a configured bootstrap dependency.
                let configured_chain = proxy.has_configured_dialer();
                let chained = configured_chain
                    || [meow_common::Network::Tcp, meow_common::Network::Udp]
                        .into_iter()
                        .any(|network| {
                            proxy
                                .dialer_hop(&meow_common::Metadata {
                                    network,
                                    ..Default::default()
                                })
                                .is_some()
                        });
                anyhow::ensure!(is_ip_literal_addr(proxy.addr()) && !chained,
                    "dns.proxy-server-nameserver-policy: proxy '{name}' needs independent bootstrap; use an unchained IP-literal node or an untagged nameserver (hostname nodes and groups can re-enter the node resolver)");
            }
        }
    }
    Ok(())
}

/// Build a `NameserverPolicy` from the raw YAML map.
///
/// `geosite:` patterns are compiled into matchers when a geosite DB is loaded.
/// `rule-set:` patterns are compiled into matchers from the loaded
/// rule-providers; the matcher reads through the provider object on each
/// lookup so background refreshes take effect automatically.
/// Other prefixed patterns (anything with `:`) warn once and skip.
///
/// `map` is a [`crate::raw::RawNameserverPolicy`]: its iteration order is
/// the YAML document order, which IS the lookup priority — domain keys
/// merge into the open `Domains` arm, `geosite:`/`rule-set:` keys append
/// `Matcher` arms, and the first matching arm wins (mihomo
/// `parseNameServerPolicy` + `makePolicy` parity).
///
/// An entry with no valid nameservers after skipping → hard error.
/// Class A per ADR-0002: DNS leakage risk for internal/corporate domains.
async fn build_nameserver_policy(
    map: &crate::raw::RawNameserverPolicy,
    geosite: Option<&Arc<meow_rules::geosite::GeositeDB>>,
    bootstrap_clients: &[Arc<DnsClient>],
    proxy_registry: &HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    rule_providers: &HashMap<String, Arc<RuleProvider>>,
    // `strict` (top-level `strict: true`, issue #533): static defects in a
    // policy *value* — an unparseable URL, or a `#name` tag referencing an
    // unknown proxy — become hard errors instead of warn-and-skip.
    // Resolution-dependent skips (bootstrap lookup failed, no addresses)
    // stay lenient: those are transient, not config defects.
    strict: bool,
    // `dns.respect-rules`: untagged policy upstreams join the rule-routed
    // set instead of dialling direct (see `RawDns::respect_rules`).
    respect_rules: bool,
) -> Result<NameserverPolicy, anyhow::Error> {
    let mut policy = NameserverPolicy::new();
    let mut warned_unsupported_prefix = false;
    let mut warned_missing_geosite = false;
    let mut placed_matchers: Vec<PlacedMatcher<'_>> = Vec::new();

    for (key, value) in map {
        let mut patterns = Vec::new();
        for expanded_key in expand_policy_keys(key) {
            let key_lower = expanded_key.to_ascii_lowercase();
            if let Some(category) = key_lower.strip_prefix("geosite:") {
                let category = category.trim();
                if category.is_empty() {
                    if strict {
                        return Err(anyhow::anyhow!(
                            "nameserver-policy: 'geosite:' key has an empty category \
                             (strict mode)"
                        ));
                    }
                    patterns.push(PolicyPattern::Skipped);
                    continue;
                }
                let Some(db) = geosite else {
                    // A `geosite:` policy key with no loaded DB silently drops
                    // the whole entry — the declared domains fall back to the
                    // default nameservers, contradicting `rule-set:`'s
                    // unconditional hard error below (issue #533 review).
                    if strict {
                        return Err(anyhow::anyhow!(
                            "nameserver-policy: 'geosite:{category}' requires a loaded \
                             geosite DB (strict mode); set `geodata:` / fix the \
                             database files, or drop the key"
                        ));
                    }
                    if !warned_missing_geosite {
                        warn!(
                            "nameserver-policy: geosite: patterns require a loaded geosite DB; \
                            skipping geosite policy entries"
                        );
                        warned_missing_geosite = true;
                    }
                    patterns.push(PolicyPattern::Skipped);
                    continue;
                };
                let category = category.to_string();
                let db = Arc::clone(db);
                patterns.push(PolicyPattern::Matcher {
                    key: expanded_key,
                    matcher: Arc::new(move |domain| db.lookup(&category, domain)),
                });
                continue;
            }

            if key_lower.starts_with("rule-set:") {
                // Provider names are case-sensitive — extract from the
                // original-case `expanded_key`, not `key_lower`.
                let name = expanded_key["rule-set:".len()..].trim();
                if name.is_empty() {
                    if strict {
                        return Err(anyhow::anyhow!(
                            "nameserver-policy: 'rule-set:' key has an empty provider \
                             name (strict mode)"
                        ));
                    }
                    patterns.push(PolicyPattern::Skipped);
                    continue;
                }
                let provider = rule_providers.get(name).ok_or_else(|| {
                    anyhow::anyhow!("nameserver-policy: not found rule-set: {name}")
                })?;
                match provider.behavior {
                    RuleSetBehavior::IpCidr => {
                        anyhow::bail!(
                            "nameserver-policy: rule-set '{name}' behavior is IpCidr, \
                             expected domain or classical"
                        );
                    }
                    RuleSetBehavior::Classical => {
                        // Warn once per entry; upstream only matches domain
                        // rules inside a classical set.
                        warn!(
                            "nameserver-policy: rule-set '{name}' is classical; \
                             only domain rules within it will be matched"
                        );
                    }
                    RuleSetBehavior::Domain => {}
                }
                // The provider reads through to its current set (issue
                // #553), so refreshes are seen here without cloning a
                // snapshot `Arc` per query.
                let provider = Arc::clone(provider);
                patterns.push(PolicyPattern::Matcher {
                    key: expanded_key.clone(),
                    matcher: Arc::new(move |domain: &str| provider.matches_domain(domain)),
                });
                continue;
            }

            if key_lower.contains(':') {
                // A typo'd prefix (`geosite:`/`rule-set:` misspelled, or an
                // unknown scheme) is dead config — the entry silently routes
                // those domains to the default nameservers (issue #533 review).
                if strict {
                    return Err(anyhow::anyhow!(
                        "nameserver-policy: unsupported prefixed key '{expanded_key}' \
                         (strict mode); supported prefixes: geosite:, rule-set:"
                    ));
                }
                if !warned_unsupported_prefix {
                    warn!(
                        "nameserver-policy: unsupported prefixed patterns containing ':' \
                        will be skipped"
                    );
                    warned_unsupported_prefix = true;
                }
                patterns.push(PolicyPattern::Skipped);
                continue;
            }

            // Upstream `parseNameServerPolicy` (config_config.go) validates
            // every non-prefixed domain key with `ValidAndSplitDomain`, and
            // `makePolicy` inserts each run of them into one
            // `domainTriePolicy` (`DomainTrie.Insert`). Bare, `+.`, `*.` and
            // `.` keys all go into the open domain arm's trie the same way.
            // meow stays lenient on degenerate keys: the trie drops an empty
            // rest (`+.`), and a mid-string `*` (e.g. `a.*.b`) is a literal
            // label only an identical query matches (DR-B F4/F15 unchanged).
            if !key_lower.is_empty() {
                // As in `hosts:` — the arm still gets the pattern (its
                // node is simply unreachable, or refused outright); the
                // warn only surfaces the dead key. Strict mirrors the
                // prefixed-key rule.
                check_domain_key("nameserver-policy", &expanded_key, strict)?;
                patterns.push(PolicyPattern::Domain(key_lower));
            }
        }

        if !patterns
            .iter()
            .any(|pattern| !matches!(pattern, PolicyPattern::Skipped))
        {
            // Nothing to route, but a skipped matcher key still ends the
            // open domain arm, exactly as its own arm would have.
            if !patterns.is_empty() {
                policy.close_domain_arm();
            }
            continue;
        }
        let resolvers = build_policy_resolvers(
            key,
            value,
            bootstrap_clients,
            proxy_registry,
            strict,
            respect_rules,
        )
        .await?;

        let entry = PolicyEntry {
            nameservers: resolvers,
        };
        for pattern in patterns {
            match pattern {
                PolicyPattern::Domain(domain) => {
                    warn_if_shadowed(&domain, value, &placed_matchers);
                    policy.insert_wildcard(&domain, entry.clone());
                }
                PolicyPattern::Matcher { key, matcher } => {
                    policy.insert_matcher(Arc::clone(&matcher), entry.clone());
                    placed_matchers.push(PlacedMatcher {
                        key,
                        value,
                        matcher,
                    });
                }
                PolicyPattern::Skipped => policy.close_domain_arm(),
            }
        }
    }

    Ok(policy)
}

enum PolicyPattern {
    /// A domain key (bare, `+.`, `*.` or `.`) for the open domain arm.
    Domain(String),
    /// A `geosite:`/`rule-set:` key: an arm of its own.
    Matcher {
        key: String,
        matcher: NameserverPolicyMatcher,
    },
    /// A matcher-shaped key skipped in lenient mode (no geosite DB, an
    /// empty name, an unsupported prefix). It adds no arm but still ends
    /// the open domain arm, so the domain keys around it keep the
    /// precedence they have when the key loads.
    Skipped,
}

/// A matcher arm already in the policy, with the key and value it came from.
struct PlacedMatcher<'a> {
    key: String,
    value: &'a crate::raw::RawNspValue,
    matcher: NameserverPolicyMatcher,
}

/// Warn when a domain key is written below a matcher arm that already
/// matches it. The first matching arm wins, so that domain never reaches
/// the key's nameservers. Bare and `+.` keys are probed with the domain
/// they name; `*.`/`.` keys never cover it and are not checked. An earlier
/// arm with the same nameservers routes identically and stays quiet.
fn warn_if_shadowed(pattern: &str, value: &crate::raw::RawNspValue, placed: &[PlacedMatcher<'_>]) {
    if pattern.starts_with("*.") || pattern.starts_with('.') {
        return;
    }
    let domain = pattern.strip_prefix("+.").unwrap_or(pattern);
    if let Some(earlier) = placed
        .iter()
        .find(|earlier| earlier.value != value && (earlier.matcher)(domain))
    {
        warn!(
            "nameserver-policy: '{pattern}' is written after '{}', which already matches \
             '{domain}'; the first matching key wins, so move '{pattern}' above it to \
             override it",
            earlier.key
        );
    }
}

pub(crate) fn expand_policy_keys(key: &str) -> Vec<String> {
    let key = key.trim();
    let lower = key.to_ascii_lowercase();
    if lower.starts_with("geosite:") {
        return key["geosite:".len()..]
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(|part| format!("geosite:{part}"))
            .collect();
    }
    if lower.starts_with("rule-set:") {
        return key["rule-set:".len()..]
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(|part| format!("rule-set:{part}"))
            .collect();
    }
    key.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn build_policy_bootstrap_clients(
    default_ns: &[NameServerEntry],
    main_urls: &[NameServerEntry],
) -> Vec<Arc<DnsClient>> {
    let source = if default_ns.is_empty() {
        main_urls
    } else {
        default_ns
    };
    let empty_resolved = HashMap::new();
    source
        .iter()
        .filter(|entry| entry.proxy.is_none())
        .filter(|entry| entry.url.needs_bootstrap().is_none())
        .filter(|entry| {
            !matches!(
                entry.url,
                NameServerUrl::RCode { .. } | NameServerUrl::Tailscale { .. }
            )
        })
        .map(|entry| Resolver::build_single_resolver(&entry.url, &empty_resolved))
        .collect()
}

#[allow(clippy::too_many_arguments)]
async fn build_policy_resolvers(
    key: &str,
    value: &crate::raw::RawNspValue,
    bootstrap_clients: &[Arc<DnsClient>],
    proxy_registry: &HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    strict: bool,
    respect_rules: bool,
) -> Result<Vec<Arc<meow_dns::DnsClient>>, anyhow::Error> {
    let url_strs = value.as_urls();
    let empty_resolved = HashMap::new();
    let mut resolvers = Vec::new();
    for url_str in &url_strs {
        match NameServerEntry::parse(url_str) {
            Ok(entry) => {
                // Migration aid identical to the main/fallback path in
                // `Resolver::new_with_bootstrap_with_proxies`: `#X` on a
                // tls:///https:// entry is SNI, so a migrated config that
                // meant it as a proxy tag warns here instead of silently
                // losing its routing intent.
                if entry.proxy.is_none() {
                    let sni = match &entry.url {
                        NameServerUrl::Tls { sni, .. } | NameServerUrl::Https { sni, .. } => {
                            sni.as_str()
                        }
                        _ => "",
                    };
                    if !sni.is_empty() && proxy_registry.contains_key(sni) {
                        warn!(
                            "nameserver-policy entry '{}': URL '{}' looks like it tags proxy \
                             '{}' with '#': `#X` on encrypted entries is SNI — did you mean \
                             `?proxy=X`?",
                            key, url_str, sni
                        );
                    }
                }
                // `#PROXY` fragment / `?proxy=` parameter: resolve the
                // tag to a registry handle *before* deciding whether to
                // skip local bootstrap — only a tag that resolved keeps
                // the remote-resolution semantics below (r15 review M3).
                // An unknown name degrades to a direct dial like the main
                // path does — under `strict` that silent downgrade is a
                // hard error instead (issue #533 review).
                let proxy = match entry.proxy.as_deref() {
                    Some(name) => match proxy_registry.get(name).cloned() {
                        Some(handle) => Some(handle),
                        None if strict => {
                            return Err(anyhow::anyhow!(
                                "nameserver-policy entry '{key}': URL '{url_str}' references \
                                 unknown proxy '{name}' (strict mode)"
                            ));
                        }
                        None => {
                            warn!(
                                "nameserver-policy entry '{}': URL '{}' references unknown \
                                proxy '{}'; ignoring the tag — resolving locally and \
                                dialing direct",
                                key, url_str, name
                            );
                            None
                        }
                    },
                    None => None,
                };
                // A proxied hostname upstream is resolved *remotely* by
                // the proxy (mihomo `newDNSDialer` semantics) — running
                // policy bootstrap on it would defeat the remote-
                // resolution intent and fail outright for names that are
                // unresolvable locally. Skip it like the main/fallback
                // path does (`Resolver` step 2) — but only when the tag
                // actually resolved to a handle: an unknown name degrades
                // to the untagged path above, so its hostname still goes
                // through bootstrap exactly like an untagged entry.
                //
                // `dns.respect-rules`: an untagged entry joins the
                // rule-routed set (`RawDns::respect_rules`). Like a tagged
                // entry it keeps its hostname: the rule-routed dialer
                // resolves the name per dial — so `DOMAIN` rules can match
                // it, `IP-CIDR`/`GEOIP` see the current address, and a
                // renumbered upstream is picked up — exactly as mihomo,
                // where every list's hostname upstream is bootstrapped at
                // dial time through the default resolver. Freezing the
                // startup address here instead would route the frozen IP
                // (usually straight to `MATCH,DIRECT`) for the resolver
                // generation's whole lifetime.
                let tagged_route = proxy.is_some();
                let mut rule_routed = false;
                let proxy = match proxy {
                    Some(handle) => Some(handle),
                    // Fail closed: an unproxied client here would silently
                    // dial a `respect-rules` upstream direct, which is the
                    // one thing the flag must never do.
                    None if respect_rules
                        && !matches!(
                            entry.url,
                            NameServerUrl::System | NameServerUrl::Tailscale { .. }
                        ) =>
                    {
                        rule_routed = true;
                        Some(
                            proxy_registry
                                .get(meow_dns::RESPECT_RULES_PROXY)
                                .cloned()
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "nameserver-policy entry '{key}': dns.respect-rules is on \
                                         but the rule-routed entry is missing from the proxy \
                                         registry"
                                    )
                                })?,
                        )
                    }
                    None => None,
                };
                let url = if tagged_route || rule_routed {
                    Some(entry.url)
                } else if crate::is_offline_validate() {
                    // Offline validation substitutes the unreachable
                    // placeholder synchronously. `-t` performs no real I/O,
                    // so the whole build polls as one unbroken cascade on the
                    // caller's stack; descending into the async lookup
                    // machinery here — work offline mode never executes —
                    // is what tips a Windows main thread (1 MiB) over in
                    // debug builds. The runtime path below keeps the full
                    // resolution, where genuine awaits break the cascade.
                    offline_policy_url(entry.url, key, url_str, bootstrap_clients)
                } else {
                    resolve_policy_hostname_url(entry.url, key, url_str, bootstrap_clients).await
                };
                let Some(url) = url else {
                    continue;
                };
                let resolver =
                    Resolver::build_single_resolver_with_proxy(&url, &empty_resolved, proxy);
                resolvers.push(resolver);
            }
            Err(e) => {
                if strict {
                    return Err(anyhow::anyhow!(
                        "nameserver-policy entry '{key}': invalid URL '{url_str}' \
                         (strict mode): {e}"
                    ));
                }
                warn!(
                    "nameserver-policy entry '{}': skipping invalid URL '{}': {}",
                    key, url_str, e
                );
            }
        }
    }

    if resolvers.is_empty() {
        return Err(anyhow::anyhow!(
            "nameserver-policy entry '{key}' has no valid nameservers after skipping \
            unsupported entries (Class A per ADR-0002 — DNS leakage risk for \
            internal/corporate domains)"
        ));
    }

    Ok(resolvers)
}

/// mihomo `respect-rules`, per entry: tag the entry with the rule-routed
/// sentinel so the built client dials through the resolver's cell.
///
/// No address resolution happens here. mihomo resolves the nameserver
/// hostname **per dial** (`DNSDialer.DialContext` → `ResolveIPWithResolver`)
/// and keeps `Host` while filling `DstIP`, so `DOMAIN,<upstream-host>,<proxy>`
/// rules can match and IP rules see a fresh answer. Rewriting the URL to an IP
/// here would freeze the address (ignoring TTL/rotation) and turn the metadata
/// host into a literal — quietly changing rule outcomes, and leaving untagged
/// bootstrap traffic on an upstream the rules were meant to route.
fn apply_respect_rules(entries: Vec<NameServerEntry>) -> Vec<NameServerEntry> {
    entries
        .into_iter()
        .map(|mut entry| {
            // Explicit tags choose their route. System upstreams use the
            // system network, and `rcode://` entries never dial.
            if entry.proxy.is_none()
                && !matches!(
                    entry.url,
                    NameServerUrl::System
                        | NameServerUrl::RCode { .. }
                        | NameServerUrl::Tailscale { .. }
                )
            {
                entry.proxy = Some(meow_dns::RESPECT_RULES_PROXY.to_string());
            }
            entry
        })
        .collect()
}

/// Reject a nameserver tag that names the reserved rule-routing sentinel.
fn reject_reserved_proxy_tag(entries: &[NameServerEntry], key: &str) -> Result<(), anyhow::Error> {
    for entry in entries {
        if entry.proxy.as_deref() == Some(meow_dns::RESPECT_RULES_PROXY) {
            anyhow::bail!(
                "{key}: proxy tag '{}' is reserved for dns.respect-rules; rename the tag",
                meow_dns::RESPECT_RULES_PROXY
            );
        }
    }
    Ok(())
}

/// Offline-validation counterpart of [`resolve_policy_hostname_url`]: no
/// resolution is ever attempted, so the substitution needs no async machinery
/// at all. The ordering matches the runtime path exactly — the
/// no-bootstrap-clients skip runs first so `-t` reproduces the runtime
/// "no valid nameservers" verdict instead of green-lighting a config that
/// cannot start — then the RFC 5737 TEST-NET-1 placeholder stands in for the
/// bootstrap result, keeping the entry structural on an isolated host.
fn offline_policy_url(
    url: NameServerUrl,
    key: &str,
    url_str: &str,
    bootstrap_clients: &[Arc<DnsClient>],
) -> Option<NameServerUrl> {
    let Some(host) = url.needs_bootstrap() else {
        return Some(url);
    };
    if bootstrap_clients.is_empty() {
        warn!(
            "{}: URL '{}' uses hostname '{}' but no IP-literal \
            nameserver/default-nameserver is available for policy bootstrap; skipping",
            key, url_str, host
        );
        return None;
    }
    let placeholder = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    Some(url.with_ip(placeholder))
}

async fn resolve_policy_hostname_url(
    url: NameServerUrl,
    key: &str,
    url_str: &str,
    bootstrap_clients: &[Arc<DnsClient>],
) -> Option<NameServerUrl> {
    let Some(host) = url.needs_bootstrap().map(str::to_owned) else {
        return Some(url);
    };
    resolve_policy_host(key, url_str, &host, bootstrap_clients)
        .await
        .map(|ip| url.with_ip(ip))
}

async fn resolve_policy_host(
    key: &str,
    url_str: &str,
    host: &str,
    bootstrap_clients: &[Arc<DnsClient>],
) -> Option<IpAddr> {
    // The no-bootstrap-clients skip is a *static* property of the config
    // (IP-literal, unproxied, non-rcode entries only — see
    // `build_policy_bootstrap_clients`), so it must run before the
    // offline gate: `-t` should reproduce the runtime skip → "no valid
    // nameservers" verdict, not green-light a config that cannot start.
    if bootstrap_clients.is_empty() {
        warn!(
            "{}: URL '{}' uses hostname '{}' but no IP-literal \
            nameserver/default-nameserver is available for policy bootstrap; skipping",
            key, url_str, host
        );
        return None;
    }

    // Offline validation never reaches this resolution path — the caller
    // substitutes the TEST-NET-1 placeholder synchronously in
    // `offline_policy_url` instead (offline `-t` performs no lookup).
    for client in bootstrap_clients {
        match tokio::time::timeout(Duration::from_secs(3), client.lookup_ip(host)).await {
            Ok(Ok((ips, _ttl))) => {
                if let Some(ip) = ips.into_iter().next() {
                    return Some(ip);
                }
            }
            Ok(Err(e)) => {
                warn!(
                    "{}: bootstrap lookup for '{}' via '{}' failed: {}",
                    key, host, url_str, e
                );
            }
            Err(_) => {
                warn!(
                    "{}: bootstrap lookup for '{}' timed out; \
                    trying next bootstrap nameserver",
                    key, host
                );
            }
        }
    }
    warn!(
        "{}: URL '{}' hostname '{}' resolved to no addresses; skipping",
        key, url_str, host
    );
    None
}

/// Build a `FallbackFilter` from the raw config.
///
/// If `geoip: true` but no MMDB is available, GeoIP gate is disabled with a
/// `warn!`. Class B per ADR-0002: NOT a startup error.
fn build_fallback_filter(
    raw: Option<&crate::raw::RawFallbackFilter>,
    explicit_mmdb_path: Option<&std::path::Path>,
    strict: bool,
) -> Result<FallbackFilter, anyhow::Error> {
    let geoip = raw.and_then(|f| f.geoip).unwrap_or(true);
    let geoip_code = raw
        .and_then(|f| f.geoip_code.clone())
        .unwrap_or_else(|| "CN".to_string());
    let ipcidr_strs = raw.and_then(|f| f.ipcidr.as_deref()).unwrap_or(&[]);
    let domain_strs = raw.and_then(|f| f.domain.as_deref()).unwrap_or(&[]);

    let mut ipcidr = Vec::new();
    for s in ipcidr_strs {
        match s.parse::<ipnet::IpNet>() {
            Ok(net) => ipcidr.push(net),
            Err(e) => {
                // An unparseable CIDR is a static config defect — under
                // strict it fails the build instead of silently weakening
                // the fallback filter (issue #533 review).
                if strict {
                    return Err(anyhow::anyhow!(
                        "fallback-filter.ipcidr: invalid CIDR '{s}': {e} (strict mode)"
                    ));
                }
                warn!(
                    "fallback-filter.ipcidr: skipping invalid CIDR '{}': {}",
                    s, e
                );
            }
        }
    }

    let mut domain: DomainTrie<()> = DomainTrie::new();
    for s in domain_strs {
        // Same dead-key shapes as `hosts:` — an empty label inserts but
        // can never match a query name, and an all-dots/prefix-only body
        // (`"."`, `"+."`) is refused by the insert below; surface both
        // rather than swallow them (issue #822 shape).
        check_domain_key("fallback-filter.domain", s, strict)?;
        if !domain.insert(s, ()) {
            // Unreachable for a config key today — every refused shape is
            // `DomainKeyDefect::NotInsertable` and already surfaced by
            // `check_domain_key` — kept as the insert's own verdict should
            // the trie's refusal set ever grow past the predicate.
            if strict {
                return Err(anyhow::anyhow!(
                    "fallback-filter.domain: '{s}' is not a valid domain pattern \
                     (strict mode)"
                ));
            }
            warn!("fallback-filter.domain: failed to insert '{s}' into trie");
        }
    }

    // Attempt to load GeoIP MMDB for the geoip gate (bounded regular-file read).
    let geoip_reader = if geoip {
        let mmdb_path =
            explicit_mmdb_path.map_or_else(crate::default_geoip_path, std::path::PathBuf::from);
        match read_mmdb_bounded(&mmdb_path)
            .and_then(|b| maxminddb::Reader::from_source(b).map_err(|e| format!("{e}")))
        {
            Ok(reader) => Some(Arc::new(reader)),
            Err(e) => {
                warn!(
                    "fallback-filter: geoip=true but GeoIP database not available at {}: {} \
                    — GeoIP gate disabled (Class B per ADR-0002). \
                    Download Country.mmdb to enable GeoIP-based fallback filtering.",
                    mmdb_path.display(),
                    e
                );
                None
            }
        }
    } else {
        None
    };

    let geoip_enabled = geoip && geoip_reader.is_some();

    Ok(FallbackFilter {
        geoip_enabled,
        geoip_code,
        ipcidr,
        domain,
        geoip_reader,
    })
}

const MAX_MMDB_FILE_BYTES: u64 = 128 * 1024 * 1024;

fn read_mmdb_bounded(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| format!("{e}"))?;
    let meta = file.metadata().map_err(|e| format!("{e}"))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > MAX_MMDB_FILE_BYTES {
        return Err(format!("MMDB file exceeds {MAX_MMDB_FILE_BYTES} bytes"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_MMDB_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{e}"))?;
    if buf.len() as u64 > MAX_MMDB_FILE_BYTES {
        return Err(format!("MMDB file exceeds {MAX_MMDB_FILE_BYTES} bytes"));
    }
    Ok(buf)
}

/// Build the hosts trie from top-level mihomo-compatible `hosts:` entries.
/// A single value may be an IP or domain alias; lists must contain only IPs.
/// Malformed values and alias cycles are hard errors (Class A per ADR-0002).
///
/// Keys iterate in YAML document order. Two keys colliding on one (node, kind)
/// slot — `x` vs `+.x` (Exact), `.x` vs `+.x` (Dot), or spelling variants that
/// normalize together (insert-side trim + lowercase, e.g. `X.com` vs `x.com`,
/// ` x.com ` vs `x.com`) — resolve to the document-last writer
/// (`insert_overwrite`, mihomo `node.setData` parity). Collisions are per-slot:
/// `+.x` writes Exact AND Dot, so `x` written *after* `+.x` wins only the Exact
/// slot — `sub.x` still resolves through `+.x`'s Dot slot.
///
/// Known pre-existing validation divergences from mihomo, kept as-is: a key
/// with a trailing dot (`x.com.`) is accepted and normalized onto the same
/// live slot as `x.com` where mihomo's `ValidAndSplitDomain` rejects it;
/// an empty mid-label (`a..b`) or an all-dots/prefix-only key (`"."`,
/// `"+."`) is likewise accepted into a slot no query can reach — or no
/// slot at all — where mihomo rejects it, but both are now surfaced as a
/// warn in lenient mode and an error under `strict:` rather than sitting
/// silently dead; whitespace-padded keys are trimmed and accepted where
/// mihomo rejects; a mid-path `*` segment (`sub.*.x`) is stored as a
/// literal label where mihomo treats it as a wildcard; an alias value
/// trims only trailing dots where mihomo trims both ends (`.foo.com`
/// differs); and mihomo seeds an implicit `localhost → 127.0.0.1` and
/// accepts the `lan` magic value (interface addresses), neither of which
/// exists here — `hosts: {x: lan}` is a hard error.
fn build_hosts_trie(
    hosts: Option<&RawHosts>,
    strict: bool,
) -> Result<DomainTrie<HostEntry>, anyhow::Error> {
    let mut trie: DomainTrie<HostEntry> = DomainTrie::new();
    let Some(hosts) = hosts else {
        return Ok(trie);
    };
    let mut aliases = Vec::new();
    for (host, value) in hosts {
        let values = value.as_slice();
        if values.is_empty() {
            // An empty `hosts:` entry is a static defect — the declared name
            // silently resolves nothing (issue #533 review).
            if strict {
                return Err(anyhow::anyhow!(
                    "hosts: entry '{host}' has no values (strict mode)"
                ));
            }
            warn!("hosts: entry '{}' has no values, skipping", host);
            continue;
        }
        let host_entry = if values.len() == 1 {
            let raw = values[0].trim();
            match raw.parse::<IpAddr>() {
                Ok(ip) => HostEntry::Addresses(vec![ip]),
                Err(_) => {
                    let alias = parse_host_alias(raw, host)?;
                    aliases.push((host.trim().to_string(), alias.clone()));
                    HostEntry::Alias(alias.into())
                }
            }
        } else {
            let mut ips = Vec::with_capacity(values.len());
            for raw in values {
                let ip = raw.parse::<IpAddr>().map_err(|e| {
                    anyhow::anyhow!(
                        "hosts: invalid IP '{raw}' for host '{host}': {e} \
                         (lists may contain only IP addresses)"
                    )
                })?;
                ips.push(ip);
            }
            HostEntry::Addresses(ips)
        };
        // Keys go in as written: `*.foo` is a single-label wildcard, `+.foo`
        // covers the apex plus any-depth subdomains, a bare key is exact.
        let key = host.trim();
        // An empty label strands a node no query can reach (queries never
        // carry one); an all-dots/prefix-only body is refused by the insert
        // below — both surfaced, never silently dead (issue #822 shape).
        check_domain_key("hosts", key, strict)?;
        if !trie.insert_overwrite(key, host_entry) {
            // As at `fallback-filter.domain`: unreachable for a config key
            // today — `DomainKeyDefect::NotInsertable` covers every refused
            // shape — kept as the insert's own verdict.
            if strict {
                return Err(anyhow::anyhow!(
                    "hosts: '{}' is not a valid domain pattern (strict mode)",
                    host.trim()
                ));
            }
            warn!("hosts: failed to insert '{}' into trie", host);
        }
    }
    reject_host_alias_cycles(&trie, &aliases)?;
    Ok(trie)
}

/// Surface a dead domain key on a `DomainTrie`-backed config surface:
/// lenient mode warns naming the key, `strict:` hard-errors — the same
/// warn/error split every domain-list consumer applies. The caller keeps
/// the entry either way (observability only, never a semantics change).
///
/// The predicate lives in `meow_rules::domain_key` so the `rules:` parser
/// and every trie surface share one dead-key definition; `match_engine`'s
/// `indexable_pattern` is the same concept's third encoding.
pub(crate) fn check_domain_key(field: &str, key: &str, strict: bool) -> Result<(), anyhow::Error> {
    let Some(defect) = meow_rules::domain_key_defect(key) else {
        return Ok(());
    };
    let why = match defect {
        DomainKeyDefect::DeadLabel => "contains an empty label",
        DomainKeyDefect::NotInsertable => "is not a valid domain pattern",
    };
    if strict {
        Err(anyhow::anyhow!("{field}: '{key}' {why} (strict mode)"))
    } else {
        warn!("{field}: '{key}' {why}; it can never match");
        Ok(())
    }
}

fn parse_host_alias(value: &str, host: &str) -> Result<String, anyhow::Error> {
    let alias = value.trim_end_matches('.').to_ascii_lowercase();
    let valid = alias.contains('.')
        && !alias.contains('*')
        && !alias.contains('+')
        && hickory_proto::rr::Name::from_ascii(&alias).is_ok();
    if !valid {
        return Err(anyhow::anyhow!(
            "hosts: value '{value}' for host '{host}' is neither an IP address nor a valid domain alias"
        ));
    }
    Ok(alias)
}

/// Reject domain-alias cycles. `aliases` are the edges recorded at WRITE
/// time, one per alias key — NOT per final trie slot: a later same-slot key
/// can overwrite the alias with a non-alias entry, leaving a dead edge that
/// still seeds `seen`. The walk can then report a cycle the final trie does
/// not contain (e.g. `{dead: loop, loop: dead, +.dead: 10.0.0.1}` — `+.dead`
/// reclaims `dead`'s Exact slot, so `loop → dead` resolves cleanly at
/// runtime, yet the recorded `dead → loop` edge still closes the loop).
/// That is a conservative over-rejection kept deliberately: a document that
/// trips it always contains a cycle among the *written* alias edges, and
/// mihomo rejects the same class — its unordered hosts map can keep the
/// cycle live — so the user-visible outcome matches. No false negatives
/// either: a live cycle is revisited no matter which edge seeds `seen`.
fn reject_host_alias_cycles(
    trie: &DomainTrie<HostEntry>,
    aliases: &[(String, String)],
) -> Result<(), anyhow::Error> {
    for (source, target) in aliases {
        let mut seen = std::collections::HashSet::new();
        seen.insert(source.to_ascii_lowercase());
        let mut current = target.as_str();
        loop {
            if !seen.insert(current.to_ascii_lowercase()) {
                return Err(anyhow::anyhow!(
                    "hosts: domain alias cycle detected starting at '{source}'"
                ));
            }
            match trie.search(current) {
                Some(HostEntry::Alias(next)) => current = next.as_str(),
                Some(HostEntry::Addresses(_)) | None => break,
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn mihomo_proxy_fragments_preserve_tls_identity_and_literal_names() {
        for base in [
            "https://resolver.example/dns-query",
            "https://192.0.2.1/dns-query?key=value",
            "tls://resolver.example",
        ] {
            let mut url = format!("{base}#DNS %41 组");
            apply_mihomo_proxy_tag(&mut url, |name| name == "DNS %41 组").unwrap();
            let parsed = NameServerEntry::parse(&url).unwrap();
            assert_eq!(parsed.proxy.as_deref(), Some("DNS %41 组"));
            assert_eq!(parsed.url, NameServerEntry::parse(base).unwrap().url);
        }
        let mut url = prefer_h3_url("https://192.0.2.2/dns-query#edge", true);
        apply_mihomo_proxy_tag(&mut url, |name| name == "edge").unwrap();
        assert_eq!(url, "https://192.0.2.2/dns-query?h3=prefer&proxy=edge");
        let mut quic = String::from("quic://192.0.2.3#edge");
        apply_mihomo_proxy_tag(&mut quic, |name| name == "edge").unwrap();
        assert_eq!(quic, "quic://192.0.2.3?proxy=edge");
    }

    #[test]
    fn mihomo_proxy_fragments_do_not_guess_or_override_explicit_tags() {
        for original in [
            "udp://192.0.2.1#edge",
            "tls://192.0.2.1#Edge",
            "https://192.0.2.1/dns-query#resolver.example",
            "https://192.0.2.1/dns-query?proxy=edge#resolver.example",
            "https://edge/dns-query",
        ] {
            let mut url = original.to_string();
            apply_mihomo_proxy_tag(&mut url, |name| name == "edge").unwrap();
            assert_eq!(url, original);
        }
        for invalid in [
            "https://192.0.2.1/dns-query?proxy=first#second",
            "tls://192.0.2.1#first&h3=true",
            "quic://192.0.2.1#first?proxy=other",
        ] {
            assert!(apply_mihomo_proxy_tag(&mut invalid.to_string(), |_| true).is_err());
        }
    }

    /// `dns.prefer-h3` adds the parameter only to `https://` entries, and an
    /// entry that already decided keeps its own answer.
    #[test]
    fn prefer_h3_rewrite_rules() {
        for (raw, expected) in [
            (
                "https://1.1.1.1/dns-query",
                "https://1.1.1.1/dns-query?h3=prefer",
            ),
            (
                "https://1.1.1.1/dns-query#cloudflare-dns.com",
                "https://1.1.1.1/dns-query?h3=prefer#cloudflare-dns.com",
            ),
            (
                "https://1.1.1.1/dns-query?proxy=JP",
                "https://1.1.1.1/dns-query?proxy=JP&h3=prefer",
            ),
            // A per-entry decision is not overwritten.
            (
                "https://1.1.1.1/dns-query?h3=false",
                "https://1.1.1.1/dns-query?h3=false",
            ),
            (
                "https://1.1.1.1/dns-query?h3=true",
                "https://1.1.1.1/dns-query?h3=true",
            ),
            // A DoH path with its own query string: another `?` would be a
            // second parameter section, so the policy joins with `&`… the
            // parse below keeps one section and the path intact.
            (
                "https://1.1.1.1/dns-query?x=1",
                "https://1.1.1.1/dns-query?x=1?h3=prefer",
            ),
            // Everything that is not DoH is left alone.
            ("tls://8.8.8.8#dns.google", "tls://8.8.8.8#dns.google"),
            ("quic://dns.adguard.com", "quic://dns.adguard.com"),
            ("223.5.5.5", "223.5.5.5"),
        ] {
            assert_eq!(prefer_h3_url(raw, true), expected, "{raw}");
            // Off: verbatim.
            assert_eq!(prefer_h3_url(raw, false), raw, "{raw} (off)");
        }
    }

    /// The rewritten URL must parse back into the `Prefer` policy — the flag
    /// has to survive the parse, not just the string.
    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn prefer_h3_rewrite_parses_as_prefer() {
        let rewritten = prefer_h3_url("https://1.1.1.1/dns-query#cloudflare-dns.com", true);
        let entry = meow_dns::NameServerEntry::parse(&rewritten).unwrap();
        match entry.url {
            meow_dns::NameServerUrl::Https { h3, sni, .. } => {
                assert_eq!(h3, meow_dns::H3Policy::Prefer);
                assert_eq!(sni, "cloudflare-dns.com");
            }
            other => panic!("expected Https, got {other:?}"),
        }
    }

    /// A DoH URL whose path carries a query string survives the rewrite: the
    /// path stays intact and the policy lands on the entry.
    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn prefer_h3_rewrite_keeps_a_query_path() {
        let rewritten = prefer_h3_url("https://1.1.1.1/dns-query?x=1", true);
        match meow_dns::NameServerEntry::parse(&rewritten).unwrap().url {
            meow_dns::NameServerUrl::Https { path, h3, .. } => {
                assert_eq!(path, "/dns-query?x=1");
                assert_eq!(h3, meow_dns::H3Policy::Prefer);
            }
            other => panic!("expected Https, got {other:?}"),
        }
    }

    /// `prefer-h3` reaches `nameserver-policy` values too, which are still
    /// strings when the policy map is built.
    #[test]
    fn prefer_h3_rewrites_policy_values() {
        let mut map = crate::raw::RawNameserverPolicy::new();
        map.insert(
            "geosite:cn".to_string(),
            crate::raw::RawNspValue::Many(vec![
                "https://1.1.1.1/dns-query".to_string(),
                "223.5.5.5".to_string(),
            ]),
        );
        let rewritten = prefer_h3_policy_map(&map, true);
        let value = rewritten.get("geosite:cn").unwrap();
        assert_eq!(
            value.as_urls(),
            vec!["https://1.1.1.1/dns-query?h3=prefer", "223.5.5.5"]
        );
        // `false` returns the map unchanged.
        assert_eq!(prefer_h3_policy_map(&map, false), map);
    }
    use crate::raw::HostsValue;
    use std::net::Ipv4Addr;

    fn one(s: &str) -> HostsValue {
        HostsValue::One(s.to_string())
    }
    fn many(ss: &[&str]) -> HostsValue {
        HostsValue::Many(ss.iter().map(std::string::ToString::to_string).collect())
    }

    /// Build a `RawNameserverPolicy` from `(key, value)` pairs in the given
    /// document order — key order IS the lookup priority, so list them the
    /// way a YAML document would declare them.
    fn nsp_map(entries: &[(&str, crate::raw::RawNspValue)]) -> crate::raw::RawNameserverPolicy {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect()
    }

    use crate::test_support::WarnCapture;

    fn addresses(entry: &HostEntry) -> &[IpAddr] {
        match entry {
            HostEntry::Addresses(ips) => ips,
            HostEntry::Alias(alias) => panic!("expected addresses, got alias {alias}"),
        }
    }

    #[test]
    fn build_hosts_trie_none_is_empty() {
        let trie = build_hosts_trie(None, false).unwrap();
        assert!(trie.search("example.com").is_none());
    }

    #[tokio::test]
    async fn system_nameserver_in_main_direct_and_policy() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  proxy-server-nameserver: [127.0.0.1]\n\
             \x20 nameserver: [system]\n  direct-nameserver: ['system://']\n\
             \x20 nameserver-policy: {'+.lan': 'dhcp://system'}\n",
        )
        .unwrap();
        let config = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let resolver = config.resolver;
        let direct = resolver.direct_resolver().unwrap();
        let policy = resolver
            .nameserver_policy()
            .unwrap()
            .lookup("service.lan")
            .unwrap();
        for upstream in [
            &resolver.main_nameservers()[0],
            &direct.main_nameservers()[0],
            &policy.nameservers[0],
        ] {
            assert_eq!(upstream.upstream_label(), "system");
            assert!(!upstream.is_proxied());
        }
    }

    #[tokio::test]
    async fn proxy_server_nameserver_builds_dedicated_resolver() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - 1.1.1.1\n  proxy-server-nameserver:\n    - 223.5.5.5\n",
        )
        .unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(
            cfg.proxy_resolver.is_some(),
            "proxy-server-nameserver must build a dedicated resolver"
        );
    }

    #[tokio::test]
    async fn no_proxy_server_nameserver_leaves_proxy_resolver_none() {
        let raw: RawConfig =
            serde_saphyr::from_str("dns:\n  enable: true\n  nameserver:\n    - 1.1.1.1\n").unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(cfg.proxy_resolver.is_none());
    }

    #[tokio::test]
    async fn direct_nameserver_installs_direct_resolver() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - 1.1.1.1\n  direct-nameserver:\n    - 223.5.5.5\n  direct-nameserver-follow-policy: true\n  nameserver-policy:\n    '+.example.cn': 119.29.29.29\n",
        )
        .unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let direct = cfg
            .resolver
            .direct_resolver()
            .expect("direct-nameserver must install a direct resolver");
        assert_eq!(direct.mode(), DnsMode::Normal);
        assert!(direct.direct_resolver().is_none());
    }

    #[tokio::test]
    async fn no_direct_nameserver_leaves_direct_resolver_none() {
        let raw: RawConfig =
            serde_saphyr::from_str("dns:\n  enable: true\n  nameserver:\n    - 1.1.1.1\n").unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(cfg.resolver.direct_resolver().is_none());
    }

    /// `nameserver-policy-exclusive` reaches the built resolver: a matched
    /// domain answers from its policy nameservers ahead of the
    /// fallback-filter domain gate, unless explicitly disabled. Every
    /// tier is an `rcode://` transport — no sockets — so the returned
    /// rcode names the tier that answered.
    #[tokio::test]
    async fn nameserver_policy_exclusive_wires_through_parse_dns() {
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::{Name, RecordType};
        for (yaml_flag, expected) in [
            ("", ResponseCode::NXDomain),
            (
                "  nameserver-policy-exclusive: true\n",
                ResponseCode::NXDomain,
            ),
            (
                "  nameserver-policy-exclusive: false\n",
                ResponseCode::Refused,
            ),
        ] {
            let raw: RawConfig = serde_saphyr::from_str(&format!(
                "dns:\n  enable: true\n  nameserver:\n    - rcode://success\n  fallback:\n    - rcode://refused\n  fallback-filter:\n    geoip: false\n    domain:\n      - 'confined.test'\n{yaml_flag}  nameserver-policy:\n    'confined.test': rcode://name_error\n"
            ))
            .unwrap();
            let cfg = parse_dns(
                &raw,
                None,
                None,
                &HashMap::new(),
                None,
                &HashMap::new(),
                None,
            )
            .await
            .unwrap();
            let name = Name::from_ascii("confined.test").unwrap();
            let msg = cfg
                .resolver
                .forward_generic("confined.test", &name, RecordType::TXT)
                .await
                .expect("every tier is an rcode transport — one must answer");
            assert_eq!(msg.metadata.response_code, expected, "flag {yaml_flag}");

            // A domain the policy does not cover still reaches the main
            // pool, flag or no flag.
            let other = Name::from_ascii("other.test").unwrap();
            let msg = cfg
                .resolver
                .forward_generic("other.test", &other, RecordType::TXT)
                .await
                .unwrap();
            assert_eq!(
                msg.metadata.response_code,
                ResponseCode::NoError,
                "flag {yaml_flag}"
            );
        }
    }

    #[tokio::test]
    async fn default_policy_match_never_contacts_general_upstreams() {
        use hickory_proto::op::ResponseCode;
        use hickory_proto::rr::{Name, RecordType};
        let witness = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = witness.local_addr().unwrap();
        let cfg = node_policy_config(&format!(
            "dns:\n  enable: true\n  nameserver: ['{addr}']\n  fallback: ['{addr}']\n  fallback-filter: {{ geoip: false, domain: [confined.test] }}\n  nameserver-policy: {{ confined.test: 'rcode://name_error' }}\n"
        )).await;
        let name = Name::from_ascii("confined.test").unwrap();
        let reply = cfg
            .resolver
            .forward_generic("confined.test", &name, RecordType::TXT)
            .await
            .unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        let mut packet = [0u8; 512];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                witness.recv_from(&mut packet)
            )
            .await
            .is_err(),
            "a general upstream received the confined query"
        );
    }

    /// `direct-nameserver-follow-policy` inherits `nameserver-policy-exclusive`:
    /// the flag reaches the direct resolver's own policy copy, not just the
    /// main resolver's. (The direct resolver runs no fallback filter, so the
    /// flag itself is the observable wiring here.)
    #[tokio::test]
    async fn nameserver_policy_exclusive_reaches_direct_resolver() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - rcode://success\n  direct-nameserver:\n    - rcode://success\n  direct-nameserver-follow-policy: true\n  nameserver-policy-exclusive: true\n  nameserver-policy:\n    'confined.test': rcode://name_error\n",
        )
        .unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            cfg.resolver
                .nameserver_policy()
                .map(meow_dns::NameserverPolicy::is_exclusive),
            Some(true),
            "the main resolver's policy must carry the flag"
        );
        let direct = cfg
            .resolver
            .direct_resolver()
            .expect("direct-nameserver must install a direct resolver");
        assert_eq!(
            direct
                .nameserver_policy()
                .map(meow_dns::NameserverPolicy::is_exclusive),
            Some(true),
            "the direct resolver's policy copy must inherit the flag"
        );
    }

    #[tokio::test]
    async fn proxy_server_nameserver_ignored_when_dns_disabled() {
        // mihomo: ProxyServerHostResolver is nil whenever the DNS section is
        // off — proxy server hostnames fall back to the system resolver.
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: false\n  proxy-server-nameserver:\n    - 223.5.5.5\n",
        )
        .unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(!cfg.enabled);
        assert!(cfg.proxy_resolver.is_none());
    }

    #[tokio::test]
    async fn fakeip_range6_installs_both_families_and_reuses_each_pool() {
        let raw: RawConfig = serde_saphyr::from_str(
            "ipv6: true\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [rcode://refused]\n  fake-ip-range: 198.18.0.1/16\n  fake-ip-range6: fdfe:dcba:9876::1/64\n",
        ).unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let next = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(&cfg.resolver),
        )
        .await
        .unwrap();
        for cidr in ["198.18.0.1/16", "fdfe:dcba:9876::1/64"] {
            let range = cidr.parse().unwrap();
            let pool = cfg
                .resolver
                .fakeip_pool_over(range)
                .expect("both address-family pools must be installed");
            let ip = pool.lookup("dual.example").unwrap();
            assert_eq!(pool.look_back(ip).as_deref(), Some("dual.example"));
            let carried = next.resolver.fakeip_pool_over(range).unwrap();
            assert!(Arc::ptr_eq(&pool, &carried));
            assert_eq!(carried.lookup("dual.example").unwrap(), ip);
        }
    }

    #[tokio::test]
    async fn fakeip_range6_rejects_wrong_family_and_bad_cidr() {
        for range in ["198.18.0.1/16", "not-a-cidr"] {
            let raw: RawConfig = serde_saphyr::from_str(&format!(
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [rcode://refused]\n  fake-ip-range6: {range}\n"
            )).unwrap();
            let result = parse_dns(
                &raw,
                None,
                None,
                &HashMap::new(),
                None,
                &HashMap::new(),
                None,
            )
            .await;
            assert!(
                result.is_err(),
                "invalid fake-ip-range6 must not silently forward: {range}"
            );
        }
    }

    /// Dead `fake-ip-range6` config must say so: outside fake-ip mode the
    /// key is ignored, and inside it with `ipv6` off the pool installs yet
    /// AAAA queries never consult it. Same scoped sink as
    /// `policy_resolver_sni_matching_proxy_name_warns`.
    #[test]
    fn fakeip_range6_dead_config_warns() {
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
            type Writer = Sink;
            fn make_writer(&'a self) -> Sink {
                self.clone()
            }
        }
        let sink = Sink(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime");

        crate::test_support::install_global_discard_subscriber();
        tracing::subscriber::with_default(subscriber, || {
            rt.block_on(async {
                for (yaml, expected_pool) in [
                    // Not fake-ip mode: the key is ignored outright.
                    (
                        "dns:\n  enable: true\n  nameserver: [rcode://refused]\n  fake-ip-range6: fdfe:dcba:9876::/64\n",
                        false,
                    ),
                    // fake-ip mode but `ipv6` unset: installs anyway — the
                    // warn explains why it stays unreachable.
                    (
                        "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [rcode://refused]\n  fake-ip-range6: fdfe:dcba:9876::/64\n",
                        true,
                    ),
                ] {
                    let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
                    let cfg = parse_dns(
                        &raw,
                        None,
                        None,
                        &HashMap::new(),
                        None,
                        &HashMap::new(),
                        None,
                    )
                    .await
                    .unwrap();
                    assert_eq!(
                        cfg.resolver.fake_ip_v6_net().is_some(),
                        expected_pool,
                        "{yaml}"
                    );
                }
            });
        });

        let captured = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        assert!(
            captured.contains("fake-ip-range6 is set but enhanced-mode is not 'fake-ip'"),
            "non-fake-ip mode must warn the key is ignored; got: {captured}"
        );
        assert!(
            captured.contains("fake-ip-range6 is set but 'ipv6' is disabled"),
            "ipv6-off fake-ip mode must warn the pool is dead; got: {captured}"
        );
    }

    /// Issue #514 review follow-up: a config reload that rebuilds the
    /// resolver (e.g. a nameserver change) must carry the live fake-IP
    /// pool over when the range and store identity are unchanged —
    /// otherwise clients holding `host → fake-ip` answers lose the
    /// mapping and the fresh cursor reissues their addresses to other
    /// hosts.
    #[tokio::test]
    async fn fakeip_pool_is_carried_into_rebuilt_resolver() {
        let yaml = |ns: &str| {
            format!("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - {ns}\n")
        };
        let raw: RawConfig = serde_saphyr::from_str(&yaml("1.1.1.1")).unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let range: ipnet::IpNet = "198.18.0.1/16".parse().unwrap();
        let old_pool = cfg.resolver.fakeip_pool_over(range).unwrap();
        let ip = old_pool.lookup("a.example").unwrap();
        assert_eq!(old_pool.look_back(ip).as_deref(), Some("a.example"));

        // Reload with a different nameserver: same fake-ip range → the
        // same pool object is reused.
        let raw2: RawConfig = serde_saphyr::from_str(&yaml("8.8.8.8")).unwrap();
        let cfg2 = parse_dns(
            &raw2,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg.resolver.as_ref()),
        )
        .await
        .unwrap();
        let new_pool = cfg2.resolver.fakeip_pool_over(range).unwrap();
        assert!(
            Arc::ptr_eq(&old_pool, &new_pool),
            "unchanged-range reload must reuse the live pool"
        );
        assert_eq!(new_pool.look_back(ip).as_deref(), Some("a.example"));
        // Cursor carried too: the next allocation must not reissue
        // a.example's address.
        assert_ne!(new_pool.lookup("b.example").unwrap(), ip);
        assert_eq!(new_pool.lookup("a.example").unwrap(), ip);
    }

    /// Same reload, but the fake-ip range changed: a fresh pool must be
    /// built — old mappings do not apply to a different range.
    #[tokio::test]
    async fn fakeip_pool_not_carried_when_range_changes() {
        let yaml = |range: &str| {
            format!(
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: {range}\n  nameserver:\n    - 1.1.1.1\n"
            )
        };
        let raw: RawConfig = serde_saphyr::from_str(&yaml("198.18.0.1/16")).unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let old_pool = cfg
            .resolver
            .fakeip_pool_over("198.18.0.1/16".parse().unwrap())
            .unwrap();
        let ip = old_pool.lookup("a.example").unwrap();

        let raw2: RawConfig = serde_saphyr::from_str(&yaml("198.19.0.1/16")).unwrap();
        let cfg2 = parse_dns(
            &raw2,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg.resolver.as_ref()),
        )
        .await
        .unwrap();
        let new_pool = cfg2
            .resolver
            .fakeip_pool_over("198.19.0.1/16".parse().unwrap())
            .unwrap();
        assert!(new_pool.look_back(ip).is_none());
    }

    /// `profile.store-fake-ip: true` under `-t` must not open the
    /// `FileStore` — its `open_async` touches the cache dir and spawns a
    /// debounce flush task, both forbidden on a validation run
    /// (issue #974). The flag is a one-way process-global, so the
    /// assertion runs in a child process (same pattern as
    /// `MEOW_OFFLINE_VALIDATE_CHILD`).
    #[test]
    fn offline_validate_store_fake_ip_stays_memory() {
        const CHILD: &str = "MEOW_OFFLINE_FAKEIP_CHILD";
        if std::env::var_os(CHILD).is_some() {
            crate::set_offline_validate(true);
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let dir = tempfile::tempdir().unwrap();
                let raw: RawConfig = serde_saphyr::from_str(
                    "profile:\n  store-fake-ip: true\ndns:\n  enable: true\n  \
                     enhanced-mode: fake-ip\n  nameserver:\n    - 1.1.1.1\n",
                )
                .unwrap();
                let cfg = parse_dns(
                    &raw,
                    None,
                    Some(dir.path()),
                    &HashMap::new(),
                    None,
                    &HashMap::new(),
                    None,
                )
                .await
                .unwrap();
                let pool = cfg
                    .resolver
                    .fakeip_pool_over("198.18.0.0/16".parse().unwrap())
                    .expect("fake-ip mode installs the v4 pool");
                assert!(
                    !pool.is_persistent(),
                    "an offline validate must not bind a FileStore"
                );
                assert!(
                    !dir.path().join("fakeip-v4.json").exists(),
                    "no store file may be created under -t"
                );
            });
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "dns_parser::tests::offline_validate_store_fake_ip_stays_memory",
                "--exact",
            ])
            .env(CHILD, "1")
            .status()
            .expect("spawn the -t arm child");
        assert!(status.success(), "child offline arm failed: {status:?}");
    }

    /// `store-fake-ip: true` across a reload: the persistent pool is
    /// carried over too — reuse keeps ONE `FileStore` (and its flush task)
    /// on the backing file instead of running a second writer over it.
    /// Flipping the flag must NOT reuse.
    #[tokio::test]
    async fn fakeip_pool_is_carried_with_persistent_store() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = |ns: &str, store: &str| {
            format!(
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  store-fake-ip: {store}\n  nameserver:\n    - {ns}\n"
            )
        };
        let range: ipnet::IpNet = "198.18.0.1/16".parse().unwrap();
        let raw: RawConfig = serde_saphyr::from_str(&yaml("1.1.1.1", "true")).unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let old_pool = cfg.resolver.fakeip_pool_over(range).unwrap();
        assert!(old_pool.is_persistent());
        let ip = old_pool.lookup("a.example").unwrap();

        // persist → persist: same pool object — no second FileStore
        // opened on fakeip-v4.json.
        let raw2: RawConfig = serde_saphyr::from_str(&yaml("8.8.8.8", "true")).unwrap();
        let cfg2 = parse_dns(
            &raw2,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg.resolver.as_ref()),
        )
        .await
        .unwrap();
        let carried = cfg2.resolver.fakeip_pool_over(range).unwrap();
        assert!(std::sync::Arc::ptr_eq(&old_pool, &carried));
        assert_eq!(carried.look_back(ip).as_deref(), Some("a.example"));

        // persist → memory: the flag flipped, so the pool must not be
        // reused.
        let raw3: RawConfig = serde_saphyr::from_str(&yaml("8.8.8.8", "false")).unwrap();
        let cfg3 = parse_dns(
            &raw3,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg2.resolver.as_ref()),
        )
        .await
        .unwrap();
        let fresh = cfg3.resolver.fakeip_pool_over(range).unwrap();
        assert!(!fresh.is_persistent());
        assert!(!std::sync::Arc::ptr_eq(&old_pool, &fresh));
        assert!(fresh.look_back(ip).is_none());
    }

    /// Boundary conditions on the reuse predicate: a *semantically* equal
    /// range reuses even when the CIDR spelling differs (non-canonical
    /// `198.18.0.1/16` vs `198.18.0.0/16`), while a different prefix length
    /// or a different address family must not — `fakeip_pool_over` keys on
    /// `network()`+`prefix_len()`, and a family switch installs into the
    /// other slot.
    #[tokio::test]
    async fn fakeip_pool_reuse_boundary_cases() {
        let yaml = |range: &str| {
            format!(
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: {range}\n  nameserver:\n    - 1.1.1.1\n"
            )
        };
        let raw: RawConfig = serde_saphyr::from_str(&yaml("198.18.0.1/16")).unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let pool_v4 = cfg
            .resolver
            .fakeip_pool_over("198.18.0.0/16".parse().unwrap())
            .unwrap();
        let ip = pool_v4.lookup("a.example").unwrap();

        // Same network+prefix, different spelling → same pool object.
        let raw2: RawConfig = serde_saphyr::from_str(&yaml("198.18.0.0/16")).unwrap();
        let cfg2 = parse_dns(
            &raw2,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg.resolver.as_ref()),
        )
        .await
        .unwrap();
        assert!(std::sync::Arc::ptr_eq(
            &pool_v4,
            &cfg2
                .resolver
                .fakeip_pool_over("198.18.0.0/16".parse().unwrap())
                .unwrap()
        ));

        // Same network base, different prefix length → fresh pool.
        let raw3: RawConfig = serde_saphyr::from_str(&yaml("198.18.0.0/15")).unwrap();
        let cfg3 = parse_dns(
            &raw3,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg2.resolver.as_ref()),
        )
        .await
        .unwrap();
        let pool_15 = cfg3
            .resolver
            .fakeip_pool_over("198.18.0.0/15".parse().unwrap())
            .unwrap();
        assert!(!std::sync::Arc::ptr_eq(&pool_v4, &pool_15));
        assert!(pool_15.look_back(ip).is_none());

        // Family switch v4 → v6: the new resolver's v6 pool is fresh and
        // no v4 pool is installed on it (the old resolver keeps its own).
        let raw4: RawConfig = serde_saphyr::from_str(&yaml("fc00::/64")).unwrap();
        let cfg4 = parse_dns(
            &raw4,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg3.resolver.as_ref()),
        )
        .await
        .unwrap();
        let v6: ipnet::IpNet = "fc00::/64".parse().unwrap();
        let pool_v6 = cfg4.resolver.fakeip_pool_over(v6).unwrap();
        assert!(matches!(pool_v6.lookup("a.example"), Some(IpAddr::V6(_))));
        assert!(
            cfg4.resolver
                .fakeip_pool_over("198.18.0.0/15".parse().unwrap())
                .is_none(),
            "a v6-range resolver must not expose a v4 pool"
        );
    }

    #[tokio::test]
    async fn fakeip_reload_range_change_old_generation_cannot_overwrite_new_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let raw_v16: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  store-fake-ip: true\n  nameserver:\n    - 1.1.1.1\n",
        )
        .unwrap();
        let cfg = parse_dns(
            &raw_v16,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let pool16 = cfg
            .resolver
            .fakeip_pool_over("198.18.0.1/16".parse().unwrap())
            .unwrap();
        let old_ip = pool16.lookup("old.test").unwrap();
        assert!(old_ip.to_string().starts_with("198.18."));

        // Reload changes the range: the new generation opens the same
        // fakeip-v4.json file while the old resolver (held by startup Config)
        // is still alive.
        let raw_v15: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.0/15\n  store-fake-ip: true\n  nameserver:\n    - 1.1.1.1\n",
        )
        .unwrap();
        let cfg2 = parse_dns(
            &raw_v15,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg.resolver.as_ref()),
        )
        .await
        .unwrap();
        let pool15 = cfg2
            .resolver
            .fakeip_pool_over("198.18.0.0/15".parse().unwrap())
            .unwrap();
        assert!(!Arc::ptr_eq(&pool16, &pool15));

        // Commit: activate new ownership, then retire old generation (as
        // install_resolver_everywhere does), mutate and persist new snapshot.
        cfg2.resolver.activate_fake_ip_persistence();
        cfg.resolver
            .retire_replaced_fake_ip(Some(cfg2.resolver.as_ref()));
        let new_ip = pool15.lookup("new.test").unwrap();
        assert!(new_ip.to_string().starts_with("198.18."));
        cfg2.resolver.shutdown_fake_ip().unwrap();

        // Dropping old generation last must not overwrite the new file.
        drop(cfg);
        drop(cfg2);
        let path = dir.path().join("fakeip-v4.json");
        let snap: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(snap["entries"].get("new.test").is_some());
        assert!(
            snap["entries"].get("old.test").is_none(),
            "old generation overwrote the new snapshot: {snap}"
        );
    }

    /// `store-fake-ip: true` but the cache dir moved: the live pool is
    /// bound to the old file and must NOT be carried over — otherwise the
    /// new generation would keep writing the old snapshot and never load
    /// the file its `cache_dir` actually names.
    #[tokio::test]
    async fn fakeip_pool_not_carried_when_persistent_dir_changes() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let yaml = "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  store-fake-ip: true\n  nameserver:\n    - 1.1.1.1\n";
        let range: ipnet::IpNet = "198.18.0.1/16".parse().unwrap();
        let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();

        let cfg = parse_dns(
            &raw,
            None,
            Some(dir_a.path()),
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let old_pool = cfg.resolver.fakeip_pool_over(range).unwrap();
        let ip = old_pool.lookup("a.example").unwrap();
        let path_a = dir_a.path().join("fakeip-v4.json");
        assert_eq!(old_pool.store_path(), Some(path_a.as_path()));

        // Same range, same store-fake-ip, different cache dir → rebuild.
        let cfg2 = parse_dns(
            &raw,
            None,
            Some(dir_b.path()),
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg.resolver.as_ref()),
        )
        .await
        .unwrap();
        let new_pool = cfg2.resolver.fakeip_pool_over(range).unwrap();
        assert!(!std::sync::Arc::ptr_eq(&old_pool, &new_pool));
        assert_eq!(
            new_pool.store_path(),
            Some(dir_b.path().join("fakeip-v4.json").as_path())
        );
        // The new pool is bound to the new (empty) file — the old mapping
        // does not leak across the move.
        assert!(new_pool.look_back(ip).is_none());
    }

    /// The canonicalize arm of `same_store`: the same backing file named
    /// through a different `cache_dir` spelling (`dir/sub/..`) must still
    /// reuse — rebuilding would open a SECOND `FileStore` on the same
    /// file and the two snapshot writers would clobber each other. The
    /// file must already exist for `canonicalize` to resolve the leaf.
    #[tokio::test]
    async fn fakeip_pool_is_carried_when_persistent_path_respelled() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(
            dir.path().join("fakeip-v4.json"),
            r#"{"entries":{},"offset":null,"cycle":false}"#,
        )
        .unwrap();
        let yaml = "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  store-fake-ip: true\n  nameserver:\n    - 1.1.1.1\n";
        let range: ipnet::IpNet = "198.18.0.1/16".parse().unwrap();
        let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();

        let cfg = parse_dns(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let old_pool = cfg.resolver.fakeip_pool_over(range).unwrap();
        let ip = old_pool.lookup("a.example").unwrap();

        // Same file, spelled via a `sub/..` indirection: lexical paths
        // differ, canonical paths are equal → reuse, one writer.
        let respelled = dir.path().join("sub").join("..");
        let cfg2 = parse_dns(
            &raw,
            None,
            Some(&respelled),
            &HashMap::new(),
            None,
            &HashMap::new(),
            Some(cfg.resolver.as_ref()),
        )
        .await
        .unwrap();
        let carried = cfg2.resolver.fakeip_pool_over(range).unwrap();
        assert!(std::sync::Arc::ptr_eq(&old_pool, &carried));
        assert_eq!(carried.look_back(ip).as_deref(), Some("a.example"));
    }

    #[test]
    fn build_hosts_trie_single_ip() {
        let mut map = RawHosts::new();
        map.insert("example.com".to_string(), one("1.2.3.4"));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        let v = trie.search("example.com").expect("must hit");
        assert_eq!(addresses(v), &[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    }

    #[test]
    fn build_hosts_trie_many_ips() {
        let mut map = RawHosts::new();
        map.insert("dual.test".to_string(), many(&["1.1.1.1", "::1"]));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        let v = trie.search("dual.test").expect("must hit");
        assert_eq!(addresses(v).len(), 2);
    }

    #[test]
    fn build_hosts_trie_domain_alias() {
        let mut map = RawHosts::new();
        map.insert("node.example".to_string(), one("origin.example"));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        assert_eq!(
            trie.search("node.example"),
            Some(&HostEntry::Alias("origin.example".into()))
        );
    }

    #[test]
    fn build_hosts_trie_rejects_alias_cycle() {
        let mut map = RawHosts::new();
        map.insert("a.example".to_string(), one("b.example"));
        map.insert("b.example".to_string(), one("a.example"));
        let err = build_hosts_trie(Some(&map), false)
            .err()
            .expect("domain alias cycles must be rejected");
        assert!(err.to_string().contains("alias cycle"));
    }

    /// The dead-key classification matrix itself lives with the predicate
    /// in `meow_rules::domain_key`'s tests; this pins that `hosts:` drives
    /// it through `check_domain_key` — lenient warns and still loads the
    /// dead entry, strict hard-errors.
    #[test]
    fn build_hosts_trie_empty_label_key_warns_lenient_errors_strict() {
        let mut map = RawHosts::new();
        map.insert("a..b".to_string(), one("1.2.3.4"));
        // Lenient: warns, still inserts the (unreachable) node — no query
        // may ever see it, and `a.b` in particular must not leak to it.
        let cap = WarnCapture::start();
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        let warns = cap.take();
        assert!(
            warns.contains("a..b") && warns.contains("empty label"),
            "the dead key must be surfaced, got: {warns}"
        );
        assert!(trie.search("a.b").is_none(), "a..b must not leak to a.b");
        let err = build_hosts_trie(Some(&map), true)
            .err()
            .expect("strict must hard-error on an empty label");
        assert!(err.to_string().contains("empty label"));
    }

    #[test]
    fn build_hosts_trie_rejects_domain_in_multi_value_list() {
        let mut map = RawHosts::new();
        map.insert(
            "bad.example".to_string(),
            many(&["192.0.2.1", "origin.example"]),
        );
        let err = build_hosts_trie(Some(&map), false)
            .err()
            .expect("multi-value hosts entries may contain only IPs");
        assert!(err.to_string().contains("lists may contain only IP"));
    }

    // A value that is neither an IP nor a valid alias is a hard error.
    // Upstream: silently skips malformed IPs. NOT silent skip — Class A per ADR-0002.
    #[test]
    fn build_hosts_trie_malformed_ip_hard_error() {
        let mut map = RawHosts::new();
        map.insert("bad.test".to_string(), one("not-an-ip"));
        let result = build_hosts_trie(Some(&map), false);
        let err = result
            .err()
            .expect("malformed hosts value must be a hard error (Class A)");
        let msg = err.to_string();
        assert!(
            msg.contains("not-an-ip") && msg.contains("bad.test"),
            "error must cite both the IP and the host, got: {msg}"
        );
    }

    #[test]
    fn build_hosts_trie_wildcard_and_bare() {
        let mut map = RawHosts::new();
        map.insert("+.corp.example".to_string(), one("10.0.0.1"));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        assert!(trie.search("host.corp.example").is_some());
        assert!(trie.search("corp.example").is_some());
    }

    // `*.foo` is a single-label wildcard (upstream mihomo `*` consumes exactly
    // one label): matches one subdomain label, neither the root nor deeper
    // subdomains.
    #[test]
    fn build_hosts_trie_star_wildcard_single_label() {
        let mut map = RawHosts::new();
        map.insert("*.corp.internal".to_string(), one("10.0.0.50"));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        assert!(
            trie.search("foo.corp.internal").is_some(),
            "single-label subdomain of *.corp.internal must match"
        );
        assert!(
            trie.search("corp.internal").is_none(),
            "root must not match *.corp.internal"
        );
        assert!(
            trie.search("a.b.corp.internal").is_none(),
            "deep subdomain must not match *.corp.internal"
        );
    }

    // Exact entry overrides wildcard for the same domain.
    // Upstream: dns/resolver.go::hostsTable. NOT wildcard value for exact-match domain.
    #[test]
    fn build_hosts_trie_exact_overrides_wildcard() {
        let exact_ip = "10.0.0.53";
        let wild_ip = "10.0.0.50";
        let mut map = RawHosts::new();
        map.insert("*.corp.internal".to_string(), one(wild_ip));
        map.insert("dns.corp.internal".to_string(), one(exact_ip));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        let exact = trie.search("dns.corp.internal").expect("must hit exact");
        let exact_addr: IpAddr = exact_ip.parse().unwrap();
        assert_eq!(
            addresses(exact).first().copied(),
            Some(exact_addr),
            "exact entry must override wildcard"
        );
    }

    // ─── `hosts:` same-slot collisions: document-last wins ─────────────
    //
    // `x` and `+.x` share node `x`'s Exact slot; `.x` and `+.x` share its
    // Dot slot; case/whitespace variants normalize onto the same slot at
    // insert. The ordered carrier (`RawHosts`) makes the document-last
    // writer the deterministic winner per slot (`insert_overwrite`,
    // mihomo `node.setData` parity) — collisions are per-slot, NOT
    // per-key.

    /// `x` written after `+.x` wins only the Exact slot — `sub.x` still
    /// resolves through `+.x`'s Dot slot. Reversed, `+.x` overwrites both.
    #[test]
    fn hosts_collision_bare_vs_plus_last_wins() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        let mut map = RawHosts::new();
        map.insert("+.slot.test".to_string(), one("10.0.0.1"));
        map.insert("slot.test".to_string(), one("10.0.0.2"));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        assert_eq!(
            addresses(trie.search("slot.test").expect("must hit")),
            &[ip("10.0.0.2")],
            "bare key written last must win the Exact slot"
        );
        assert_eq!(
            addresses(trie.search("deep.slot.test").expect("must hit")),
            &[ip("10.0.0.1")],
            "the Dot slot keeps `+.`'s entry — collisions are per-slot"
        );

        let mut reversed = RawHosts::new();
        reversed.insert("slot.test".to_string(), one("10.0.0.2"));
        reversed.insert("+.slot.test".to_string(), one("10.0.0.1"));
        let trie = build_hosts_trie(Some(&reversed), false).unwrap();
        assert_eq!(
            addresses(trie.search("slot.test").expect("must hit")),
            &[ip("10.0.0.1")]
        );
        assert_eq!(
            addresses(trie.search("deep.slot.test").expect("must hit")),
            &[ip("10.0.0.1")]
        );
    }

    /// `.x` and `+.x` share the Dot slot only — `.x` written last leaves
    /// `+.`'s Exact slot alone; reversed, `+.x` overwrites both slots.
    #[test]
    fn hosts_collision_dot_vs_plus_last_wins() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        let mut map = RawHosts::new();
        map.insert("+.t.test".to_string(), one("10.0.0.1"));
        map.insert(".t.test".to_string(), one("10.0.0.3"));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        assert_eq!(
            addresses(trie.search("x.t.test").expect("must hit")),
            &[ip("10.0.0.3")],
            "`.t.test` written last must win the Dot slot"
        );
        assert_eq!(
            addresses(trie.search("t.test").expect("must hit")),
            &[ip("10.0.0.1")],
            "`.t.test` writes no Exact slot — `+.`'s apex entry survives"
        );

        let mut reversed = RawHosts::new();
        reversed.insert(".t.test".to_string(), one("10.0.0.3"));
        reversed.insert("+.t.test".to_string(), one("10.0.0.1"));
        let trie = build_hosts_trie(Some(&reversed), false).unwrap();
        assert_eq!(
            addresses(trie.search("x.t.test").expect("must hit")),
            &[ip("10.0.0.1")]
        );
        assert_eq!(
            addresses(trie.search("t.test").expect("must hit")),
            &[ip("10.0.0.1")]
        );
    }

    /// Case-folded spellings normalize onto one slot — the document-last
    /// writer wins while the map keeps both distinct YAML keys.
    #[test]
    fn hosts_collision_casefold_last_wins() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        let mut map = RawHosts::new();
        map.insert("Case.test".to_string(), one("10.0.0.1"));
        map.insert("case.test".to_string(), one("10.0.0.2"));
        assert_eq!(map.len(), 2, "distinct YAML keys both live in the map");
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        assert_eq!(
            addresses(trie.search("CASE.test").expect("must hit")),
            &[ip("10.0.0.2")]
        );
    }

    /// Insert-side trim normalizes padded keys onto the same slot —
    /// document-last wins. (Keys whose *interior* whitespace fails trie
    /// validation keep the existing warn/strict path; not asserted here.)
    #[test]
    fn hosts_collision_whitespace_last_wins() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        let mut map = RawHosts::new();
        map.insert(" pad.test".to_string(), one("10.0.0.1"));
        map.insert("pad.test".to_string(), one("10.0.0.2"));
        let trie = build_hosts_trie(Some(&map), false).unwrap();
        assert_eq!(
            addresses(trie.search("pad.test").expect("must hit")),
            &[ip("10.0.0.2")]
        );
    }

    /// Reparsing the same document must yield the same collision winners
    /// every iteration — the ordered carrier makes iteration order
    /// deterministic, where the old `HashMap` shuffled it per process.
    #[test]
    fn hosts_document_order_is_deterministic_across_reparses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let doc = "hosts:\n  '+.rep.test': 10.0.0.1\n  rep.test: 10.0.0.2\n  '.rep2.test': 10.0.0.3\n  '+.rep2.test': 10.0.0.4\n  '*.wild.test': 10.0.0.5\n";
        for i in 0..64 {
            let raw: RawConfig = serde_saphyr::from_str(doc).unwrap();
            let trie = build_hosts_trie(raw.hosts.as_ref(), false).unwrap();
            assert_eq!(
                addresses(trie.search("rep.test").expect("must hit")),
                &[ip("10.0.0.2")],
                "iteration {i}: bare key written after `+.` must win Exact"
            );
            assert_eq!(
                addresses(trie.search("deep.rep.test").expect("must hit")),
                &[ip("10.0.0.1")],
                "iteration {i}: `+.`'s Dot slot must survive"
            );
            assert_eq!(
                addresses(trie.search("rep2.test").expect("must hit")),
                &[ip("10.0.0.4")],
                "iteration {i}: `+.` written last must win Exact"
            );
            assert_eq!(
                addresses(trie.search("deep.rep2.test").expect("must hit")),
                &[ip("10.0.0.4")],
                "iteration {i}: `+.` written last must win Dot"
            );
            assert_eq!(
                addresses(trie.search("x.wild.test").expect("must hit")),
                &[ip("10.0.0.5")],
                "iteration {i}: non-colliding `*.` entry unaffected"
            );
        }
    }

    /// `insert_overwrite` keeps `insert`'s validation — `+.`/`.`/empty
    /// keys return `false` identically, so lenient mode warn-skips and
    /// strict mode hard-errors.
    #[test]
    fn hosts_invalid_pattern_still_warns_lenient_errors_strict() {
        for bad_key in ["+.", ".", "   "] {
            let mut map = RawHosts::new();
            map.insert(bad_key.to_string(), one("10.0.0.1"));

            let cap = WarnCapture::start();
            let trie = build_hosts_trie(Some(&map), false)
                .expect("lenient must warn-skip an invalid pattern");
            let logs = cap.take();
            assert!(
                logs.contains("failed to insert"),
                "lenient path must warn for '{bad_key}', got: {logs}"
            );
            drop(cap);
            assert!(trie.search(bad_key).is_none());

            let err = build_hosts_trie(Some(&map), true)
                .err()
                .expect("strict must reject an invalid pattern");
            assert!(
                err.to_string().contains("not a valid domain pattern"),
                "strict error for '{bad_key}' must cite the pattern check: {err}"
            );
        }
    }

    /// `proxy-server-nameserver` rebuilds its hosts trie through the same
    /// `build_hosts_trie` (`DomainTrie` is not `Clone`), so it must carry
    /// identical collision semantics — document-last wins on both copies.
    #[tokio::test]
    async fn proxy_server_nameserver_hosts_trie_matches_main() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  use-system-hosts: false\n  nameserver:\n    - 1.1.1.1\n  proxy-server-nameserver:\n    - 8.8.8.8\nhosts:\n  '+.parity.test': 10.0.0.1\n  parity.test: 10.0.0.2\n  parity2.test: 10.0.0.3\n  '+.parity2.test': 10.0.0.4\n",
        )
        .unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let proxy = cfg
            .proxy_resolver
            .as_ref()
            .expect("proxy resolver must build");
        for q in [
            "parity.test",
            "deep.parity.test",
            "parity2.test",
            "deep.parity2.test",
        ] {
            assert_eq!(
                cfg.resolver.lookup_hosts_all(q),
                proxy.lookup_hosts_all(q),
                "main and proxy resolvers must agree on '{q}'"
            );
        }
        // And the collision itself resolved document-last on both —
        // `+.` written first keeps its Dot slot while the bare key takes
        // Exact…
        assert_eq!(
            cfg.resolver.lookup_hosts_all("parity.test").as_deref(),
            Some(&[ip("10.0.0.2")][..])
        );
        assert_eq!(
            cfg.resolver.lookup_hosts_all("deep.parity.test").as_deref(),
            Some(&[ip("10.0.0.1")][..])
        );
        // …and `+.` written *last* wins both slots (reversed direction).
        assert_eq!(
            cfg.resolver.lookup_hosts_all("parity2.test").as_deref(),
            Some(&[ip("10.0.0.4")][..])
        );
        assert_eq!(
            cfg.resolver
                .lookup_hosts_all("deep.parity2.test")
                .as_deref(),
            Some(&[ip("10.0.0.4")][..])
        );
    }

    #[tokio::test]
    async fn issue_1083_system_hosts_runtime_refresh() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        std::fs::write(&hosts_path, "10.0.0.1 initial.test # inline comment\n").unwrap();

        let store =
            Arc::new(SystemHosts::from_path(&hosts_path).with_refresh_interval(Duration::ZERO));
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  use-hosts: true\n  use-system-hosts: true\n  nameserver:\n    - 1.1.1.1\n",
        )
        .unwrap();
        let cfg = parse_dns_with_system_hosts(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
            Some(store),
        )
        .await
        .unwrap();

        assert_eq!(
            cfg.resolver.lookup_hosts_all("initial.test").as_deref(),
            Some(&[ip("10.0.0.1")][..]),
            "initial entry must resolve"
        );

        // Runtime edit to the hosts file after config load.
        std::fs::write(
            &hosts_path,
            "10.0.0.2 initial.test\n10.0.0.3 runtime-added.test\n",
        )
        .unwrap();

        assert_eq!(
            cfg.resolver
                .lookup_hosts_all("runtime-added.test")
                .as_deref(),
            Some(&[ip("10.0.0.3")][..]),
            "runtime addition to system hosts must be detected without reload"
        );
        assert_eq!(
            cfg.resolver.lookup_hosts_all("initial.test").as_deref(),
            Some(&[ip("10.0.0.2")][..]),
            "runtime edit to system hosts must be detected without reload"
        );

        // Runtime removal.
        std::fs::write(&hosts_path, "10.0.0.3 runtime-added.test\n").unwrap();
        assert_eq!(cfg.resolver.lookup_hosts_all("initial.test"), None);
    }

    #[tokio::test]
    async fn system_hosts_shared_across_all_four_resolver_roles_and_honors_yaml_precedence() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        std::fs::write(
            &hosts_path,
            "10.10.0.1 sys-only.test\n\
             10.10.0.2 yaml-exact.test\n\
             10.10.0.3 api.yaml-wild.test\n\
             10.10.0.4 redirect-src.test\n\
             10.10.0.5 redirect-dst.test\n",
        )
        .unwrap();

        let store =
            Arc::new(SystemHosts::from_path(&hosts_path).with_refresh_interval(Duration::ZERO));
        let raw: RawConfig = serde_saphyr::from_str(concat!(
            "dns:\n",
            "  enable: true\n",
            "  respect-rules: true\n",
            "  default-nameserver:\n",
            "    - 1.1.1.1\n",
            "  nameserver:\n",
            "    - 1.0.0.1\n",
            "  proxy-server-nameserver:\n",
            "    - 8.8.8.8\n",
            "  direct-nameserver:\n",
            "    - 9.9.9.9\n",
            "hosts:\n",
            "  yaml-exact.test: 192.0.2.10\n",
            "  '*.yaml-wild.test': 192.0.2.20\n",
            "  redirect-src.test: redirect-dst.test\n",
        ))
        .unwrap();

        let cfg = parse_dns_with_system_hosts(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
            Some(store),
        )
        .await
        .unwrap();

        let roles: [(&str, &Arc<Resolver>); 4] = [
            ("main", &cfg.resolver),
            (
                "proxy",
                cfg.proxy_resolver
                    .as_ref()
                    .expect("proxy resolver must build"),
            ),
            (
                "respect-rules-bootstrap",
                cfg.respect_rules_bootstrap
                    .as_ref()
                    .expect("respect-rules bootstrap resolver must build"),
            ),
            (
                "direct",
                cfg.resolver
                    .direct_resolver()
                    .expect("direct resolver must build"),
            ),
        ];

        for (role, r) in roles {
            assert_eq!(
                r.lookup_hosts_all("sys-only.test").as_deref(),
                Some(&[ip("10.10.0.1")][..]),
                "{role} must see system hosts"
            );
            assert_eq!(
                r.lookup_hosts_all("yaml-exact.test").as_deref(),
                Some(&[ip("192.0.2.10")][..]),
                "{role}: YAML exact must beat system hosts"
            );
            assert_eq!(
                r.lookup_hosts_all("api.yaml-wild.test").as_deref(),
                Some(&[ip("192.0.2.20")][..]),
                "{role}: YAML wildcard must beat exact system entry"
            );
            assert_eq!(
                r.lookup_hosts_all("redirect-src.test").as_deref(),
                Some(&[ip("10.10.0.5")][..]),
                "{role}: YAML redirect must follow to system hosts target"
            );
        }

        // Runtime edit is visible across all four roles without reload.
        std::fs::write(
            &hosts_path,
            "10.20.0.1 sys-only.test\n10.20.0.9 new-role.test\n",
        )
        .unwrap();
        for (role, r) in roles {
            assert_eq!(
                r.lookup_hosts_all("sys-only.test").as_deref(),
                Some(&[ip("10.20.0.1")][..]),
                "{role} must see updated system entry"
            );
            assert_eq!(
                r.lookup_hosts_all("new-role.test").as_deref(),
                Some(&[ip("10.20.0.9")][..]),
                "{role} must see added system entry"
            );
        }

        // Non-zero throttle verification: load via one role, edit on disk
        // inside the 60s throttle window, and verify the other three roles
        // observe the first role's cached snapshot rather than re-reading
        // independently (proving all 4 roles share one `Arc<SystemHosts>`).
        let throttled_path = dir.path().join("hosts-throttled");
        std::fs::write(&throttled_path, "10.99.0.1 shared-throttle.test\n").unwrap();
        let throttled_store = Arc::new(
            SystemHosts::from_path(&throttled_path).with_refresh_interval(Duration::from_secs(60)),
        );
        let cfg_throttled = parse_dns_with_system_hosts(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
            Some(throttled_store),
        )
        .await
        .unwrap();

        // Trigger the initial load through the main resolver only.
        assert_eq!(
            cfg_throttled
                .resolver
                .lookup_hosts_all("shared-throttle.test")
                .as_deref(),
            Some(&[ip("10.99.0.1")][..])
        );

        // Mutate the file while inside the 60s throttle window.
        std::fs::write(&throttled_path, "10.99.0.2 shared-throttle.test\n").unwrap();

        // All other roles must see the cached snapshot (10.99.0.1) rather than
        // performing an independent first load of 10.99.0.2.
        for (role, r) in [
            (
                "proxy",
                cfg_throttled
                    .proxy_resolver
                    .as_ref()
                    .expect("proxy resolver must build"),
            ),
            (
                "respect-rules-bootstrap",
                cfg_throttled
                    .respect_rules_bootstrap
                    .as_ref()
                    .expect("respect-rules bootstrap must build"),
            ),
            (
                "direct",
                cfg_throttled
                    .resolver
                    .direct_resolver()
                    .expect("direct resolver must build"),
            ),
        ] {
            assert_eq!(
                r.lookup_hosts_all("shared-throttle.test").as_deref(),
                Some(&[ip("10.99.0.1")][..]),
                "{role} must share the same SystemHosts throttle state and snapshot as main"
            );
        }
    }

    #[tokio::test]
    async fn system_hosts_respects_use_hosts_use_system_hosts_and_dns_disabled() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let hosts_path = dir.path().join("hosts");
        std::fs::write(&hosts_path, "10.30.0.1 sys.test\n").unwrap();

        // 1. use-hosts: false disables both YAML and system hosts.
        let raw_no_hosts: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  use-hosts: false\n  use-system-hosts: true\n  nameserver:\n    - 1.1.1.1\nhosts:\n  yaml.test: 192.0.2.1\n",
        )
        .unwrap();
        let cfg = parse_dns_with_system_hosts(
            &raw_no_hosts,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
            Some(Arc::new(SystemHosts::from_path(&hosts_path))),
        )
        .await
        .unwrap();
        assert_eq!(cfg.resolver.lookup_hosts_all("yaml.test"), None);
        assert_eq!(cfg.resolver.lookup_hosts_all("sys.test"), None);

        // 2. use-system-hosts: false disables only system hosts.
        let raw_no_sys: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  use-hosts: true\n  use-system-hosts: false\n  nameserver:\n    - 1.1.1.1\nhosts:\n  yaml.test: 192.0.2.1\n",
        )
        .unwrap();
        let cfg = parse_dns_with_system_hosts(
            &raw_no_sys,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
            Some(Arc::new(SystemHosts::from_path(&hosts_path))),
        )
        .await
        .unwrap();
        assert_eq!(
            cfg.resolver.lookup_hosts_all("yaml.test").as_deref(),
            Some(&[ip("192.0.2.1")][..])
        );
        assert_eq!(cfg.resolver.lookup_hosts_all("sys.test"), None);

        // 3. dns.enable: false stays YAML-only.
        let raw_disabled: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: false\n  use-hosts: true\n  use-system-hosts: true\nhosts:\n  yaml.test: 192.0.2.1\n",
        )
        .unwrap();
        let cfg = parse_dns_with_system_hosts(
            &raw_disabled,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
            Some(Arc::new(SystemHosts::from_path(&hosts_path))),
        )
        .await
        .unwrap();
        assert!(!cfg.enabled);
        assert_eq!(
            cfg.resolver.lookup_hosts_all("yaml.test").as_deref(),
            Some(&[ip("192.0.2.1")][..])
        );
        assert_eq!(cfg.resolver.lookup_hosts_all("sys.test"), None);
    }

    // C4: quic:// is accepted with the `dns-quic` feature and refused (naming
    // the feature) without it — never a silent drop.
    #[test]
    fn parse_nameserver_urls_quic_requires_the_feature() {
        let result = parse_nameserver_urls(&["quic://dns.adguard.com".to_string()]);
        if cfg!(feature = "dns-quic") {
            assert_eq!(
                result.unwrap(),
                vec![meow_dns::NameServerUrl::Quic {
                    addr: meow_dns::HostOrIp::Host("dns.adguard.com".to_string()),
                    port: 853,
                    sni: "dns.adguard.com".to_string(),
                }]
            );
        } else {
            let msg = result.unwrap_err().to_string();
            assert!(
                msg.contains("quic-dns"),
                "error must cite the feature, got: {msg}"
            );
        }
    }

    // C5: unknown scheme errors, not warns.
    // Upstream: parseNameServer emits warn and drops entry (silent-drop bug). NOT a warn — Class A per ADR-0002.
    #[test]
    fn parse_nameserver_urls_unknown_scheme_errors_not_warns() {
        let result = parse_nameserver_urls(&["sdns://abc".to_string()]);
        assert!(
            result.is_err(),
            "unknown scheme must produce an error, not be silently dropped"
        );
    }

    // geosite: prefix without a loaded DB → warn-once and skip.
    #[tokio::test]
    async fn parse_nameserver_policy_geosite_prefix_without_db_skips() {
        use crate::raw::RawNspValue;
        let map = nsp_map(&[(
            "geosite:cn",
            RawNspValue::One("rcode://success".to_string()),
        )]);
        let result = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await;
        assert!(result.is_ok(), "geosite: prefix must not hard-error");
        let pol = result.unwrap();
        assert!(
            pol.lookup("anything.cn").is_none(),
            "skipped geosite entry must not match"
        );
    }

    /// A domain key with an empty label (`a..b`) is an unreachable trie
    /// node: lenient mode warns and keeps the (dead) arm, strict mode
    /// hard-errors like it does for unsupported prefixed keys.
    #[tokio::test]
    async fn parse_nameserver_policy_empty_label_key_warns_lenient_errors_strict() {
        use crate::raw::RawNspValue;
        let map = nsp_map(&[("a..b", RawNspValue::One("rcode://success".to_string()))]);
        let cap = WarnCapture::start();
        let pol = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .expect("empty-label key must stay lenient");
        let warns = cap.take();
        assert!(
            warns.contains("a..b") && warns.contains("empty label"),
            "the dead key must be surfaced, got: {warns}"
        );
        assert!(
            pol.lookup("a.b").is_none(),
            "the dead node must not leak to a.b"
        );
        let result = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            true,
            false,
        )
        .await;
        let Err(err) = result else {
            panic!("strict must hard-error on an empty-label key")
        };
        assert!(err.to_string().contains("empty label"));
    }

    #[tokio::test]
    async fn parse_nameserver_policy_geosite_prefix_matches_loaded_db() {
        use crate::raw::RawNspValue;
        let mut db = meow_rules::geosite::GeositeDB::empty();
        db.insert("cn", "example.cn");
        db.insert("private", "lan");
        let db = Arc::new(db);

        let map = nsp_map(&[(
            "geosite:cn,private",
            RawNspValue::One("rcode://success".to_string()),
        )]);
        let pol = build_nameserver_policy(
            &map,
            Some(&db),
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .unwrap();
        assert!(pol.lookup("example.cn").is_some());
        assert!(pol.lookup("lan").is_some());
        assert!(pol.lookup("example.com").is_none());
    }

    // All URLs invalid after skip → hard error (Class A per ADR-0002).
    // Upstream: panics. NOT a panic — hard parse error.
    #[tokio::test]
    async fn parse_nameserver_policy_all_invalid_urls_errors() {
        use crate::raw::RawNspValue;
        // quic:// is explicitly rejected by the URL parser (QuicNotSupported error).
        let map = nsp_map(&[(
            "corp.example",
            RawNspValue::Many(vec!["quic://bad.example".to_string()]),
        )]);
        let result = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await;
        assert!(
            result.is_err(),
            "policy entry with no valid servers must be a hard error"
        );
    }

    // Wildcard policy entry matches subdomain and root.
    #[tokio::test]
    async fn parse_nameserver_policy_wildcard_inserted() {
        use crate::raw::RawNspValue;
        let map = nsp_map(&[(
            "+.corp.internal",
            RawNspValue::One("192.168.1.53".to_string()),
        )]);
        let pol = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .unwrap();
        assert!(pol.lookup("foo.corp.internal").is_some());
        assert!(pol.lookup("corp.internal").is_some());
        assert!(pol.lookup("other.example").is_none());
    }

    // `*.` policy keys are single-label wildcards (upstream DomainTrie
    // parity): one subdomain label hits; the apex and deeper levels miss.
    #[tokio::test]
    async fn parse_nameserver_policy_star_key_single_label() {
        use crate::raw::RawNspValue;
        let map = nsp_map(&[(
            "*.corp.internal",
            RawNspValue::One("192.168.1.53".to_string()),
        )]);
        let pol = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .unwrap();
        assert!(
            pol.lookup("foo.corp.internal").is_some(),
            "single-label subdomain of *.corp.internal must hit"
        );
        assert!(
            pol.lookup("corp.internal").is_none(),
            "apex must not match *.corp.internal"
        );
        assert!(
            pol.lookup("a.b.corp.internal").is_none(),
            "deep subdomain must not match *.corp.internal"
        );
        // (Corner: a literal `lookup("*.corp.internal")` DOES hit — the `*`
        // query label is consumed by the star slot like any label, matching
        // upstream `Search`. Not asserted here; degenerate-key coverage is
        // A3's table.)
    }

    // `.` policy keys are any-depth suffix wildcards excluding the apex.
    #[tokio::test]
    async fn parse_nameserver_policy_dot_key_any_depth_no_apex() {
        use crate::raw::RawNspValue;
        let map = nsp_map(&[(
            ".corp.internal",
            RawNspValue::One("192.168.1.53".to_string()),
        )]);
        let pol = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .unwrap();
        assert!(pol.lookup("foo.corp.internal").is_some());
        assert!(
            pol.lookup("a.b.corp.internal").is_some(),
            "deep subdomain must match .corp.internal"
        );
        assert!(
            pol.lookup("corp.internal").is_none(),
            "apex must not match .corp.internal"
        );
    }

    // Bare policy keys stay exact-only alongside the newly wildcarded kinds.
    #[tokio::test]
    async fn parse_nameserver_policy_bare_key_stays_exact() {
        use crate::raw::RawNspValue;
        let map = nsp_map(&[(
            "corp.internal",
            RawNspValue::One("192.168.1.53".to_string()),
        )]);
        let pol = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .unwrap();
        assert!(pol.lookup("corp.internal").is_some());
        assert!(pol.lookup("a.corp.internal").is_none());
        assert!(pol.lookup("a.b.corp.internal").is_none());
    }

    // Helper: build an inline rule-provider map from `(name, behavior, payload)`.
    fn inline_rule_providers(
        entries: &[(&str, &str, Vec<String>)],
    ) -> HashMap<String, Arc<RuleProvider>> {
        use crate::raw::RawRuleProvider;
        let mut raw = HashMap::new();
        for (name, behavior, payload) in entries {
            raw.insert(
                (*name).to_string(),
                RawRuleProvider {
                    provider_type: "inline".to_string(),
                    behavior: (*behavior).to_string(),
                    format: None,
                    url: None,
                    path: None,
                    interval: None,
                    proxy: None,
                    header: None,
                    payload: Some(payload.clone()),
                    extra: Default::default(),
                },
            );
        }
        let ctx = meow_rules::ParserContext::empty();
        crate::rule_provider::load_providers(&raw, None, &ctx, None, false).expect("load failed")
    }

    // rule-set: domain behavior compiles into a matcher that hits the
    // provider's domains.
    #[tokio::test]
    async fn parse_nameserver_policy_rule_set_domain_matches_loaded_provider() {
        use crate::raw::RawNspValue;
        let providers = inline_rule_providers(&[(
            "cn",
            "domain",
            vec!["example.cn".to_string(), "+.cn".to_string()],
        )]);
        let map = nsp_map(&[(
            "rule-set:cn",
            RawNspValue::One("rcode://success".to_string()),
        )]);
        let pol =
            build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                .await
                .unwrap();
        assert!(pol.lookup("example.cn").is_some());
        assert!(pol.lookup("foo.cn").is_some());
        assert!(pol.lookup("example.com").is_none());
    }

    // rule-set: referencing a missing provider is a hard error.
    #[tokio::test]
    async fn parse_nameserver_policy_rule_set_missing_provider_errors() {
        use crate::raw::RawNspValue;
        let providers = HashMap::new();
        let map = nsp_map(&[(
            "rule-set:missing",
            RawNspValue::One("rcode://success".to_string()),
        )]);
        let result =
            build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                .await;
        assert!(result.is_err());
        let msg = result.err().unwrap().to_string();
        assert!(msg.contains("not found rule-set"), "msg was: {msg}");
    }

    // rule-set: IpCidr behavior is rejected (expect domain/classical).
    #[tokio::test]
    async fn parse_nameserver_policy_rule_set_ipcidr_behavior_errors() {
        use crate::raw::RawNspValue;
        let providers = inline_rule_providers(&[("ips", "ipcidr", vec!["10.0.0.0/8".to_string()])]);
        let map = nsp_map(&[(
            "rule-set:ips",
            RawNspValue::One("rcode://success".to_string()),
        )]);
        let result =
            build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                .await;
        assert!(result.is_err());
        let msg = result.err().unwrap().to_string();
        assert!(msg.contains("IpCidr"), "msg was: {msg}");
    }

    // rule-set: classical behavior warns but still matches domain rules.
    #[tokio::test]
    async fn parse_nameserver_policy_rule_set_classical_warns_and_matches() {
        use crate::raw::RawNspValue;
        let providers = inline_rule_providers(&[(
            "cls",
            "classical",
            vec!["DOMAIN-SUFFIX,google.com".to_string()],
        )]);
        let map = nsp_map(&[(
            "rule-set:cls",
            RawNspValue::One("rcode://success".to_string()),
        )]);
        let pol =
            build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                .await
                .unwrap();
        assert!(pol.lookup("mail.google.com").is_some());
        assert!(pol.lookup("example.org").is_none());
    }

    // rule-set:a,b expands into two providers.
    #[tokio::test]
    async fn parse_nameserver_policy_rule_set_comma_expands() {
        use crate::raw::RawNspValue;
        let providers = inline_rule_providers(&[
            ("a", "domain", vec!["a.example".to_string()]),
            ("b", "domain", vec!["b.example".to_string()]),
        ]);
        let map = nsp_map(&[(
            "rule-set:a,b",
            RawNspValue::One("rcode://success".to_string()),
        )]);
        let pol =
            build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                .await
                .unwrap();
        assert!(pol.lookup("a.example").is_some());
        assert!(pol.lookup("b.example").is_some());
        assert!(pol.lookup("c.example").is_none());
    }

    // rule-set: provider names are case-sensitive.
    #[tokio::test]
    async fn parse_nameserver_policy_rule_set_case_sensitive_provider_name() {
        use crate::raw::RawNspValue;
        let providers = inline_rule_providers(&[("CN", "domain", vec!["example.cn".to_string()])]);
        let map = nsp_map(&[(
            "rule-set:CN",
            RawNspValue::One("rcode://success".to_string()),
        )]);
        let pol =
            build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                .await
                .unwrap();
        assert!(pol.lookup("example.cn").is_some());
    }

    // Document order IS the lookup priority: two `rule-set:` keys covering
    // the same domain resolve to the FIRST key's entry. The len probe —
    // p1 carries one URL, p2 two — identifies the winner, and building the
    // same map twice must give the same answer (HashMap iteration order
    // made this a per-startup coin toss before).
    #[tokio::test]
    async fn parse_nameserver_policy_rule_set_document_order_picks_winner() {
        use crate::raw::RawNspValue;
        let providers = inline_rule_providers(&[
            ("p1", "domain", vec!["+.shared.example".to_string()]),
            ("p2", "domain", vec!["+.shared.example".to_string()]),
        ]);
        let map = nsp_map(&[
            (
                "rule-set:p1",
                RawNspValue::One("rcode://success".to_string()),
            ),
            (
                "rule-set:p2",
                RawNspValue::Many(vec![
                    "rcode://success".to_string(),
                    "rcode://name_error".to_string(),
                ]),
            ),
        ]);
        for _ in 0..2 {
            let pol =
                build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                    .await
                    .unwrap();
            let hit = pol.lookup("x.shared.example").expect("must match");
            assert_eq!(
                hit.nameservers.len(),
                1,
                "rule-set:p1 is written first → its single-URL entry must win"
            );
        }

        // Flipping the document order flips the winner — the reversal is
        // the proof the order is consumed, not just incidentally stable.
        let reversed = nsp_map(&[
            (
                "rule-set:p2",
                RawNspValue::Many(vec![
                    "rcode://success".to_string(),
                    "rcode://name_error".to_string(),
                ]),
            ),
            (
                "rule-set:p1",
                RawNspValue::One("rcode://success".to_string()),
            ),
        ]);
        let pol = build_nameserver_policy(
            &reversed,
            None,
            &[],
            &HashMap::new(),
            &providers,
            false,
            false,
        )
        .await
        .unwrap();
        let hit = pol.lookup("x.shared.example").expect("must match");
        assert_eq!(
            hit.nameservers.len(),
            2,
            "rule-set:p2 written first → its two-URL entry must win"
        );
    }

    // A `rule-set:` key written BEFORE a `+.` key shadows it — matcher
    // arms rank by document order, not below domain keys (mihomo
    // `makePolicy` arm-list parity). Loading that order warns; the
    // reversed order is the override and stays quiet.
    #[tokio::test]
    async fn parse_nameserver_policy_rule_set_arm_shadows_later_domain_key() {
        use crate::raw::RawNspValue;
        let warns = WarnCapture::start();
        let providers =
            inline_rule_providers(&[("rs", "domain", vec!["+.shadow.example".to_string()])]);
        let map = nsp_map(&[
            (
                "rule-set:rs",
                RawNspValue::One("rcode://success".to_string()),
            ),
            (
                "+.shadow.example",
                RawNspValue::Many(vec![
                    "rcode://success".to_string(),
                    "rcode://name_error".to_string(),
                ]),
            ),
        ]);
        let pol =
            build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                .await
                .unwrap();
        let hit = pol.lookup("x.shadow.example").expect("must match");
        assert_eq!(
            hit.nameservers.len(),
            1,
            "the earlier rule-set arm must shadow the later domain key"
        );
        let logs = warns.take();
        assert!(
            logs.contains(
                "'+.shadow.example' is written after 'rule-set:rs', which already matches \
                 'shadow.example'"
            ),
            "a shadowed domain key must warn at load, got: {logs}"
        );

        // Same keys, reversed document order: the domain arm now wins.
        let reversed = nsp_map(&[
            (
                "+.shadow.example",
                RawNspValue::Many(vec![
                    "rcode://success".to_string(),
                    "rcode://name_error".to_string(),
                ]),
            ),
            (
                "rule-set:rs",
                RawNspValue::One("rcode://success".to_string()),
            ),
        ]);
        let pol = build_nameserver_policy(
            &reversed,
            None,
            &[],
            &HashMap::new(),
            &providers,
            false,
            false,
        )
        .await
        .unwrap();
        let hit = pol.lookup("x.shadow.example").expect("must match");
        assert_eq!(
            hit.nameservers.len(),
            2,
            "the earlier domain arm must win once order flips"
        );
        let logs = warns.take();
        assert!(
            !logs.contains("is written after"),
            "a domain key above the matcher is an override, not a shadow: {logs}"
        );

        // Shadowed but routed to the same nameservers: nothing to warn about.
        let same = nsp_map(&[
            (
                "rule-set:rs",
                RawNspValue::One("rcode://success".to_string()),
            ),
            (
                "+.shadow.example",
                RawNspValue::One("rcode://success".to_string()),
            ),
        ]);
        build_nameserver_policy(&same, None, &[], &HashMap::new(), &providers, false, false)
            .await
            .unwrap();
        let logs = warns.take();
        assert!(
            !logs.contains("is written after"),
            "a shadow with the same nameservers routes identically: {logs}"
        );
    }

    // A `geosite:` key skipped for want of a geosite DB still ends the
    // open domain arm: the domain keys around it keep the precedence they
    // have once the DB loads, instead of folding into one last-wins trie.
    #[tokio::test]
    async fn parse_nameserver_policy_skipped_geosite_key_still_splits_domain_arms() {
        use crate::raw::RawNspValue;
        let map = nsp_map(&[
            ("x.example", RawNspValue::One("rcode://success".to_string())),
            (
                "geosite:cn",
                RawNspValue::One("rcode://success".to_string()),
            ),
            (
                "+.x.example",
                RawNspValue::Many(vec![
                    "rcode://success".to_string(),
                    "rcode://name_error".to_string(),
                ]),
            ),
        ]);
        let pol = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            pol.lookup("x.example")
                .expect("must match")
                .nameservers
                .len(),
            1,
            "the bare key above the skipped geosite key must keep the apex"
        );
        assert_eq!(
            pol.lookup("a.x.example")
                .expect("must match")
                .nameservers
                .len(),
            2,
            "the `+.` key below it still covers the subdomains"
        );
    }

    // A comma-mixed key expands in place: `"+.a.example,rule-set:rs"`
    // produces a domain pattern followed by a matcher — the matcher arm
    // lands BEFORE the next key's domain arm and still shadows it.
    #[tokio::test]
    async fn parse_nameserver_policy_comma_mixed_key_expands_in_place() {
        use crate::raw::RawNspValue;
        let providers = inline_rule_providers(&[("rs", "domain", vec!["+.b.example".to_string()])]);
        let map = nsp_map(&[
            (
                "+.a.example,rule-set:rs",
                RawNspValue::One("rcode://success".to_string()),
            ),
            (
                "+.b.example",
                RawNspValue::Many(vec![
                    "rcode://success".to_string(),
                    "rcode://name_error".to_string(),
                ]),
            ),
        ]);
        let pol =
            build_nameserver_policy(&map, None, &[], &HashMap::new(), &providers, false, false)
                .await
                .unwrap();
        // `q.a.example` hits the first key's domain arm.
        assert_eq!(pol.lookup("q.a.example").unwrap().nameservers.len(), 1);
        // `q.b.example`: the Domains arm holding `+.a.example` misses, the
        // matcher arm from the SAME key hits → the later `+.b.example`
        // domain key (two URLs) is shadowed.
        assert_eq!(
            pol.lookup("q.b.example").unwrap().nameservers.len(),
            1,
            "the mixed key's matcher arm must shadow the later domain key"
        );
    }

    // IndexMap-layer pin: a duplicate key folds to its first position
    // with the LAST value — mihomo `OrderedMap.Set` semantics. This
    // builds the `IndexMap` programmatically on purpose: every production
    // ingest path uses `parse_raw_yaml`, whose parser rejects a literal
    // duplicate key before the map exists — the fold below is only
    // reachable from non-literal sources.
    #[tokio::test]
    async fn parse_nameserver_policy_duplicate_key_folds_last_value_wins() {
        let mut map: crate::raw::RawNameserverPolicy = indexmap::IndexMap::new();
        map.insert(
            "+.dup.example".to_string(),
            crate::raw::RawNspValue::One("rcode://success".to_string()),
        );
        map.insert(
            "+.dup.example".to_string(),
            crate::raw::RawNspValue::Many(vec![
                "rcode://success".to_string(),
                "rcode://name_error".to_string(),
            ]),
        );
        assert_eq!(map.len(), 1, "the duplicate key must fold");
        assert_eq!(
            map.get("+.dup.example").unwrap().as_urls().len(),
            2,
            "the last value must win"
        );
        // The folded entry still builds a working policy.
        let pol = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(pol.lookup("x.dup.example").unwrap().nameservers.len(), 2);
    }

    // Save path: serializing a raw config writes the policy keys back in
    // document order — the old `HashMap` wrote them in arbitrary order,
    // permanently reshuffling the document on every save.
    #[test]
    fn nameserver_policy_key_order_survives_save_roundtrip() {
        let raw: crate::raw::RawConfig = serde_saphyr::from_str(
            "dns:\n  nameserver-policy:\n    '+.first.example': 1.1.1.1\n    'second.example': 2.2.2.2\n    'rule-set:x': 3.3.3.3\n",
        )
        .unwrap();
        let yaml = serde_saphyr::to_string_with_options(&raw, crate::yaml_ser_options()).unwrap();
        let i_first = yaml.find("+.first.example").unwrap();
        let i_second = yaml.find("second.example").unwrap();
        let i_third = yaml.find("rule-set:x").unwrap();
        assert!(
            i_first < i_second && i_second < i_third,
            "keys must serialize in document order:\n{yaml}"
        );
        // A reparse of the saved document keeps the same order.
        let raw2: crate::raw::RawConfig = serde_saphyr::from_str(&yaml).unwrap();
        let map2 = raw2.dns.unwrap().nameserver_policy.unwrap();
        let keys: Vec<&String> = map2.keys().collect();
        assert_eq!(keys, ["+.first.example", "second.example", "rule-set:x"]);
    }

    // Fallback-filter defaults when no raw config provided.
    #[test]
    fn build_fallback_filter_defaults() {
        let ff = build_fallback_filter(None, None, false).unwrap();
        assert_eq!(ff.geoip_code, "CN");
        assert!(ff.ipcidr.is_empty());
        assert!(ff.domain.search("anything").is_none());
    }

    // Fallback-filter CIDR gate.
    #[test]
    fn build_fallback_filter_ipcidr_gate() {
        use crate::raw::RawFallbackFilter;
        let raw = RawFallbackFilter {
            geoip: Some(false),
            geoip_code: None,
            ipcidr: Some(vec!["240.0.0.0/4".to_string()]),
            domain: None,
            extra: Default::default(),
        };
        let ff = build_fallback_filter(Some(&raw), None, false).unwrap();
        let bogon: IpAddr = "240.1.2.3".parse().unwrap();
        let clean: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(ff.ip_gated(&[bogon]));
        assert!(!ff.ip_gated(&[clean]));
    }

    // Fallback-filter domain gate matches +. pattern.
    // Upstream: dns/resolver.go::ipWithFallback. NOT primary-then-discard — skip entirely.
    #[test]
    fn build_fallback_filter_domain_gate() {
        use crate::raw::RawFallbackFilter;
        let raw = RawFallbackFilter {
            geoip: Some(false),
            geoip_code: None,
            ipcidr: None,
            domain: Some(vec!["+.google.cn".to_string()]),
            extra: Default::default(),
        };
        let ff = build_fallback_filter(Some(&raw), None, false).unwrap();
        assert!(ff.domain_gated("www.google.cn"));
        assert!(ff.domain_gated("google.cn"));
        assert!(!ff.domain_gated("www.google.com"));
    }

    // Fallback-filter domain gate: `*.foo` is a single-label wildcard
    // (upstream mihomo `*` consumes exactly one label) — one subdomain label
    // hits, neither the root nor deeper subdomains.
    #[test]
    fn build_fallback_filter_domain_gate_star_single_label() {
        use crate::raw::RawFallbackFilter;
        let raw = RawFallbackFilter {
            geoip: Some(false),
            geoip_code: None,
            ipcidr: None,
            domain: Some(vec!["*.fb.test".to_string()]),
            extra: Default::default(),
        };
        let ff = build_fallback_filter(Some(&raw), None, false).unwrap();
        assert!(
            ff.domain_gated("a.fb.test"),
            "single-label subdomain of *.fb.test must match"
        );
        assert!(!ff.domain_gated("fb.test"), "root must not match *.fb.test");
        assert!(
            !ff.domain_gated("a.b.fb.test"),
            "deep subdomain must not match *.fb.test"
        );
    }

    // An empty-label `fallback-filter.domain` entry inserts a trie node no
    // query name can ever match — the same dead-node shape as `hosts:`
    // (issue #822). Lenient surfaces it; strict rejects it.
    #[test]
    fn build_fallback_filter_empty_label_domain_warns_lenient_errors_strict() {
        use crate::raw::RawFallbackFilter;
        let raw = RawFallbackFilter {
            geoip: Some(false),
            geoip_code: None,
            ipcidr: None,
            domain: Some(vec!["a..b".to_string(), "fine.example".to_string()]),
            extra: Default::default(),
        };
        let cap = WarnCapture::start();
        let ff = build_fallback_filter(Some(&raw), None, false).unwrap();
        let warns = cap.take();
        assert!(
            warns.contains("a..b") && warns.contains("empty label"),
            "the dead entry must be surfaced, got: {warns}"
        );
        assert!(
            ff.domain_gated("fine.example"),
            "the good entry must still gate"
        );
        assert!(!ff.domain_gated("a.b"), "a..b must not leak to a.b");
        let err = build_fallback_filter(Some(&raw), None, true)
            .err()
            .expect("strict must hard-error on an empty label");
        assert!(err.to_string().contains("empty label"));
    }

    /// An all-dots/prefix-only `fallback-filter.domain` entry is refused by
    /// the trie outright (`DomainKeyDefect::NotInsertable`): it takes the
    /// same lenient-warn / strict-error split as an empty label instead of
    /// the old warn-only insert failure.
    #[test]
    fn build_fallback_filter_all_dots_domain_warns_lenient_errors_strict() {
        use crate::raw::RawFallbackFilter;
        for dead in [".", "..", "+.", "*."] {
            let raw = RawFallbackFilter {
                geoip: Some(false),
                geoip_code: None,
                ipcidr: None,
                domain: Some(vec![dead.to_string()]),
                extra: Default::default(),
            };
            let cap = WarnCapture::start();
            build_fallback_filter(Some(&raw), None, false)
                .unwrap_or_else(|_| panic!("{dead:?} must load in lenient mode"));
            let warns = cap.take();
            assert!(
                warns.contains("not a valid domain pattern"),
                "{dead:?}: the refused entry must be surfaced, got: {warns}"
            );
            let err = build_fallback_filter(Some(&raw), None, true)
                .err()
                .expect("strict must hard-error on a refused domain key");
            assert!(
                err.to_string().contains("not a valid domain pattern"),
                "{dead:?}: {err}"
            );
        }
    }

    // Same dead-node observability for `dns.fake-ip-filter`: lenient warns,
    // strict hard-errors — both through the `parse_dns` fake-IP path.
    #[tokio::test]
    async fn install_fakeip_empty_label_pattern_warns_lenient_errors_strict() {
        let lenient_yaml = "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - 1.1.1.1\n  fake-ip-filter:\n    - a..b\n    - fine.example\n";
        let raw: RawConfig = serde_saphyr::from_str(lenient_yaml).unwrap();
        let cap = WarnCapture::start();
        parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .expect("lenient fake-ip-filter dead label must still load");
        let warns = cap.take();
        assert!(
            warns.contains("a..b") && warns.contains("empty label"),
            "the dead entry must be surfaced, got: {warns}"
        );

        let strict_yaml = format!("strict: true\n{lenient_yaml}");
        let raw: RawConfig = serde_saphyr::from_str(&strict_yaml).unwrap();
        let err = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .err()
        .expect("strict must hard-error on an empty label");
        assert!(err.to_string().contains("empty label"), "got: {err}");
    }

    #[test]
    fn fake_ip_filter_domain_sets_count_as_provider_and_geosite_refs() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter:\n    - 'rule-set:ads,private,cn'\n    - 'geosite:cn'\n",
        )
        .unwrap();
        assert!(dns_needs_rule_providers(&raw));
        let keys: Vec<&str> = dns_policy_keys(&raw).collect();
        assert!(keys.contains(&"rule-set:ads,private,cn"), "{keys:?}");
        assert!(keys.contains(&"geosite:cn"), "{keys:?}");
    }

    #[test]
    fn fake_ip_filter_domain_sets_ignored_unless_fake_ip_active() {
        for yaml in [
            "dns:\n  enable: true\n  enhanced-mode: normal\n  nameserver: [223.5.5.5]\n  fake-ip-filter:\n    - 'rule-set:ads'\n    - 'geosite:cn'\n",
            "dns:\n  enable: true\n  enhanced-mode: redir-host\n  nameserver: [223.5.5.5]\n  fake-ip-filter:\n    - 'rule-set:ads'\n    - 'geosite:cn'\n",
            "dns:\n  enable: false\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter:\n    - 'rule-set:ads'\n    - 'geosite:cn'\n",
        ] {
            let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
            assert!(
                !dns_needs_rule_providers(&raw),
                "dead fake-ip-filter must not require rule providers: {yaml}"
            );
            assert!(
                !crate::dns_policy_uses_geosite(&raw),
                "dead fake-ip-filter must not require geosite: {yaml}"
            );
            assert_eq!(
                dns_policy_keys(&raw).count(),
                0,
                "dead fake-ip-filter keys must not be scanned: {yaml}"
            );
        }
    }

    #[tokio::test]
    async fn fake_ip_filter_rule_set_skips_fake_ip_end_to_end() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter:\n    - 'rule-set:ads,private,cn'\n",
        )
        .unwrap();
        let providers = inline_rule_providers(&[
            ("ads", "domain", vec!["ads.example".to_string()]),
            ("private", "domain", vec!["+.lan".to_string()]),
            ("cn", "domain", vec!["cn.example".to_string()]),
        ]);
        let dns = parse_dns(&raw, None, None, &HashMap::new(), None, &providers, None)
            .await
            .unwrap();
        for host in ["ads.example", "x.lan", "lan", "cn.example"] {
            assert!(
                !dns.resolver.fake_ip_active_for(host),
                "{host} must bypass fake-ip"
            );
        }
        assert!(dns.resolver.fake_ip_active_for("example.com"));
    }

    #[tokio::test]
    async fn fake_ip_filter_rule_set_whitelist_keeps_members_fake() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['rule-set:keep']\n",
        )
        .unwrap();
        let providers =
            inline_rule_providers(&[("keep", "domain", vec!["keep.example".to_string()])]);
        let dns = parse_dns(&raw, None, None, &HashMap::new(), None, &providers, None)
            .await
            .unwrap();
        assert!(dns.resolver.fake_ip_active_for("keep.example"));
        assert!(!dns.resolver.fake_ip_active_for("other.example"));
    }

    #[tokio::test]
    async fn fake_ip_filter_rule_set_classical_matches_domain_rules() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['rule-set:cls']\n",
        )
        .unwrap();
        let providers = inline_rule_providers(&[(
            "cls",
            "classical",
            vec!["DOMAIN-SUFFIX,example.com".to_string()],
        )]);
        let dns = parse_dns(&raw, None, None, &HashMap::new(), None, &providers, None)
            .await
            .unwrap();
        assert!(!dns.resolver.fake_ip_active_for("mail.example.com"));
        assert!(dns.resolver.fake_ip_active_for("example.org"));
    }

    #[tokio::test]
    async fn fake_ip_filter_rule_set_rejects_missing_and_ipcidr_providers() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['rule-set:missing']\n",
        )
        .unwrap();
        let err = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .err()
        .expect("missing rule-set provider must fail");
        assert!(err.to_string().contains("not found rule-set"), "{err}");

        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['rule-set:ips']\n",
        )
        .unwrap();
        let providers = inline_rule_providers(&[("ips", "ipcidr", vec!["10.0.0.0/8".to_string()])]);
        let err = parse_dns(&raw, None, None, &HashMap::new(), None, &providers, None)
            .await
            .err()
            .expect("ipcidr rule-set must fail");
        assert!(err.to_string().contains("IpCidr"), "{err}");
    }

    #[tokio::test]
    async fn fake_ip_filter_rejects_unknown_scheme_prefix() {
        let lenient: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['ruleset:ads']\n",
        )
        .unwrap();
        let cap = WarnCapture::start();
        let dns = parse_dns(
            &lenient,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let warns = cap.take();
        assert!(
            warns.contains("unsupported prefixed"),
            "lenient mode must warn about a dead prefixed entry, got: {warns}"
        );
        assert!(dns.resolver.fake_ip_active_for("example.com"));

        let strict: RawConfig = serde_saphyr::from_str(
            "strict: true\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['ruleset:ads']\n",
        )
        .unwrap();
        let err = parse_dns(
            &strict,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .err()
        .expect("strict mode must reject an unsupported prefix");
        assert!(
            err.to_string()
                .contains("unsupported prefixed key 'ruleset:ads'"),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("supported prefixes: geosite:, rule-set:"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn fake_ip_filter_geosite_pre_resolves_case_and_attrs() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['geosite:CN,category-ads@cn']\n",
        )
        .unwrap();
        let mut db = meow_rules::geosite::GeositeDB::empty();
        db.insert("cn", "example.cn");
        db.insert("category-ads@cn", "ads.example.cn");
        let db = Arc::new(db);
        let dns = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            Some(db),
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(!dns.resolver.fake_ip_active_for("example.cn"));
        assert!(!dns.resolver.fake_ip_active_for("ads.example.cn"));
        assert!(dns.resolver.fake_ip_active_for("example.com"));
    }

    #[tokio::test]
    async fn fake_ip_filter_geosite_absent_bucket_keeps_whitelist_filter_live() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['geosite:missing']\n",
        )
        .unwrap();
        let db = Arc::new(meow_rules::geosite::GeositeDB::empty());
        let cap = WarnCapture::start();
        let dns = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            Some(db),
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let warns = cap.take();
        assert!(
            !warns.contains("bypasses ALL hosts"),
            "a configured geosite entry must not look like an empty filter: {warns}"
        );
        // Whitelist mode with a configured entry that matches nothing skips
        // fake-IP for every host rather than inverting to fake-IP for all.
        assert!(!dns.resolver.fake_ip_active_for("example.com"));
    }

    #[tokio::test]
    async fn fake_ip_filter_geosite_unloaded_db_keeps_whitelist_filter_live() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['geosite:cn']\n",
        )
        .unwrap();
        // Lenient mode, geosite DB not loaded yet (cold start before
        // `missing_geosite_retry_loop` lands it).
        let cap = WarnCapture::start();
        let dns = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let warns = cap.take();
        assert!(
            !warns.contains("bypasses ALL hosts"),
            "an unloaded geosite entry must not look like an empty filter: {warns}"
        );
        // An unloaded DB no-matches, so whitelist mode keeps fake-IP for
        // nothing — it must not invert into fake-IP for every host.
        assert!(!dns.resolver.fake_ip_active_for("example.com"));
    }

    #[tokio::test]
    async fn fake_ip_filter_geosite_empty_base_category_warns_and_errors_strict() {
        let mut db = meow_rules::geosite::GeositeDB::empty();
        db.insert("cn", "example.cn");
        let db = Arc::new(db);

        let lenient: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['geosite:@cn']\n",
        )
        .unwrap();
        let cap = WarnCapture::start();
        let dns = parse_dns(
            &lenient,
            None,
            None,
            &HashMap::new(),
            Some(Arc::clone(&db)),
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let warns = cap.take();
        assert!(
            warns.contains("empty category"),
            "an empty base category must be surfaced, got: {warns}"
        );
        // The entry still counts as configured-but-never-matching.
        assert!(dns.resolver.fake_ip_active_for("example.cn"));

        let whitelist: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: whitelist\n  fake-ip-filter: ['geosite:@cn']\n",
        )
        .unwrap();
        let cap = WarnCapture::start();
        let dns = parse_dns(
            &whitelist,
            None,
            None,
            &HashMap::new(),
            Some(Arc::clone(&db)),
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        let warns = cap.take();
        assert!(
            !warns.contains("bypasses ALL hosts"),
            "an empty base category must not collapse the filter: {warns}"
        );
        assert!(!dns.resolver.fake_ip_active_for("example.cn"));

        let strict: RawConfig = serde_saphyr::from_str(
            "strict: true\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['geosite:@cn']\n",
        )
        .unwrap();
        let err = parse_dns(
            &strict,
            None,
            None,
            &HashMap::new(),
            Some(db),
            &HashMap::new(),
            None,
        )
        .await
        .err()
        .expect("strict mode must reject an empty base category");
        assert!(err.to_string().contains("empty category"), "{err}");
    }

    #[tokio::test]
    async fn fake_ip_filter_rule_set_follows_live_provider_refresh() {
        use crate::raw::RawRuleProvider;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.yaml");
        std::fs::write(&path, "payload:\n  - 'old.example.com'\n").unwrap();
        let raw_providers = HashMap::from([(
            "live".to_string(),
            RawRuleProvider {
                provider_type: "file".to_string(),
                behavior: "domain".to_string(),
                format: None,
                url: None,
                path: Some(path.to_string_lossy().to_string()),
                interval: None,
                proxy: None,
                header: None,
                payload: None,
                extra: Default::default(),
            },
        )]);
        let providers = crate::rule_provider::load_providers(
            &raw_providers,
            Some(dir.path()),
            &meow_rules::ParserContext::empty(),
            None,
            false,
        )
        .expect("file provider loads");
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['rule-set:live']\n",
        )
        .unwrap();
        let dns = parse_dns(&raw, None, None, &HashMap::new(), None, &providers, None)
            .await
            .unwrap();
        assert!(!dns.resolver.fake_ip_active_for("old.example.com"));
        assert!(dns.resolver.fake_ip_active_for("new.example.com"));

        std::fs::write(&path, "payload:\n  - 'new.example.com'\n").unwrap();
        providers["live"].refresh().await.expect("refresh succeeds");
        assert!(dns.resolver.fake_ip_active_for("old.example.com"));
        assert!(!dns.resolver.fake_ip_active_for("new.example.com"));
    }

    #[tokio::test]
    async fn fake_ip_filter_geosite_matches_loaded_db_and_strict_requires_it() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['geosite:CN,private']\n",
        )
        .unwrap();
        let mut db = meow_rules::geosite::GeositeDB::empty();
        db.insert("cn", "example.cn");
        db.insert("private", "lan");
        let db = Arc::new(db);
        let dns = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            Some(db),
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(!dns.resolver.fake_ip_active_for("example.cn"));
        assert!(!dns.resolver.fake_ip_active_for("lan"));
        assert!(dns.resolver.fake_ip_active_for("example.com"));

        // Lenient mode without a loaded geosite DB skips the entry; strict
        // mode refuses the dead config instead.
        let dns = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(dns.resolver.fake_ip_active_for("example.cn"));

        let strict_raw: RawConfig = serde_saphyr::from_str(
            "strict: true\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter: ['geosite:cn']\n",
        )
        .unwrap();
        let err = parse_dns(
            &strict_raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .err()
        .expect("strict geosite filter without DB must fail");
        assert!(err.to_string().contains("geosite"), "{err}");
    }

    #[test]
    fn fake_ip_filter_rule_mode_discovers_provider_and_geosite_deps() {
        let raw: RawConfig = serde_saphyr::from_str(
            r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [223.5.5.5]
  fake-ip-filter-mode: RULE
  fake-ip-filter:
    - DOMAIN,api.example.com,fake-ip
    - GEOSITE,CN@!ads,real-ip
    - RULE-SET,MyList,real-ip
    - MATCH,fake-ip
"#,
        )
        .unwrap();
        assert!(dns_needs_rule_providers(&raw));
        assert!(crate::dns_policy_uses_geosite(&raw));
        let cats = crate::collect_dns_policy_geosite_categories(&raw);
        assert!(cats.contains("cn"), "expected 'cn' in {cats:?}");

        // Dead when enhanced-mode != fake-ip or dns disabled.
        for yaml in [
            "dns:\n  enable: true\n  enhanced-mode: normal\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['GEOSITE,cn,real-ip', 'RULE-SET,ads,real-ip']\n",
            "dns:\n  enable: false\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['GEOSITE,cn,real-ip', 'RULE-SET,ads,real-ip']\n",
        ] {
            let dead: RawConfig = serde_saphyr::from_str(yaml).unwrap();
            assert!(!dns_needs_rule_providers(&dead), "{yaml}");
            assert!(!crate::dns_policy_uses_geosite(&dead), "{yaml}");
        }
    }

    #[tokio::test]
    async fn fake_ip_filter_rule_mode_ordered_evaluation_covers_a_and_aaaa() {
        let raw: RawConfig = serde_saphyr::from_str(
            r#"
ipv6: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fdfe:dcba:9876::1/64
  nameserver: [223.5.5.5]
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - DOMAIN,api.example.com,fake-ip
    - DOMAIN-SUFFIX,example.com,real-ip
    - DOMAIN-KEYWORD,internal-corp,real-ip
    - DOMAIN-REGEX,^node[0-9]{1,2}\.local$,real-ip
    - DOMAIN-WILDCARD,*.direct.test,real-ip
    - GEOSITE,cn,real-ip
    - RULE-SET,CustomSet,real-ip,no-resolve
    - RULE-SET,ClassicalSet,real-ip
    - MATCH,fake-ip
"#,
        )
        .unwrap();

        let mut db = meow_rules::geosite::GeositeDB::empty();
        db.insert("cn", "cn-site.org");
        let db = Arc::new(db);
        let providers = inline_rule_providers(&[
            ("CustomSet", "domain", vec!["+.custom.org".to_string()]),
            (
                "ClassicalSet",
                "classical",
                vec!["DOMAIN-SUFFIX,cls.org".to_string()],
            ),
        ]);

        let dns = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            Some(db),
            &providers,
            None,
        )
        .await
        .unwrap();

        // Specific `fake-ip` exception outranks broader `DOMAIN-SUFFIX,example.com,real-ip`.
        assert!(dns.resolver.fake_ip_active_for("api.example.com"));
        assert!(dns.resolver.fake_ip_active_for("API.EXAMPLE.COM."));
        assert!(dns.resolver.fake_ip_active_for("outside.org"));
        // Verify both A and AAAA synthesize from the configured fake-IP pools.
        let v4 = dns
            .resolver
            .lookup_ipv4("api.example.com")
            .await
            .expect("A fake-ip");
        let v6 = dns
            .resolver
            .lookup_ipv6("api.example.com")
            .await
            .expect("AAAA fake-ip");
        assert!(dns.resolver.is_fake_ip(v4), "expected fake v4, got {v4}");
        assert!(dns.resolver.is_fake_ip(v6), "expected fake v6, got {v6}");

        // Every `real-ip` rule bypasses both A and AAAA fake-IP synthesis.
        for real_host in [
            "www.example.com",
            "example.com",
            "app.internal-corp.net",
            "node42.local",
            "a.direct.test",
            "cn-site.org",
            "sub.custom.org",
            "sub.cls.org",
        ] {
            assert!(
                !dns.resolver.fake_ip_active_for(real_host),
                "{real_host} must resolve to real-ip"
            );
            // Preload real A/AAAA cache entries to confirm both families resolve
            // through the real path rather than synthesizing fake IPs.
            let real_v4: IpAddr = "192.0.2.9".parse().unwrap();
            let real_v6: IpAddr = "2001:db8::9".parse().unwrap();
            dns.resolver
                .preload_cache(real_host, &[real_v4, real_v6], Duration::from_secs(60));
            assert_eq!(dns.resolver.lookup_ipv4(real_host).await, Some(real_v4));
            assert_eq!(dns.resolver.lookup_ipv6(real_host).await, Some(real_v6));
        }

        // Single-label wildcard does not span multiple labels; regex `{1,2}`
        // preserves its comma quantifier and rejects 3 digits.
        assert!(dns.resolver.fake_ip_active_for("a.b.direct.test"));
        assert!(dns.resolver.fake_ip_active_for("node123.local"));
    }

    #[tokio::test]
    async fn fake_ip_filter_rule_mode_live_provider_refresh_and_match_precedence() {
        use crate::raw::RawRuleProvider;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dynamic.yaml");
        std::fs::write(&path, "payload:\n  - 'v1.test'\n").unwrap();
        let raw_providers = HashMap::from([(
            "dynamic".to_string(),
            RawRuleProvider {
                provider_type: "file".to_string(),
                behavior: "domain".to_string(),
                format: None,
                url: None,
                path: Some(path.to_string_lossy().to_string()),
                interval: None,
                proxy: None,
                header: None,
                payload: None,
                extra: Default::default(),
            },
        )]);
        let providers = crate::rule_provider::load_providers(
            &raw_providers,
            Some(dir.path()),
            &meow_rules::ParserContext::empty(),
            None,
            false,
        )
        .expect("file provider loads");
        let raw: RawConfig = serde_saphyr::from_str(
            r#"
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [223.5.5.5]
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - RULE-SET,dynamic,real-ip
    - MATCH,fake-ip
"#,
        )
        .unwrap();
        let dns = parse_dns(&raw, None, None, &HashMap::new(), None, &providers, None)
            .await
            .unwrap();
        assert!(!dns.resolver.fake_ip_active_for("v1.test"));
        assert!(dns.resolver.fake_ip_active_for("v2.test"));

        // Refreshing the provider live takes effect without rebuilding the skipper.
        std::fs::write(&path, "payload:\n  - 'v2.test'\n").unwrap();
        providers["dynamic"]
            .refresh()
            .await
            .expect("refresh succeeds");
        assert!(dns.resolver.fake_ip_active_for("v1.test"));
        assert!(!dns.resolver.fake_ip_active_for("v2.test"));

        // `MATCH,real-ip` flips unmatched hosts to real-ip, while omitting MATCH
        // defaults unmatched hosts to fake-ip (upstream mihomo parity).
        let match_real: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: Rule\n  fake-ip-filter:\n    - DOMAIN,only-fake.test,FAKE-IP\n    - MATCH,REAL-IP\n",
        )
        .unwrap();
        let dns = parse_dns(
            &match_real,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(dns.resolver.fake_ip_active_for("only-fake.test"));
        assert!(!dns.resolver.fake_ip_active_for("anything-else.test"));

        let no_match: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter:\n    - DOMAIN,only-real.test,real-ip\n",
        )
        .unwrap();
        let dns = parse_dns(
            &no_match,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert!(!dns.resolver.fake_ip_active_for("only-real.test"));
        assert!(dns.resolver.fake_ip_active_for("unmatched.test"));
    }

    #[tokio::test]
    async fn fake_ip_filter_rule_mode_rejects_invalid_modes_actions_and_rule_types() {
        let ipcidr_providers =
            inline_rule_providers(&[("ips", "ipcidr", vec!["10.0.0.0/8".into()])]);
        for (yaml, needle) in [
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: bogus\n",
                "fake-ip-filter-mode",
            ),
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['DOMAIN,a.com,DIRECT']\n",
                "invalid action",
            ),
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['MATCH,REJECT']\n",
                "invalid action",
            ),
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['IP-CIDR,10.0.0.0/8,real-ip']\n",
                "not supported",
            ),
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['+.lan']\n",
                "invalid rule format",
            ),
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['DOMAIN-REGEX,[unclosed,real-ip']\n",
                "invalid regex",
            ),
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['RULE-SET,missing,real-ip']\n",
                "not found rule-set",
            ),
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['RULE-SET,ips,real-ip']\n",
                "IpCidr",
            ),
            (
                "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['GEOSITE,@cn,real-ip']\n",
                "empty category",
            ),
            (
                "strict: true\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [223.5.5.5]\n  fake-ip-filter-mode: rule\n  fake-ip-filter: ['GEOSITE,cn,real-ip']\n",
                "geosite DB",
            ),
        ] {
            let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
            let err = parse_dns(
                &raw,
                None,
                None,
                &HashMap::new(),
                None,
                &ipcidr_providers,
                None,
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("expected error for:\n{yaml}"));
            assert!(
                err.to_string().contains(needle),
                "expected '{needle}' in error '{err}' for:\n{yaml}"
            );
        }
    }

    // --- nameserver-policy `#PROXY` fragments -----------------------------

    /// Minimal `Proxy` stub for registry-wiring assertions. Dials error —
    /// these tests only care whether the adapter handle reached the client.
    struct PolicyStubProxy {
        health: meow_common::ProxyHealth,
        /// `"<server>:<port>"`, or empty to stand in for a group.
        addr: String,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for PolicyStubProxy {
        fn name(&self) -> &str {
            "Proxy"
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            &self.addr
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            _m: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            Err(meow_common::MeowError::NotSupported("stub".into()))
        }
        async fn dial_udp(
            &self,
            _m: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            Err(meow_common::MeowError::NotSupported("stub".into()))
        }
    }

    impl meow_common::Proxy for PolicyStubProxy {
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
            vec![]
        }
    }

    #[tokio::test]
    async fn policy_resolver_attaches_registry_proxy_for_fragment() {
        let mut registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        registry.insert(
            "Proxy".into(),
            Arc::new(PolicyStubProxy {
                health: meow_common::ProxyHealth::new(),
                addr: String::new(),
            }),
        );
        let value = crate::raw::RawNspValue::One("tcp://8.8.8.8#Proxy".to_string());
        let resolvers = build_policy_resolvers("geosite:gfw", &value, &[], &registry, false, false)
            .await
            .expect("proxy-tagged policy entry builds");
        assert_eq!(resolvers.len(), 1);
        assert!(
            resolvers[0].is_proxied(),
            "registry adapter must be wired into the policy client"
        );
    }

    #[tokio::test]
    async fn policy_resolver_unknown_proxy_name_degrades_to_direct() {
        let registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        let value = crate::raw::RawNspValue::Many(vec![
            "tcp://8.8.8.8#NoSuchProxy".to_string(),
            "1.1.1.1#NoSuchProxy".to_string(),
        ]);
        let resolvers = build_policy_resolvers("geosite:gfw", &value, &[], &registry, false, false)
            .await
            .expect("unknown proxy name must not fail the policy build");
        assert_eq!(resolvers.len(), 2);
        assert!(
            resolvers.iter().all(|r| !r.is_proxied()),
            "unknown names degrade to direct dials"
        );

        // Strict: the same silent direct-dial downgrade is a hard error —
        // the upstream was proxied precisely because direct is untrusted
        // (issue #533 review).
        let Err(err) =
            build_policy_resolvers("geosite:gfw", &value, &[], &registry, true, false).await
        else {
            panic!("strict must reject an unknown #proxy reference");
        };
        assert!(err.to_string().contains("NoSuchProxy"), "unexpected: {err}");
    }

    #[tokio::test]
    async fn policy_resolver_invalid_url_fails_under_strict() {
        let registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        // A scheme the URL parser doesn't know is warn-skipped leniently…
        let value = crate::raw::RawNspValue::Many(vec![
            "bogus://8.8.8.8".to_string(),
            "1.1.1.1".to_string(),
        ]);
        let resolvers = build_policy_resolvers("example.com", &value, &[], &registry, false, false)
            .await
            .expect("lenient keeps the valid entries");
        assert_eq!(resolvers.len(), 1);

        // …but under strict the unparseable entry is a config defect.
        let Err(err) =
            build_policy_resolvers("example.com", &value, &[], &registry, true, false).await
        else {
            panic!("strict must reject an invalid policy URL");
        };
        assert!(err.to_string().contains("bogus"), "unexpected: {err}");
    }

    /// `geosite:` policy keys with no loaded DB silently dropped the whole
    /// entry — asymmetric with `rule-set:`'s hard error. Strict escalates
    /// (issue #533 review).
    #[tokio::test]
    async fn strict_rejects_geosite_policy_without_db() {
        let map = nsp_map(&[(
            "geosite:gfw",
            crate::raw::RawNspValue::One("8.8.8.8".to_string()),
        )]);
        // Lenient: warn + entry skipped.
        build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .expect("lenient drops geosite keys without a DB");
        // Strict: hard error naming the key.
        let Err(err) = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            true,
            false,
        )
        .await
        else {
            panic!("strict must reject geosite: policy with no DB");
        };
        assert!(err.to_string().contains("geosite"), "unexpected: {err}");
    }

    /// A `foo:`-prefixed policy key is dead config — strict rejects it
    /// (issue #533 review).
    #[tokio::test]
    async fn strict_rejects_unsupported_policy_prefix() {
        let map = nsp_map(&[(
            "geoip:cn",
            crate::raw::RawNspValue::One("8.8.8.8".to_string()),
        )]);
        build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false,
            false,
        )
        .await
        .expect("lenient skips unknown prefixes");
        let Err(err) = build_nameserver_policy(
            &map,
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            true,
            false,
        )
        .await
        else {
            panic!("strict must reject an unsupported policy prefix");
        };
        assert!(err.to_string().contains("geoip"), "unexpected: {err}");
    }

    /// With several defective keys strict reports the FIRST one in
    /// document order — the `IndexMap` carrier makes the error
    /// deterministic (the old HashMap carrier picked one at random).
    /// Build the same two bad keys in both orders and assert the
    /// reported key follows the document.
    #[tokio::test]
    async fn strict_policy_error_reports_first_defective_key_in_document_order() {
        let v = || crate::raw::RawNspValue::One("8.8.8.8".to_string());

        let Err(err) = build_nameserver_policy(
            &nsp_map(&[("geoip:cn", v()), ("geosite:gfw", v())]),
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            true,
            false,
        )
        .await
        else {
            panic!("strict must reject the defective policy");
        };
        assert!(
            err.to_string().contains("'geoip:cn'"),
            "first documented defective key must error first: {err}"
        );

        let Err(err) = build_nameserver_policy(
            &nsp_map(&[("geosite:gfw", v()), ("geoip:cn", v())]),
            None,
            &[],
            &HashMap::new(),
            &HashMap::new(),
            true,
            false,
        )
        .await
        else {
            panic!("strict must reject the defective policy");
        };
        assert!(
            err.to_string().contains("'geosite:gfw'"),
            "reversing the document must reverse the reported key: {err}"
        );
    }

    /// `fallback-filter.ipcidr` with an unparseable CIDR and a `hosts:`
    /// entry with an empty value list are static defects — strict errors
    /// (issue #533 review).
    #[test]
    fn strict_rejects_bad_fallback_cidr_and_empty_hosts() {
        use crate::raw::{HostsValue, RawFallbackFilter};
        let raw = RawFallbackFilter {
            geoip: Some(false),
            ipcidr: Some(vec!["not-a-cidr".to_string()]),
            ..Default::default()
        };
        build_fallback_filter(Some(&raw), None, false).expect("lenient skips bad CIDRs");
        assert!(
            build_fallback_filter(Some(&raw), None, true).is_err(),
            "strict must reject an invalid fallback-filter CIDR"
        );

        let mut hosts = RawHosts::new();
        hosts.insert("empty.test".to_string(), HostsValue::Many(vec![]));
        build_hosts_trie(Some(&hosts), false).expect("lenient skips empty hosts entries");
        assert!(
            build_hosts_trie(Some(&hosts), true).is_err(),
            "strict must reject an empty hosts entry"
        );
    }

    #[cfg(feature = "dns-encrypted")]
    #[tokio::test]
    async fn policy_resolver_tls_fragment_stays_sni() {
        // For tls:// the fragment is SNI, not a proxy name — must keep
        // parsing as before and never consult the registry.
        let registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        let value = crate::raw::RawNspValue::One("tls://8.8.4.4#dns.google".to_string());
        let resolvers = build_policy_resolvers("example.com", &value, &[], &registry, false, false)
            .await
            .expect("tls entry with SNI fragment builds");
        assert_eq!(resolvers.len(), 1);
        assert!(!resolvers[0].is_proxied());
    }

    // ─── `?proxy=` on encrypted policy entries (issue #67 phase 2) ─────

    #[cfg(feature = "dns-encrypted")]
    #[tokio::test]
    async fn policy_resolver_attaches_registry_proxy_for_query_param() {
        let mut registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        registry.insert(
            "Proxy".into(),
            Arc::new(PolicyStubProxy {
                health: meow_common::ProxyHealth::new(),
                addr: String::new(),
            }),
        );
        let value = crate::raw::RawNspValue::One("tls://8.8.4.4?proxy=Proxy".to_string());
        let resolvers = build_policy_resolvers("geosite:gfw", &value, &[], &registry, false, false)
            .await
            .expect("`?proxy=` policy entry builds");
        assert_eq!(resolvers.len(), 1);
        assert!(
            resolvers[0].is_proxied(),
            "`?proxy=` must wire the registry adapter like `#` does"
        );
    }

    /// A `?proxy=` *hostname* entry skips policy bootstrap: the name goes
    /// to the proxy for remote resolution, so an empty bootstrap-client
    /// list must not drop it (it would have been skipped before — the
    /// hostname resolution path could never produce an IP for it).
    #[cfg(feature = "dns-encrypted")]
    #[tokio::test]
    async fn policy_resolver_query_proxy_hostname_skips_bootstrap() {
        let mut registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        registry.insert(
            "Proxy".into(),
            Arc::new(PolicyStubProxy {
                health: meow_common::ProxyHealth::new(),
                addr: String::new(),
            }),
        );
        let value =
            crate::raw::RawNspValue::One("tls://policy-stub.invalid?proxy=Proxy".to_string());
        let resolvers = build_policy_resolvers("geosite:gfw", &value, &[], &registry, false, false)
            .await
            .expect("proxied hostname policy entry builds with no bootstrap clients");
        assert_eq!(resolvers.len(), 1);
        assert!(resolvers[0].is_proxied());
    }

    /// An unknown `?proxy=` name degrades to a direct dial under the
    /// lenient path and is a hard error under strict — identical to the
    /// `#PROXY` contract.
    #[cfg(feature = "dns-encrypted")]
    #[tokio::test]
    async fn policy_resolver_unknown_query_proxy_lenient_and_strict() {
        let registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        let value = crate::raw::RawNspValue::One("tls://8.8.4.4?proxy=NoSuchProxy".to_string());
        let resolvers = build_policy_resolvers("geosite:gfw", &value, &[], &registry, false, false)
            .await
            .expect("lenient keeps the entry as a direct client");
        assert_eq!(resolvers.len(), 1);
        assert!(!resolvers[0].is_proxied());

        let Err(err) =
            build_policy_resolvers("geosite:gfw", &value, &[], &registry, true, false).await
        else {
            panic!("strict must reject an unknown ?proxy= reference");
        };
        assert!(err.to_string().contains("NoSuchProxy"), "unexpected: {err}");
    }

    /// r15 M3 regression: a nameserver-policy *hostname* entry tagged with
    /// an **unknown** proxy must not trip the
    /// `build_single_resolver_with_proxy` debug_assert (debug panic) nor
    /// mint a dead `192.0.2.1` client (release zombie). The lenient path
    /// resolves the hostname via bootstrap — exactly like an untagged
    /// entry — and dials direct. `?proxy=` and `#PROXY` hit the same path:
    /// `entry.proxy` is spelling-agnostic.
    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn policy_resolver_unknown_proxy_hostname_bootstraps_and_dials_direct() {
        use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{Name, RData, Record, RecordType};
        use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};

        // A bare-thread `warn!` on this callsite must not be able to
        // cache `Interest::never` under the sink's scope — see the helper.
        crate::test_support::install_global_discard_subscriber();
        // Warn sink — same pattern as
        // `policy_resolver_sni_matching_proxy_name_warns`: `with_default`
        // is thread-local, so the future must be *driven* inside it.
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
            type Writer = Sink;
            fn make_writer(&'a self) -> Sink {
                self.clone()
            }
        }
        let sink = Sink(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();

        let registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime");

        crate::test_support::install_global_discard_subscriber();
        tracing::subscriber::with_default(subscriber, || {
            rt.block_on(async {
                // UDP bootstrap stub: `A` answers 203.0.113.9, `AAAA` gets
                // an empty NOERROR (NODATA) — enough for `lookup_ip`.
                let stub = tokio::net::UdpSocket::bind("127.0.0.1:0")
                    .await
                    .expect("bind dns stub");
                let stub_addr = stub.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    while let Ok((len, peer)) = stub.recv_from(&mut buf).await {
                        let Ok(req) = Message::from_bytes(&buf[..len]) else {
                            continue;
                        };
                        let mut resp = Message::new(req.id, MessageType::Response, OpCode::Query);
                        resp.metadata.response_code = ResponseCode::NoError;
                        resp.metadata.recursion_available = true;
                        for q in &req.queries {
                            resp.add_query(q.clone());
                            if q.query_type == RecordType::A {
                                let name: Name = "policy-host.test.".parse().unwrap();
                                resp.add_answer(Record::from_rdata(
                                    name,
                                    60,
                                    RData::A(A(Ipv4Addr::new(203, 0, 113, 9))),
                                ));
                            }
                        }
                        let _ = stub.send_to(&resp.to_bytes().unwrap(), peer).await;
                    }
                });
                let bootstrap = vec![Arc::new(DnsClient::udp(stub_addr))];

                for url in [
                    "tls://policy-host.test?proxy=NoSuchProxy",
                    "tcp://policy-host.test#NoSuchProxy",
                ] {
                    let value = crate::raw::RawNspValue::One(url.to_string());
                    let clients = build_policy_resolvers(
                        "geosite:gfw",
                        &value,
                        &bootstrap,
                        &registry,
                        false,
                        false,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("'{url}' must build under lenient policy: {e}"));
                    assert_eq!(clients.len(), 1, "{url}");
                    assert!(
                        !clients[0].is_proxied(),
                        "{url}: an unknown tag must degrade to a direct client"
                    );
                    assert!(
                        clients[0].upstream_label().contains("203.0.113.9"),
                        "{url}: the hostname must be bootstrap-resolved, got label '{}'",
                        clients[0].upstream_label()
                    );
                }
            });
        });

        let captured = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        assert!(
            captured.contains("NoSuchProxy") && captured.contains("direct"),
            "an unknown proxy must warn about the direct fallback; got: {captured}"
        );
    }

    /// The migration aid: `#X` on an encrypted entry is SNI — when `X`
    /// names a real proxy the config almost certainly meant `?proxy=X`.
    /// Assert the warn fires (scoped capture, same pattern as
    /// `duplicate_leaf_name_warns` in lib.rs). `with_default` is a
    /// thread-local scope, so the future must be *driven* inside it —
    /// `block_on` from a sync test, not `.await` on a tokio test.
    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn policy_resolver_sni_matching_proxy_name_warns() {
        crate::test_support::install_global_discard_subscriber();
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
            type Writer = Sink;
            fn make_writer(&'a self) -> Sink {
                self.clone()
            }
        }
        let sink = Sink(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();

        let mut registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        registry.insert(
            "Proxy".into(),
            Arc::new(PolicyStubProxy {
                health: meow_common::ProxyHealth::new(),
                addr: String::new(),
            }),
        );
        let value = crate::raw::RawNspValue::One("tls://8.8.4.4#Proxy".to_string());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime");
        crate::test_support::install_global_discard_subscriber();
        tracing::subscriber::with_default(subscriber, || {
            rt.block_on(build_policy_resolvers(
                "geosite:gfw",
                &value,
                &[],
                &registry,
                false,
                false,
            ))
            .expect("SNI-fragment entry builds (fragment is SNI, not a proxy tag)");
        });

        let captured = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        assert!(
            captured.contains("did you mean `?proxy=X`"),
            "SNI matching a proxy name must warn; got: {captured}"
        );
    }

    /// The same migration aid on the main path: `nameserver`,
    /// `fallback`, and `proxy-server-nameserver` all flow through
    /// `Resolver::new_with_bootstrap_with_proxies` (`parse_dns` call
    /// sites), whose `#X`-is-SNI check warns when `X` names a configured
    /// proxy. Drive a full `parse_dns` so both call sites are covered,
    /// and assert the warn fires once per offending entry — three in
    /// total. Same scoped-capture pattern as
    /// `policy_resolver_sni_matching_proxy_name_warns`.
    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn main_path_sni_matching_proxy_name_warns() {
        crate::test_support::install_global_discard_subscriber();
        #[derive(Clone)]
        struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
            type Writer = Sink;
            fn make_writer(&'a self) -> Sink {
                self.clone()
            }
        }
        let sink = Sink(Arc::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();

        let mut registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        registry.insert(
            "Proxy".into(),
            Arc::new(PolicyStubProxy {
                health: meow_common::ProxyHealth::new(),
                addr: String::new(),
            }),
        );
        // One `#Proxy`-SNI encrypted entry per field — every one must
        // warn exactly once (`fallback-filter.geoip: false` only keeps
        // an unrelated missing-MMDB warn out of the capture).
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - tls://8.8.4.4#Proxy\n  fallback:\n    - https://8.8.4.4/dns-query#Proxy\n  fallback-filter:\n    geoip: false\n  proxy-server-nameserver:\n    - tls://1.1.1.1#Proxy\n",
        )
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current_thread runtime");
        crate::test_support::install_global_discard_subscriber();
        tracing::subscriber::with_default(subscriber, || {
            rt.block_on(parse_dns(
                &raw,
                None,
                None,
                &registry,
                None,
                &HashMap::new(),
                None,
            ))
            .expect("`#X` SNI entries still build — the warn is advisory");
        });

        let captured = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        assert_eq!(
            captured.matches("did you mean `?proxy=X`").count(),
            3,
            "nameserver + fallback + proxy-server-nameserver must each warn once; got: {captured}"
        );
    }

    /// `?proxy=` on a `proxy-server-nameserver` entry flows through the
    /// same circularity audit as `#PROXY`: tagging a hostname-node proxy
    /// there is still circular and must warn.
    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn query_proxy_tag_on_hostname_node_is_circular() {
        let entries = parse_nameserver_entries(&["tls://223.5.5.5?proxy=JP".to_string()]).unwrap();
        let registry = stub_registry(&[("JP", "node.example:443")]);
        assert_eq!(circular_proxy_tags(&entries, &registry).len(), 1);
    }

    // --- proxy-server-nameserver `#PROXY` circularity ---------------------

    fn stub_registry(
        entries: &[(&str, &str)],
    ) -> HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> {
        entries
            .iter()
            .map(|(name, addr)| {
                let proxy: Arc<dyn meow_common::Proxy> = Arc::new(PolicyStubProxy {
                    health: meow_common::ProxyHealth::new(),
                    addr: (*addr).to_string(),
                });
                (smol_str::SmolStr::from(*name), proxy)
            })
            .collect()
    }

    #[test]
    fn ip_literal_addr_detection() {
        assert!(is_ip_literal_addr("1.2.3.4:443"));
        assert!(is_ip_literal_addr("[2001:db8::1]:443"));
        assert!(is_ip_literal_addr("2001:db8::1"));
        assert!(!is_ip_literal_addr("node.example:443"));
        // Groups report no address at all.
        assert!(!is_ip_literal_addr(""));
    }

    #[test]
    fn proxy_tag_on_hostname_node_is_circular() {
        let entries = parse_nameserver_entries(&["223.5.5.5#JP".to_string()]).unwrap();
        let registry = stub_registry(&[("JP", "node.example:443")]);
        assert_eq!(
            circular_proxy_tags(&entries, &registry),
            vec![("udp://223.5.5.5:53".to_string(), "JP".to_string())]
        );
    }

    #[test]
    fn proxy_tag_on_ip_literal_node_is_fine() {
        // The hook short-circuits IP literals, so this tag never re-enters
        // the resolver — it works exactly as written and must not warn.
        let entries = parse_nameserver_entries(&["223.5.5.5#JP".to_string()]).unwrap();
        let registry = stub_registry(&[("JP", "1.2.3.4:443")]);
        assert!(circular_proxy_tags(&entries, &registry).is_empty());
    }

    #[test]
    fn proxy_tag_on_group_is_circular() {
        let entries = parse_nameserver_entries(&["223.5.5.5#Auto".to_string()]).unwrap();
        let registry = stub_registry(&[("Auto", "")]);
        assert_eq!(circular_proxy_tags(&entries, &registry).len(), 1);
    }

    #[test]
    fn untagged_and_unknown_proxy_entries_are_skipped() {
        let entries =
            parse_nameserver_entries(&["223.5.5.5".to_string(), "8.8.8.8#NoSuchProxy".to_string()])
                .unwrap();
        // Unknown names are the bootstrap builder's error to raise, not ours.
        let registry = stub_registry(&[("JP", "node.example:443")]);
        assert!(circular_proxy_tags(&entries, &registry).is_empty());
    }
    /// mihomo parity: `respect-rules` cannot work without a bootstrap
    /// resolver for proxy server hostnames — it is what keeps a rule-routed
    /// DNS dial from re-entering itself.
    #[tokio::test]
    async fn respect_rules_requires_proxy_server_nameserver() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  nameserver: [1.1.1.1]\n",
        )
        .unwrap();
        let Err(err) = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        else {
            panic!("respect-rules without proxy-server-nameserver must fail the load");
        };
        assert!(err.to_string().contains("proxy-server-nameserver"), "{err}");
    }

    /// Every untagged `nameserver` / `fallback` upstream is bound to the
    /// rule-routed sentinel; an explicit `?proxy=` keeps its own adapter, and
    /// `proxy-server-nameserver` is never rule-routed (it is the bootstrap
    /// path that would otherwise recurse).
    #[tokio::test]
    async fn respect_rules_tags_untagged_upstreams_and_leaves_bootstrap_alone() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  \
             nameserver: ['1.1.1.1', '8.8.8.8#Proxy']\n  \
             fallback: [9.9.9.9]\n  \
             proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        let registry = stub_registry(&[("Proxy", "node.example:443")]);
        let cfg = parse_dns(&raw, None, None, &registry, None, &HashMap::new(), None)
            .await
            .unwrap();

        assert!(
            cfg.respect_rules_cell.is_some(),
            "the build must hand out a cell for the application to fill"
        );
        let main = cfg.resolver.main_nameservers();
        assert_eq!(
            main[0].proxy().map(|proxy| proxy.name()),
            Some(meow_dns::RESPECT_RULES_PROXY),
            "an untagged upstream must join the rule-routed set"
        );
        assert_eq!(
            main[1].proxy().map(|proxy| proxy.name()),
            Some("Proxy"),
            "an explicit ?proxy= tag must win over respect-rules"
        );
        let proxy_resolver = cfg.proxy_resolver.expect("proxy resolver built");
        assert!(
            proxy_resolver
                .main_nameservers()
                .iter()
                .all(|client| !client.is_proxied()),
            "proxy-server-nameserver must never be rule-routed"
        );
    }

    /// The sentinel lives in the same registry namespace as real proxy names,
    /// so a user node spelled exactly like it would silently steal every
    /// rule-routed upstream. Reject the config instead.
    #[tokio::test]
    async fn respect_rules_rejects_a_reserved_proxy_name() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  nameserver: [1.1.1.1]\n  \
             proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        let registry = stub_registry(&[(meow_dns::RESPECT_RULES_PROXY, "node.example:443")]);
        let Err(err) = parse_dns(&raw, None, None, &registry, None, &HashMap::new(), None).await
        else {
            panic!("a proxy named like the sentinel must be rejected");
        };
        assert!(err.to_string().contains("reserved"), "{err}");
    }

    /// Policy entries follow the main list: an untagged one is rule-routed,
    /// and its hostname is still bootstrapped so rule matching sees an IP.
    #[tokio::test]
    async fn respect_rules_tags_untagged_policy_entries() {
        let mut registry: HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> = HashMap::new();
        registry.insert(
            smol_str::SmolStr::new(meow_dns::RESPECT_RULES_PROXY),
            Arc::new(meow_dns::RespectRulesProxy::new(
                meow_dns::new_respect_rules_cell(),
            )),
        );
        let value = crate::raw::RawNspValue::One("192.0.2.53".to_string());
        let resolvers = build_policy_resolvers("corp.test", &value, &[], &registry, false, true)
            .await
            .unwrap();
        assert_eq!(resolvers.len(), 1);
        assert_eq!(
            resolvers[0].proxy().map(|proxy| proxy.name()),
            Some(meow_dns::RESPECT_RULES_PROXY)
        );
    }

    /// The tagging rules themselves: an untagged IP upstream joins the
    /// rule-routed set (for `fallback` too — the helper is called per list),
    /// an explicit tag wins, and `rcode://` never dials so it is left alone.
    #[tokio::test]
    async fn apply_respect_rules_tags_ip_entries_and_keeps_explicit_tags() {
        let entries = parse_nameserver_entries(&[
            "9.9.9.9".to_string(),
            "8.8.4.4#Proxy".to_string(),
            "rcode://success".to_string(),
        ])
        .unwrap();
        let out = apply_respect_rules(entries);
        assert_eq!(out[0].proxy.as_deref(), Some(meow_dns::RESPECT_RULES_PROXY));
        assert_eq!(out[1].proxy.as_deref(), Some("Proxy"));
        assert!(matches!(out[2].url, NameServerUrl::RCode { .. }));
        assert!(out[2].proxy.is_none());
    }

    /// A rule-routed hostname `quic://`/`h3=true` upstream is legal: the
    /// respect-rules dialer resolves the host *locally* before the rule
    /// scan, so the QUIC peer is known before the handshake — the shape
    /// mihomo's `dns/doq.go` relies on. A build without `quic-dns` still
    /// refuses the entry, but only with the capability message.
    #[tokio::test]
    async fn respect_rules_accepts_a_hostname_quic_upstream_at_load() {
        // The fixture carries an IP-literal default-nameserver: without it
        // the fail-closed bootstrap validation — not anything QUIC-specific —
        // would have to reject the config, drowning the verdict under test.
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  \
             default-nameserver: [223.5.5.5]\n  \
             nameserver: ['quic://dns.example.test']\n  \
             proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        let result = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await;
        if cfg!(feature = "dns-quic") {
            if let Err(err) = &result {
                panic!("with quic-dns a rule-routed hostname QUIC upstream must load: {err}");
            }
        } else {
            let Err(err) = result else {
                panic!("without quic-dns the capability guard must refuse the build");
            };
            let message = err.to_string();
            assert!(
                message.contains("quic-dns") && !message.contains("IP-literal"),
                "only the capability guard may refuse a rule-routed hostname QUIC upstream: {message}"
            );
        }
    }

    /// The sentinel exemption is precise: the rule-routed entry is allowed
    /// because its dialer resolves locally, while the same hostname carried
    /// by an *explicit* tag — remote resolution, unknowable peer — stays
    /// refused.
    #[cfg(feature = "dns-encrypted")]
    #[test]
    fn tagging_runs_before_the_quic_hostname_check() {
        let entry = NameServerEntry::parse("https://dns.example.test?h3=true").unwrap();
        assert!(
            reject_proxied_quic_hostname(&entry).is_ok(),
            "untagged: allowed"
        );
        let tagged = apply_respect_rules(vec![entry]);
        assert!(
            reject_proxied_quic_hostname(&tagged[0]).is_ok(),
            "the respect-rules sentinel resolves locally — allowed"
        );
        let mut explicitly_tagged =
            NameServerEntry::parse("https://dns.example.test?h3=true").unwrap();
        explicitly_tagged.proxy = Some("SOMEWHERE".into());
        let err = reject_proxied_quic_hostname(&explicitly_tagged)
            .expect_err("an explicitly tagged hostname H3 upstream must be rejected");
        assert!(err.to_string().contains("IP-literal"), "{err}");
    }

    /// A hostname upstream needs no build-time bootstrap any more: it stays a
    /// name (`proxy_target`) and is resolved per dial, so a config that used
    /// to fail on an unresolvable name now loads — the dial decides.
    #[cfg(feature = "dns-encrypted")]
    #[tokio::test]
    async fn respect_rules_keeps_a_hostname_upstream_as_a_name() {
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  \
             default-nameserver: [223.5.5.5]\n  \
             nameserver: ['tls://dns.example.test']\n  \
             proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .expect("a hostname upstream must load without a build-time lookup");
        let main = cfg.resolver.main_nameservers();
        assert_eq!(
            main[0].proxy().map(|proxy| proxy.name()),
            Some(meow_dns::RESPECT_RULES_PROXY)
        );
    }

    /// A bootstrap nameserver tagged with the sentinel would be pulled into
    /// the rule engine — the recursion the key must not have.
    #[tokio::test]
    async fn respect_rules_rejects_a_reserved_nameserver_tag() {
        let raw: RawConfig = serde_saphyr::from_str(&format!(
            "dns:\n  enable: true\n  respect-rules: true\n  nameserver: [1.1.1.1]\n  \
             proxy-server-nameserver: ['223.5.5.5#{}']\n",
            meow_dns::RESPECT_RULES_PROXY
        ))
        .unwrap();
        let Err(err) = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        else {
            panic!("a nameserver tag naming the sentinel must be rejected");
        };
        assert!(err.to_string().contains("reserved"), "{err}");
    }

    /// mihomo parity: a rule-routed policy upstream keeps its hostname —
    /// the rule-routed dialer bootstraps it per dial, so an unresolvable-at-
    /// startup name must still produce the policy entry (before the fix the
    /// parse-time bootstrap dropped it). The same parse builds the
    /// default-nameserver bootstrap resolver the dialer resolves through.
    #[tokio::test]
    async fn respect_rules_policy_hostname_entry_is_retained() {
        let cfg = node_policy_config(
            "dns:
  enable: true
  respect-rules: true
  nameserver: [rcode://success]
  proxy-server-nameserver: [rcode://success]
  default-nameserver: [rcode://success]
  nameserver-policy:
    '+.bogus.test': udp://nonexistent.invalid
",
        )
        .await;
        let policy = cfg
            .resolver
            .nameserver_policy()
            .expect("the policy survives an unresolvable-at-startup hostname");
        assert!(
            policy.lookup("x.bogus.test").is_some(),
            "the rule-routed hostname entry must be retained, not bootstrapped away"
        );
        assert!(
            cfg.respect_rules_bootstrap.is_some(),
            "default-nameserver builds the rule-routed bootstrap resolver"
        );
    }

    /// No default-nameserver → nothing to bootstrap a rule-routed hostname
    /// upstream through at dial time, and a dial-time system fallback could
    /// re-enter meow's own listener — so the load rejects the config at
    /// parse time rather than letting the dial fail loudly per exchange.
    #[tokio::test]
    async fn respect_rules_hostname_upstream_without_default_nameserver_fails_closed() {
        // mihomo hard-requires default-nameserver for any dns.enable, so
        // failing the load is parity, not strictness.
        let err = node_policy_config_err(
            "dns:
  enable: true
  respect-rules: true
  nameserver: ['udp://dns.example.test:53']
  proxy-server-nameserver: [rcode://success]
",
        )
        .await
        .expect("hostname upstream without default-nameserver must fail validation");
        let msg = format!("{err}");
        assert!(
            msg.contains("default-nameserver") && msg.contains("dns.example.test"),
            "the error must name the required key and the offending entry: {msg}"
        );
    }

    #[tokio::test]
    async fn respect_rules_policy_hostname_without_default_nameserver_fails_closed() {
        let err = node_policy_config_err(
            "dns:
  enable: true
  respect-rules: true
  nameserver: [1.1.1.1]
  proxy-server-nameserver: [rcode://success]
  nameserver-policy:
    '+.internal.example': 'udp://policy.example.test:53'
",
        )
        .await
        .expect("policy hostname upstream without default-nameserver must fail validation");
        assert!(format!("{err}").contains("default-nameserver"));
    }

    #[tokio::test]
    async fn respect_rules_without_default_nameserver_passes_for_ip_literals_and_tagged() {
        // Negative cases: IP-literal-only upstreams need no bootstrap, and
        // an explicitly tagged hostname resolves remotely through its proxy
        // — both must stay valid without a default-nameserver.
        node_policy_config(
            "dns:
  enable: true
  respect-rules: true
  nameserver: [1.1.1.1, 'udp://8.8.8.8:53']
  proxy-server-nameserver: [rcode://success]
",
        )
        .await;
        let raw: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  \
             nameserver: ['udp://dns.example.test:53#Proxy']\n  \
             proxy-server-nameserver: [rcode://success]\n",
        )
        .unwrap();
        let cfg = parse_dns(
            &raw,
            None,
            None,
            &stub_registry(&[("Proxy", "node.test:443")]),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .expect("an explicitly tagged hostname upstream resolves remotely and needs no bootstrap");
        assert!(cfg.respect_rules_bootstrap.is_none());
    }

    #[tokio::test]
    async fn respect_rules_with_default_nameserver_builds_the_bootstrap() {
        let cfg = node_policy_config(
            "dns:
  enable: true
  respect-rules: true
  default-nameserver: [1.1.1.1]
  nameserver: ['udp://dns.example.test:53']
  proxy-server-nameserver: [rcode://success]
",
        )
        .await;
        assert!(cfg.respect_rules_bootstrap.is_some());
    }

    /// An unknown `#tag` on a lenient policy entry is degraded to `None` by
    /// the builder — the entry joins the rule-routed set and keeps its
    /// hostname, so it needs the bootstrap exactly like an untagged entry.
    /// The validation scan must mirror that: before the fix it exempted the
    /// entry because the raw parse carries `proxy.is_some()`.
    #[tokio::test]
    async fn respect_rules_policy_unknown_tag_does_not_exempt_bootstrap_scan() {
        let yaml = "dns:\n  enable: true\n  respect-rules: true\n  \
             nameserver: [1.1.1.1]\n  \
             proxy-server-nameserver: [rcode://success]\n  \
             nameserver-policy:\n    '+.internal.example': 'udp://policy.example.test#NoSuchProxy'\n";
        let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
        // `Proxy` exists but `NoSuchProxy` does not: the lenient builder
        // degrades the unknown tag, the entry is effectively untagged.
        let err = parse_dns(
            &raw,
            None,
            None,
            &stub_registry(&[("Proxy", "node.test:443")]),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .err()
        .expect("a hostname policy entry whose tag does not resolve must fail validation");
        let msg = format!("{err}");
        assert!(
            msg.contains("default-nameserver") && msg.contains("policy.example.test"),
            "the error must name the key and the offending host: {msg}"
        );

        // Discriminating negative: the same shape with a tag that DOES
        // resolve stays exempt — the hostname resolves remotely.
        let yaml_known = "dns:\n  enable: true\n  respect-rules: true\n  \
             nameserver: [1.1.1.1]\n  \
             proxy-server-nameserver: [rcode://success]\n  \
             nameserver-policy:\n    '+.internal.example': 'udp://policy.example.test#Proxy'\n";
        let raw: RawConfig = serde_saphyr::from_str(yaml_known).unwrap();
        parse_dns(
            &raw,
            None,
            None,
            &stub_registry(&[("Proxy", "node.test:443")]),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .expect("a hostname policy entry with a resolvable tag resolves remotely and stays valid");

        // Strict behavior unchanged: the unknown tag is still a hard error
        // in the builder when a default-nameserver satisfies the scan.
        let yaml_strict = "strict: true\ndns:\n  enable: true\n  respect-rules: true\n  \
             default-nameserver: [1.1.1.1]\n  \
             nameserver: [1.1.1.1]\n  \
             proxy-server-nameserver: [rcode://success]\n  \
             nameserver-policy:\n    '+.internal.example': 'udp://policy.example.test#NoSuchProxy'\n";
        let raw: RawConfig = serde_saphyr::from_str(yaml_strict).unwrap();
        let err = parse_dns(
            &raw,
            None,
            None,
            &stub_registry(&[("Proxy", "node.test:443")]),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .err()
        .expect("strict mode still hard-errors on the unknown tag");
        assert!(
            format!("{err}").contains("unknown proxy"),
            "strict failure must be the unknown-tag error: {err}"
        );
    }

    #[tokio::test]
    async fn respect_rules_bootstrap_is_built_dual_stack_even_when_ipv6_off() {
        // The bootstrap resolver only serves DNS-infrastructure upstream
        // bootstrap, where the repo invariant is dual-stack regardless of
        // the user `ipv6` preference — a hostname upstream with only AAAA
        // records must stay dialable. Construction-level coverage: the
        // resolver builds with `ipv6: false` present — and, discriminately,
        // reports dual-stack enabled afterwards (before the fix it inherited
        // the user preference and reported false).
        let cfg = node_policy_config(
            "ipv6: false
dns:
  enable: true
  respect-rules: true
  default-nameserver: [1.1.1.1]
  nameserver: [rcode://success]
  proxy-server-nameserver: [rcode://success]
",
        )
        .await;
        let bootstrap = cfg
            .respect_rules_bootstrap
            .expect("the bootstrap resolver must be built");
        assert!(
            bootstrap.ipv6_enabled(),
            "bootstrap of DNS infrastructure must stay dual-stack even with ipv6: false"
        );
    }

    async fn node_policy_config_err(yaml: &str) -> Option<anyhow::Error> {
        let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
        parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .err()
    }

    async fn node_policy_config(yaml: &str) -> DnsConfig {
        let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
        parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn node_policy_is_separate_and_preserves_exclusive_flag() {
        use hickory_proto::{
            op::ResponseCode,
            rr::{Name, RecordType},
        };
        // `nameserver-policy-exclusive` propagates to the node resolver: it
        // only owns MATCHED entries (miss always falls through to
        // `proxy-server-nameserver`), so propagation is the coherent single
        // knob — a dedicated node upstream's failure is not silently masked
        // by the general node pool.
        for exclusive in [false, true] {
            let cfg = node_policy_config(&format!(
                "dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://refused]\n  nameserver-policy-exclusive: {exclusive}\n  proxy-server-nameserver-policy:\n    '+.node.test': rcode://name_error\n"
            )).await;
            let proxy = cfg.proxy_resolver.unwrap();
            assert_eq!(proxy.mode(), DnsMode::Normal);
            assert_eq!(
                proxy
                    .nameserver_policy()
                    .expect("dedicated policy")
                    .is_exclusive(),
                exclusive
            );
            for (host, expected) in [
                ("a.node.test", ResponseCode::NXDomain),
                ("other.test", ResponseCode::Refused),
            ] {
                let name = Name::from_ascii(host).unwrap();
                let answer = proxy
                    .forward_generic(host, &name, RecordType::TXT)
                    .await
                    .unwrap();
                assert_eq!(answer.metadata.response_code, expected);
                let ordinary = cfg
                    .resolver
                    .forward_generic(host, &name, RecordType::TXT)
                    .await
                    .unwrap();
                assert_eq!(ordinary.metadata.response_code, ResponseCode::NoError);
            }
        }
    }

    #[tokio::test]
    async fn node_policy_exclusive_failure_does_not_use_default_pool() {
        use hickory_proto::rr::{Name, RecordType};
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = node_policy_config(&format!(
            "dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://success]\n  nameserver-policy-exclusive: true\n  proxy-server-nameserver-policy:\n    node.test: '{}'\n", silent.local_addr().unwrap()
        )).await;
        let proxy = cfg.proxy_resolver.unwrap();
        let name = Name::from_ascii("node.test").unwrap();
        let answer = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            proxy.forward_generic("node.test", &name, RecordType::TXT),
        )
        .await
        .unwrap();
        assert!(
            answer.is_none(),
            "a failed policy must not fall through to the successful default pool"
        );
        let mut packet = [0u8; 2048];
        assert!(
            silent.try_recv_from(&mut packet).is_ok(),
            "the selected policy upstream must actually receive a query"
        );
    }

    #[tokio::test]
    async fn node_policy_is_ignored_without_its_resolver_or_dns() {
        for yaml in [
            "dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver-policy: {node.test: 'broken://value'}\n",
            "dns:\n  enable: false\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy: {node.test: 'broken://value'}\n",
        ] {
            assert!(node_policy_config(yaml).await.proxy_resolver.is_none());
        }
    }

    #[test]
    fn node_policy_discovers_provider_and_geosite_keys() {
        let raw: RawConfig = serde_saphyr::from_str("dns:\n  enable: true\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    'rule-set:nodes': rcode://success\n    'geosite:private': rcode://success\n").unwrap();
        assert!(dns_needs_rule_providers(&raw));
        assert!(dns_policy_keys(&raw).any(|key| key == "geosite:private"));
    }

    #[tokio::test]
    async fn node_policy_rejects_circular_proxy_before_bootstrap() {
        let raw: RawConfig = serde_saphyr::from_str("dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    node.test: 'tcp://policy.invalid#Proxy'\n").unwrap();
        let registry = stub_registry(&[("Proxy", "node.test:443")]);
        let error = parse_dns(&raw, None, None, &registry, None, &HashMap::new(), None)
            .await
            .err()
            .expect("self-dependent node policy must be rejected");
        assert!(error.to_string().contains("proxy-server-nameserver-policy"));
    }

    #[tokio::test]
    async fn node_policy_rejects_declared_chain_when_group_selects_reject() {
        let raw: RawConfig = serde_saphyr::from_str(
            r#"
proxies:
  - {name: Node, type: ss, server: 192.0.2.1, port: 443, cipher: aes-128-gcm, password: example, dialer-proxy: G}
  - {name: Front, type: ss, server: front.invalid, port: 443, cipher: aes-128-gcm, password: example}
proxy-groups:
  - {name: G, type: select, proxies: [REJECT, Front]}
dns:
  enable: true
  nameserver: [rcode://success]
  proxy-server-nameserver: [rcode://success]
  proxy-server-nameserver-policy:
    node.test: tcp://192.0.2.53#Node
"#,
        )
        .unwrap();
        let error = crate::build_config(raw, None)
            .await
            .err()
            .expect("declared chain must be rejected even when its current pick sends nothing");
        assert!(
            error.to_string().contains("independent bootstrap"),
            "{error}"
        );
    }

    /// The relay-based `DialerProxyAdapter` fallback (a `type: direct`
    /// node cannot take an injected dialer — it is a raw egress) is not
    /// a `WrappedProxy` — the validator must see its declared chain
    /// through `has_configured_dialer`, or a front group parked on REJECT
    /// would let the tag pass.
    #[tokio::test]
    async fn node_policy_rejects_dpa_chain_when_front_selects_reject() {
        let raw: RawConfig = serde_saphyr::from_str(
            r#"
proxies:
  - {name: Node, type: direct, dialer-proxy: G}
  - {name: Front, type: ss, server: front.invalid, port: 443, cipher: aes-128-gcm, password: example}
proxy-groups:
  - {name: G, type: select, proxies: [REJECT, Front]}
dns:
  enable: true
  nameserver: [rcode://success]
  proxy-server-nameserver: [rcode://success]
  proxy-server-nameserver-policy:
    node.test: tcp://192.0.2.53#Node
"#,
        )
        .unwrap();
        let error = crate::build_config(raw, None).await.err().expect(
            "relay-wrapper chain must be rejected even when its current pick sends nothing",
        );
        assert!(
            error.to_string().contains("independent bootstrap"),
            "{error}"
        );
    }

    #[test]
    fn node_policy_yaml_roundtrip_keeps_document_order() {
        let yaml = "dns:\n  enable: true\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    'z.test': rcode://success\n    'a.test': rcode://refused\n";
        let raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
        let encoded = serde_saphyr::to_string(&raw).unwrap();
        let start = encoded
            .find("proxy-server-nameserver-policy:")
            .expect("policy preserved");
        let policy = &encoded[start..];
        assert!(policy.find("z.test").unwrap() < policy.find("a.test").unwrap());
    }
    #[tokio::test]
    async fn node_policy_inline_provider_reload_uses_candidate_generation() {
        let yaml = "dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://refused]\n  proxy-server-nameserver-policy:\n    'rule-set:nodes': rcode://name_error\nrule-providers:\n  nodes:\n    type: inline\n    behavior: domain\n    payload: ['old.node.test']\n";
        let mut raw: RawConfig = serde_saphyr::from_str(yaml).unwrap();
        let old = crate::parse_dns_from_raw(&raw, None, &HashMap::new(), None, None, None, None)
            .await
            .unwrap()
            .proxy_resolver
            .unwrap();
        raw.rule_providers
            .as_mut()
            .unwrap()
            .get_mut("nodes")
            .unwrap()
            .payload = Some(vec!["new.node.test".into()]);
        let new = crate::parse_dns_from_raw(&raw, None, &HashMap::new(), None, None, None, None)
            .await
            .unwrap()
            .proxy_resolver
            .unwrap();
        assert!(old
            .nameserver_policy()
            .unwrap()
            .lookup("old.node.test")
            .is_some());
        assert!(new
            .nameserver_policy()
            .unwrap()
            .lookup("old.node.test")
            .is_none());
        assert!(new
            .nameserver_policy()
            .unwrap()
            .lookup("new.node.test")
            .is_some());
    }

    #[tokio::test]
    async fn node_policy_rejects_provider_dependency_before_fetch_on_all_build_paths() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw: RawConfig = serde_saphyr::from_str(&format!(
            "dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    'rule-set:nodes': rcode://success\nrule-providers:\n  nodes:\n    type: http\n    behavior: domain\n    url: 'http://{}/rules'\n", listener.local_addr().unwrap()
        )).unwrap();
        let built = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            crate::build_config(raw.clone(), None),
        )
        .await
        .unwrap();
        assert!(built
            .err()
            .unwrap()
            .to_string()
            .contains("independent bootstrap"));
        let reloaded = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            crate::parse_dns_from_raw(&raw, None, &HashMap::new(), None, None, None, None),
        )
        .await
        .unwrap();
        assert!(reloaded
            .err()
            .unwrap()
            .to_string()
            .contains("independent bootstrap"));
        assert!(crate::rebuild_from_raw(&raw)
            .err()
            .unwrap()
            .to_string()
            .contains("independent bootstrap"));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), listener.accept())
                .await
                .is_err(),
            "rejected configs must not fetch the condition provider first"
        );
        let mut independent = raw;
        independent
            .rule_providers
            .as_mut()
            .unwrap()
            .get_mut("nodes")
            .unwrap()
            .proxy = Some("DIRECT".into());
        assert!(validate_node_policy_sources(&independent).is_err());
        independent
            .rule_providers
            .as_mut()
            .unwrap()
            .get_mut("nodes")
            .unwrap()
            .url = Some("https://provider.node.test/rules".into());
        assert!(validate_node_policy_sources(&independent).is_err());
    }

    #[tokio::test]
    async fn node_policy_ip_proxy_does_not_bootstrap_remote_dns_hostname() {
        let raw: RawConfig = serde_saphyr::from_str("dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    node.test: 'tcp://policy.invalid#Proxy'\n").unwrap();
        let registry = stub_registry(&[("Proxy", "192.0.2.1:443")]);
        let config = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            parse_dns(&raw, None, None, &registry, None, &HashMap::new(), None),
        )
        .await
        .unwrap()
        .unwrap();
        let resolver = config.proxy_resolver.unwrap();
        assert!(resolver
            .nameserver_policy()
            .unwrap()
            .lookup("node.test")
            .unwrap()
            .nameservers[0]
            .is_proxied());
    }

    #[tokio::test]
    async fn node_policy_keeps_real_resolution_under_fake_ip_mode() {
        let cfg = node_policy_config("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    node.test: rcode://name_error\n").await;
        let fake = cfg.resolver.lookup_ipv4("node.test").await.unwrap();
        assert!(cfg.resolver.is_fake_ip(fake));
        let proxy = cfg.proxy_resolver.unwrap();
        assert_eq!(proxy.mode(), DnsMode::Normal);
        assert!(proxy.lookup_ipv4("node.test").await.is_none());
    }

    #[cfg(all(feature = "dns-encrypted", not(feature = "dns-quic")))]
    #[tokio::test]
    async fn node_policy_h3_capability_is_checked_before_client_construction() {
        // Global prefer-h3 does not rewrite node-policy entries; an explicit
        // `?h3=` entry is still capability-gated before client construction.
        let raw: RawConfig = serde_saphyr::from_str("dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://success]\n  prefer-h3: true\n  proxy-server-nameserver-policy:\n    node.test: 'https://192.0.2.1/dns-query?h3=prefer'\n").unwrap();
        let error = parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .err()
        .unwrap();
        assert!(error.to_string().contains("dns-quic"));
    }

    #[cfg(all(feature = "dns-encrypted", not(feature = "dns-quic")))]
    #[tokio::test]
    async fn node_policy_plain_https_entry_ignores_prefer_h3() {
        // Global prefer-h3 must not rewrite node-policy entries: a bare
        // `https://` node entry stays HTTP/2-capable and parses fine on a
        // build without `dns-quic`.
        let raw: RawConfig = serde_saphyr::from_str("dns:\n  enable: true\n  nameserver: [rcode://success]\n  proxy-server-nameserver: [rcode://success]\n  prefer-h3: true\n  proxy-server-nameserver-policy:\n    node.test: 'https://192.0.2.1/dns-query'\n").unwrap();
        parse_dns(
            &raw,
            None,
            None,
            &HashMap::new(),
            None,
            &HashMap::new(),
            None,
        )
        .await
        .unwrap();
    }
}
