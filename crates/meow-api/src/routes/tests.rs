#[allow(
    unused_imports,
    reason = "re-exports routes items for extracted test submodules"
)]
use super::*;

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn connections_interval_rejects_zero_and_garbage() {
        // `0` and non-numeric input stay a 400 at the handler — the parser
        // signals both with `None`.
        assert_eq!(parse_connections_interval(Some("0")), None);
        assert_eq!(parse_connections_interval(Some("abc")), None);
        assert_eq!(parse_connections_interval(Some("-1")), None);
        assert_eq!(parse_connections_interval(Some("")), None);
    }

    #[test]
    fn connections_interval_clamps_to_floor() {
        assert_eq!(parse_connections_interval(Some("1")), Some(100));
        assert_eq!(parse_connections_interval(Some("99")), Some(100));
        assert_eq!(parse_connections_interval(Some("100")), Some(100));
    }

    #[test]
    fn connections_interval_passes_through_above_floor() {
        assert_eq!(parse_connections_interval(Some("101")), Some(101));
        assert_eq!(parse_connections_interval(Some("5000")), Some(5000));
        assert_eq!(parse_connections_interval(None), Some(1000));
    }

    /// On `tls://` / `https://` the `#` fragment is SNI, not a proxy tag —
    /// it must not force a DNS rebuild on every commit. A plain-form
    /// `#name` in any list (including `direct-nameserver`) still does.
    #[test]
    fn sni_fragment_is_not_a_dns_proxy_ref() {
        let raw = |yaml: &str| -> RawConfig { serde_saphyr::from_str(yaml).unwrap() };
        for list in ["nameserver", "direct-nameserver", "proxy-server-nameserver"] {
            assert!(
                !dns_uses_proxy_refs(&raw(&format!(
                    "dns:\n  {list}:\n    - tls://1.1.1.1#dns.google\n    - https://1.1.1.1/dns-query#cloudflare-dns.com\n"
                ))),
                "{list}: SNI fragment counted as a proxy ref"
            );
            assert!(
                dns_uses_proxy_refs(&raw(&format!("dns:\n  {list}:\n    - 8.8.8.8#P\n"))),
                "{list}: plain `#name` must count as a proxy ref"
            );
        }
        assert!(!dns_uses_proxy_refs(&raw(
            "dns:\n  nameserver-policy:\n    'example.com': tls://1.1.1.1#dns.google\n"
        )));
        assert!(dns_uses_proxy_refs(&raw(
            "dns:\n  nameserver-policy:\n    'example.com': [tcp://1.1.1.1#P]\n"
        )));
    }

    /// Issue #533: a `#name` nameserver captures adapters whose registry
    /// generation dies with every route swap, and a `rule-set:` policy key
    /// captures provider Arcs whose identity dies when the commit swaps
    /// `state.rule_providers` — a retained resolver would keep matching
    /// against orphaned objects. When either ref exists the resolver must
    /// rebuild on EVERY commit; "unchanged" is only valid without them
    /// (issue #533 review).
    #[test]
    fn runtime_refs_force_dns_rebuild_on_identical_inputs() {
        let raw_with_tag: RawConfig =
            serde_saphyr::from_str("dns:\n  enable: true\n  nameserver:\n    - tcp://1.1.1.1#P\n")
                .unwrap();
        // Identical raw on both sides — dns_inputs_equal says unchanged, but
        // the proxy ref must override (its adapters' cell died in the swap).
        assert!(dns_inputs_equal(&raw_with_tag, &raw_with_tag));
        assert!(dns_uses_proxy_refs(&raw_with_tag));

        let unchanged = dns_inputs_equal(&raw_with_tag, &raw_with_tag)
            && !dns_uses_runtime_refs(&raw_with_tag)
            && !dns_uses_runtime_refs(&raw_with_tag);
        assert!(!unchanged, "a `#name` nameserver must force a rebuild");

        // `?proxy=` on an encrypted entry is the same runtime ref under a
        // different spelling — missing it would let a hot reload retain
        // stale proxy adapters (issue #67 phase 2 review).
        for field in [
            "nameserver:\n    - tls://1.1.1.1?proxy=P\n",
            "nameserver:\n    - https://1.1.1.1/dns-query?proxy=P\n",
            "fallback:\n    - tls://8.8.8.8?proxy=P\n  nameserver:\n    - 223.5.5.5\n",
            "nameserver:\n    - 223.5.5.5\n  proxy-server-nameserver:\n    - tls://223.5.5.5?proxy=P\n",
        ] {
            let raw: RawConfig =
                serde_saphyr::from_str(&format!("dns:\n  enable: true\n  {field}")).unwrap();
            assert!(
                dns_uses_proxy_refs(&raw),
                "{field} must register as a proxy runtime ref"
            );
        }
        // Policy URLs check the same pair of spellings.
        let raw_policy: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n  nameserver-policy:\n    'geosite:cn':\n      - tls://1.1.1.1?proxy=P\n",
        )
        .unwrap();
        assert!(dns_uses_proxy_refs(&raw_policy));

        // rule-set: policy refs also force a rebuild — the matcher holds
        // provider Arcs that must track the committed generation's set.
        let raw_with_ruleset: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    'rule-set:cn':\n      - 223.5.5.5\nrule-providers:\n  cn:\n    type: inline\n    behavior: domain\n    payload: [example.cn]\n",
        )
        .unwrap();
        assert!(!dns_uses_proxy_refs(&raw_with_ruleset));
        assert!(dns_uses_runtime_refs(&raw_with_ruleset));
        let unchanged = dns_inputs_equal(&raw_with_ruleset, &raw_with_ruleset)
            && !dns_uses_runtime_refs(&raw_with_ruleset)
            && !dns_uses_runtime_refs(&raw_with_ruleset);
        assert!(!unchanged, "a `rule-set:` policy ref must force a rebuild");

        // `fake-ip-filter` rule-set: imports hold provider Arcs too, so they
        // must force a rebuild and compare the provider set like policy keys.
        let raw_fakeip_filter: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - 223.5.5.5\n  fake-ip-filter:\n    - 'rule-set:ads'\nrule-providers:\n  ads:\n    type: inline\n    behavior: domain\n    payload: [ads.example]\n",
        )
        .unwrap();
        assert!(!dns_uses_proxy_refs(&raw_fakeip_filter));
        assert!(dns_uses_runtime_refs(&raw_fakeip_filter));
        let raw_fakeip_filter_changed: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - 223.5.5.5\n  fake-ip-filter:\n    - 'rule-set:ads'\nrule-providers:\n  ads:\n    type: inline\n    behavior: domain\n    payload: [other.example]\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(
            &raw_fakeip_filter,
            &raw_fakeip_filter_changed
        ));
        assert!(!dns_inputs_equal(
            &raw_fakeip_filter_changed,
            &raw_fakeip_filter
        ));

        // `fake-ip-filter-mode: rule` with `RULE-SET` also holds provider Arcs
        // and must force a rebuild, and reordering rules must read as a change.
        let raw_fakeip_rule: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - 223.5.5.5\n  fake-ip-filter-mode: rule\n  fake-ip-filter:\n    - 'DOMAIN,api.example.com,fake-ip'\n    - 'RULE-SET,ads,real-ip'\n    - 'MATCH,fake-ip'\nrule-providers:\n  ads:\n    type: inline\n    behavior: domain\n    payload: [ads.example]\n",
        )
        .unwrap();
        assert!(!dns_uses_proxy_refs(&raw_fakeip_rule));
        assert!(dns_uses_runtime_refs(&raw_fakeip_rule));
        let raw_fakeip_rule_reordered: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - 223.5.5.5\n  fake-ip-filter-mode: rule\n  fake-ip-filter:\n    - 'RULE-SET,ads,real-ip'\n    - 'DOMAIN,api.example.com,fake-ip'\n    - 'MATCH,fake-ip'\nrule-providers:\n  ads:\n    type: inline\n    behavior: domain\n    payload: [ads.example]\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(
            &raw_fakeip_rule,
            &raw_fakeip_rule_reordered
        ));

        let raw_plain: RawConfig =
            serde_saphyr::from_str("dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n")
                .unwrap();
        assert!(!dns_uses_runtime_refs(&raw_plain));
        assert!(
            dns_inputs_equal(&raw_plain, &raw_plain)
                && !dns_uses_runtime_refs(&raw_plain)
                && !dns_uses_runtime_refs(&raw_plain)
        );
    }

    /// `geox-url` feeds `parse_geodata`, which feeds the DNS build — two
    /// raws that differ ONLY in `geox-url` must compare unequal, otherwise a
    /// `PUT /configs` that touches just the alias would be judged unchanged
    /// and skip the resolver-side geodata reparse.
    #[test]
    fn dns_inputs_equal_counts_geox_url() {
        let raw_a: RawConfig =
            serde_saphyr::from_str("dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n")
                .unwrap();
        let raw_b: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver:\n    - 223.5.5.5\n\
             geox-url:\n  mmdb: https://cdn.test/Country.mmdb\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        assert!(dns_inputs_equal(&raw_b, &raw_b));
    }

    /// `nameserver-policy` key order IS semantic — document order is the
    /// lookup priority — but `IndexMap`'s `==` is order-insensitive, so
    /// `dns_inputs_equal` compares that map pairwise. A `PUT /configs`
    /// that only reorders the policy keys must still rebuild the
    /// resolver.
    #[test]
    fn node_policy_reorder_and_proxy_references_rebuild_dns() {
        let raw_a: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    z.test: 'tcp://192.0.2.1#P'\n    a.test: rcode://refused\n"
        ).unwrap();
        let raw_b: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  proxy-server-nameserver: [rcode://success]\n  proxy-server-nameserver-policy:\n    a.test: rcode://refused\n    z.test: 'tcp://192.0.2.1#P'\n"
        ).unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        assert!(dns_inputs_equal(&raw_a, &raw_a));
        assert!(dns_uses_proxy_refs(&raw_a));
    }

    #[test]
    fn dns_inputs_equal_sees_nameserver_policy_key_order() {
        let raw_a: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n    '+.b.example': 2.2.2.2\n",
        )
        .unwrap();
        let raw_b: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.b.example': 2.2.2.2\n    '+.a.example': 1.1.1.1\n",
        )
        .unwrap();
        // Same keys, same values, different document order → not equal.
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        // Same order, same content → equal.
        let raw_c: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n    '+.b.example': 2.2.2.2\n",
        )
        .unwrap();
        assert!(dns_inputs_equal(&raw_a, &raw_c));
        // Same order, different value → not equal.
        let raw_d: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n    '+.b.example': 9.9.9.9\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_d));
    }

    /// A `nameserver-policy` length mismatch must read as a change too:
    /// `zip` truncates to the shorter side, so `{a, b}` vs `{a}` is a case
    /// the pairwise pass only sees through its explicit `len` guard (the
    /// derived `RawDns` `==` — `IndexMap`'s `==` being length-sensitive —
    /// catches it today as a second net). Pin the observable contract
    /// with a prefix-identical pair where length is the ONLY difference.
    #[test]
    fn dns_inputs_equal_sees_nameserver_policy_len_mismatch() {
        let raw_ab: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n    '+.b.example': 2.2.2.2\n",
        )
        .unwrap();
        let raw_a: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver-policy:\n    '+.a.example': 1.1.1.1\n",
        )
        .unwrap();
        // The shared prefix `+.a.example` is identical in both maps — only
        // `len` differs.
        assert!(!dns_inputs_equal(&raw_ab, &raw_a));
        assert!(!dns_inputs_equal(&raw_a, &raw_ab));
    }

    /// `hosts` key order is semantic too — document order decides
    /// same-slot collision winners (the document-last writer wins) — but
    /// `IndexMap`'s `==` is order-insensitive, so `dns_inputs_equal`
    /// compares that map pairwise like `nameserver-policy`. A `PUT
    /// /configs` that only reorders the hosts keys must still rebuild
    /// the resolver.
    #[test]
    fn dns_inputs_equal_sees_hosts_key_order() {
        let raw_a: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n  '+.b.example': 2.2.2.2\n")
                .unwrap();
        let raw_b: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.b.example': 2.2.2.2\n  '+.a.example': 1.1.1.1\n")
                .unwrap();
        // Same keys, same values, different document order → not equal.
        assert!(!dns_inputs_equal(&raw_a, &raw_b));
        assert!(!dns_inputs_equal(&raw_b, &raw_a));
        // Same order, same content → equal.
        let raw_c: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n  '+.b.example': 2.2.2.2\n")
                .unwrap();
        assert!(dns_inputs_equal(&raw_a, &raw_c));
        // Same order, different value → not equal.
        let raw_d: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n  '+.b.example': 9.9.9.9\n")
                .unwrap();
        assert!(!dns_inputs_equal(&raw_a, &raw_d));
        // `None` vs `Some(empty)` reads as a change — the Option-diff
        // semantics the `_ => false` arm pins.
        let raw_none: RawConfig = serde_saphyr::from_str("mode: rule\n").unwrap();
        let raw_empty: RawConfig = serde_saphyr::from_str("hosts: {}\n").unwrap();
        assert!(
            raw_empty.hosts.as_ref().unwrap().is_empty(),
            "`hosts: {{}}` must parse as `Some(empty)`"
        );
        assert!(!dns_inputs_equal(&raw_none, &raw_empty));
        assert!(!dns_inputs_equal(&raw_empty, &raw_none));
    }

    /// The `hosts` pairwise pass has the same `zip`-truncation trap:
    /// `{a, b}` vs `{a}` would compare equal without the explicit `len`
    /// guard, so a `PUT /configs` that only deletes a trailing hosts
    /// entry would skip the rebuild and keep serving the deleted name.
    /// Pin it with a prefix-identical pair where length is the ONLY
    /// difference.
    #[test]
    fn dns_inputs_equal_sees_hosts_len_mismatch() {
        let raw_ab: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n  '+.b.example': 2.2.2.2\n")
                .unwrap();
        let raw_a: RawConfig =
            serde_saphyr::from_str("hosts:\n  '+.a.example': 1.1.1.1\n").unwrap();
        // The shared prefix `+.a.example` is identical in both maps — only
        // `len` differs, so this is the `ma.len() == mb.len()` guard's pin.
        assert!(!dns_inputs_equal(&raw_ab, &raw_a));
        assert!(!dns_inputs_equal(&raw_a, &raw_ab));
    }

    /// `dns.respect-rules` binds the resolver to the route generation at dial
    /// time, so `dns_uses_proxy_refs` must report it: a commit that swaps the
    /// generation has to rebuild the resolver, and flipping the key itself is
    /// a DNS-input change.
    #[test]
    fn dns_inputs_equal_sees_respect_rules() {
        let off: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  nameserver: [1.1.1.1]\n  proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        let on: RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  respect-rules: true\n  nameserver: [1.1.1.1]\n  proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        assert!(!dns_inputs_equal(&off, &on));
        assert!(!dns_inputs_equal(&on, &off));
        // Deliberately NOT a runtime ref: the resolver's nameserver holds a
        // forwarding cell whose dialer re-reads the live route table per dial
        // (`meow_tunnel::rules_dialer`), so a retained resolver stays correct
        // across a `rules:`/`proxies:` swap. Reporting it here would rebuild
        // DNS (and re-run the bootstrap lookups) on every commit.
        assert!(!dns_uses_proxy_refs(&off));
        assert!(!dns_uses_proxy_refs(&on));
    }

    /// The runtime contract the flag depends on: installing a DNS generation
    /// fills its cell before the generation becomes reachable.
    #[tokio::test]
    async fn install_resolver_everywhere_publishes_the_respect_rules_dialer() {
        use parking_lot::RwLock as PlRwLock;
        let raw: RawConfig = meow_config::parse_raw_yaml(
            "mode: rule\nrules:\n  - MATCH,DIRECT\ndns:\n  enable: true\n  respect-rules: true\n  \
             nameserver: [1.1.1.1]\n  proxy-server-nameserver: [223.5.5.5]\n",
        )
        .unwrap();
        let dns = meow_config::parse_dns_from_raw(
            &raw,
            None,
            &std::collections::HashMap::new(),
            None,
            None,
            None,
            None,
        )
        .await
        .expect("dns build");
        let cell = dns
            .respect_rules_cell
            .clone()
            .expect("cell for respect-rules");
        let tunnel = Tunnel::new(std::sync::Arc::clone(&dns.resolver));
        let dns_server = PlRwLock::new(None);
        let _mutation = CONFIG_MUTATION.lock().await;
        install_resolver_everywhere(&tunnel, &dns_server, &dns);
        assert!(
            cell.read().is_none(),
            "the install must not publish: the dialer lands after the route swap"
        );
        publish_respect_rules(&dns, &tunnel);
        let published = cell.read().clone().expect("cell must be published");
        assert_eq!(published.name(), meow_dns::RESPECT_RULES_PROXY);
    }

    /// Issue #533 review: `swap_config_and_reconcile_tun` compares the TUN
    /// listener's fake-IP inputs against the resolver generation being
    /// REPLACED — captured before the caller's early `set_resolver`. Reading
    /// `tunnel.resolver()` at that point would see the new generation and
    /// `fake_ip_changed` could never fire. Pin the building blocks: the
    /// comparison reads `prior_resolver`'s accessors, and a changed pool
    /// range must compare unequal.
    #[test]
    fn fake_ip_inputs_come_from_the_prior_resolver() {
        let mk = |net: &str| {
            let mut r = meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::FakeIp,
                meow_trie::DomainTrie::new(),
                true,
                true,
            );
            r.set_fakeip_v4(Arc::new(
                meow_dns::Pool::new(
                    net.parse().unwrap(),
                    Arc::new(meow_dns::MemoryStore::new(1024)),
                )
                .unwrap(),
            ));
            r
        };
        let prior = mk("198.18.0.0/16");
        let candidate_same = mk("198.18.0.0/16");
        let candidate_changed = mk("198.19.0.0/16");

        let inputs = |r: &meow_dns::Resolver| (r.fake_ip_v4_net(), r.fake_ip_v4_gateway());
        assert_eq!(inputs(&prior), inputs(&candidate_same));
        assert_ne!(
            inputs(&prior),
            inputs(&candidate_changed),
            "a fake-IP range change must be visible across generations"
        );
    }

    #[test]
    fn tun_reload_sees_ipv6_fake_ip_pool_add_change_and_remove() {
        let make = |prefix: Option<&str>| {
            let mut resolver = meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::FakeIp,
                meow_trie::DomainTrie::new(),
                false,
                true,
            );
            if let Some(prefix) = prefix {
                resolver.set_fakeip_v6(Arc::new(
                    meow_dns::Pool::new(
                        prefix.parse().unwrap(),
                        Arc::new(meow_dns::MemoryStore::new(16)),
                    )
                    .unwrap(),
                ));
            }
            resolver
        };
        let absent = make(None);
        let first = make(Some("fdfe:dcba:9876::/64"));
        let same = make(Some("fdfe:dcba:9876::/64"));
        let changed = make(Some("fdfe:dcba:9877::/64"));
        assert!(
            tun_fake_ip_changed(&absent, &first),
            "adding an IPv6 pool requires route installation"
        );
        assert!(!tun_fake_ip_changed(&first, &same));
        assert!(
            tun_fake_ip_changed(&first, &changed),
            "changing only the IPv6 pool requires route replacement"
        );
        assert!(
            tun_fake_ip_changed(&first, &absent),
            "removing an IPv6 pool requires route cleanup"
        );
    }

    /// Issue #533 review: committing a candidate provider set must reuse the
    /// SAME Arc for still-declared names (provider slots bound into rebuilt
    /// groups keep tracking the live object), install newly declared ones,
    /// drop removed ones, and propagate the generation's `strict` flag onto
    /// every committed provider.
    #[tokio::test]
    async fn commit_proxy_providers_swaps_registry_membership() {
        use meow_config::proxy_provider::ProxyProvider;
        use meow_config::raw::RawProxyProvider;

        let mk = |name: &str| {
            let def: RawProxyProvider =
                serde_saphyr::from_str("type: http\nurl: http://127.0.0.1:1/x.yaml").unwrap();
            Arc::new(
                ProxyProvider::new(name, &def, None, false, false, Default::default()).unwrap(),
            )
        };
        let registry: Arc<DashMap<String, Arc<ProxyProvider>>> = Arc::new(DashMap::new());
        let keep = mk("keep");
        registry.insert("keep".to_string(), Arc::clone(&keep));
        registry.insert("gone".to_string(), mk("gone"));
        let refresh =
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default();

        // `commit_proxy_providers` asserts the caller holds the lane.
        let _lane = CONFIG_MUTATION.lock().await;

        let candidate: HashMap<String, Arc<ProxyProvider>> = HashMap::from([
            ("keep".to_string(), Arc::clone(&keep)), // reused Arc
            ("fresh".to_string(), mk("fresh")),
        ]);
        commit_proxy_providers(&registry, &candidate, true, None, &refresh);

        assert!(Arc::ptr_eq(registry.get("keep").unwrap().value(), &keep));
        assert!(registry.contains_key("fresh"));
        assert!(!registry.contains_key("gone"), "removed decls are pruned");

        // A candidate with no providers at all clears the registry.
        commit_proxy_providers(&registry, &HashMap::new(), false, None, &refresh);
        assert!(registry.is_empty());
    }

    /// Issue #625: the commit must wire the interval supervisor end to end —
    /// a committed `file` provider with `interval: 1` must tick-refresh its
    /// slot without any manual PUT. Driven on a real file + real clock so a
    /// missing `reconcile` call fails the assertion outright.
    ///
    /// The provider is pre-seeded into the registry so the commit's
    /// `needs_fetch` is false — otherwise the detached initial fetch (which
    /// polls on the test's first `.await`, after the file is rewritten)
    /// satisfies the assertion even with `reconcile` stubbed out.
    #[tokio::test]
    async fn commit_proxy_providers_reconciles_interval_tasks() {
        use meow_config::proxy_provider::ProxyProvider;
        use meow_config::raw::RawProxyProvider;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.yaml");
        std::fs::write(&path, "proxies: []\n").unwrap();
        let raw = RawProxyProvider {
            provider_type: "file".to_string(),
            url: None,
            path: Some("p.yaml".to_string()),
            interval: Some(1),
            filter: None,
            exclude_filter: None,
            exclude_type: None,
            health_check: None,
            allow_external_plugin: None,
            header: None,
            override_: None,
            payload: None,
            proxy: None,
            dialer_proxy: None,
            extra: Default::default(),
        };
        let provider = Arc::new(
            ProxyProvider::new(
                "p",
                &raw,
                Some(dir.path()),
                false,
                false,
                Default::default(),
            )
            .unwrap(),
        );
        assert_eq!(provider.proxies().len(), 0);

        let registry: Arc<DashMap<String, Arc<ProxyProvider>>> = Arc::new(DashMap::new());
        // Pre-seed: same Arc ⇒ `needs_fetch` false ⇒ no detached initial
        // fetch — the interval task is the only refresher in this test.
        registry.insert("p".to_string(), Arc::clone(&provider));
        let refresh =
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default();
        let _lane = CONFIG_MUTATION.lock().await;
        let candidate: HashMap<String, Arc<ProxyProvider>> =
            HashMap::from([("p".to_string(), Arc::clone(&provider))]);
        let raws: HashMap<String, RawProxyProvider> = HashMap::from([("p".to_string(), raw)]);
        commit_proxy_providers(&registry, &candidate, false, Some(&raws), &refresh);
        drop(_lane);

        // Write a node; the next tick must pick it up with no manual
        // refresh. Generous bound for loaded CI machines.
        std::fs::write(&path, "proxies:\n  - {name: a, type: direct}\n").unwrap();
        for _ in 0..50 {
            if provider.proxies().len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(
            provider.proxies().len(),
            1,
            "the committed interval task must refresh the provider"
        );
    }

    /// Issue #625: a provider whose `proxy:` name could not resolve at
    /// startup carries `deferred_initial`; when a later commit reuses the
    /// same provider object (`needs_fetch` false) the commit must still
    /// consume the flag and spawn `refresh()` — otherwise a provider with
    /// no `interval` would stay empty forever once its proxy appears.
    #[tokio::test]
    async fn commit_proxy_providers_retries_deferred_reused_provider() {
        use meow_common::{
            AdapterType, DelayHistory, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn,
            ProxyHealth, ProxyPacketConn,
        };
        use meow_config::proxy_provider::ProxyProvider;
        use meow_config::raw::RawProxyProvider;

        // Passthrough outbound: the provider payload can only arrive if
        // the fetch dialed through this hop.
        struct Front {
            health: ProxyHealth,
        }
        #[async_trait::async_trait]
        impl ProxyAdapter for Front {
            fn name(&self) -> &str {
                "ghost"
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::Direct
            }
            fn addr(&self) -> &str {
                ""
            }
            fn support_udp(&self) -> bool {
                false
            }
            async fn dial_tcp(&self, m: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
                let stream = tokio::net::TcpStream::connect((m.host.as_str(), m.dst_port))
                    .await
                    .map_err(MeowError::Io)?;
                Ok(Box::new(stream))
            }
            async fn dial_udp(
                &self,
                _m: &Metadata,
            ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
                unimplemented!("no udp")
            }
            fn health(&self) -> &ProxyHealth {
                &self.health
            }
        }
        impl Proxy for Front {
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
            fn delay_history(&self) -> Vec<DelayHistory> {
                Vec::new()
            }
        }

        // Origin serving a one-node provider payload.
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = origin.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                // Read the request first — closing with unread client
                // bytes resets the connection before the response lands.
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = "proxies:\n  - {name: n1, type: direct}\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        });

        let dialer_registry = meow_proxy::dialer::ProxyRegistry::default();
        let def: RawProxyProvider = serde_saphyr::from_str(&format!(
            "type: http\nurl: http://127.0.0.1:{port}/x.yaml\nproxy: ghost"
        ))
        .unwrap();
        let provider = Arc::new(
            ProxyProvider::new("p", &def, None, false, false, dialer_registry.clone()).unwrap(),
        );

        // Startup fetch: `ghost` is not published — resolution fails
        // closed and arms the deferred flag inside `fetch_source`.
        provider
            .acquire_initial()
            .await
            .expect_err("unresolvable proxy must fail closed");
        assert!(provider.proxies().is_empty());

        // A later commit republishes the route map — `ghost` resolves now.
        let front = Arc::new(Front {
            health: ProxyHealth::new(),
        });
        dialer_registry.publish(Arc::new(std::collections::HashMap::from([(
            smol_str::SmolStr::from("ghost"),
            Arc::clone(&front) as Arc<dyn Proxy>,
        )])));

        let registry: Arc<DashMap<String, Arc<ProxyProvider>>> = Arc::new(DashMap::new());
        registry.insert("p".to_string(), Arc::clone(&provider));
        let refresh =
            meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default();
        let _lane = CONFIG_MUTATION.lock().await;
        // Same Arc in the candidate ⇒ `needs_fetch` is false ⇒ only the
        // deferred arm can populate this provider.
        let candidate: HashMap<String, Arc<ProxyProvider>> =
            HashMap::from([("p".to_string(), Arc::clone(&provider))]);
        commit_proxy_providers(&registry, &candidate, false, None, &refresh);
        drop(_lane);

        for _ in 0..50 {
            if provider.proxies().len() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(
            provider.proxies().len(),
            1,
            "the commit must consume deferred_initial and refresh through the now-resolvable proxy"
        );
    }

    /// The real `/proc/self/status` line shape: tab, space-padded KiB value.
    /// 12345 KiB × 1024 = 12,641,280 B.
    #[test]
    fn parse_vmrss_bytes_parses_real_proc_line() {
        assert_eq!(parse_vmrss_bytes("VmRSS:\t   12345 kB\n"), Some(12_641_280));
    }

    #[test]
    fn parse_vmrss_bytes_missing_line_is_none() {
        assert_eq!(parse_vmrss_bytes("Name:\tmeow\nVmHWM:\t   123 kB\n"), None);
        assert_eq!(parse_vmrss_bytes(""), None);
    }

    #[test]
    fn parse_vmrss_bytes_malformed_value_is_none() {
        assert_eq!(parse_vmrss_bytes("VmRSS:\tabc kB\n"), None);
        assert_eq!(parse_vmrss_bytes("VmRSS:\t\n"), None);
    }

    /// The prefix must be exactly `VmRSS:` — `VmHWM:` or `VmRSS ` don't match.
    #[test]
    fn parse_vmrss_bytes_requires_exact_prefix() {
        assert_eq!(parse_vmrss_bytes("VmRSS  123 kB\n"), None);
        assert_eq!(parse_vmrss_bytes("VmHWM:\t   123 kB\n"), None);
    }

    /// F-03: a KiB value that would overflow `u64` on `× 1024` saturates
    /// instead of panicking (debug) or wrapping (release).
    #[test]
    fn parse_vmrss_bytes_saturates_instead_of_overflow() {
        assert_eq!(
            parse_vmrss_bytes("VmRSS:\t18446744073709551615 kB\n"),
            Some(u64::MAX)
        );
    }

    /// End-to-end over whichever branch this target compiles: on Linux the
    /// real `/proc/self/status` read + `VmRSS:` parse, elsewhere `sysinfo`.
    /// A running test process always has resident pages, so `0` (the
    /// failure sentinel) means the probe is broken on this platform. The
    /// upper bound catches a unit mix-up (KiB not scaled, or scaled twice).
    #[tokio::test]
    async fn read_rss_bytes_reports_live_process_rss() {
        let rss = read_rss_bytes().await;
        assert!(rss > 0, "RSS probe returned the failure sentinel 0");
        assert!(
            (1 << 20..1 << 40).contains(&rss),
            "RSS {rss} B is outside a plausible 1 MiB..1 TiB range"
        );
    }
}

/// Issue #695: the post-spawn flush hook (`outbound_binding_adopted`).
#[cfg(test)]
mod outbound_flush_tests {
    use super::*;
    use meow_common::ProxyAdapter as _;

    fn test_state() -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let raw = meow_config::parse_raw_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let meow_config::RebuildResult {
            proxies,
            rules,
            sub_rules,
            dialer_registry,
            ..
        } = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_routing(proxies, rules, sub_rules, dialer_registry);
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: Some(
                std::env::temp_dir()
                    .join("meow-api-695-flush.yaml")
                    .to_string_lossy()
                    .into_owned(),
            ),
            raw_config: Arc::new(RwLock::new(raw)),
            disk_baseline: Default::default(),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners: vec![],
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            lan_acl_slot: meow_common::new_lan_acl_slot(Arc::new(meow_common::LanAcl::allow_all())),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    async fn insert_nat_session(state: &AppState) {
        let conn = meow_proxy::RejectAdapter::new(false)
            .dial_udp(&meow_common::Metadata::default())
            .await
            .unwrap();
        state.tunnel.inner().nat_table.insert(
            (
                "127.0.0.1:40000".parse().unwrap(),
                "203.0.113.10:443".parse().unwrap(),
            ),
            Arc::new(meow_tunnel::udp::UdpSession::new(conn, Arc::from("DIRECT"))),
        );
    }

    fn tracked_tcp(state: &AppState) -> meow_tunnel::ConnectionGuard<'_> {
        meow_tunnel::ConnectionGuard::track(
            state.tunnel.statistics(),
            meow_common::Metadata {
                network: meow_common::Network::Tcp,
                host: "example.com".into(),
                dst_port: 443,
                ..Default::default()
            },
            "MATCH".into(),
            "".into(),
            Default::default(),
        )
    }

    /// Issue #695: the adoption hook flushes only on an interface change;
    /// the caller decides whether tracked TCP still needs cancelling; and
    /// members of a proxy provider no group uses are reset too.
    #[tokio::test]
    async fn adoption_flushes_only_when_the_interface_changed() {
        let state = test_state();
        insert_nat_session(&state).await;
        let listener_flow = state.tunnel.inner().udp_flush_watch();
        let tcp = tracked_tcp(&state);

        assert_eq!(
            outbound_binding_adopted(&state, false, TrackedTcp::Cancel),
            None
        );
        assert_eq!(state.tunnel.inner().nat_table.len(), 1);
        assert!(!listener_flow.is_flushed());
        assert_eq!(tcp.run_until_closed(async {}).await, Some(()));

        // Cold `PUT /configs`: `reload_routing` already cancelled TCP.
        let cold = outbound_binding_adopted(&state, true, TrackedTcp::AlreadyCancelled)
            .expect("an interface change flushes");
        assert_eq!((cold.tcp, cold.udp), (0, 2));
        assert!(cold.adapters > 0, "the route table's adapters are reset");
        assert!(state.tunnel.inner().nat_table.is_empty());
        assert!(listener_flow.is_flushed());
        assert_eq!(tcp.run_until_closed(async {}).await, Some(()));

        // Warm commit (`update_routing` keeps TCP), with a provider that no
        // group references: its two members are extra roots.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("members.yaml"),
            "proxies:\n  \
             - {name: a, type: socks5, server: 192.0.2.1, port: 1080}\n  \
             - {name: b, type: http, server: 192.0.2.2, port: 8080}\n",
        )
        .unwrap();
        let def: meow_config::raw::RawProxyProvider =
            serde_saphyr::from_str("type: file\npath: members.yaml").unwrap();
        let provider = Arc::new(
            ProxyProvider::new(
                "p",
                &def,
                Some(dir.path()),
                false,
                false,
                Default::default(),
            )
            .unwrap(),
        );
        provider.acquire_initial().await.unwrap();
        assert_eq!(provider.proxies().len(), 2);
        state.proxy_providers.insert("p".into(), provider);
        let warm = outbound_binding_adopted(&state, true, TrackedTcp::Cancel).unwrap();
        assert_eq!(warm.tcp, 1);
        assert_eq!(warm.adapters, cold.adapters + 2);
        assert_eq!(tcp.run_until_closed(async {}).await, None);
    }
}

/// Codex review (Windows DNS→TUN `:53` handoff): a PUT that removes
/// `dns.listen: 127.0.0.1:53` while enabling a fake-IP `auto-route` TUN
/// with `dns-hijack` collides on the loopback `:53` pair — the spawn's
/// `local_dns::bind` runs before the commit's `Remove` arm retires the
/// standalone socket, so the bind fails, the rollback turns TUN off, and
/// the document still drops `dns.listen` — no listener at all. The fix
/// releases the retiring socket BEFORE the spawn; the actual bind is
/// Windows-only, so the tests below prove the decision matrix and the
/// release ordering on every target.
#[cfg(test)]
mod dns_tun_handoff_tests {
    use super::*;
    use std::net::SocketAddr;

    /// Serializes these tests against any sibling that retires into the
    /// process-global [`DNS_RETIRING`] queue.
    static HANDOFF_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn test_resolver() -> Arc<meow_dns::Resolver> {
        Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ))
    }

    /// Only a `:53` loopback/wildcard standalone shares the socket set the
    /// Windows `local_dns::bind` claims — a bound NIC address or any other
    /// port leaves the standalone socket alone.
    #[test]
    fn standalone_listen_collision_matrix() {
        for (addr, collides) in [
            ("127.0.0.1:53", true),
            ("0.0.0.0:53", true),
            ("[::1]:53", true),
            ("[::]:53", true),
            ("127.0.0.1:1053", false),
            ("127.0.0.2:53", true), // any loopback :53 still pins the pair
            ("192.0.2.4:53", false),
            ("203.0.113.9:53", false),
        ] {
            let listen: SocketAddr = addr.parse().unwrap();
            assert_eq!(
                standalone_listen_collides_with_tun_local_dns(listen),
                collides,
                "{addr}"
            );
        }
    }

    /// The early drain fires only when every arm of the handoff holds:
    /// the plan retires the standalone listener (`Remove` or `Bound`),
    /// a TUN spawn is queued, the spawn's shape binds loopback DNS
    /// (Windows + hijack + auto-route + fake-IP gateway), and the held
    /// socket collides.
    #[test]
    fn dns_retire_conflict_requires_the_full_handoff_shape() {
        let remove = Some(DnsListenPlan::Remove);
        let loopback53: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let other: SocketAddr = "127.0.0.1:5353".parse().unwrap();

        assert!(dns_retire_conflicts_with_tun_bind(
            &remove,
            true,
            true,
            Some(loopback53)
        ));
        // Keep/BindFailed/absent plans do not retire the socket at all.
        for plan in [
            &Some(DnsListenPlan::Keep),
            &Some(DnsListenPlan::BindFailed {
                addr: loopback53,
                error: "address in use".into(),
            }),
            &None,
        ] {
            assert!(
                !dns_retire_conflicts_with_tun_bind(plan, true, true, Some(loopback53)),
                "non-retiring plan must never hand off"
            );
        }
        // No queued spawn, no Windows hijack shape, or no colliding
        // socket each leave the standalone listener to the commit arm.
        assert!(!dns_retire_conflicts_with_tun_bind(
            &remove,
            false,
            true,
            Some(loopback53)
        ));
        assert!(!dns_retire_conflicts_with_tun_bind(
            &remove,
            true,
            false,
            Some(loopback53)
        ));
        assert!(!dns_retire_conflicts_with_tun_bind(
            &remove, true, true, None
        ));
        assert!(!dns_retire_conflicts_with_tun_bind(
            &remove,
            true,
            true,
            Some(other)
        ));
    }

    /// A `dns.listen` move produces a `Bound` plan whose replacement
    /// socket is already bound elsewhere — the retiring old socket still
    /// collides with the TUN spawn's `:53` claim until the commit arm
    /// runs, so the handoff must drain it exactly like `Remove`.
    #[tokio::test]
    async fn dns_bound_plan_hands_off_like_remove() {
        let _gate = HANDOFF_GATE.lock().await;
        let loopback53: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let resolver = test_resolver();
        let bound = meow_dns::DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap())
            .bind()
            .await
            .expect("replacement bind");
        let slot = bound.resolver_slot();
        let bound_plan = Some(DnsListenPlan::Bound(bound, slot));

        assert!(dns_retire_conflicts_with_tun_bind(
            &bound_plan,
            true,
            true,
            Some(loopback53)
        ));
        assert!(!dns_retire_conflicts_with_tun_bind(
            &bound_plan,
            true,
            true,
            Some("127.0.0.1:5353".parse().unwrap())
        ));
    }

    /// The handoff is an awaited release, not a detached retire: after
    /// [`release_standalone_dns_for_tun`] returns, the old socket is
    /// provably free and the same address binds immediately — the
    /// ordering `local_dns::bind` needs inside the same PUT (the bind
    /// stands in for the Windows-only TUN half; nothing strands either
    /// side).
    #[tokio::test]
    async fn release_standalone_dns_frees_the_socket_before_the_next_bind() {
        let _gate = HANDOFF_GATE.lock().await;
        let dns_server: RwLock<Option<DnsServerHandle>> = RwLock::new(None);

        let resolver = test_resolver();
        let server =
            meow_dns::DnsServer::new(Arc::clone(&resolver), "127.0.0.1:0".parse().unwrap());
        let bound = server.bind().await.expect("standalone bind");
        let listen = bound.local_addr().unwrap();
        let slot = bound.resolver_slot();
        let socket = bound.socket_weak();
        let task = tokio::spawn(async move {
            let _ = bound.run().await;
        });
        *dns_server.write() = Some(DnsServerHandle {
            listen,
            task,
            resolver_slot: slot,
            socket: Some(socket),
            shutdown: None,
        });
        // Baseline: the retiring socket really holds the port.
        assert!(tokio::net::UdpSocket::bind(listen).await.is_err());

        release_standalone_dns_for_tun(&dns_server).await;

        assert!(
            dns_server.read().is_none(),
            "the retired handle must be gone before the spawn is attempted"
        );
        tokio::net::UdpSocket::bind(listen).await.expect(
            "the drained socket must rebind immediately — the TUN-side bind never sees EADDRINUSE",
        );
    }
}

/// Issue #695: a config mutation installs its candidate's global-route
/// binding before its first dial, and gives it back on every exit that does
/// not hand it to a running listener. Needs the real `OutboundBinding`
/// (`listener-tun`) and Linux's `SO_BINDTODEVICE`; runs unprivileged —
/// every TUN spawn below fails before touching a device or route.
#[cfg(all(test, feature = "listener-tun", target_os = "linux"))]
mod global_route_binding_tests {
    use super::*;
    use meow_common::ProxyAdapter as _;
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tower::ServiceExt as _;

    fn raw(yaml: &str) -> RawConfig {
        meow_config::parse_raw_yaml(yaml).unwrap()
    }

    fn iface() -> Option<String> {
        meow_common::outbound_interface().map(|s| s.to_string())
    }

    fn test_state(raw: RawConfig) -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec!["127.0.0.1:53".parse().unwrap()],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let meow_config::RebuildResult {
            proxies,
            rules,
            sub_rules,
            ..
        } = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_proxies(proxies, Default::default());
        tunnel.update_rules_with_sub_rules(rules, sub_rules);
        let dir = std::env::temp_dir().join(format!("meow-api-695-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: Some(dir.join("config.yaml").to_string_lossy().into_owned()),
            raw_config: Arc::new(RwLock::new(raw)),
            disk_baseline: Default::default(),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners: vec![],
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            lan_acl_slot: meow_common::new_lan_acl_slot(Arc::new(meow_common::LanAcl::allow_all())),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    /// Rule-provider origin that records the outbound-interface binding in
    /// effect when each fetch arrives — i.e. the binding the rebuild's
    /// socket was created under (it binds at creation, before connect).
    struct RecordingOrigin {
        addr: std::net::SocketAddr,
        seen: Arc<parking_lot::Mutex<Vec<Option<String>>>>,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl RecordingOrigin {
        fn start() -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let thread = std::thread::spawn({
                let seen = Arc::clone(&seen);
                let stop = Arc::clone(&stop);
                move || {
                    while !stop.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                seen.lock().push(iface());
                                stream.set_nonblocking(false).unwrap();
                                let timeout = Some(Duration::from_secs(2));
                                let _ = stream.set_read_timeout(timeout);
                                let _ = stream.set_write_timeout(timeout);
                                let mut buf = [0_u8; 2048];
                                let _ = stream.read(&mut buf);
                                let body = "payload:\n  - '+.example.com'\n";
                                let _ = write!(
                                    stream,
                                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\
                                     connection: close\r\n\r\n{body}",
                                    body.len()
                                );
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => break,
                        }
                    }
                }
            });
            Self {
                addr,
                seen,
                stop,
                thread: Some(thread),
            }
        }

        fn take_seen(&self) -> Vec<Option<String>> {
            std::mem::take(&mut *self.seen.lock())
        }
    }

    impl Drop for RecordingOrigin {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// A candidate whose rebuild fetches a rule-provider from `origin`.
    /// Rule-providers load cache-first, so each candidate names a fresh
    /// cache file — the one an earlier PUT's fetch wrote would otherwise
    /// satisfy the rebuild without a request.
    fn candidate(tun: &str, origin: &RecordingOrigin, tail: &str) -> String {
        static CANDIDATES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = CANDIDATES.fetch_add(1, Ordering::Relaxed);
        format!(
            "mode: rule\n{tun}rule-providers:\n  p:\n    type: http\n    behavior: domain\n    \
             url: http://{}/rules.yaml\n    path: ./rule-providers/p-{n}.yaml\n\
             rules:\n  - MATCH,DIRECT\n{tail}",
            origin.addr
        )
    }

    /// Rejected after the rebuild (and so after its fetch) by a
    /// `listeners:` admission check — but not the document-shape one:
    /// `resolve_named_listeners` now runs before the global-route
    /// preinstall, so a malformed entry (the old `udp: true` + managed
    /// firewall) is refused before the binding ever installs and this
    /// test could no longer observe it. `proxy: ghost` is document-shape
    /// *valid* because a group declares the name, yet the group itself
    /// keeps the lenient warn-drop contract (`type: bogus` builds in no
    /// feature build, and `strict: false` pins the lenient path a strict
    /// document would turn into a pre-fetch bail), so the rebuilt map has
    /// no `ghost` and `validate_listener_proxy_targets` refuses it after
    /// the rule-provider prefetch. A completely undeclared name cannot
    /// exercise this path: PUT's shape gate rejects it before the
    /// preinstall and before any fetch. The only later listeners gate,
    /// `ensure_listeners_supported`, is unreachable here: tests get the
    /// permissive `listener_gate`.
    const BAD_LISTENERS: &str = "strict: false\n\
         proxy-groups:\n  - name: ghost\n    type: bogus\n\
         listeners:\n  - name: tp\n    type: mixed\n    port: 7895\n    proxy: ghost\n";

    const GLOBAL_LO: &str =
        "tun:\n  enable: true\n  auto-route: global\n  outbound-interface: lo\n";

    async fn put(state: &Arc<AppState>, yaml: &str) -> (StatusCode, String) {
        use base64::Engine as _;
        use http_body_util::BodyExt as _;
        let payload = base64::engine::general_purpose::STANDARD.encode(yaml);
        let resp = create_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/configs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "payload": payload }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// A mutation-scope call with no named TUN running — what PUT/PATCH
    /// pass while the slot is free or top-level-owned.
    const MUT: PreinstallScope = PreinstallScope::Mutation {
        named_tun_running: false,
    };

    /// Stand-in for the running global-scope listener: owns a binding, and
    /// records the binding in effect right after giving its own up — i.e.
    /// across `stop_tun`, before the successor spawns.
    struct OldListener {
        binding: Option<meow_listener::OutboundBinding>,
        after_drop: Arc<parking_lot::Mutex<Option<Option<String>>>>,
    }

    impl Drop for OldListener {
        fn drop(&mut self) {
            drop(self.binding.take());
            *self.after_drop.lock() = Some(iface());
        }
    }

    /// One test drives every case because the registry is process-global;
    /// separate `#[test]` fns would race each other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mutations_preinstall_and_restore_the_binding() {
        assert_eq!(iface(), None);

        // ── The helper: only an enabled global-scope TUN installs. ──
        for yaml in [
            "port: 7890\n",
            "tun:\n  enable: false\n  auto-route: global\n  outbound-interface: lo\n",
            "tun:\n  enable: true\n  auto-route: fake-ip\n  outbound-interface: lo\n",
            "tun:\n  enable: true\n  auto-route: false\n",
            "tun:\n  enable: true\n  auto-route: bogus\n  outbound-interface: lo\n",
            // A missing interface: not fatal here, nothing installed.
            "tun:\n  enable: true\n  auto-route: global\n  outbound-interface: no-such-iface-zz9\n",
        ] {
            let p = preinstall_global_route_binding(&raw(yaml), MUT);
            assert!(!p.is_installed() && !p.interface_changed(), "{yaml}");
            assert_eq!(iface(), None, "{yaml}");
        }
        // None → Some(lo) is a change; a second owner of the same
        // interface is not; a non-global candidate leaves it alone.
        let first = preinstall_global_route_binding(&raw(GLOBAL_LO), MUT);
        assert!(first.is_installed() && first.interface_changed());
        assert_eq!(iface().as_deref(), Some("lo"));
        let second = preinstall_global_route_binding(&raw(GLOBAL_LO), MUT);
        assert!(second.is_installed() && !second.interface_changed());
        let fake_ip = preinstall_global_route_binding(
            &raw("tun:\n  enable: true\n  auto-route: fake-ip\n"),
            MUT,
        );
        assert!(!fake_ip.is_installed() && !fake_ip.interface_changed());
        drop(second);
        assert_eq!(iface().as_deref(), Some("lo"), "first owner restored");
        drop(first);
        assert_eq!(iface(), None);
        // `auto-route` unset or `true` selects global scope as well.
        for yaml in [
            "tun:\n  enable: true\n  outbound-interface: lo\n",
            "tun:\n  enable: true\n  auto-route: true\n  outbound-interface: lo\n",
        ] {
            let p = preinstall_global_route_binding(&raw(yaml), MUT);
            assert!(p.is_installed() && p.interface_changed(), "{yaml}");
            assert_eq!(iface().as_deref(), Some("lo"), "{yaml}");
            drop(p);
            assert_eq!(iface(), None, "{yaml}");
        }

        let origin = RecordingOrigin::start();
        let state = test_state(raw("mode: rule\nrules:\n  - MATCH,DIRECT\n"));

        // ── Rejected PUT, nothing running: the rebuild's fetch already
        // runs under the candidate's binding, and the rejection clears it.
        // The binding was a `None → lo` change, yet nothing is flushed: a
        // rejected mutation installs no routes to loop on.
        let nat_key = (
            "127.0.0.1:40000".parse().unwrap(),
            "203.0.113.10:443".parse().unwrap(),
        );
        state.tunnel.inner().nat_table.insert(
            nat_key,
            Arc::new(meow_tunnel::udp::UdpSession::new(
                meow_proxy::RejectAdapter::new(false)
                    .dial_udp(&meow_common::Metadata::default())
                    .await
                    .unwrap(),
                Arc::from("DIRECT"),
            )),
        );
        let listener_flow = state.tunnel.inner().udp_flush_watch();
        let (status, body) = put(&state, &candidate(GLOBAL_LO, &origin, BAD_LISTENERS)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        // The dangling `listeners[].proxy` target is what refuses the
        // candidate — the same admission family as the old shape gate,
        // reached inside the rebuild after the fetch.
        assert!(body.contains("listeners[tp].proxy: 'ghost'"), "{body}");
        assert_eq!(origin.take_seen(), vec![Some("lo".to_string())]);
        assert_eq!(iface(), None, "a rejected PUT must not leave a binding");
        assert!(state.tunnel.inner().nat_table.contains_key(&nat_key));
        assert!(!listener_flow.is_flushed(), "a rejected PUT must not flush");

        // ── Rejected PUT over a running global listener: its binding is
        // back in effect afterwards, and the PUT's own owner is gone.
        let running = meow_listener::OutboundBinding::install(Some("lo")).unwrap();
        let (status, body) = put(&state, &candidate(GLOBAL_LO, &origin, BAD_LISTENERS)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(origin.take_seen(), vec![Some("lo".to_string())]);
        assert_eq!(iface().as_deref(), Some("lo"));
        drop(running);
        assert_eq!(iface(), None, "the rejected PUT's owner must be released");

        // ── Non-global candidates never install (no behaviour change).
        for tun in ["", "tun:\n  enable: true\n  auto-route: fake-ip\n"] {
            let (status, body) = put(&state, &candidate(tun, &origin, BAD_LISTENERS)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(origin.take_seen(), vec![None], "{tun}");
            assert_eq!(iface(), None, "{tun}");
        }

        // ── Accepted global → global restart (`mtu` changed): the binding
        // stays in effect across `stop_tun` → spawn. The spawn then fails
        // (the device name exceeds IFNAMSIZ, so not even root creates a
        // device), `enable` rolls back, and with nothing running the
        // binding is cleared.
        state.raw_config.write().tun = raw(GLOBAL_LO).tun;
        let after_drop = Arc::new(parking_lot::Mutex::new(None));
        let old = OldListener {
            binding: Some(meow_listener::OutboundBinding::install(Some("lo")).unwrap()),
            after_drop: Arc::clone(&after_drop),
        };
        state
            .tunnel
            .set_tun_handle(meow_tunnel::TunHandle {
                task: tokio::spawn(async move {
                    let _old = old;
                    std::future::pending::<()>().await;
                }),
                owner: meow_tunnel::TunOwner::TopLevel,
                core_done: None,
                udp_flows: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            })
            .await;
        let restart =
            format!("{GLOBAL_LO}  mtu: 9000\n  device: meow-name-too-long-for-ifnamsiz\n");
        let (status, body) = put(&state, &candidate(&restart, &origin, "")).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert_eq!(origin.take_seen(), vec![Some("lo".to_string())]);
        assert_eq!(
            *after_drop.lock(),
            Some(Some("lo".to_string())),
            "the old listener's teardown must leave the reload's binding in effect"
        );
        assert!(
            state
                .raw_config
                .read()
                .tun
                .as_ref()
                .is_some_and(|t| !t.enable),
            "the failed spawn rolls `enable` back"
        );
        assert!(!state.tunnel.has_tun());
        assert_eq!(iface(), None, "nothing runs, so nothing stays bound");

        // ── A staged named global-route TUN is next-boot only: no
        // mutation may install its binding, so the rebuild's fetch and
        // every dial before it stay unbound. Startup does take the same
        // document's named arm.
        const NAMED_GLOBAL_LO: &str = "listeners:\n  - name: ntun\n    type: tun\n    \
                                     auto-route: global\n    outbound-interface: lo\n";
        let p = preinstall_global_route_binding(&raw(NAMED_GLOBAL_LO), MUT);
        assert!(!p.is_installed() && !p.interface_changed());
        assert_eq!(iface(), None);
        let p = preinstall_global_route_binding(&raw(NAMED_GLOBAL_LO), PreinstallScope::Startup);
        assert!(p.is_installed() && p.interface_changed());
        assert_eq!(iface().as_deref(), Some("lo"));
        drop(p);
        assert_eq!(iface(), None);
        // While a named TUN runs, even a global `tun:` candidate installs
        // nothing — the running device's binding survives the reconcile.
        // (Admission separately refuses `tun.enable` here; the scope gate
        // is the hard backstop.)
        let running = meow_listener::OutboundBinding::install(Some("lo")).unwrap();
        let p = preinstall_global_route_binding(
            &raw(GLOBAL_LO),
            PreinstallScope::Mutation {
                named_tun_running: true,
            },
        );
        assert!(!p.is_installed());
        assert_eq!(iface().as_deref(), Some("lo"), "running binding untouched");
        drop(p);
        assert_eq!(iface().as_deref(), Some("lo"));
        drop(running);
        assert_eq!(iface(), None);
        // The PUT-level pin: a candidate staging only the named device
        // fetches unbound — the named arm is startup-only.
        let (status, body) = put(&state, &candidate("", &origin, NAMED_GLOBAL_LO)).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert_eq!(origin.take_seen(), vec![None]);
        assert_eq!(iface(), None);
    }
}

/// Lenient static-leaf placeholders are valid forced listener targets:
/// the reference resolves, and the flow dies on the named dead node.
#[cfg(test)]
mod listener_dead_target_tests {
    use super::*;
    use meow_common::{Metadata, Network};
    use tower::ServiceExt as _;

    fn test_state() -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let raw = meow_config::parse_raw_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let meow_config::RebuildResult {
            proxies,
            rules,
            sub_rules,
            dialer_registry,
            ..
        } = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_routing(proxies, rules, sub_rules, dialer_registry);
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: None,
            raw_config: Arc::new(RwLock::new(raw)),
            disk_baseline: Default::default(),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners: vec![],
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            lan_acl_slot: meow_common::new_lan_acl_slot(Arc::new(meow_common::LanAcl::allow_all())),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    async fn put(state: &Arc<AppState>, yaml: &str) -> (StatusCode, String) {
        use base64::Engine as _;
        use http_body_util::BodyExt as _;
        let payload = base64::engine::general_purpose::STANDARD.encode(yaml);
        let resp = create_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/configs")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "payload": payload }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn lenient_put_accepts_listener_bound_to_dead_leaf_and_fails_its_flows_closed() {
        let state = test_state();
        let yaml = concat!(
            "strict: false\n",
            "mode: rule\n",
            "proxies:\n",
            "  - name: ghost\n",
            "    type: bogus\n",
            "listeners:\n",
            "  - name: forced\n",
            "    type: mixed\n",
            "    port: 17895\n",
            "    proxy: ghost\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        );

        let (status, body) = put(&state, yaml).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

        // A declared leaf that cannot build is not dangling: lenient mode
        // binds its name dead so references cannot slide to another egress.
        // Listener forced targets therefore follow the same acceptance
        // contract as rule targets — rejecting the whole reload would let
        // one bad node veto every still-valid listener and route. The
        // fail-closed half is the dials below, not admission.
        let ghost = state
            .tunnel
            .proxy("ghost")
            .expect("the failed static leaf must stay bound");
        assert!(!ghost.alive());
        assert_eq!(ghost.adapter_type(), meow_common::AdapterType::Unavailable);
        assert!(ghost.support_udp());

        let listeners = meow_config::resolve_named_listeners(&state.raw_config.read()).unwrap();
        let route_override = listeners
            .iter()
            .find(|l| l.name == "forced")
            .and_then(|l| l.route_override.as_ref())
            .expect("the committed listener must carry its forced proxy override");
        for network in [Network::Tcp, Network::Udp] {
            let mut metadata = Metadata {
                host: "198.51.100.10".into(),
                dst_port: 443,
                network,
                ..Default::default()
            };
            route_override.apply(&mut metadata);
            let target = state
                .tunnel
                .inner()
                .resolve_proxy_flow(&mut metadata)
                .await
                .expect("a forced listener route always resolves");
            assert_eq!(target.rule_name, "ListenerProxy");
            assert_eq!(
                target.adapter.name(),
                "ghost",
                "{network}: the forced route must stay on the dead node"
            );
            let err = match network {
                Network::Tcp => target
                    .adapter
                    .dial_tcp(&metadata)
                    .await
                    .err()
                    .expect("the dead leaf must refuse TCP")
                    .to_string(),
                Network::Udp => target
                    .adapter
                    .dial_udp(&metadata)
                    .await
                    .err()
                    .expect("the dead leaf must refuse UDP")
                    .to_string(),
            };
            assert!(err.contains("ghost"), "{network}: {err}");
            assert!(err.contains("unavailable"), "{network}: {err}");
        }
    }
}

#[cfg(test)]
mod listener_deps_tests {
    use super::*;

    fn ov(proxy: Option<&str>, rule: Option<&str>) -> NamedListener {
        NamedListener {
            name: "nl".into(),
            spec: meow_config::ListenerSpec::Mixed,
            port: 0,
            listen: "127.0.0.1".into(),
            max_connections: 0,
            route_override: meow_common::InboundRouteOverride::new(proxy, rule),
            routing_mark: None,
            client_acl: None,
        }
    }

    fn raw_with(yaml: &str) -> RawConfig {
        meow_config::parse_raw_yaml(yaml).unwrap()
    }

    fn proxies() -> HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>> {
        HashMap::from([(
            smol_str::SmolStr::from("DIRECT"),
            Arc::new(meow_config::proxy_parser::WrappedProxy::new(Box::new(
                meow_proxy::DirectAdapter::new(),
            ))) as Arc<dyn meow_common::Proxy>,
        )])
    }

    #[test]
    fn candidate_listener_references_must_resolve() {
        let empty = meow_config::sub_rules_parser::SubRuleBlocks::new();
        let providers = HashMap::new();
        // A dangling `proxy:` target fails the candidate itself.
        let raw =
            raw_with("listeners:\n  - name: a\n    type: mixed\n    port: 0\n    proxy: ghost\n");
        let (_s, msg) =
            listener_route_deps_guard(&[], &raw, &proxies(), &empty, &providers).unwrap_err();
        assert!(msg.contains("ghost"), "{msg}");
        // As does a dangling `rule:` block.
        let raw =
            raw_with("listeners:\n  - name: a\n    type: mixed\n    port: 0\n    rule: blk\n");
        let (_s, msg) =
            listener_route_deps_guard(&[], &raw, &proxies(), &empty, &providers).unwrap_err();
        assert!(msg.contains("blk"), "{msg}");
    }

    #[test]
    fn running_listener_deps_survive_candidate_removal() {
        // The PUT removes BOTH the listener and its target — the running
        // inbound still holds the reference, so the publish must refuse.
        let running = vec![ov(Some("DIRECT"), Some("blk"))];
        let raw = raw_with("rules:\n  - MATCH,DIRECT\n");
        let mut blocks = meow_config::sub_rules_parser::SubRuleBlocks::new();
        let (_s, msg) =
            listener_route_deps_guard(&running, &raw, &HashMap::new(), &blocks, &HashMap::new())
                .unwrap_err();
        assert!(msg.contains("DIRECT"), "{msg}");
        // Once the forced proxy resolves, the missing block still refuses.
        let (_s, msg) =
            listener_route_deps_guard(&running, &raw, &proxies(), &blocks, &HashMap::new())
                .unwrap_err();
        assert!(msg.contains("blk"), "{msg}");
        // And with both dependencies present the sweep passes.
        blocks.insert("blk".to_string(), std::sync::Arc::new(vec![]));
        listener_route_deps_guard(&running, &raw, &proxies(), &blocks, &HashMap::new())
            .expect("all dependencies resolve");
    }
}

/// `GET /listeners` for `type: anytls` — every bound address surfaces,
/// user digests and TLS material never do.
#[cfg(test)]
mod anytls_listeners_api_tests {
    use super::*;
    use meow_config::{AnytlsListenerConfig, ListenerBind, ListenerSpec, NamedListener};

    fn test_state(listeners: Vec<NamedListener>) -> Arc<AppState> {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        let raw = meow_config::parse_raw_yaml("mode: rule\nrules:\n  - MATCH,DIRECT\n").unwrap();
        let meow_config::RebuildResult {
            proxies,
            rules,
            sub_rules,
            dialer_registry,
            ..
        } = meow_config::rebuild_from_raw(&raw).unwrap();
        tunnel.update_routing(proxies, rules, sub_rules, dialer_registry);
        Arc::new(AppState {
            tunnel,
            secret: None,
            config_path: None,
            raw_config: Arc::new(RwLock::new(raw)),
            disk_baseline: Default::default(),
            log_tx: broadcast::channel(16).0,
            proxy_providers: Arc::new(DashMap::new()),
            provider_dialer_registry: Default::default(),
            ntp_reconcile: None,
            rule_providers: Arc::new(RwLock::new(HashMap::new())),
            rule_provider_refresh: Default::default(),
            proxy_provider_refresh: Default::default(),
            listeners,
            external_ui: None,
            traffic_feed: TrafficFeed::default(),
            dns_server: Default::default(),
            ui_storage: Default::default(),
            lan_acl_slot: meow_common::new_lan_acl_slot(Arc::new(meow_common::LanAcl::allow_all())),
            listener_gate: None,
            cors: Default::default(),
        })
    }

    fn anytls_listener(addresses: &[(&str, u16)]) -> NamedListener {
        let (listen, port) = addresses[0];
        NamedListener {
            name: "at".into(),
            spec: ListenerSpec::Anytls(AnytlsListenerConfig {
                users: vec![meow_config::AnytlsUser {
                    name: "alice".into(),
                    password_sha256: [0xAB; 32],
                }],
                certificate: Some("-----BEGIN CERTIFICATE-----".into()),
                private_key: Some("-----BEGIN PRIVATE KEY-----".into()),
                allow_insecure: false,
                padding_scheme: None,
                addresses: addresses
                    .iter()
                    .map(|(l, p)| ListenerBind {
                        listen: (*l).to_string(),
                        port: *p,
                    })
                    .collect(),
            }),
            port,
            listen: listen.into(),
            max_connections: 256,
            route_override: None,
            routing_mark: None,
            client_acl: None,
        }
    }

    #[tokio::test]
    async fn listeners_reports_every_anytls_address_and_no_secrets() {
        let state = test_state(vec![anytls_listener(&[("127.0.0.1", 8443), ("::1", 8443)])]);
        let Json(body) = get_listeners(State(state)).await;
        let item = &body[0];
        assert_eq!(item["name"], "at");
        assert_eq!(item["type"], "anytls");
        assert_eq!(item["listen"], "127.0.0.1");
        assert_eq!(item["port"], 8443);
        assert_eq!(
            item["addresses"],
            serde_json::json!([
                {"listen": "127.0.0.1", "port": 8443},
                {"listen": "::1", "port": 8443},
            ])
        );

        // Nothing sensitive may appear — the username/password digest,
        // PEM blocks and the padding scheme are config-only.
        let serialized = body.to_string();
        for secret in [
            "alice",
            "password",
            "sha256",
            "certificate",
            "private",
            "BEGIN",
            "ABABAB",
            "padding",
        ] {
            assert!(
                !serialized.contains(secret),
                "GET /listeners leaked '{secret}': {serialized}"
            );
        }
    }

    #[tokio::test]
    async fn listeners_single_address_anytls_omits_addresses_key() {
        let state = test_state(vec![anytls_listener(&[("0.0.0.0", 9443)])]);
        let Json(body) = get_listeners(State(state)).await;
        let item = &body[0];
        assert_eq!(item["type"], "anytls");
        assert_eq!(item["listen"], "0.0.0.0");
        assert_eq!(item["port"], 9443);
        // `addresses` only disambiguates multi-address entries — a
        // single-address item stays byte-identical to other listeners.
        assert!(item.get("addresses").is_none(), "{item}");
    }

    #[test]
    fn resolve_api_config_path_prefers_current_config_before_home_join() {
        let dir = tempfile::tempdir().unwrap();
        let active = dir.path().join("active.yaml");
        std::fs::write(&active, "mode: rule\n").unwrap();
        let active_str = active.to_string_lossy().into_owned();
        // Exact canonical match succeeds even though `active` is outside home dir.
        let got = resolve_api_config_path(&active_str, Some(&active_str)).unwrap();
        assert_eq!(got, std::fs::canonicalize(&active).unwrap());
        // Sibling file outside home dir is still rejected.
        let sibling = dir.path().join("other.yaml");
        std::fs::write(&sibling, "mode: rule\n").unwrap();
        assert!(resolve_api_config_path(&sibling.to_string_lossy(), Some(&active_str)).is_err());
    }
}
