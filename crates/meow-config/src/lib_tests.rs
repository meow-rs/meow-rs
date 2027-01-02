#[allow(
    unused_imports,
    reason = "re-exports crate root items for extracted test submodules"
)]
use super::*;

#[test]
fn shorthand_tproxy_spec_models_linux_and_non_linux_semantics() {
    assert_eq!(
        shorthand_tproxy_spec(true, true),
        ListenerSpec::TProxy {
            sni: true,
            firewall: false,
            udp: false,
            udp_timeout: 60,
            transparent: true,
        }
    );
    assert_eq!(
        shorthand_tproxy_spec(false, false),
        ListenerSpec::TProxy {
            sni: false,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        }
    );
}

#[cfg(test)]
mod missing_plugin_placeholder_tests {
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    use super::*;

    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    fn raw_gost_node() -> HashMap<String, serde_json::Value> {
        let mut m = HashMap::new();
        m.insert(
            "name".to_string(),
            serde_json::Value::String("s-gost".to_string()),
        );
        m.insert(
            "type".to_string(),
            serde_json::Value::String("ss".to_string()),
        );
        m.insert(
            "server".to_string(),
            serde_json::Value::String("1.2.3.4".to_string()),
        );
        m.insert("port".to_string(), serde_json::Value::from(8388u16));
        m.insert(
            "password".to_string(),
            serde_json::Value::String("p".to_string()),
        );
        m.insert(
            "cipher".to_string(),
            serde_json::Value::String("aes-128-gcm".to_string()),
        );
        m.insert(
            "plugin".to_string(),
            serde_json::Value::String("gost-plugin".to_string()),
        );
        m
    }

    /// Every assertion below is the placeholder contract the compiled-out
    /// `trusttunnel` type already keeps: the node stays bound under its own
    /// name as a permanently dead `Shadowsocks` entry — never dropped, so a
    /// `select` group or explicit reference to it fails the dial instead of
    /// shifting the traffic to a sibling or DIRECT (liveness-checked groups
    /// skip it like any unavailable member) — and its dial reason is the
    /// adapter's "not compiled into this build" error.
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    async fn assert_dead_ss_placeholder(proxy: &Arc<dyn Proxy>) {
        assert!(!proxy.alive(), "a placeholder must never look usable");
        assert_eq!(
            proxy.adapter_type(),
            meow_common::AdapterType::Shadowsocks,
            "a placeholder must keep the node's own type"
        );
        let error = proxy
            .dial_tcp(&meow_common::Metadata::default())
            .await
            .err()
            .expect("a placeholder must fail the dial, not leak it direct")
            .to_string();
        assert!(error.contains(proxy.name()), "{error}");
        assert!(
            error.contains("not compiled into this build"),
            "the placeholder's reason must be the plugin gate error: {error}"
        );
    }

    /// The node keeps its slot instead of warn-dropping — under offline
    /// validate (`-t`) and boot alike, since the arm does not distinguish
    /// them: the whole point is `-t` and boot reading the file identically.
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[tokio::test]
    async fn missing_plugin_node_binds_a_dead_placeholder() {
        let mut proxies = HashMap::new();
        let mut names = std::collections::HashSet::new();
        insert_parsed_leaves(
            &mut proxies,
            &mut names,
            &[raw_gost_node()],
            None,
            false,
            false,
            &meow_proxy::dialer::ProxyRegistry::default(),
            &HashMap::new(),
            None,
            &meow_dns::new_dns_outbound_cell(),
            &meow_common::DirectPolicyCell::new(false, false),
        )
        .unwrap();
        let bound = proxies
            .get("s-gost")
            .expect("a missing-plugin node must stay bound, not dropped");
        assert_dead_ss_placeholder(bound).await;
    }

    /// `strict: true` still hard-errors first — the placeholder arm only
    /// covers lenient parsing, so a bad local file keeps failing loudly.
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[test]
    fn missing_plugin_node_still_hard_errors_under_strict() {
        let mut proxies = HashMap::new();
        let mut names = std::collections::HashSet::new();
        let err = insert_parsed_leaves(
            &mut proxies,
            &mut names,
            &[raw_gost_node()],
            None,
            false,
            true,
            &meow_proxy::dialer::ProxyRegistry::default(),
            &HashMap::new(),
            None,
            &meow_dns::new_dns_outbound_cell(),
            &meow_common::DirectPolicyCell::new(false, false),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("strict mode"),
            "strict must still hard-error: {err}"
        );
    }

    /// End-to-end at `load_config` level: a `select` group listing only the
    /// dead node must keep it selected — dialing through the group fails
    /// with the plugin-gate error instead of sliding to DIRECT. (A
    /// `url-test`/`fallback` group would still skip the dead member by
    /// liveness — the placeholder pins references, not health probes.)
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[tokio::test]
    async fn group_listing_dead_node_cannot_slide_to_direct() {
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "proxies:\n\
            \x20 - name: s-gost\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    \
             password: p\n    cipher: aes-128-gcm\n    plugin: gost-plugin\n\
             proxy-groups:\n\
            \x20 - name: G\n    type: select\n    proxies: [s-gost]\n\
             rules:\n  - MATCH,G\n",
        )
        .unwrap();
        let config = build_config(raw, None)
            .await
            .expect("a missing-plugin node must not reject the config");
        let group = config
            .proxies
            .get("G")
            .expect("group G must build around the dead node");
        let err = group
            .dial_tcp(&meow_common::Metadata::default())
            .await
            .err()
            .expect("a dial through G must fail — never fall back to DIRECT");
        assert!(
            err.to_string().contains("not compiled into this build"),
            "the group dial must surface the plugin-gate reason: {err}"
        );
    }

    /// `meow -t` rejects even the compiled-out-plugin terminal parse
    /// failure: runtime may bind the node dead, but a validation-only pass
    /// must not bless a document meow cannot construct. The flag is
    /// process-global and never reset, so the assertion runs in a child
    /// process.
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[test]
    fn offline_validate_rejects_the_terminal_node_failure() {
        const CHILD: &str = "MEOW_OFFLINE_PLACEHOLDER_CHILD";
        if std::env::var_os(CHILD).is_some() {
            crate::set_offline_validate(true);
            let rt = tokio::runtime::Runtime::new().unwrap();
            let raw: raw::RawConfig = serde_saphyr::from_str(
                "proxies:\n\
                \x20 - name: s-gost\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    \
                 password: p\n    cipher: aes-128-gcm\n    plugin: gost-plugin\n\
                 rules:\n  - MATCH,s-gost\n",
            )
            .unwrap();
            let err = rt
                .block_on(build_config(raw, None))
                .err()
                .expect("offline validate must reject the terminal node failure")
                .to_string();
            assert!(err.contains("s-gost"), "{err}");
            assert!(err.contains("not compiled into this build"), "{err}");
            assert!(!err.contains("password: p"), "{err}");
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg("missing_plugin_placeholder_tests::offline_validate_rejects_the_terminal_node_failure")
            .arg("--nocapture")
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success(), "child gate run failed: {status:?}");
    }

    /// An explicit `MATCH,<node>` rule is the other reference a dead
    /// placeholder must pin: the name resolves to the bound entry, so the
    /// dial fails with the plugin-gate error instead of the rule pointing
    /// at nothing — the same contract `select` gets above.
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[tokio::test]
    async fn match_rule_to_dead_node_still_fails_the_dial() {
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "proxies:\n\
            \x20 - name: s-gost\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    \
             password: p\n    cipher: aes-128-gcm\n    plugin: gost-plugin\n\
             rules:\n  - MATCH,s-gost\n",
        )
        .unwrap();
        let config = build_config(raw, None)
            .await
            .expect("a missing-plugin node must not reject the config");
        let bound = config
            .proxies
            .get("s-gost")
            .expect("the MATCH target must stay bound, not vanish");
        assert_dead_ss_placeholder(bound).await;
    }

    /// A `dialer-proxy:` edge on a missing-plugin node must NOT be wrapped
    /// in `DialerProxyAdapter`: that wrapper reports `support_udp() ==
    /// false`, hiding `UnavailableAdapter`'s `true` guard that keeps a UDP
    /// rule from sliding to DIRECT. The node is dead either way, so the
    /// chain adds nothing for TCP — the placeholder stays as it is.
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[tokio::test]
    async fn missing_plugin_node_with_dialer_proxy_keeps_the_udp_guard() {
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "proxies:\n\
            \x20 - name: front\n    type: direct\n    udp: true\n\
            \x20 - name: s-gost\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    \
             password: p\n    cipher: aes-128-gcm\n    plugin: gost-plugin\n    \
             dialer-proxy: front\n\
             rules:\n  - MATCH,s-gost\n",
        )
        .unwrap();
        let config = build_config(raw, None)
            .await
            .expect("a missing-plugin node must not reject the config");
        let bound = config
            .proxies
            .get("s-gost")
            .expect("the node must stay bound, not dropped");
        assert!(
            bound.support_udp(),
            "the UDP guard must survive — a DialerProxyAdapter wrap reports false"
        );
        assert_dead_ss_placeholder(bound).await;
    }

    /// A same-named unparseable duplicate must not shadow the live entry
    /// that came first — upstream dropped it, so it could never displace a
    /// working node; the placeholder fills only an empty slot. (A live
    /// duplicate still replaces an earlier placeholder, via the normal
    /// insert — and the placeholder set must forget the name so a later
    /// same-named edged block wraps it normally.)
    #[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
    #[test]
    fn placeholder_duplicate_never_shadows_a_live_binding() {
        let raw_direct_dup = || {
            HashMap::from([
                (
                    "name".to_string(),
                    serde_json::Value::String("dup".to_string()),
                ),
                (
                    "type".to_string(),
                    serde_json::Value::String("direct".to_string()),
                ),
            ])
        };
        let raw_dead_dup = || {
            let mut dead = raw_gost_node();
            dead.insert(
                "name".to_string(),
                serde_json::Value::String("dup".to_string()),
            );
            dead
        };

        let mut proxies = HashMap::new();
        let mut names = std::collections::HashSet::new();
        let placeholders = insert_parsed_leaves(
            &mut proxies,
            &mut names,
            &[raw_direct_dup(), raw_dead_dup()],
            None,
            false,
            false,
            &meow_proxy::dialer::ProxyRegistry::default(),
            &HashMap::new(),
            None,
            &meow_dns::new_dns_outbound_cell(),
            &meow_common::DirectPolicyCell::new(false, false),
        )
        .unwrap();
        assert_eq!(
            proxies["dup"].adapter_type(),
            meow_common::AdapterType::Direct,
            "the earlier live binding must survive the unparseable duplicate"
        );
        assert!(
            !placeholders.contains("dup"),
            "a live-bound name must not read as a placeholder"
        );

        // The reverse order — placeholder first, live block second — keeps
        // last-wins for the live entry and unmarks the name.
        let mut proxies = HashMap::new();
        let mut names = std::collections::HashSet::new();
        let placeholders = insert_parsed_leaves(
            &mut proxies,
            &mut names,
            &[raw_dead_dup(), raw_direct_dup()],
            None,
            false,
            false,
            &meow_proxy::dialer::ProxyRegistry::default(),
            &HashMap::new(),
            None,
            &meow_dns::new_dns_outbound_cell(),
            &meow_common::DirectPolicyCell::new(false, false),
        )
        .unwrap();
        assert_eq!(
            proxies["dup"].adapter_type(),
            meow_common::AdapterType::Direct,
            "a live duplicate still replaces an earlier placeholder"
        );
        assert!(
            !placeholders.contains("dup"),
            "the replaced name must not read as a placeholder"
        );
    }
}

#[cfg(test)]
mod dialer_proxy_tests {
    use super::*;

    /// TCP listener that accepts-and-drops, counting connections — the
    /// observable for "which address did the dial physically contact".
    async fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });
        (port, count)
    }

    fn hits(counter: &std::sync::atomic::AtomicUsize) -> usize {
        counter.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn simple_proxy(name: &str) -> Arc<dyn Proxy> {
        // A bare DIRECT adapter is enough; we only assert on registry identity.
        let direct = meow_proxy::DirectAdapter::new();
        let _ = name; // name comes from the map key, not the adapter
        Arc::new(proxy_parser::WrappedProxy::new(Box::new(direct)))
    }

    fn raw_proxy(name: &str, dialer: Option<&str>) -> HashMap<String, serde_json::Value> {
        let mut m = HashMap::new();
        m.insert(
            "name".to_string(),
            serde_json::Value::String(name.to_string()),
        );
        m.insert(
            "type".to_string(),
            serde_json::Value::String("direct".to_string()),
        );
        if let Some(d) = dialer {
            m.insert(
                "dialer-proxy".to_string(),
                serde_json::Value::String(d.to_string()),
            );
        }
        m
    }

    fn registry(names: &[&str]) -> HashMap<SmolStr, Arc<dyn Proxy>> {
        names
            .iter()
            .map(|n| (SmolStr::from(*n), simple_proxy(n)))
            .collect()
    }

    /// True when the registry entry for `name` was replaced (wrapped) relative
    /// to `before`.
    fn was_wrapped(
        before: &HashMap<SmolStr, Arc<dyn Proxy>>,
        after: &HashMap<SmolStr, Arc<dyn Proxy>>,
        name: &str,
    ) -> bool {
        let b = before.get(name).expect("present before");
        let a = after.get(name).expect("present after");
        !Arc::ptr_eq(b, a)
    }

    /// Run the dialer pipeline against a fresh by-name registry and publish it
    /// on success, the way `rebuild_from_raw_impl` does — without the publish
    /// the chained adapters cannot resolve their front hop at dial time.
    ///
    /// Returns the registry: `DialerTarget`s hold it weakly (issue #533), so a
    /// test that actually dials must keep the handle alive for the duration.
    fn apply_chains(
        proxies: &mut HashMap<SmolStr, Arc<dyn Proxy>>,
        raw_proxies: &[HashMap<String, serde_json::Value>],
    ) -> Result<meow_proxy::dialer::ProxyRegistry, anyhow::Error> {
        apply_chains_with_groups(proxies, raw_proxies, &[])
    }

    /// Same as [`apply_chains`] but with declared `proxy-groups`, so tests can
    /// exercise group-valued dialers and the membership cycle check. Stands in
    /// for the group build by giving every declared group a registry entry —
    /// the cycle check models declared membership, so what the entry *is*
    /// does not matter, only that it exists.
    ///
    /// Mirrors `build_proxy_layer`'s order — collect the edges, single-parse
    /// the leaves with them, validate targets, then stub groups and run the
    /// membership-cycle check — minus the real group construction.
    fn apply_chains_with_groups(
        proxies: &mut HashMap<SmolStr, Arc<dyn Proxy>>,
        raw_proxies: &[HashMap<String, serde_json::Value>],
        raw_groups: &[raw::RawProxyGroup],
    ) -> Result<meow_proxy::dialer::ProxyRegistry, anyhow::Error> {
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let edges = collect_dialer_edges(raw_proxies, false)?;
        let mut static_proxy_names = std::collections::HashSet::new();
        let dns_cell = meow_dns::new_dns_outbound_cell();
        let loopback_cell = meow_common::DirectPolicyCell::default();
        insert_parsed_leaves(
            proxies,
            &mut static_proxy_names,
            raw_proxies,
            None,
            true,
            false,
            &registry,
            &edges.by_index,
            None,
            &dns_cell,
            &loopback_cell,
        )?;
        apply_dialer_proxies_validate(proxies, &edges.declared, raw_groups)?;
        for group in raw_groups {
            proxies
                .entry(SmolStr::from(group.name.as_str()))
                .or_insert_with(|| simple_proxy(&group.name));
        }
        let global_auto_created = !proxies.contains_key("GLOBAL");
        let include_all_proxy_names = raw_proxies
            .iter()
            .filter_map(|proxy| proxy.get("name").and_then(serde_json::Value::as_str))
            .map(SmolStr::from)
            .collect();
        reject_group_membership_cycles(
            &edges.declared,
            raw_groups,
            proxies,
            &include_all_proxy_names,
            global_auto_created,
        )?;
        registry.publish(Arc::new(proxies.clone()));
        Ok(registry)
    }

    /// The original #533 bug was a strong `registry → snapshot → adapter →
    /// registry` cycle: every rebuild leaked the whole prior route table.
    /// A dropped build must now free the cell — under the old edge the
    /// adapter's strong `Arc` kept the cell alive, so this upgrade would
    /// stay `Some` forever.
    #[test]
    fn dropped_build_leaves_no_registry_cycle() {
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "proxies:\n  - name: A\n    type: direct\n    dialer-proxy: B\n  - name: B\n    type: direct\n",
        )
        .unwrap();
        let result = rebuild_from_raw(&raw).unwrap();
        let weak = result.dialer_registry.downgrade();
        let proxies = result.proxies;
        drop(proxies);
        drop(result.dialer_registry);
        assert!(
            weak.upgrade().is_none(),
            "a strong adapter->registry edge would pin the dead generation"
        );
    }

    /// Startup's two-pass build shares one registry cell (issue #533): a
    /// `DialerTarget` bound by pass-1 resolves the *latest* published
    /// snapshot, which is what lets pass-1 adapters retained by DNS
    /// `#PROXY` nameservers and provider fetch contexts keep working.
    #[test]
    fn shared_registry_republishes_the_latest_snapshot() {
        let reg = meow_proxy::dialer::ProxyRegistry::default();
        let target = meow_proxy::dialer::DialerTarget::new("B", &reg);

        reg.publish(Arc::new(registry(&["B"])));
        let gen1 = target.resolve().expect("gen-1 published");
        reg.publish(Arc::new(registry(&["B", "C"])));
        let gen2 = target.resolve().expect("gen-2 republished");
        assert!(
            !Arc::ptr_eq(&gen1, &gen2),
            "republish must hand out the new generation's adapter"
        );
        assert!(
            target.name() == "B" && reg.downgrade().upgrade().is_some(),
            "the handle stays live while retained"
        );
    }

    /// Issue #533 item 2: the pre-registry payload prefetch resolves `proxy:`
    /// download names against the full proxy layer — `dialer-proxy` chains
    /// and groups included — built by the same `build_proxy_layer` the
    /// runtime publishes. Before this, the named node was re-parsed bare and
    /// the fetch bypassed the configured front hop entirely (silent egress).
    /// The observable is which listener the dial physically contacts.
    #[cfg(all(feature = "ss", feature = "trojan"))]
    #[tokio::test]
    async fn prefetch_map_dials_through_the_chain() {
        async fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = Arc::clone(&count);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    drop(stream);
                }
            });
            (port, count)
        }
        let (port_a, a_hits) = counting_listener().await;
        let (port_b, b_hits) = counting_listener().await;
        let (port_c, c_hits) = counting_listener().await;

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "proxies:\n\
             \x20 - name: A\n    type: trojan\n    server: 127.0.0.1\n    port: {port_a}\n    \
             password: x\n    dialer-proxy: B\n\
             \x20 - name: B\n    type: trojan\n    server: 127.0.0.1\n    port: {port_b}\n    \
             password: x\n\
             \x20 - name: C\n    type: trojan\n    server: 127.0.0.1\n    port: {port_c}\n    \
             password: x\n    dialer-proxy: G\n\
             proxy-groups:\n\
             \x20 - name: G\n    type: select\n    proxies: [B]\n"
        ))
        .unwrap();

        let providers = HashMap::new();
        let mini = prefetch_proxy_map(
            &raw,
            &providers,
            None,
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
        )
        .expect("layer builds")
        .expect("proxies configured");
        let metadata = meow_common::Metadata {
            network: meow_common::Network::Tcp,
            host: "example.invalid".into(),
            dst_port: 443,
            ..Default::default()
        };

        // A dials through B: B's listener is contacted, A's own is not.
        let _ = mini.map["A"].dial_tcp(&metadata).await;
        assert!(b_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        assert_eq!(a_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // C's front hop is group G (selecting B) — the prefetch layer
        // resolves it exactly as the runtime registry would, so the dial
        // still lands on B rather than failing closed or touching C.
        let before = b_hits.load(std::sync::atomic::Ordering::SeqCst);
        let _ = mini.map["C"].dial_tcp(&metadata).await;
        assert!(b_hits.load(std::sync::atomic::Ordering::SeqCst) > before);
        assert_eq!(c_hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A `MATCH,<group>` geodata egress resolves to the group adapter as
    /// built — dialing it lands on the selector's persisted choice, or the
    /// first member when the store holds nothing (D1: `map.get` is the
    /// whole answer, no leaf-stripping). The observable is which member's
    /// listener the dial physically contacts.
    #[cfg(all(feature = "ss", feature = "trojan"))]
    #[tokio::test]
    async fn geodata_match_group_dials_persisted_selection() {
        let (port_b1, b1_hits) = counting_listener().await;
        let (port_b2, b2_hits) = counting_listener().await;

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "proxies:\n\
             \x20 - name: B1\n    type: trojan\n    server: 127.0.0.1\n    port: {port_b1}\n    \
             password: x\n\
             \x20 - name: B2\n    type: trojan\n    server: 127.0.0.1\n    port: {port_b2}\n    \
             password: x\n\
             proxy-groups:\n\
             \x20 - name: G\n    type: select\n    proxies: [B1, B2]\n\
             rules:\n  - MATCH,G\n"
        ))
        .unwrap();
        let providers = HashMap::new();
        let metadata = meow_common::Metadata {
            network: meow_common::Network::Tcp,
            host: "example.invalid".into(),
            dst_port: 443,
            ..Default::default()
        };

        // Persisted choice `B2` primes the group at build — the resolved
        // download proxy dials B2, never B1.
        let dir = tempfile::tempdir().unwrap();
        let store = meow_proxy::SelectorStore::open(dir.path().join("sel.json"));
        store.set("G", "B2");
        let writer = meow_proxy::SelectorWriter::standalone(store);
        let layer = prefetch_proxy_map(
            &raw,
            &providers,
            Some(&writer),
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
        )
        .expect("layer builds")
        .expect("proxies configured");
        let geo = geodata::parse_geodata(&raw).unwrap();
        let GeodataEgress::Proxy {
            proxy: resolved, ..
        } = super::resolve_geodata_egress(
            &raw,
            &geo,
            TunnelMode::Rule,
            &layer.map,
            &std::collections::HashSet::new(),
        )
        else {
            panic!("MATCH target resolves");
        };
        let _ = resolved.dial_tcp(&metadata).await;
        assert!(
            hits(&b2_hits) >= 1,
            "persisted selection B2 must answer the dial"
        );
        assert_eq!(hits(&b1_hits), 0, "B1 must not be contacted");

        // A fresh store → the group falls back to its first member.
        let empty_dir = tempfile::tempdir().unwrap();
        let empty_store = meow_proxy::SelectorStore::open(empty_dir.path().join("sel.json"));
        let empty_writer = meow_proxy::SelectorWriter::standalone(empty_store);
        let layer = prefetch_proxy_map(
            &raw,
            &providers,
            Some(&empty_writer),
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
        )
        .expect("layer builds")
        .expect("proxies configured");
        let geo = geodata::parse_geodata(&raw).unwrap();
        let GeodataEgress::Proxy {
            proxy: resolved, ..
        } = super::resolve_geodata_egress(
            &raw,
            &geo,
            TunnelMode::Rule,
            &layer.map,
            &std::collections::HashSet::new(),
        )
        else {
            panic!("MATCH target resolves");
        };
        let _ = resolved.dial_tcp(&metadata).await;
        assert!(
            hits(&b1_hits) >= 1,
            "no persisted choice → first member B1 answers"
        );
    }

    /// The prefetch layer is only built when a startup fetch could ride it:
    /// any non-inline provider (http fetch, or a file payload hiding geo
    /// references) forces it on; otherwise it hinges on geodata the rules
    /// actually need being absent.
    #[test]
    fn prefetch_layer_gate_tracks_real_need() {
        let geo = GeoDataConfig::default();
        let one_proxy = "proxies:\n  - {name: p, type: direct}\n";
        let no_providers: raw::RawConfig = serde_saphyr::from_str(one_proxy).unwrap();

        // Fetchable provider → build it even with no geo references.
        let with_http: raw::RawConfig = serde_saphyr::from_str(&format!(
            "{one_proxy}rule-providers:\n  rs:\n    type: http\n    behavior: domain\n    url: http://x/y\n    path: ./rs.yaml"
        ))
        .unwrap();
        assert!(prefetch_proxy_layer_needed(&with_http, &geo));

        // A `file` provider counts too — its payload can carry geo keys the
        // raw scan cannot see yet.
        let with_file: raw::RawConfig = serde_saphyr::from_str(&format!(
            "{one_proxy}rule-providers:\n  rs:\n    type: file\n    behavior: domain\n    path: ./rs.yaml"
        ))
        .unwrap();
        assert!(prefetch_proxy_layer_needed(&with_file, &geo));

        // Inline-only, rules free of geo references → nothing to fetch.
        let inline_only: raw::RawConfig = serde_saphyr::from_str(&format!(
            "{one_proxy}rule-providers:\n  rs:\n    type: inline\n    behavior: domain\n    payload: ['.example.com']"
        ))
        .unwrap();
        assert!(!prefetch_proxy_layer_needed(&inline_only, &geo));
        assert!(!prefetch_proxy_layer_needed(&no_providers, &geo));

        // No `proxies:` at all → the layer can never exist.
        let empty_proxies: raw::RawConfig = serde_saphyr::from_str(
            "rule-providers:\n  rs:\n    type: http\n    behavior: domain\n    url: http://x/y\n    path: ./rs.yaml",
        )
        .unwrap();
        assert!(!prefetch_proxy_layer_needed(&empty_proxies, &geo));

        // Inline-only but a GEOIP rule with a missing DB → the geodata
        // download needs the layer.
        let dir = tempfile::tempdir().unwrap();
        let missing_mmdb = GeoDataConfig {
            mmdb_path: Some(dir.path().join("absent.mmdb")),
            ..geo.clone()
        };
        let geoip_rules: raw::RawConfig = serde_saphyr::from_str(&format!(
            "{one_proxy}rule-providers:\n  rs:\n    type: inline\n    behavior: domain\n    payload: ['.example.com']\n\
             rules:\n  - GEOIP,CN,DIRECT"
        ))
        .unwrap();
        assert!(prefetch_proxy_layer_needed(&geoip_rules, &missing_mmdb));

        // Same rules with the DB present → nothing downloads → no layer.
        let present = dir.path().join("geoip.mmdb");
        std::fs::write(&present, b"x").unwrap();
        let present_mmdb = GeoDataConfig {
            mmdb_path: Some(present),
            ..geo
        };
        assert!(!prefetch_proxy_layer_needed(&geoip_rules, &present_mmdb));
    }

    /// Issue #974 — a config with no `proxies:` but provider-fed
    /// `proxy-groups:` still owns a prefetch layer: `geodata.proxy`
    /// naming the group must resolve. Selecting a provider's rematch
    /// leaf then fails the dial loudly (`direct_fallback: false`)
    /// instead of the download silently egressing direct off an
    /// unresolved map.
    #[tokio::test]
    async fn prefetch_layer_resolves_group_egress_without_proxies() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - { name: inspect, type: rematch, target-rematch-name: stage1 }\n",
        )
        .unwrap();
        let def: raw::RawProxyProvider = serde_saphyr::from_str(&format!(
            "type: file\npath: '{}'",
            dir.path().join("nodes.yaml").display()
        ))
        .unwrap();
        let provider = ProxyProvider::new(
            "p",
            &def,
            Some(dir.path()),
            false,
            false,
            Default::default(),
        )
        .unwrap();
        provider.refresh().await.unwrap();
        let providers: HashMap<String, Arc<ProxyProvider>> =
            [("p".to_string(), Arc::new(provider))]
                .into_iter()
                .collect();

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "geodata:\n  mmdb-path: '{}'\n  proxy: G\n\
             proxy-groups:\n  - {{ name: G, type: select, use: [p] }}\n\
             rules:\n  - GEOIP,CN,DIRECT",
            dir.path().join("absent.mmdb").display()
        ))
        .unwrap();
        let geo = geodata::parse_geodata_with_base(&raw, Some(dir.path())).unwrap();
        assert!(
            prefetch_proxy_layer_needed(&raw, &geo),
            "groups alone must not short-circuit the layer"
        );

        let layer = prefetch_proxy_map(
            &raw,
            &providers,
            None,
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
        )
        .expect("layer builds")
        .expect("provider-fed groups produce a layer");
        let GeodataEgress::Proxy {
            proxy,
            direct_fallback,
        } = super::resolve_geodata_egress(
            &raw,
            &geo,
            TunnelMode::Rule,
            &layer.map,
            &std::collections::HashSet::new(),
        )
        else {
            panic!("explicit geodata.proxy must resolve to the group");
        };
        assert!(
            !direct_fallback,
            "an explicit geodata.proxy never falls back"
        );
        assert_eq!(proxy.name(), "G", "the egress binds the named group");

        // The group selects the provider's rematch leaf — the dial must
        // fail loudly rather than carry the download anywhere, and the
        // failure must be *that* one: a rematch has no socket to open.
        // Bare `is_err()` would also pass on an unrelated dial error.
        let metadata = meow_common::Metadata {
            network: meow_common::Network::Tcp,
            host: "example.invalid".into(),
            dst_port: 443,
            ..Default::default()
        };
        let err = proxy
            .dial_tcp(&metadata)
            .await
            .err()
            .expect("a rematch leaf owns no socket to dial with");
        let msg = err.to_string();
        assert!(
            msg.contains("control outbound") && msg.contains("inspect"),
            "the group dialled the provider's rematch leaf and it failed \
             as a control node: {msg}"
        );
    }

    /// A provider node's `dialer-proxy` binds the provider's registry
    /// cell, not the prefetch layer's own: the publish must reach that
    /// cell too or the node's front hop resolves to nothing and a fetch
    /// through it cannot dial (issue #974 review). The fetch itself
    /// fails — the counting listener accepts then drops — but the TCP
    /// connect to B proves `pn` dialled its front hop.
    #[cfg(all(feature = "ss", feature = "trojan"))]
    #[tokio::test]
    async fn prefetch_layer_resolves_provider_node_front_hops() {
        let (port_b, b_hits) = counting_listener().await;

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - { name: pn, type: trojan, server: 127.0.0.1, port: 9, \
             password: x, dialer-proxy: B }\n",
        )
        .unwrap();
        let def: raw::RawProxyProvider = serde_saphyr::from_str(&format!(
            "type: file\npath: '{}'",
            dir.path().join("nodes.yaml").display()
        ))
        .unwrap();
        let provider_registry = meow_proxy::dialer::ProxyRegistry::default();
        let provider = ProxyProvider::new(
            "p",
            &def,
            Some(dir.path()),
            false,
            false,
            provider_registry.clone(),
        )
        .unwrap();
        provider.refresh().await.unwrap();
        let providers: HashMap<String, Arc<ProxyProvider>> =
            [("p".to_string(), Arc::new(provider))]
                .into_iter()
                .collect();

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "proxies:\n\
             \x20 - {{ name: B, type: trojan, server: 127.0.0.1, port: {port_b}, password: x }}\n\
             proxy-groups:\n  - {{ name: G, type: select, use: [p] }}\n\
             rule-providers:\n\
             \x20 rs:\n    type: http\n    behavior: domain\n    \
             url: http://127.0.0.1:9/rs.yaml\n    path: ./rs.yaml\n    proxy: G\n"
        ))
        .unwrap();

        let layer = prefetch_proxy_map(
            &raw,
            &providers,
            None,
            &provider_registry,
            &meow_dns::new_dns_outbound_cell(),
        )
        .expect("layer builds")
        .expect("proxies configured");
        let payloads =
            prefetch_rule_provider_payloads_async(&raw, None, Some(Arc::new(layer))).await;
        assert_eq!(
            payloads.iter().count(),
            0,
            "the counting listener accepts then drops — the fetch ran and got nothing"
        );
        assert!(
            hits(&b_hits) >= 1,
            "the provider node's dialer-proxy front resolves via the prefetch publish"
        );
    }

    /// End-to-end wiring: a provider's `proxy:` key resolves through the
    /// shared prefetch layer, so its HTTP fetch dials the chained front
    /// hop rather than the leaf's own (or a direct) egress.
    #[cfg(all(feature = "ss", feature = "trojan"))]
    #[tokio::test]
    async fn prefetch_payloads_fetch_rides_the_chain() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b_port = listener.local_addr().unwrap().port();
        let b_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&b_hits);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "proxies:\n\
             \x20 - name: A\n    type: trojan\n    server: 127.0.0.1\n    port: 9\n    \
             password: x\n    dialer-proxy: B\n\
             \x20 - name: B\n    type: trojan\n    server: 127.0.0.1\n    port: {b_port}\n    \
             password: x\n\
             rule-providers:\n\
             \x20 rs:\n    type: http\n    behavior: domain\n    \
             url: http://127.0.0.1:9/rs.yaml\n    path: ./rs.yaml\n    proxy: A\n"
        ))
        .unwrap();

        let providers = HashMap::new();
        let layer = Arc::new(
            prefetch_proxy_map(
                &raw,
                &providers,
                None,
                &Default::default(),
                &meow_dns::new_dns_outbound_cell(),
            )
            .expect("layer builds")
            .expect("proxies configured"),
        );
        // The fetch itself fails — the counting listener accepts then drops
        // — but the TCP connect to B proves `proxy: A` dialled its front hop.
        let payloads = prefetch_rule_provider_payloads_async(&raw, None, Some(layer)).await;
        assert_eq!(payloads.iter().count(), 0, "no payload was acquired");
        assert!(b_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }

    /// A provider *without* `proxy:` rides the prefetch layer through the
    /// default download proxy — `first_named_proxy` resolves `proxies[0]`
    /// inside the layer, so the fetch still dials A's chained front hop B.
    /// Reverting the default to a bare re-parse (or never building the
    /// layer) would dial A's own listener or the provider URL direct.
    #[cfg(all(feature = "ss", feature = "trojan"))]
    #[tokio::test]
    async fn build_config_prefetch_default_rides_the_chain() {
        let (port_a, a_hits) = counting_listener().await;
        let (port_b, b_hits) = counting_listener().await;
        let (port_u, u_hits) = counting_listener().await;

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "proxies:\n\
             \x20 - name: A\n    type: trojan\n    server: 127.0.0.1\n    port: {port_a}\n    \
             password: x\n    dialer-proxy: B\n\
             \x20 - name: B\n    type: trojan\n    server: 127.0.0.1\n    port: {port_b}\n    \
             password: x\n\
             rule-providers:\n\
             \x20 rs:\n    type: http\n    behavior: domain\n    \
             url: http://127.0.0.1:{port_u}/rs.yaml\n    path: ./rs.yaml\n"
        ))
        .unwrap();

        // Every fetch fails (listeners accept-then-drop), and provider load
        // failures warn-and-skip — the config itself still builds.
        build_config(raw, None)
            .await
            .expect("config builds despite failed provider fetch");

        assert!(
            hits(&b_hits) >= 1,
            "the prefetch fetch must reach A's front hop B"
        );
        assert_eq!(
            hits(&a_hits),
            0,
            "a bare adapter would dial A's own listener"
        );
        assert_eq!(
            hits(&u_hits),
            0,
            "no fetch may reach the provider URL listener directly"
        );
    }

    /// A proxy layer the real build would reject must abort `build_config`
    /// BEFORE any provider fetch can egress — swallowing the layer error
    /// and continuing with a partial map would leak one direct fetch.
    #[tokio::test]
    async fn rejected_layer_fails_before_any_fetch() {
        let (port_u, u_hits) = counting_listener().await;

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "proxies:\n\
             \x20 - name: A\n    type: trojan\n    server: 127.0.0.1\n    port: 9\n    \
             password: x\n    dialer-proxy: ghost\n\
             rule-providers:\n\
             \x20 rs:\n    type: http\n    behavior: domain\n    \
             url: http://127.0.0.1:{port_u}/rs.yaml\n    path: ./rs.yaml\n"
        ))
        .unwrap();

        assert!(
            build_config(raw, None).await.is_err(),
            "an unknown dialer target rejects the prefetch layer"
        );
        assert_eq!(
            hits(&u_hits),
            0,
            "no fetch may egress before the config's proxy layer validates"
        );
    }

    /// `ensure_geodata` downloads missing DBs through the same prefetch
    /// layer — dropping its `prefetch` argument would fetch the MMDB URL
    /// direct-first, and a bare re-parse would hit A's own listener, not
    /// B's. A `dialer-proxy` chain is a deliberate egress, so its failed
    /// dial is never retried direct (#800 review): the URL listener sees no
    /// hit at all.
    #[cfg(all(feature = "ss", feature = "trojan"))]
    #[tokio::test]
    async fn geodata_download_rides_the_chain() {
        let (port_a, a_hits) = counting_listener().await;
        let (port_b, b_hits) = counting_listener().await;
        let (port_u, u_hits) = counting_listener().await;
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.mmdb");

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "proxies:\n\
             \x20 - name: A\n    type: trojan\n    server: 127.0.0.1\n    port: {port_a}\n    \
             password: x\n    dialer-proxy: B\n\
             \x20 - name: B\n    type: trojan\n    server: 127.0.0.1\n    port: {port_b}\n    \
             password: x\n\
             geodata:\n\
             \x20 mmdb-path: {}\n\
             \x20 url:\n        mmdb: http://127.0.0.1:{port_u}/x.mmdb\n\
             rules:\n  - GEOIP,CN,DIRECT\n",
            missing.display()
        ))
        .unwrap();

        // The chain dial fails (B drops the conn) and the parser-context
        // build hard-errors on the still-missing MMDB — only the dial
        // observables matter here.
        let _ = build_config(raw, Some(dir.path())).await;
        assert!(
            hits(&b_hits) >= 1,
            "the geodata download must reach A's front hop B first"
        );
        assert_eq!(
            hits(&a_hits),
            0,
            "a bare adapter would dial A's own listener"
        );
        assert_eq!(
            hits(&u_hits),
            0,
            "a failed chain dial must not fall back to a direct fetch"
        );
    }

    #[test]
    fn wraps_proxy_with_dialer() {
        let mut proxies = registry(&["A", "fast"]);
        let before = proxies.clone();
        apply_chains(&mut proxies, &[raw_proxy("A", Some("fast"))]).expect("valid chain applies");
        assert!(was_wrapped(&before, &proxies, "A"));
        assert!(!was_wrapped(&before, &proxies, "fast"));
    }

    /// A self-referencing dialer is rejected during edge collection — before
    /// any leaf is built — in *both* modes. Lenient never warn-skipped it even
    /// in the old pass: keeping the node unchained would dial past the chain
    /// the config asked for (Class A, ADR-0002).
    #[test]
    fn self_reference_is_a_config_error() {
        let mut proxies = registry(&["A"]);
        let before = proxies.clone();
        let err = apply_chains(&mut proxies, &[raw_proxy("A", Some("A"))])
            .expect_err("a self-referencing dialer must not silently dial direct");
        assert!(
            err.to_string().contains("points to itself"),
            "unexpected: {err}"
        );
        assert!(!was_wrapped(&before, &proxies, "A"));

        // Strict bails at the same collection stage.
        let err = collect_dialer_edges(&[raw_proxy("A", Some("A"))], true)
            .err()
            .expect("strict mode rejects a self-reference at edge collection");
        assert!(
            err.to_string().contains("points to itself"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn missing_dialer_is_a_config_error() {
        let mut proxies = registry(&["A"]);
        let err = apply_chains(&mut proxies, &[raw_proxy("A", Some("ghost"))])
            .expect_err("an unknown dialer must not silently dial direct");
        assert!(err.to_string().contains("not found"), "unexpected: {err}");
        // The leaf pass may already have wrapped A's entry in-flight — the
        // single-parse stage runs before target validation by design — but
        // the build is discarded with the error, so the wrap never ships.
    }

    #[test]
    fn cycle_is_a_config_error() {
        let mut proxies = registry(&["A", "B"]);
        let before = proxies.clone();
        let err = apply_chains(
            &mut proxies,
            &[raw_proxy("A", Some("B")), raw_proxy("B", Some("A"))],
        )
        .expect_err("a dialer cycle must not silently dial direct");
        assert!(err.to_string().contains("cycle"), "unexpected: {err}");
        assert!(!was_wrapped(&before, &proxies, "A"));
        assert!(!was_wrapped(&before, &proxies, "B"));
    }

    /// A cycle that only *some* of the edges sit on still has to be rejected:
    /// late binding recurses through the whole chain, so `A` feeding `B <-> C`
    /// never terminates either.
    #[test]
    fn chain_feeding_a_cycle_is_a_config_error() {
        let mut proxies = registry(&["A", "B", "C"]);
        let before = proxies.clone();
        let err = apply_chains(
            &mut proxies,
            &[
                raw_proxy("A", Some("B")),
                raw_proxy("B", Some("C")),
                raw_proxy("C", Some("B")),
            ],
        )
        .expect_err("an edge feeding a cycle must not silently dial direct");
        assert!(err.to_string().contains("cycle"), "unexpected: {err}");
        assert!(!was_wrapped(&before, &proxies, "A"));
    }

    fn raw_group(name: &str, members: &[&str]) -> raw::RawProxyGroup {
        raw::RawProxyGroup {
            name: name.to_string(),
            group_type: "select".to_string(),
            proxies: Some(members.iter().map(ToString::to_string).collect()),
            ..Default::default()
        }
    }

    /// A group-valued dialer whose membership can route back to the chained
    /// proxy recurses without ever reaching I/O — synchronous nested polls
    /// exhaust the native stack on the first dial. The combined
    /// dialer-edge + membership-edge check must reject it (mihomo's
    /// `validateDialerProxies` misses this class entirely).
    #[test]
    fn group_selecting_self_is_a_config_error() {
        let mut proxies = registry(&["A", "B"]);
        let err = apply_chains_with_groups(
            &mut proxies,
            &[raw_proxy("A", Some("G"))],
            &[raw_group("G", &["A", "B"])],
        )
        .expect_err("a dialer that can route back to its source must be rejected");
        assert!(
            err.to_string().contains("through group membership"),
            "unexpected: {err}"
        );
    }

    /// The same loop one group hop away: `G1` holds `G2`, `G2` holds `A`.
    #[test]
    fn nested_group_selecting_self_is_a_config_error() {
        let mut proxies = registry(&["A", "B"]);
        let err = apply_chains_with_groups(
            &mut proxies,
            &[raw_proxy("A", Some("G1"))],
            &[raw_group("G1", &["G2"]), raw_group("G2", &["A", "B"])],
        )
        .expect_err("a transitive self-route must be rejected");
        assert!(
            err.to_string().contains("through group membership"),
            "unexpected: {err}"
        );
    }

    /// A loop that alternates dialer edges and membership edges:
    /// `A -> G`, `G` holds `B`, `B -> A`.
    #[test]
    fn group_and_dialer_cycle_is_a_config_error() {
        let mut proxies = registry(&["A", "B"]);
        let err = apply_chains_with_groups(
            &mut proxies,
            &[raw_proxy("A", Some("G")), raw_proxy("B", Some("A"))],
            &[raw_group("G", &["B"])],
        )
        .expect_err("a membership+dialer cycle must be rejected");
        assert!(
            err.to_string().contains("through group membership"),
            "unexpected: {err}"
        );
    }

    /// The auto-created `GLOBAL` contains every registry entry, so chaining
    /// through it always routes back to the source.
    #[test]
    fn auto_global_dialer_is_a_config_error() {
        let mut proxies = registry(&["A", "B"]);
        let err = apply_chains_with_groups(&mut proxies, &[raw_proxy("A", Some("GLOBAL"))], &[])
            .expect_err("chaining through auto-GLOBAL must be rejected");
        assert!(
            err.to_string().contains("through group membership"),
            "unexpected: {err}"
        );
    }

    /// `include-all-proxies` expands to every top-level proxy — same self-route.
    #[test]
    fn include_all_proxies_group_is_a_config_error() {
        let mut proxies = registry(&["A", "B"]);
        let mut g = raw_group("G", &[]);
        g.include_all_proxies = Some(true);
        let err = apply_chains_with_groups(&mut proxies, &[raw_proxy("A", Some("G"))], &[g])
            .expect_err("an include-all-proxies dialer must be rejected");
        assert!(
            err.to_string().contains("through group membership"),
            "unexpected: {err}"
        );
    }

    /// A group-valued dialer that cannot reach back to its source is fine.
    #[test]
    fn group_not_containing_self_is_allowed() {
        let mut proxies = registry(&["A", "B"]);
        let before = proxies.clone();
        apply_chains_with_groups(
            &mut proxies,
            &[raw_proxy("A", Some("G"))],
            &[raw_group("G", &["B"])],
        )
        .expect("a group dialer that cannot route back is valid");
        assert!(was_wrapped(&before, &proxies, "A"));
    }

    /// A malformed `dialer-proxy` value is a config error — mihomo's
    /// `ParseProxy` type-asserts the field, and warn-skipping would silently
    /// direct-dial the node (upstream parity; issue #489 review).
    #[test]
    fn malformed_dialer_proxy_is_a_config_error() {
        let mut raw = raw_proxy("A", None);
        raw.insert(
            "dialer-proxy".to_string(),
            serde_json::Value::Number(serde_json::Number::from(42)),
        );
        // Malformed values are a hard error under `strict` — the lenient
        // fail-at-dial sentinel arm is covered by `strict_mode_tests` at the
        // rebuild level. The check lives in edge collection, before any
        // leaf is built.
        let err = collect_dialer_edges(&[raw], true)
            .err()
            .expect("malformed dialer-proxy must fail under strict");
        assert!(
            err.to_string().contains("malformed dialer-proxy"),
            "error must name the field: {err}"
        );
    }

    /// A padded `dialer-proxy` name resolves after trimming — the provider
    /// path trims too, so statics must not hard-fail on the same input
    /// (issue #489 review).
    #[test]
    fn padded_dialer_proxy_name_is_trimmed() {
        let mut proxies = registry(&["A", "B"]);
        let before = proxies.clone();
        let mut raw = raw_proxy("A", None);
        raw.insert(
            "dialer-proxy".to_string(),
            serde_json::Value::String(" B ".to_string()),
        );
        apply_chains(&mut proxies, &[raw]).expect("a padded name resolves after trim");
        assert!(was_wrapped(&before, &proxies, "A"));
    }

    /// `dialer-proxy: ""` / `~` unset the chain (mihomo parity), while a
    /// whitespace-only value is malformed — under lenient it binds the
    /// never-resolving sentinel instead of silently dialling direct.
    #[test]
    fn empty_dialer_proxy_unsets_but_whitespace_poisons() {
        let mut proxies = registry(&["A", "B", "C"]);
        let before = proxies.clone();

        let mut empty = raw_proxy("A", None);
        empty.insert(
            "dialer-proxy".to_string(),
            serde_json::Value::String(String::new()),
        );
        let mut null = raw_proxy("B", None);
        null.insert("dialer-proxy".to_string(), serde_json::Value::Null);
        let mut ws = raw_proxy("C", None);
        ws.insert(
            "dialer-proxy".to_string(),
            serde_json::Value::String(" ".to_string()),
        );

        apply_chains(&mut proxies, &[empty, null, ws])
            .expect("lenient tolerates empty/null and poisons whitespace");
        assert!(
            !proxies["A"].has_configured_dialer(),
            "`dialer-proxy: \"\"` unsets the chain"
        );
        assert!(
            !proxies["B"].has_configured_dialer(),
            "`dialer-proxy: ~` unsets the chain"
        );
        assert!(
            proxies["C"].has_configured_dialer() && was_wrapped(&before, &proxies, "C"),
            "a whitespace-only value binds the fail-at-dial sentinel"
        );
    }

    /// Issue #625 — a repeated leaf `name:` last-wins (deliberate
    /// divergence from upstream's hard error), but it must warn so a typo
    /// doesn't silently rebind a name.
    #[test]
    fn duplicate_leaf_name_warns() {
        // Scoped WARN capture — `with_default` is thread-local. The
        // discard subscriber keeps a bare-thread `warn!` from caching
        // `Interest::never` on this callsite under our scope.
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

        let raws: Vec<HashMap<String, serde_json::Value>> = serde_saphyr::from_str(
            "- name: dup\n  type: direct\n- name: dup\n  type: http\n  server: 127.0.0.1\n  port: 9\n- name: dup\n  type: socks5\n  server: 127.0.0.1\n  port: 9\n",
        )
        .unwrap();
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        let mut names = std::collections::HashSet::new();

        tracing::subscriber::with_default(subscriber, || {
            insert_parsed_leaves(
                &mut proxies,
                &mut names,
                &raws,
                None,
                false,
                false,
                &meow_proxy::dialer::ProxyRegistry::default(),
                &HashMap::new(),
                None,
                &meow_dns::new_dns_outbound_cell(),
                &meow_common::DirectPolicyCell::default(),
            )
            .unwrap();
        });

        assert_eq!(proxies.len(), 1, "last-wins is unchanged");
        // Distinguishable leaf types pin *which* entry won — a first-wins
        // regression would leave the `direct` adapter behind.
        assert_eq!(
            proxies["dup"].adapter_type(),
            meow_common::AdapterType::Socks5,
            "last definition must win"
        );
        let captured = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        // One warn per *repeat* occurrence: a 3-dup fixture yields 2 warns.
        // An inverted `insert` check would warn once on first sight instead.
        assert_eq!(
            captured.matches("duplicate proxy name 'dup'").count(),
            2,
            "expected one warn per repeat; got: {captured}"
        );
    }

    /// Duplicate `name:` blocks: only the *last* block is the effective
    /// definition, so a `dialer-proxy` declared only by an earlier duplicate
    /// must not chain the effective block.
    #[test]
    fn stale_duplicate_dialer_edge_is_ignored() {
        let mut proxies = registry(&["A", "front"]);

        let mut first = raw_socks5_proxy("A", Some("front"), false);
        first.insert(
            "port".to_string(),
            serde_json::Value::Number(serde_json::Number::from(1111)),
        );
        let mut last = raw_socks5_proxy("A", None, false);
        last.insert(
            "port".to_string(),
            serde_json::Value::Number(serde_json::Number::from(2222)),
        );

        apply_chains(&mut proxies, &[first, last]).expect("the effective block declares no dialer");

        let bound = proxies.get("A").expect("present after");
        assert!(
            !bound.has_configured_dialer(),
            "the last duplicate block declares no dialer-proxy, so no chain \
             may be applied — the single-parse pass must not leak the stale \
             block's edge into the surviving construction"
        );
        assert_eq!(
            bound.addr(),
            "127.0.0.1:2222",
            "the effective (last) block still wins the name"
        );
    }

    #[test]
    fn nested_chain_wraps_every_layer() {
        // A -> B -> C: A and B are chained, C (no dialer-proxy) is untouched.
        // The front hop is resolved at dial time, so neither layer has to wait
        // for the other to reach its final form.
        let mut proxies = registry(&["A", "B", "C"]);
        let before = proxies.clone();
        apply_chains(
            &mut proxies,
            &[raw_proxy("A", Some("B")), raw_proxy("B", Some("C"))],
        )
        .expect("valid nested chain applies");
        assert!(was_wrapped(&before, &proxies, "A"));
        assert!(was_wrapped(&before, &proxies, "B"));
        assert!(!was_wrapped(&before, &proxies, "C"));
    }

    /// Raw config for a `type: socks5` proxy with optional `dialer-proxy` and
    /// `udp` fields — exercises the re-parse path (vs. the fallback
    /// `DialerProxyAdapter` wrapper used by the bare `raw_proxy` helper).
    fn raw_socks5_proxy(
        name: &str,
        dialer: Option<&str>,
        udp: bool,
    ) -> HashMap<String, serde_json::Value> {
        let mut m = HashMap::new();
        m.insert(
            "name".to_string(),
            serde_json::Value::String(name.to_string()),
        );
        m.insert(
            "type".to_string(),
            serde_json::Value::String("socks5".to_string()),
        );
        m.insert(
            "server".to_string(),
            serde_json::Value::String("127.0.0.1".to_string()),
        );
        m.insert(
            "port".to_string(),
            serde_json::Value::Number(serde_json::Number::from(1080)),
        );
        if udp {
            m.insert("udp".to_string(), serde_json::Value::Bool(true));
        }
        if let Some(d) = dialer {
            m.insert(
                "dialer-proxy".to_string(),
                serde_json::Value::String(d.to_string()),
            );
        }
        m
    }

    #[test]
    fn re_parse_replaces_entry_and_keeps_adapter_type() {
        // A socks5 proxy with `dialer-proxy: front` is re-parsed with a
        // ProxyDialer injected (the mihomo-model path). The entry is replaced
        // and still presents as Socks5 — a DialerProxyAdapter wrapper would
        // also report the inner type, so `chain_reaches_target_through_front`
        // below is what actually distinguishes the two paths.
        let mut proxies = registry(&["A", "front"]);
        let parsed_a = proxy_parser::parse_proxy(&raw_socks5_proxy("A", None, true), true)
            .expect("parse socks5");
        proxies.insert(SmolStr::from("A"), parsed_a);
        let before = proxies.clone();

        apply_chains(&mut proxies, &[raw_socks5_proxy("A", Some("front"), true)])
            .expect("valid chain applies");

        assert!(was_wrapped(&before, &proxies, "A"), "A should be re-parsed");
        assert!(
            !was_wrapped(&before, &proxies, "front"),
            "front is the dialer, not re-parsed"
        );
        assert_eq!(
            proxies.get("A").expect("present after").adapter_type(),
            meow_common::AdapterType::Socks5,
            "rebuilt proxy should still be Socks5"
        );
    }

    /// A raw `type: <ty>` block with a `server`/`port` and optional
    /// `dialer-proxy` — for types whose dialer edge needs a dedicated
    /// assertion (injection acceptance, or the uninjectable fallback).
    fn raw_typed_proxy(
        name: &str,
        ty: &str,
        dialer: Option<&str>,
    ) -> HashMap<String, serde_json::Value> {
        let mut m = raw_socks5_proxy(name, dialer, false);
        m.insert(
            "type".to_string(),
            serde_json::Value::String(ty.to_string()),
        );
        m
    }

    /// `anytls` carries the injected dialer itself: the vendored client
    /// establishes every session's transport through it (TLS + pooling
    /// unchanged), so the leaf comes back injected — `WrappedProxy`
    /// reporting the configured hop under the `ChainedProxy` marker — not
    /// wrapped in the relay-based `DialerProxyAdapter`. `#[tokio::test]`
    /// because the adapter spawns its session-pool reaper on a reactor.
    ///
    /// The marker reports `!support_udp` (issue #969): `udp` unset is
    /// the UDP-incapable chain shape a matched UDP flow dies on; `udp:
    /// true` is not marked because its UoT rides the same chained
    /// session — the chain carries the flow, so there is nothing to
    /// fail closed on.
    #[cfg(feature = "anytls")]
    #[tokio::test]
    async fn anytls_carries_its_dialer_by_injection() {
        let mut proxies = registry(&["A", "B", "front"]);
        let before = proxies.clone();

        let mut raw_a = raw_typed_proxy("A", "anytls", Some("front"));
        raw_a.insert(
            "password".to_string(),
            serde_json::Value::String("pw".to_string()),
        );
        let mut raw_b = raw_typed_proxy("B", "anytls", Some("front"));
        raw_b.insert(
            "password".to_string(),
            serde_json::Value::String("pw".to_string()),
        );
        raw_b.insert("udp".to_string(), serde_json::Value::Bool(true));
        apply_chains(&mut proxies, &[raw_a, raw_b]).expect("anytls accepts the injected dialer");

        let after = proxies.get("A").expect("entry survives");
        assert!(
            was_wrapped(&before, &proxies, "A"),
            "the injected leaf replaces the registry entry"
        );
        assert!(
            after.has_configured_dialer(),
            "the injected leaf reports the configured chain"
        );
        // The `ChainedProxy` marker proves injection (issue #969): the
        // relay-based `DialerProxyAdapter` answers `as_any` with itself,
        // so its absence here plus the marker's verdict is the
        // injected-leaf shape. `udp` stays unset on A — the marker's
        // verdict is what fails a matched UDP flow closed.
        assert!(after.is_dialer_proxy_non_transparent());
        assert!(
            after
                .as_any()
                .and_then(|any| any.downcast_ref::<meow_proxy::DialerProxyAdapter>())
                .is_none(),
            "injection must not fall back to the relay wrapper"
        );
        assert!(
            after
                .as_any()
                .and_then(|any| any.downcast_ref::<proxy_parser::WrappedProxy>())
                .is_some(),
            "the injected leaf stays a WrappedProxy under the marker"
        );

        // `udp: true` + injection: UoT rides the chained TCP session, so
        // the leaf advertises UDP and the marker stays unset — a chained
        // leaf that can carry the flow is not the #969 fail-closed shape.
        let after_udp = proxies.get("B").expect("entry survives");
        assert!(after_udp.support_udp());
        assert!(after_udp.has_configured_dialer());
        assert!(
            !after_udp.is_dialer_proxy_non_transparent(),
            "a chained leaf whose transport carries UDP must not be marked"
        );
    }

    /// `ss` with an *external* SIP003 plugin must not reach its constructor
    /// twice: it spawns the plugin subprocess, and a second `Plugin::start`
    /// would leave two copies running. The single-parse pipeline makes that
    /// structural — the injected-dialer attempt bails before
    /// `ShadowsocksAdapter::new` (the defensive `ss` early-reject stays), the
    /// direct re-parse spawns once, and the wrapper carries the chain.
    #[test]
    fn external_sip003_plugin_is_not_re_parsed() {
        let mut proxies = registry(&["A", "front"]);
        let mut raw = raw_typed_proxy("A", "ss", Some("front"));
        raw.insert(
            "cipher".to_string(),
            serde_json::Value::String("aes-256-gcm".to_string()),
        );
        raw.insert(
            "password".to_string(),
            serde_json::Value::String("pw".to_string()),
        );
        // A plugin name that is not one of the built-ins → external subprocess.
        raw.insert(
            "plugin".to_string(),
            serde_json::Value::String("obfs-local-does-not-exist".to_string()),
        );

        // Must not panic and must not spawn: the parse is rejected before
        // `ShadowsocksAdapter::new` runs, so the fallback wrapper is used.
        apply_chains(&mut proxies, &[raw]).expect("valid chain applies via the wrapper fallback");

        assert!(
            proxies.contains_key("A"),
            "the entry must survive the rejected re-parse"
        );
    }

    /// Duplicate `name:` blocks: the registry-building loop uses `insert`, so
    /// the *last* block wins. The re-parse lookup must agree, or it resurrects
    /// the first definition and swaps the running proxy out from under the user.
    #[test]
    fn duplicate_names_re_parse_the_last_block() {
        let mut proxies = registry(&["A", "front"]);

        let mut first = raw_socks5_proxy("A", Some("front"), false);
        first.insert(
            "port".to_string(),
            serde_json::Value::Number(serde_json::Number::from(1111)),
        );
        let mut last = raw_socks5_proxy("A", Some("front"), false);
        last.insert(
            "port".to_string(),
            serde_json::Value::Number(serde_json::Number::from(2222)),
        );

        apply_chains(&mut proxies, &[first, last]).expect("valid chain applies");

        let rebuilt = proxies.get("A").expect("present after");
        assert_eq!(
            rebuilt.addr(),
            "127.0.0.1:2222",
            "the last duplicate block must win, matching registry insert order"
        );
    }

    #[test]
    fn fallback_wraps_when_injection_is_rejected() {
        // An adapter type that rejects dialer injection (`type: direct`) falls
        // back to the relay-based `DialerProxyAdapter` wrapper over a direct
        // parse.
        let mut proxies = registry(&["front"]);
        let raw_direct: HashMap<String, serde_json::Value> = serde_saphyr::from_str(
            "name: A\n\
             type: direct\n\
             dialer-proxy: front\n",
        )
        .unwrap();

        apply_chains(&mut proxies, &[raw_direct])
            .expect("uninjectable adapter applies via the DialerProxyAdapter fallback");

        let rebuilt = proxies.get("A").expect("present after");
        assert!(
            rebuilt
                .as_any()
                .is_some_and(<dyn std::any::Any>::is::<meow_proxy::DialerProxyAdapter>),
            "A should be wrapped in DialerProxyAdapter via fallback"
        );
        assert!(rebuilt.has_configured_dialer());
    }

    #[cfg(feature = "ss")]
    #[test]
    fn external_ss_plugin_does_not_fall_back_to_dialer_proxy_adapter() {
        let _dry_run = proxy_parser::plugin_spawn_dry_run();
        let mut proxies = registry(&["front"]);
        let raw_ss: HashMap<String, serde_json::Value> = serde_saphyr::from_str(
            "name: A\n\
             type: ss\n\
             server: 192.0.2.1\n\
             port: 8388\n\
             cipher: aes-128-gcm\n\
             password: pw\n\
             udp: true\n\
             plugin: custom-external-plugin\n\
             dialer-proxy: front\n",
        )
        .unwrap();

        apply_chains(&mut proxies, &[raw_ss]).expect("lenient chain binds unavailable placeholder");

        let rebuilt = proxies.get("A").expect("placeholder bound");
        assert!(
            !rebuilt
                .as_any()
                .is_some_and(<dyn std::any::Any>::is::<meow_proxy::DialerProxyAdapter>),
            "external SIP003 plugin must never fall back to DialerProxyAdapter"
        );
        assert!(rebuilt.addr().is_empty(), "must be unavailable placeholder");
    }

    /// End-to-end proof that the injected dialer is actually used: stand up two
    /// mock SOCKS5 servers, chain `inner` behind `front` via `dialer-proxy`,
    /// and assert `front` was asked to CONNECT to *inner's server address*
    /// (not to the final target).  This is the assertion that distinguishes the
    /// re-parse path from the relay wrapper, and it catches a silently dropped
    /// dialer that a type-only check would miss.
    #[tokio::test]
    async fn chain_dials_inner_server_through_front_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        /// Minimal SOCKS5 server: no-auth handshake, records the requested
        /// target, replies success, then echoes.  Returns the CONNECT target
        /// as `host:port`.
        async fn mock_socks5(
            listener: tokio::net::TcpListener,
        ) -> tokio::sync::oneshot::Receiver<String> {
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                // Greeting: VER NMETHODS METHODS…
                let mut head = [0u8; 2];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if sock.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Select no-auth.
                if sock.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                // Request: VER CMD RSV ATYP …
                let mut req = [0u8; 4];
                if sock.read_exact(&mut req).await.is_err() {
                    return;
                }
                let target = match req[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        let mut port = [0u8; 2];
                        if sock.read_exact(&mut ip).await.is_err()
                            || sock.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        format!(
                            "{}.{}.{}.{}:{}",
                            ip[0],
                            ip[1],
                            ip[2],
                            ip[3],
                            u16::from_be_bytes(port)
                        )
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if sock.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut host = vec![0u8; len[0] as usize];
                        let mut port = [0u8; 2];
                        if sock.read_exact(&mut host).await.is_err()
                            || sock.read_exact(&mut port).await.is_err()
                        {
                            return;
                        }
                        format!(
                            "{}:{}",
                            String::from_utf8_lossy(&host),
                            u16::from_be_bytes(port)
                        )
                    }
                    other => format!("unsupported-atyp-{other}"),
                };
                let _ = tx.send(target);
                // Success reply with a dummy BND.ADDR.
                let _ = sock
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                // Keep the conn alive long enough for the inner handshake.
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
            });
            rx
        }

        let front_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind front");
        let front_port = front_listener.local_addr().expect("addr").port();
        let front_target = mock_socks5(front_listener).await;

        // `inner`'s server address is never bound — the point is that the dial
        // is routed to `front` instead, so nothing should ever connect to it.
        let inner_port = 59_999;

        let mut raw_front = raw_socks5_proxy("front", None, false);
        raw_front.insert(
            "port".to_string(),
            serde_json::Value::Number(serde_json::Number::from(front_port)),
        );
        let mut raw_inner = raw_socks5_proxy("inner", Some("front"), false);
        raw_inner.insert(
            "port".to_string(),
            serde_json::Value::Number(serde_json::Number::from(inner_port)),
        );

        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            SmolStr::from("front"),
            proxy_parser::parse_proxy(&raw_front, true).expect("parse front"),
        );
        proxies.insert(
            SmolStr::from("inner"),
            proxy_parser::parse_proxy(&raw_inner, true).expect("parse inner"),
        );

        // Keep the registry alive across the dial: `inner`'s front-hop target
        // resolves through it weakly (issue #533), so dropping it here would
        // fail the dial closed before `front` is ever contacted.
        let _dialer_registry =
            apply_chains(&mut proxies, &[raw_front, raw_inner]).expect("valid chain applies");

        // Dial a final target through `inner`; `inner` must reach its own
        // server (127.0.0.1:inner_port) *via* `front`.
        let meta = meow_common::Metadata {
            host: "example.com".into(),
            dst_port: 443,
            ..Default::default()
        };
        let _ = proxies
            .get("inner")
            .expect("inner present")
            .dial_tcp(&meta)
            .await;

        let observed = tokio::time::timeout(std::time::Duration::from_secs(5), front_target)
            .await
            .expect("front proxy should have received a CONNECT")
            .expect("front proxy task should report the target");

        assert_eq!(
            observed,
            format!("127.0.0.1:{inner_port}"),
            "front must be asked to reach inner's *server*, not the final \
             target — otherwise the injected dialer was dropped"
        );
    }

    /// Issue #554 — a `dialer-proxy` member must share ONE health handle
    /// with its registry adapter. The chain is applied during the leaf
    /// parse, before group construction (issue #513), so the adapter a
    /// group captured is the same object `route.proxies` and
    /// `group.member_proxies()` serve the sweep and API probes. Marking
    /// the registry adapter dead must move the group's selection — a second
    /// `ProxyHealth` minted after group capture would leave the group
    /// reading a default-alive private handle while probes recorded results
    /// on the other.
    #[test]
    fn dialer_proxy_member_shares_health_with_group_selection() {
        let raw: raw::RawConfig = serde_saphyr::from_str(
            r#"
proxies:
  - name: member
    type: socks5
    server: 127.0.0.1
    port: 1080
    dialer-proxy: front
  - name: front
    type: socks5
    server: 127.0.0.1
    port: 1081
  - name: spare
    type: socks5
    server: 127.0.0.1
    port: 1082
proxy-groups:
  - name: fb
    type: fallback
    proxies: [member, spare]
    url: "http://www.gstatic.com/generate_204"
rules:
  - MATCH,fb
"#,
        )
        .unwrap();
        let result = rebuild_from_raw(&raw).expect("dialer-proxy config must rebuild");
        let proxies = &result.proxies;
        let group = &proxies["fb"];
        let member = &proxies["member"];

        assert_eq!(group.current().as_deref(), Some("member"));
        // The API's delay endpoints probe `route.proxies["member"]` and
        // the periodic sweep resolves `group.member_proxies()` — both
        // must land on the same `ProxyHealth`, so marking the registry
        // adapter dead must move the group's selection either way.
        // Identity first: the group must have captured the registry's
        // entry itself, not a twin sharing a health handle by accident.
        assert!(
            Arc::ptr_eq(
                &proxies["member"],
                &group.member_proxies().expect("fallback exposes members")[0]
            ),
            "the group member and the registry adapter must be one Arc"
        );
        member.health().set_alive(false);
        assert_eq!(
            group.current().as_deref(),
            Some("spare"),
            "a dead registry adapter must stop being selected — a second \
             ProxyHealth minted after group capture would stay default-alive"
        );
    }

    /// `type: direct` refuses the injected dialer (a resolver-threaded dial
    /// belongs on the real path — see `reject_unthreaded_dialer`), so a
    /// `direct` + `dialer-proxy` node takes the relay-wrapper fallback: the
    /// wrapper over a *live* Direct inner stays transparent and reports the
    /// chain. The fallback re-parses through `parse_static_proxy`, which is
    /// also what wires the `dns.direct-nameserver` slot — verified
    /// end-to-end below by dialling through the chain: the front `direct`
    /// hop (itself a `parse_static_proxy` product) resolves the final
    /// target's name through the configured slot, not the main resolver.
    #[test]
    fn direct_node_with_dialer_proxy_wraps_not_injects() {
        let mut proxies = registry(&["d", "front"]);
        let mut raw = raw_proxy("d", Some("front"));
        raw.insert(
            "type".to_string(),
            serde_json::Value::String("direct".to_string()),
        );

        apply_chains(&mut proxies, &[raw])
            .expect("direct + dialer-proxy falls back to the relay wrapper");

        let bound = proxies.get("d").expect("d survives");
        let wrapper = bound
            .as_any()
            .and_then(|any| any.downcast_ref::<meow_proxy::DialerProxyAdapter>())
            .expect(
                "a direct node cannot inject the dialer — it must be the \
                 relay wrapper",
            );
        assert_eq!(wrapper.dialer_name(), "front");
        assert_eq!(bound.adapter_type(), meow_common::AdapterType::Direct);
        assert!(
            bound.has_configured_dialer(),
            "the declared chain must be reported even through the wrapper"
        );
        // A transparent (direct-class) inner makes the wrapper transparent:
        // `support_udp` true here *proves* the inner is a live Direct
        // adapter — an unavailable placeholder or an absent parse would
        // leave it false.
        assert!(bound.support_udp());
        // ...and the probe predicate agrees: a transparent chain carries
        // UDP over the front's association, so it is NOT the #969
        // fail-closed shape.
        assert!(!bound.is_dialer_proxy_non_transparent());
    }

    /// End-to-end: the `dns.direct-nameserver` slot survives the chained
    /// build. `front` resolves `node.test` through the slot's direct
    /// resolver (hosts-mapped to loopback), so the dial through `d`'s
    /// wrapper lands on the listener — a build that dropped the slot on
    /// either direct node would fail to resolve and never connect.
    #[tokio::test]
    async fn direct_chain_keeps_the_direct_nameserver_slot() {
        use meow_dns::{HostEntry, Resolver};
        use meow_trie::DomainTrie;

        let (port, accepts) = counting_listener().await;

        let hosts_only = |ip: std::net::IpAddr| {
            let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
            hosts.insert("node.test", vec![ip].into());
            Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                hosts,
                true,
                true,
            )
        };
        // The main resolver answers `node.test` with an unroutable
        // documentation-range address; the direct-nameserver resolver maps
        // it to loopback. Only the slot path can reach the listener.
        let mut main = hosts_only(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)));
        main.set_direct_resolver(Arc::new(hosts_only(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))));
        let slot = meow_dns::new_resolver_slot(Arc::new(main));

        let raw: raw::RawConfig = serde_saphyr::from_str(
            "proxies:\n\
             \x20 - name: d\n    type: direct\n    dialer-proxy: front\n\
             \x20 - name: front\n    type: direct\n",
        )
        .unwrap();
        let result = rebuild_from_raw_with_resolver(
            &raw,
            Some(&slot),
            None,
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("direct chain builds");

        let metadata = meow_common::Metadata {
            network: meow_common::Network::Tcp,
            host: "node.test".into(),
            dst_port: port,
            ..Default::default()
        };
        // `result.dialer_registry` stays alive in `result` for the dial —
        // `DialerTarget`s bind it weakly (issue #533).
        let mut conn = result.proxies["d"]
            .dial_tcp(&metadata)
            .await
            .expect("the chain must resolve `node.test` through the slot");
        // TCP `connect` returns at SYN-ACK, which can precede the spawned
        // accept task by a scheduling quantum. The listener drops every
        // accepted stream after bumping the counter, so reading this conn
        // to EOF is the barrier that proves `accept()` already ran.
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 1];
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), conn.read(&mut buf)).await;
        assert_eq!(
            hits(&accepts),
            1,
            "the chain must dial the slot-resolved loopback address — a \
             dropped direct-nameserver slot resolves `node.test` to the \
             unreachable main-resolver answer instead"
        );
    }

    /// Issue #969 on the injected path: an `http` node carrying
    /// `dialer-proxy` registers behind the `ChainedProxy` marker, so the
    /// UDP probe reads the configured chain
    /// (`is_dialer_proxy_non_transparent`) instead of a plain `udp: false`
    /// node that would slide a matched UDP flow to a later rule.
    #[test]
    fn injected_http_leaf_is_marked_for_udp_fail_closed() {
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "proxies:\n\
             \x20 - name: front\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n\
             \x20 - name: leaf\n    type: http\n    server: 127.0.0.1\n    port: 8080\n    dialer-proxy: front\n",
        )
        .unwrap();
        let result = rebuild_from_raw(&raw).expect("http chain builds");
        let leaf = &result.proxies["leaf"];

        assert!(!leaf.support_udp(), "http cannot carry UDP");
        assert!(
            leaf.is_dialer_proxy_non_transparent(),
            "the ChainedProxy marker must pin the #969 fail-closed verdict"
        );
        assert!(
            leaf.has_configured_dialer(),
            "the declared chain must still be reported through the marker"
        );
        // The marker is transparent to the downcasts the bare leaf
        // previously answered: the injected `WrappedProxy` stays reachable.
        assert!(
            leaf.as_any()
                .and_then(|any| any.downcast_ref::<proxy_parser::WrappedProxy>())
                .is_some(),
            "as_any must keep resolving the injected WrappedProxy leaf"
        );
        // And the front it chains through is untouched — an unmarked leaf
        // keeps the trait's default `false`.
        assert!(
            !result.proxies["front"].is_dialer_proxy_non_transparent(),
            "the unchained front must not be marked"
        );
    }

    /// The `ss` twin (issue #969): `udp: true` folds the *front's* UDP
    /// capability into `support_udp` — an `http` front yields `false` —
    /// and the `ChainedProxy` marker still reports the configured chain,
    /// so a matched UDP rule fails closed instead of sliding.
    #[cfg(feature = "ss")]
    #[test]
    fn injected_ss_via_http_front_udp_fails_closed() {
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "proxies:\n\
             \x20 - name: front\n    type: http\n    server: 127.0.0.1\n    port: 8080\n\
             \x20 - name: leaf\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n\
             \x20   cipher: aes-128-gcm\n    password: pw\n    udp: true\n    dialer-proxy: front\n",
        )
        .unwrap();
        let result = rebuild_from_raw(&raw).expect("ss-via-http chain builds");
        let leaf = &result.proxies["leaf"];

        assert!(
            !leaf.support_udp(),
            "the http front cannot carry UDP, so the fold must report false"
        );
        assert!(
            leaf.is_dialer_proxy_non_transparent(),
            "the ChainedProxy marker must pin the #969 fail-closed verdict"
        );
    }
}

#[cfg(test)]
mod declared_dns_names_tests {
    use super::*;

    fn node(name: Option<&str>, ty: &str) -> HashMap<String, serde_json::Value> {
        let mut m = HashMap::new();
        if let Some(name) = name {
            m.insert(
                "name".to_string(),
                serde_json::Value::String(name.to_string()),
            );
        }
        m.insert(
            "type".to_string(),
            serde_json::Value::String(ty.to_string()),
        );
        m
    }

    /// A plain dns declaration marks its name; non-dns leaves and an
    /// empty document do not (issue #974 review).
    #[test]
    fn marks_dns_decls_and_skips_others() {
        let names = declared_dns_names(&[node(Some("dns-out"), "dns"), node(Some("web"), "ss")]);
        assert!(names.contains("dns-out"));
        assert!(!names.contains("web"));
        assert!(declared_dns_names(&[]).is_empty());
    }

    /// Last-wins still applies when the LAST declaration is the dns one —
    /// a later dns decl over an earlier transport marks the name.
    #[test]
    fn later_dns_decl_marks_the_name() {
        let names = declared_dns_names(&[node(Some("x"), "ss"), node(Some("x"), "dns")]);
        assert!(names.contains("x"));
    }

    /// The conservative half of the contract (issue #974 review): an
    /// earlier dns decl is NOT unmarked by a later same-named transport
    /// decl — that later decl may warn-drop at lenient parse and leave
    /// the dns binding effective, so the name stays suspect on lanes
    /// that cannot prove the later decl binds.
    #[test]
    fn earlier_dns_decl_survives_a_later_shadow() {
        let names = declared_dns_names(&[node(Some("x"), "dns"), node(Some("x"), "ss")]);
        assert!(
            names.contains("x"),
            "a later decl that may not bind must not unmark the dns leaf"
        );
    }

    /// A decl named after a built-in never binds a leaf — the built-in
    /// wins regardless of the declared type — so it is never a dns name.
    /// The shadow check is exact-case like `insert_parsed_leaves`: a
    /// lowercase "direct" is an ordinary leaf name.
    #[test]
    fn builtin_names_never_bind_a_dns_leaf() {
        for builtin in BUILTIN_ADAPTER_NAMES {
            let names = declared_dns_names(&[node(Some(builtin), "dns")]);
            assert!(
                !names.contains(builtin),
                "'{builtin}' is built-in-shadowed and cannot be a dns leaf"
            );
        }
        let names = declared_dns_names(&[node(Some("direct"), "dns")]);
        assert!(names.contains("direct"));
    }

    /// Decls without a usable `name` are unreferenceable — a nameless
    /// `type: dns` map and a null-named one mark nothing, while a sibling
    /// decl under another name still marks its own.
    #[test]
    fn nameless_and_unrelated_decls() {
        let names = declared_dns_names(&[node(None, "dns"), node(Some("d"), "dns")]);
        assert_eq!(names.len(), 1);
        assert!(names.contains("d"));
    }
}

#[cfg(test)]
mod geoip_context_tests {
    use super::*;

    fn raw_with_rules(rules: Vec<&str>) -> raw::RawConfig {
        raw::RawConfig {
            rules: Some(
                rules
                    .into_iter()
                    .map(std::string::ToString::to_string)
                    .collect(),
            ),
            ..Default::default()
        }
    }

    #[test]
    fn scanner_matches_geoip_rule() {
        assert!(line_references_geoip("GEOIP,CN,DIRECT"));
        assert!(line_references_geoip("  geoip,us,proxy,no-resolve"));
        // Nested inside a logic rule (issue #277: trigger must agree with
        // the allowlist collector, which walks into AND/OR/NOT).
        assert!(line_references_geoip(
            "AND,((GEOIP,CN),(DST-PORT,443)),PROXY"
        ));
        assert!(!line_references_geoip("DOMAIN,example.com,DIRECT"));
        assert!(!line_references_geoip("# GEOIP,CN,DIRECT"));
        assert!(!line_references_geoip(""));
        // Avoid false positives on rule types that happen to contain "GEO".
        assert!(!line_references_geoip("GEOSITE,twitter,Proxy"));
        // RULE-SET names containing "geoip" must not trigger the DB load.
        assert!(!line_references_geoip("RULE-SET,geoip-cn,DIRECT"));
    }

    #[test]
    fn collect_geoip_countries_picks_up_top_level_and_logic_rules() {
        let lines = vec![
            "GEOIP,CN,DIRECT".to_string(),
            "  src-geoip,us,Proxy".to_string(),
            "AND,((GEOIP,JP,Proxy),(DST-PORT,443,Proxy)),Proxy".to_string(),
            "DOMAIN,example.com,DIRECT".to_string(),
            "# GEOIP,XX,DIRECT".to_string(),
        ];
        let got = collect_geoip_countries(&lines);
        let want: std::collections::HashSet<String> = ["CN", "US", "JP"]
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        assert_eq!(got, want);
    }

    /// Regression — many `GEOIP,CN,...` lines across top-level and logic
    /// rules must collapse to a single `"CN"` entry, so the downstream
    /// `CountryIndex::build` walks the MMDB once per *country*, not once per
    /// *rule*.
    #[test]
    fn collect_geoip_countries_deduplicates_repeats() {
        let mut lines = Vec::new();
        // 50 repeats each of CN/US/JP/TW, plus mixed-case and SRC-GEOIP.
        for i in 0..50 {
            lines.push(format!("GEOIP,CN,Proxy{i}"));
            lines.push(format!("geoip,us,Proxy{i}"));
            lines.push(format!("GEOIP,JP,Proxy{i}"));
            lines.push(format!("SRC-GEOIP,TW,Proxy{i}"));
            lines.push(format!(
                "AND,((GEOIP,CN,Proxy),(DST-PORT,443,Proxy)),Proxy{i}"
            ));
        }
        let got = collect_geoip_countries(&lines);
        let want: std::collections::HashSet<String> = ["CN", "US", "JP", "TW"]
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        assert_eq!(
            got, want,
            "duplicate country rules must collapse to one entry per code"
        );
    }

    /// Issue #974 review — the scan must read type fields only: a
    /// `GEOIP,…` in a payload slot is data, not a declaration, and must
    /// not trigger an MMDB load or an allowlist entry.
    #[test]
    fn geo_scan_ignores_payload_position_mentions() {
        let lines: Vec<String> = [
            "DOMAIN-KEYWORD,GEOIP,CN,REJECT",
            "IP-CIDR,GEOIP,x,DIRECT",
            "AND,((DOMAIN-KEYWORD,GEOIP,CN),(DST-PORT,443)),Proxy",
            "DOMAIN-SUFFIX,GEOSITE,x,DIRECT",
            "DOMAIN-KEYWORD,IP-ASN,13335,DIRECT",
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert!(
            collect_geoip_countries(&lines).is_empty(),
            "payload-position GEOIP must not bin a country"
        );
        assert!(
            collect_geosite_categories(&lines).is_empty(),
            "payload-position GEOSITE must not bin a category"
        );
        assert!(
            collect_asn_numbers(&lines).is_empty(),
            "payload-position IP-ASN must not bin an ASN"
        );
        for line in &lines {
            assert!(
                !line_references_geoip(line),
                "'{line}' must not trigger GeoIP"
            );
            assert!(
                !line_references_geosite(line),
                "'{line}' must not trigger geosite"
            );
            assert!(!line_references_asn(line), "'{line}' must not trigger ASN");
        }
    }

    /// Issue #974 review — the scan descends logic nesting *before* the
    /// rule parser sees the line, so it must apply the parser's own
    /// bounds: a line over `MAX_RULE_LINE_LEN` contributes nothing, and
    /// a nesting past `MAX_LOGIC_DEPTH` stops the descent. Without them
    /// `AND,((`×N — eight bytes per level — overflows the stack here
    /// long before the parse stage reports its "nesting exceeds" error.
    #[test]
    fn geo_scan_bounds_logic_nesting_and_line_length() {
        // 8000 levels stay inside the length cap — only the depth bound
        // stops the descent. The innermost GEOIP leg sits below the cap,
        // so nothing is classified.
        let mut deep = String::new();
        for _ in 0..8000 {
            deep.push_str("AND,((");
        }
        deep.push_str("GEOIP,CN");
        for _ in 0..8000 {
            deep.push_str("))");
        }
        deep.push_str(",DIRECT");
        assert!(deep.len() <= meow_rules::parser::MAX_RULE_LINE_LEN);
        let countries = collect_geoip_countries(std::slice::from_ref(&deep));
        assert!(
            countries.is_empty(),
            "a branch the parser rejects for depth must not be scanned: {countries:?}"
        );
        // The parse stage then owns the failure — the same line errors
        // on the depth cap instead of overflowing either stack.
        let Err(err) =
            meow_rules::parser::parse_rule(&deep, &meow_rules::parser::ParserContext::empty())
        else {
            panic!("the parser must reject the over-deep line");
        };
        assert!(err.contains("nesting"), "{err}");

        // One byte past the length cap and the line contributes nothing —
        // the parser rejects it for length, so its geo keys never exist.
        let mut overlong = deep.clone();
        overlong.push_str(&"x".repeat(meow_rules::parser::MAX_RULE_LINE_LEN));
        let countries = collect_geoip_countries(&[overlong]);
        assert!(
            countries.is_empty(),
            "an over-cap line must not be scanned at all: {countries:?}"
        );

        // The bound mirrors the parser exactly: 64 nested groups is the
        // most a legal line carries — the GEOIP leaf inside still scans;
        // one level more and the whole line (and its leaves) is dead.
        let nested = |levels: usize| {
            let mut line = String::new();
            for _ in 0..levels {
                line.push_str("AND,((");
            }
            line.push_str("GEOIP,CN");
            for _ in 0..levels {
                line.push_str("))");
            }
            line.push_str(",DIRECT");
            line
        };
        let countries = collect_geoip_countries(&[nested(64)]);
        assert!(
            countries.contains("CN"),
            "a GEOIP leaf at the legal boundary must still be found: {countries:?}"
        );
        let countries = collect_geoip_countries(&[nested(65)]);
        assert!(
            countries.is_empty(),
            "a GEOIP leaf under an over-deep group must not be found: {countries:?}"
        );
    }

    /// Issue #277 — geo keys referenced only inside `sub-rules:` blocks must
    /// be seen by the scan (both for the DB-load trigger and the allowlist).
    #[test]
    fn scan_lines_include_sub_rules_blocks() {
        let mut sub_rules = HashMap::new();
        sub_rules.insert(
            "my-sub".to_string(),
            vec![
                "GEOIP,JP,PROXY".to_string(),
                "IP-ASN,13335,DIRECT".to_string(),
            ],
        );
        let raw = raw::RawConfig {
            rules: Some(vec![
                "SUB-RULE,(DOMAIN-SUFFIX,example.com),my-sub".to_string()
            ]),
            sub_rules: Some(sub_rules),
            ..Default::default()
        };
        let lines = collect_geo_scan_lines(&raw, &rule_provider::PrefetchedPayloads::default());
        let countries = collect_geoip_countries(&lines);
        assert!(
            countries.contains("JP"),
            "sub-rules GEOIP,JP must be binned"
        );
        let asns = collect_asn_numbers(&lines);
        assert!(asns.contains(&13335), "sub-rules IP-ASN must be binned");
    }

    /// Issue #277 — geo keys referenced only in an inline rule-provider
    /// payload must be seen by the scan.
    #[test]
    fn scan_lines_include_inline_provider_payloads() {
        let mut providers = HashMap::new();
        providers.insert(
            "my-provider".to_string(),
            raw::RawRuleProvider {
                provider_type: "inline".to_string(),
                behavior: "classical".to_string(),
                format: None,
                url: None,
                path: None,
                interval: None,
                proxy: None,
                header: None,
                payload: Some(vec!["GEOIP,KR".to_string(), "GEOSITE,youtube".to_string()]),
                extra: Default::default(),
            },
        );
        let raw = raw::RawConfig {
            rules: Some(vec!["RULE-SET,my-provider,PROXY".to_string()]),
            rule_providers: Some(providers),
            ..Default::default()
        };
        let lines = collect_geo_scan_lines(&raw, &rule_provider::PrefetchedPayloads::default());
        assert!(collect_geoip_countries(&lines).contains("KR"));
        assert!(collect_geosite_categories(&lines).contains("youtube"));
    }

    /// Issue #277 — prefetched file/http provider payload bytes are scanned
    /// (yaml and text forms); binary MRS payloads are skipped. Payloads
    /// keyed to providers the raw does not declare are ignored (issue
    /// #543).
    #[test]
    fn scan_lines_include_prefetched_provider_payloads() {
        let provider = || raw::RawRuleProvider {
            provider_type: "file".to_string(),
            behavior: "classical".to_string(),
            format: None,
            url: None,
            path: Some("/tmp/p.yaml".to_string()),
            interval: None,
            proxy: None,
            header: None,
            payload: None,
            extra: Default::default(),
        };
        let raw = raw::RawConfig {
            rule_providers: Some(HashMap::from([
                ("yaml-provider".to_string(), provider()),
                ("text-provider".to_string(), provider()),
                ("mrs-provider".to_string(), provider()),
            ])),
            ..Default::default()
        };
        let mut payloads = rule_provider::PrefetchedPayloads::new();
        payloads.insert(
            "yaml-provider".to_string(),
            b"payload:\n  - 'GEOIP,BR,no-resolve'\n  - DOMAIN,example.com\n".to_vec(),
        );
        payloads.insert(
            "text-provider".to_string(),
            b"# comment GEOIP,XX\nSRC-IP-ASN,15169\n".to_vec(),
        );
        payloads.insert(
            "mrs-provider".to_string(),
            meow_rules::mrs_parser::write_ruleset_mrs(
                meow_rules::mrs_parser::TYPE_DOMAIN,
                &["example.com"],
            )
            .unwrap(),
        );
        payloads.insert("undeclared".to_string(), b"GEOIP,FR\n".to_vec());
        let lines = collect_geo_scan_lines(&raw, &payloads);
        let countries = collect_geoip_countries(&lines);
        assert!(countries.contains("BR"), "yaml payload GEOIP must be seen");
        assert!(!countries.contains("XX"), "comment lines must be skipped");
        assert!(
            !countries.contains("FR"),
            "payloads for undeclared providers must be ignored"
        );
        assert!(collect_asn_numbers(&lines).contains(&15169));
    }

    /// Issue #974 — a GEOIP key that appears only inside a condition leaf
    /// likewise triggers the mmdb load, observed as the fail-fast error
    /// naming the nonexistent DB path.
    #[test]
    fn cond_only_geoip_triggers_mmdb_load() {
        let mut sub_rules = HashMap::new();
        sub_rules.insert("blk".to_string(), vec!["DOMAIN,x.test,DIRECT".to_string()]);
        let raw = raw::RawConfig {
            rules: Some(vec!["SUB-RULE,(GEOIP,JP),blk".to_string()]),
            sub_rules: Some(sub_rules),
            ..Default::default()
        };
        let nonexistent = PathBuf::from("/nonexistent-test-path-974/Country.mmdb");
        let err = build_parser_context_at(
            &raw,
            &nonexistent,
            &nonexistent_asn(),
            &nonexistent_geosite(),
            None,
            &rule_provider::PrefetchedPayloads::default(),
        )
        .expect_err("a cond-only GEOIP leaf must trigger the mmdb load");
        assert!(format!("{err}").contains("/nonexistent-test-path-974/Country.mmdb"));
    }

    /// Issue #277 — a GEOIP rule that appears only inside a sub-rules block
    /// must trigger the mmdb load (observable here as the fail-fast error for
    /// a missing DB, which names the triggering line).
    #[test]
    fn sub_rules_only_geoip_triggers_mmdb_load() {
        let mut sub_rules = HashMap::new();
        sub_rules.insert("my-sub".to_string(), vec!["GEOIP,JP,PROXY".to_string()]);
        let raw = raw::RawConfig {
            rules: Some(vec![
                "SUB-RULE,(DOMAIN-SUFFIX,example.com),my-sub".to_string()
            ]),
            sub_rules: Some(sub_rules),
            ..Default::default()
        };
        let nonexistent = PathBuf::from("/nonexistent-test-path-277/Country.mmdb");
        let err = build_parser_context_at(
            &raw,
            &nonexistent,
            &nonexistent_asn(),
            &nonexistent_geosite(),
            None,
            &rule_provider::PrefetchedPayloads::default(),
        )
        .expect_err("sub-rules GEOIP must trigger the mmdb load");
        let msg = format!("{err}");
        assert!(msg.contains("/nonexistent-test-path-277/Country.mmdb"));
        assert!(
            msg.contains("GEOIP,JP,PROXY"),
            "error must name the sub-rule line that triggered the load: {msg}"
        );
    }

    #[test]
    fn collect_geoip_countries_ignores_geosite() {
        let lines = vec![
            "GEOSITE,cn,DIRECT".to_string(),
            "DOMAIN,example.com,DIRECT".to_string(),
        ];
        assert!(collect_geoip_countries(&lines).is_empty());
    }

    /// Issue #974 — a GEOIP/GEOSITE key that exists only inside a
    /// `SUB-RULE,(cond),…` predicate still triggers and bins the database
    /// load, across every condition grammar form: prefix composites,
    /// infix `&`/`|`/`!`, and `category@attr` payloads.
    #[test]
    fn cond_leaves_feed_geo_discovery() {
        let lines = vec![
            "SUB-RULE,(GEOIP,JP),blk".to_string(),
            "SUB-RULE,((GEOIP,KR)|(GEOSITE,youtube@ads)),blk2,T".to_string(),
            "SUB-RULE,(AND,((GEOSITE,cn),(GEOIP,US,src))),blk3".to_string(),
            "SUB-RULE,(NOT,((GEOIP,TW))),blk4".to_string(),
            // A plain reference's block name is never a geo declaration.
            "SUB-RULE,GEOIP-fake-name".to_string(),
        ];
        let countries = collect_geoip_countries(&lines);
        for code in ["JP", "KR", "US", "TW"] {
            assert!(countries.contains(code), "missing cond country {code}");
        }
        assert_eq!(countries.len(), 4);
        let categories = collect_geosite_categories(&lines);
        // `@ads` keys the category, not the attribute — same split the
        // leaf build performs.
        assert!(categories.contains("youtube"));
        assert!(categories.contains("cn"));
        assert_eq!(categories.len(), 2);
    }

    /// A malformed condition contributes nothing — the parse stage owns
    /// that error; discovery must not read a geo declaration out of text
    /// it cannot validate (issue #974).
    #[test]
    fn malformed_cond_declares_no_geo() {
        let lines = vec![
            "SUB-RULE,(GEOIP,XX".to_string(),                 // unbalanced
            "SUB-RULE,(GEOIP,YY),blk,junk,extra".to_string(), // too many fields
            "SUB-RULE,(PROCESS-NAME,GEOIP,ZZ),blk".to_string(),
            "PROCESS-NAME-REGEX,GEOIP,XX,DIRECT".to_string(),
            "PROCESS-PATH-WILDCARD,GEOSITE-*-cn,DIRECT".to_string(),
        ];
        assert!(collect_geoip_countries(&lines).is_empty());
        assert!(collect_geosite_categories(&lines).is_empty());
        assert!(!lines.iter().any(|l| line_references_geoip(l)));
        assert!(!lines.iter().any(|l| line_references_geosite(l)));
    }

    fn nonexistent_asn() -> PathBuf {
        PathBuf::from("/definitely/not/a/real/path/GeoLite2-ASN.mmdb")
    }

    fn nonexistent_geosite() -> Vec<PathBuf> {
        vec![PathBuf::from("/definitely/not/a/real/path/geosite.mrs")]
    }

    #[test]
    fn no_geoip_rules_skips_mmdb_load() {
        let raw = raw_with_rules(vec![
            "DOMAIN,example.com,DIRECT",
            "IP-CIDR,10.0.0.0/8,DIRECT",
        ]);
        // Point at a path guaranteed not to exist — should be ignored.
        let nonexistent = PathBuf::from("/definitely/not/a/real/path/Country.mmdb");
        let ctx = build_parser_context_at(
            &raw,
            &nonexistent,
            &nonexistent_asn(),
            &nonexistent_geosite(),
            None,
            &rule_provider::PrefetchedPayloads::default(),
        )
        .unwrap();
        assert!(ctx.geoip.is_none());
        assert!(ctx.asn.is_none());
    }

    #[test]
    fn missing_mmdb_with_geoip_rule_errors_with_path_and_rule() {
        let raw = raw_with_rules(vec!["DOMAIN,example.com,DIRECT", "GEOIP,CN,DIRECT"]);
        let nonexistent = PathBuf::from("/nonexistent-test-path-42/Country.mmdb");
        let err = build_parser_context_at(
            &raw,
            &nonexistent,
            &nonexistent_asn(),
            &nonexistent_geosite(),
            None,
            &rule_provider::PrefetchedPayloads::default(),
        )
        .expect_err("must fail-fast when mmdb is missing");
        let msg = format!("{err}");
        assert!(
            msg.contains("/nonexistent-test-path-42/Country.mmdb"),
            "error must name the attempted path: {msg}"
        );
        assert!(
            msg.contains("GEOIP,CN,DIRECT"),
            "error must name the triggering rule: {msg}"
        );
    }

    #[test]
    fn corrupt_mmdb_errors_at_parse_stage() {
        let raw = raw_with_rules(vec!["GEOIP,CN,DIRECT"]);
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"not a real mmdb file").unwrap();
        let err = build_parser_context_at(
            &raw,
            tmp.path(),
            &nonexistent_asn(),
            &nonexistent_geosite(),
            None,
            &rule_provider::PrefetchedPayloads::default(),
        )
        .expect_err("garbage bytes must fail to parse as mmdb");
        let msg = format!("{err}");
        assert!(msg.contains("GeoIP"), "error should mention GeoIP: {msg}");
    }

    #[test]
    fn scanner_matches_src_geoip_rule() {
        // SRC-GEOIP shares the GeoIP Country database.
        assert!(line_references_geoip("SRC-GEOIP,AU,DIRECT"));
        assert!(line_references_geoip("  src-geoip,us,proxy"));
    }

    #[test]
    fn scanner_matches_ip_asn_rule() {
        assert!(line_references_asn("IP-ASN,13335,PROXY"));
        assert!(line_references_asn("  src-ip-asn,15169,DIRECT"));
        assert!(!line_references_asn("DOMAIN,example.com,DIRECT"));
        assert!(!line_references_asn("# IP-ASN,13335,PROXY"));
        assert!(!line_references_asn("GEOIP,CN,DIRECT"));
    }

    #[test]
    fn no_asn_rules_skips_asn_mmdb_load() {
        let raw = raw_with_rules(vec!["DOMAIN,example.com,DIRECT"]);
        let nonexistent_geoip = PathBuf::from("/definitely/not/a/real/path/Country.mmdb");
        let ctx = build_parser_context_at(
            &raw,
            &nonexistent_geoip,
            &nonexistent_asn(),
            &nonexistent_geosite(),
            None,
            &rule_provider::PrefetchedPayloads::default(),
        )
        .unwrap();
        assert!(ctx.asn.is_none());
    }

    // ── geo_references / GeoDataNeeds (the shared need verdict) ────────

    fn needs_of(yaml: &str, scan: &[&str]) -> GeoDataNeeds {
        let raw: raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
        let lines: Vec<String> = scan.iter().map(std::string::ToString::to_string).collect();
        super::geo_references(&raw, &lines)
    }

    /// Positive: enabled DNS + non-empty `fallback:` + no explicit
    /// `fallback-filter.geoip` → the filter is built with its geoip gate
    /// defaulting to true, so the MMDB is a consumer even with no GEOIP
    /// rule anywhere.
    #[test]
    fn fallback_filter_defaults_to_geoip_need() {
        let needs = needs_of(
            "dns:\n  enable: true\n  fallback:\n    - tls://8.8.8.8\n",
            &[],
        );
        assert!(needs.mmdb, "default fallback-filter.geoip is true");
        assert!(!needs.asn && !needs.geosite);
    }

    #[test]
    fn fallback_filter_geoip_disabled_dns_is_no_need() {
        // `dns.enable: false` → `parse_dns` never builds the filter — the
        // reference is dead and must not download an MMDB.
        let needs = needs_of(
            "dns:\n  enable: false\n  fallback:\n    - tls://8.8.8.8\n",
            &[],
        );
        assert!(!needs.mmdb);
        // Absent `dns:` is the same dead reference.
        let needs = needs_of("mode: rule\n", &[]);
        assert!(!needs.mmdb);
    }

    #[test]
    fn fallback_filter_geoip_empty_fallback_is_no_need() {
        // Enabled DNS with no `fallback:` nameservers → no filter is built.
        let needs = needs_of("dns:\n  enable: true\n", &[]);
        assert!(!needs.mmdb);
        let needs = needs_of("dns:\n  enable: true\n  fallback: []\n", &[]);
        assert!(!needs.mmdb);
    }

    #[test]
    fn fallback_filter_geoip_explicit_false_is_no_need() {
        let needs = needs_of(
            "dns:\n  enable: true\n  fallback:\n    - tls://8.8.8.8\n  \
             fallback-filter:\n    geoip: false\n",
            &[],
        );
        assert!(!needs.mmdb);
    }

    /// The `dns.enable` gate on the nameserver-policy consumer: a
    /// `geosite:` policy key under disabled DNS must not count, matching
    /// `parse_dns`'s early return.
    #[test]
    fn geosite_policy_disabled_dns_is_no_need() {
        let needs = needs_of(
            "dns:\n  enable: false\n  nameserver-policy:\n    \
             \"geosite:cn\": tls://8.8.8.8\n",
            &[],
        );
        assert!(!needs.geosite);
        let needs = needs_of(
            "dns:\n  enable: true\n  nameserver-policy:\n    \
             \"geosite:cn\": tls://8.8.8.8\n",
            &[],
        );
        assert!(needs.geosite);
    }

    /// Rule lines still dominate — a GEOIP rule must flag the MMDB need
    /// regardless of the DNS filter's state.
    #[test]
    fn geo_references_union_of_rules_and_dns() {
        let needs = needs_of("mode: rule\n", &["GEOIP,CN,DIRECT"]);
        assert!(needs.mmdb);
        let needs = needs_of("mode: rule\n", &["IP-ASN,13335,PROXY"]);
        assert!(needs.asn && !needs.mmdb && !needs.geosite);
        let needs = needs_of("mode: rule\n", &["GEOSITE,cn,PROXY"]);
        assert!(needs.geosite && !needs.mmdb);
    }

    /// The acceptance pin: a config whose ONLY MMDB consumer is the DNS
    /// fallback filter (`dns.enable: true` + non-empty `fallback:` +
    /// `fallback-filter.geoip` defaulting true) must produce the MMDB in
    /// `missing_geodata_downloads` — and must trip
    /// `prefetch_proxy_layer_needed` so the download can ride a proxy even
    /// with no provider configured. `mmdb-path` points into a tempdir so
    /// the file is absent.
    #[test]
    fn fallback_filter_geoip_triggers_mmdb_download_need() {
        let dir = tempfile::tempdir().unwrap();
        let missing_mmdb = dir.path().join("absent.mmdb");
        let geo = GeoDataConfig {
            mmdb_path: Some(missing_mmdb.clone()),
            ..GeoDataConfig::default()
        };
        let raw: raw::RawConfig = serde_saphyr::from_str(
            "dns:\n  enable: true\n  fallback:\n    - tls://8.8.8.8\n\
             proxies:\n  - {name: p, type: direct}\n",
        )
        .unwrap();

        let downloads = super::missing_geodata_downloads(&geo, geo_references(&raw, &[]));
        assert_eq!(
            downloads.len(),
            1,
            "expected exactly the mmdb download: {downloads:?}"
        );
        assert_eq!(downloads[0].1, missing_mmdb);
        assert_eq!(downloads[0].0, &geo.mmdb_url);
        assert!(
            prefetch_proxy_layer_needed(&raw, &geo),
            "a missing referenced DB must force the prefetch proxy layer"
        );

        // The three dead-reference shapes produce an empty download list —
        // the needs-level detail lives in the tests above; here the
        // download verdict itself must be empty.
        for yaml in [
            "dns:\n  enable: true\n  fallback:\n    - tls://8.8.8.8\n  \
             fallback-filter:\n    geoip: false\n",
            "dns:\n  enable: false\n  fallback:\n    - tls://8.8.8.8\n",
            "dns:\n  enable: true\n  fallback: []\n",
        ] {
            let raw: raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
            assert!(
                super::missing_geodata_downloads(&geo, geo_references(&raw, &[])).is_empty(),
                "{yaml} must produce no downloads"
            );
        }
    }

    /// Per-target independence at the startup-fetch level: with several
    /// referenced DBs missing, one target's failed download must warn and
    /// move on — never block the rest. The ASN origin serves a body while
    /// the MMDB URL is unreachable.
    #[tokio::test]
    async fn ensure_geodata_one_failure_does_not_block_the_rest() {
        let (asn_addr, asn_hits) = crate::test_support::serve_body(b"asn-db").await;
        let dir = tempfile::tempdir().unwrap();
        let mmdb_target = dir.path().join("absent.mmdb");
        let asn_target = dir.path().join("asn.mmdb");
        let geo = GeoDataConfig {
            mmdb_path: Some(mmdb_target.clone()),
            asn_path: Some(asn_target.clone()),
            // Unreachable — refused instantly, the failure must not leak
            // into the sibling download.
            mmdb_url: "http://127.0.0.1:1/country.mmdb".to_string(),
            asn_url: format!("http://{asn_addr}/asn.mmdb"),
            ..GeoDataConfig::default()
        };
        let raw = raw_with_rules(vec![
            "GEOIP,CN,DIRECT",
            "IP-ASN,13335,DIRECT",
            "MATCH,DIRECT",
        ]);
        let scan = collect_geo_scan_lines(&raw, &rule_provider::PrefetchedPayloads::default());
        assert_eq!(
            super::missing_geodata_downloads(&geo, geo_references(&raw, &scan)).len(),
            2,
            "both DBs are referenced and missing"
        );

        super::ensure_geodata(&raw, &geo, &scan, None, &std::collections::HashSet::new()).await;

        assert!(
            asn_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "the ASN origin must be dialed despite the MMDB failure"
        );
        assert_eq!(std::fs::read(&asn_target).unwrap(), b"asn-db");
        assert!(
            !mmdb_target.exists(),
            "the failed target leaves no partial file"
        );
    }

    /// With no proxy layer at all (no `proxies:`/`proxy-groups:`), a
    /// `geodata.proxy`/`MATCH` builtin still classifies: `REJECT` gates
    /// the download instead of falling back to direct egress (issue
    /// #974 review).
    #[tokio::test]
    async fn ensure_geodata_builtins_apply_without_a_proxy_map() {
        let (addr, hits) = crate::test_support::serve_body(b"mmdb").await;
        let dir = tempfile::tempdir().unwrap();
        let mmdb_target = dir.path().join("absent.mmdb");
        let geo = GeoDataConfig {
            mmdb_path: Some(mmdb_target.clone()),
            mmdb_url: format!("http://{addr}/country.mmdb"),
            proxy: Some("REJECT".to_string()),
            ..GeoDataConfig::default()
        };
        let raw = raw_with_rules(vec!["GEOIP,CN,DIRECT", "MATCH,DIRECT"]);
        let scan = collect_geo_scan_lines(&raw, &rule_provider::PrefetchedPayloads::default());
        assert_eq!(
            super::missing_geodata_downloads(&geo, geo_references(&raw, &scan)).len(),
            1,
            "the mmdb is referenced and missing"
        );

        super::ensure_geodata(&raw, &geo, &scan, None, &std::collections::HashSet::new()).await;
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "geodata.proxy: REJECT skips the download even without a map"
        );
        assert!(!mmdb_target.exists());

        // The same gate through the mode's default route: MATCH,REJECT.
        let geo = GeoDataConfig { proxy: None, ..geo };
        let raw = raw_with_rules(vec!["GEOIP,CN,DIRECT", "MATCH,REJECT"]);
        let scan = collect_geo_scan_lines(&raw, &rule_provider::PrefetchedPayloads::default());
        super::ensure_geodata(&raw, &geo, &scan, None, &std::collections::HashSet::new()).await;
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "MATCH,REJECT gates the download without a map too"
        );
    }

    /// A live reload that references a DB startup never needed downloads it
    /// before the rules that need it are parsed; a validation rebuild
    /// (`rebuild_from_raw`) never reaches the network.
    #[tokio::test(flavor = "multi_thread")]
    async fn rebuild_from_raw_runtime_downloads_newly_referenced_geosite() {
        let body =
            meow_rules::mrs_parser::write_geosite_mrs(&meow_rules::mrs_parser::GeositePayload {
                categories: vec![("testcat".to_string(), vec!["hit.example".to_string()])],
            })
            .unwrap();
        let (addr, hits) = crate::test_support::serve_body(body.clone().leak()).await;
        let dir = tempfile::tempdir().unwrap();
        let geosite = dir.path().join("geosite.mrs");
        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "geodata:\n  geosite-path: '{}'\n  url:\n    geosite: 'http://{addr}/geosite.mrs'\n\
             rules:\n  - GEOSITE,testcat,DIRECT\n  - MATCH,DIRECT\n",
            geosite.display()
        ))
        .unwrap();

        let validate = raw.clone();
        let dir_path = dir.path().to_path_buf();
        let validate_dir = dir_path.clone();
        tokio::task::spawn_blocking(move || {
            super::rebuild_from_raw_with_resolver(
                &validate,
                None,
                Some(&validate_dir),
                &HashMap::new(),
                None,
                &meow_proxy::SelectionBacking::unpersisted(),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!geosite.exists());

        let rebuilt = tokio::task::spawn_blocking(move || {
            super::rebuild_from_raw_runtime(
                &raw,
                None,
                &HashMap::new(),
                Some(&dir_path),
                &meow_proxy::dialer::ProxyRegistry::default(),
                &meow_proxy::SelectionBacking::unpersisted(),
                &meow_dns::new_dns_outbound_cell(),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&geosite).unwrap(), body);
        assert_eq!(rebuilt.rules.len(), 2);
    }

    // ── resolve_geodata_egress ────────────────────────────────────────

    fn proxy_map(names: &[&str]) -> HashMap<SmolStr, Arc<dyn Proxy>> {
        names
            .iter()
            .map(|n| {
                // A bare DIRECT adapter wrapped in the standard registry
                // shell — identity is the map key, not the adapter name.
                let adapter = meow_proxy::DirectAdapter::new();
                (
                    SmolStr::from(*n),
                    Arc::new(proxy_parser::WrappedProxy::new(Box::new(adapter))) as Arc<dyn Proxy>,
                )
            })
            .collect()
    }

    /// Resolve the egress for `yaml` in `mode` against a map of `names`.
    fn egress_in(
        yaml: &str,
        mode: TunnelMode,
        names: &[&str],
    ) -> (GeodataEgress, HashMap<SmolStr, Arc<dyn Proxy>>) {
        egress_with(yaml, mode, names, &[])
    }

    /// [`egress_in`] with the proxy-providers in `chained` carrying
    /// `dialer-proxy` nodes.
    fn egress_with(
        yaml: &str,
        mode: TunnelMode,
        names: &[&str],
        chained: &[&str],
    ) -> (GeodataEgress, HashMap<SmolStr, Arc<dyn Proxy>>) {
        let raw: raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
        let geo = geodata::parse_geodata(&raw).unwrap();
        let map = proxy_map(names);
        let chained = chained.iter().map(ToString::to_string).collect();
        (
            super::resolve_geodata_egress(&raw, &geo, mode, &map, &chained),
            map,
        )
    }

    fn egress(yaml: &str, names: &[&str]) -> (GeodataEgress, HashMap<SmolStr, Arc<dyn Proxy>>) {
        egress_in(yaml, TunnelMode::Rule, names)
    }

    /// `egress` rides `map[name]`, with the direct fallback iff `fallback`.
    #[track_caller]
    fn assert_rides(
        egress: &GeodataEgress,
        map: &HashMap<SmolStr, Arc<dyn Proxy>>,
        name: &str,
        fallback: bool,
    ) {
        match egress {
            GeodataEgress::Proxy {
                proxy,
                direct_fallback,
            } => {
                assert!(Arc::ptr_eq(proxy, &map[name]), "expected {name}");
                assert_eq!(*direct_fallback, fallback, "direct_fallback for {name}");
            }
            other => panic!("expected a ride through {name}, got {other:?}"),
        }
    }

    /// Explicit `geodata.proxy` names a map entry → that adapter, with no
    /// direct fallback: an explicit egress fails loudly (#625).
    #[test]
    fn geodata_proxy_named_entry_wins() {
        let (e, map) = egress(
            "geodata:\n  proxy: out\nproxies:\n  - {name: p, type: direct}\n",
            &["p", "out"],
        );
        assert_rides(&e, &map, "out", false);
    }

    /// Built-in names (case-insensitive): the direct-shaped ones fetch
    /// direct, the REJECT-shaped ones skip the download.
    #[test]
    fn geodata_proxy_builtin_names() {
        for (name, rejected) in [
            ("DIRECT", None),
            ("direct", None),
            ("COMPATIBLE", None),
            ("pass", None),
            ("PASS-RULE", None),
            ("Reject", Some("REJECT")),
            ("REJECT-DROP", Some("REJECT-DROP")),
        ] {
            let yaml =
                format!("geodata:\n  proxy: \"{name}\"\nproxies:\n  - {{name: p, type: direct}}\n");
            match (egress(&yaml, &["p"]).0, rejected) {
                (GeodataEgress::Direct, None) => {}
                (GeodataEgress::Rejected(got), Some(want)) => assert_eq!(got, want, "{name}"),
                (other, _) => panic!("{name}: unexpected {other:?}"),
            }
        }
    }

    /// A user node whose name only differs in case from a built-in (`pass`)
    /// is that node — the tunnel binds it by exact name — while the exact
    /// built-in spelling stays the built-in even though the map holds it.
    #[test]
    fn geodata_proxy_exact_name_beats_case_insensitive_builtin() {
        let (e, map) = egress(
            "proxies:\n  - {name: pass, type: direct}\nrules:\n  - MATCH,pass\n",
            &["pass", "PASS"],
        );
        assert_rides(&e, &map, "pass", true);
        let (e, map) = egress("geodata:\n  proxy: pass\n", &["pass"]);
        assert_rides(&e, &map, "pass", false);
        let (e, _) = egress("rules:\n  - MATCH,PASS\n", &["pass", "PASS"]);
        assert!(matches!(e, GeodataEgress::Direct), "{e:?}");
    }

    /// Blank and unknown explicit names fall through to the default egress.
    #[test]
    fn geodata_proxy_blank_and_unknown_fall_through() {
        for val in ["\"\"", "\"   \"", "ghost"] {
            let yaml = format!(
                "geodata:\n  proxy: {val}\nproxies:\n  - {{name: p, type: direct}}\n\
                 rules:\n  - MATCH,DIRECT\n"
            );
            // MATCH,DIRECT is the default egress → direct.
            let (e, _) = egress(&yaml, &["p"]);
            assert!(
                matches!(e, GeodataEgress::Direct),
                "proxy {val} must fall through to the MATCH target, got {e:?}"
            );
        }
    }

    /// No explicit override → the LAST top-level `MATCH` target wins, and
    /// being implied it may fall back direct.
    #[test]
    fn geodata_proxy_match_target_is_default_egress() {
        let (e, map) = egress(
            "proxies:\n  - {name: p, type: direct}\n\
             rules:\n  - MATCH,early\n  - GEOIP,CN,out\n  - MATCH,out\n",
            &["p", "early", "out"],
        );
        assert_rides(&e, &map, "out", true);
    }

    /// `MATCH,<built-in>` follows the built-in; `MATCH` vs `match` is
    /// case-insensitive.
    #[test]
    fn geodata_proxy_match_builtin_targets() {
        for m in ["MATCH,DIRECT", "MATCH,PASS-RULE"] {
            let yaml = format!("proxies:\n  - {{name: p, type: direct}}\nrules:\n  - {m}\n");
            let (e, _) = egress(&yaml, &["p"]);
            assert!(
                matches!(e, GeodataEgress::Direct),
                "{m} → direct, got {e:?}"
            );
        }
        let (e, _) = egress(
            "proxies:\n  - {name: p, type: direct}\nrules:\n  - match,reject\n",
            &["p"],
        );
        assert!(
            matches!(e, GeodataEgress::Rejected("REJECT")),
            "MATCH,REJECT must not download direct, got {e:?}"
        );
    }

    /// A MATCH target absent from the built map warns and falls through to
    /// `first_named_proxy` — a typo'd egress must not strand the download.
    #[test]
    fn geodata_proxy_missing_match_target_falls_back() {
        let (e, map) = egress(
            "proxies:\n  - {name: p, type: direct}\nrules:\n  - MATCH,ghost\n",
            &["p"],
        );
        assert_rides(&e, &map, "p", true);
    }

    /// A static `dialer-proxy` chain is deliberate egress: no direct
    /// fallback, whether it is the guessed `proxies[0]` or the MATCH target.
    #[test]
    fn geodata_proxy_chained_first_named_does_not_fall_back() {
        let (e, map) = egress(
            "proxies:\n  - {name: p, type: direct, dialer-proxy: front}\n  \
             - {name: front, type: direct}\n",
            &["p", "front"],
        );
        assert_rides(&e, &map, "p", false);
        let (e, map) = egress(
            "proxies:\n  - {name: front, type: direct}\n  \
             - {name: p, type: direct, dialer-proxy: front}\nrules:\n  - MATCH,p\n",
            &["p", "front"],
        );
        assert_rides(&e, &map, "p", false);
    }

    /// A group that can reach a static chain — a member, a nested group's
    /// member, `include-all`, or the synthesized `GLOBAL` — gets no direct
    /// fallback; a group of plain members keeps it.
    #[test]
    fn geodata_proxy_group_reaching_a_chain_does_not_fall_back() {
        let proxies = "proxies:\n  - {name: front, type: direct}\n  \
                       - {name: c, type: direct, dialer-proxy: front}\n  \
                       - {name: plain, type: direct}\n";
        let names = ["front", "c", "plain", "G", "H", "GLOBAL"];
        for (groups, fallback) in [
            ("  - {name: G, type: select, proxies: [plain, c]}\n", false),
            (
                "  - {name: H, type: select, proxies: [c]}\n  \
                 - {name: G, type: select, proxies: [plain, H]}\n",
                false,
            ),
            ("  - {name: G, type: select, include-all: true}\n", false),
            ("  - {name: G, type: select, proxies: [plain]}\n", true),
            (
                "  - {name: G, type: select, proxies: [plain, G2]}\n  \
                 - {name: G2, type: select, proxies: [G]}\n",
                true,
            ),
        ] {
            let yaml = format!("{proxies}proxy-groups:\n{groups}rules:\n  - MATCH,G\n");
            let (e, map) = egress(&yaml, &names);
            assert_rides(&e, &map, "G", fallback);
        }
        let (e, map) = egress_in(proxies, TunnelMode::Global, &names);
        assert_rides(&e, &map, "GLOBAL", false);
    }

    /// A group fed by a proxy-provider whose nodes declare `dialer-proxy` —
    /// named in `use:`, or pulled in by `include-all`/`include-all-providers`
    /// or a synthesized `GLOBAL` — gets no direct fallback; a group using
    /// only chain-free providers keeps it.
    #[test]
    fn geodata_proxy_group_using_a_chained_provider_does_not_fall_back() {
        let names = ["G", "GLOBAL"];
        for (group, chained, fallback) in [
            (
                "{name: G, type: select, use: [chain]}",
                &["chain"][..],
                false,
            ),
            (
                "{name: G, type: select, use: [plain]}",
                &["chain"][..],
                true,
            ),
            (
                "{name: G, type: select, include-all-providers: true}",
                &["chain"][..],
                false,
            ),
            (
                "{name: G, type: select, include-all: true}",
                &["chain"][..],
                false,
            ),
            (
                "{name: G, type: select, include-all-providers: true}",
                &[][..],
                true,
            ),
        ] {
            let yaml = format!("proxy-groups:\n  - {group}\nrules:\n  - MATCH,G\n");
            let (e, map) = egress_with(&yaml, TunnelMode::Rule, &names, chained);
            assert_rides(&e, &map, "G", fallback);
        }
        let (e, map) = egress_with("mode: global\n", TunnelMode::Global, &names, &["chain"]);
        assert_rides(&e, &map, "GLOBAL", false);
    }

    /// No override and no MATCH → `proxies[0]` (the legacy default).
    #[test]
    fn geodata_proxy_no_match_uses_first_named() {
        let (e, map) = egress(
            "proxies:\n  - {name: p, type: direct}\n  - {name: q, type: direct}\n",
            &["p", "q"],
        );
        assert_rides(&e, &map, "p", true);

        // Empty proxies / empty map → direct.
        let (e, _) = egress("mode: rule\n", &[]);
        assert!(matches!(e, GeodataEgress::Direct), "{e:?}");
    }

    /// A group name resolves as-is against the map (the map holds the built
    /// group adapter — no leaf-stripping; the selector's persisted choice
    /// or first member dials at fetch time).
    #[test]
    fn geodata_proxy_group_name_resolves_to_group_adapter() {
        let (e, map) = egress("geodata:\n  proxy: select-group\n", &["select-group"]);
        assert_rides(&e, &map, "select-group", false);
    }

    /// The mode's default route replaces MATCH outside `rule` mode: `direct`
    /// fetches direct, `global` rides `GLOBAL` (direct without one, as the
    /// tunnel routes). An explicit `geodata.proxy` still wins.
    #[test]
    fn geodata_proxy_follows_tunnel_mode() {
        let yaml = "proxies:\n  - {name: out, type: direct}\nrules:\n  - MATCH,out\n";
        let (e, _) = egress_in(yaml, TunnelMode::Direct, &["out", "GLOBAL"]);
        assert!(matches!(e, GeodataEgress::Direct), "{e:?}");
        let (e, map) = egress_in(yaml, TunnelMode::Global, &["out", "GLOBAL"]);
        assert_rides(&e, &map, "GLOBAL", true);

        let yaml = "proxies:\n  - {name: out, type: direct}\nrules:\n  - MATCH,DIRECT\n";
        let (e, map) = egress_in(yaml, TunnelMode::Global, &["out", "GLOBAL"]);
        assert_rides(&e, &map, "GLOBAL", true);
        let (e, _) = egress_in(yaml, TunnelMode::Global, &["out"]);
        assert!(matches!(e, GeodataEgress::Direct), "{e:?}");

        let (e, map) = egress_in(
            "geodata:\n  proxy: out\nrules:\n  - MATCH,DIRECT\n",
            TunnelMode::Direct,
            &["out"],
        );
        assert_rides(&e, &map, "out", false);
    }

    /// Regression for meow-ios#112: YAML anchor merge keys (`<<: *anchor`)
    /// in `rule-providers` must expand before typed deserialisation, otherwise
    /// merged fields like `type` look missing and the import fails.
    #[test]
    fn parse_raw_yaml_expands_anchor_merge_keys() {
        let yaml = r"
rule-anchor:
  domain: &domain {type: http, interval: 86400, behavior: domain, format: mrs}

rule-providers:
  cn_domain: {<<: *domain, url: 'https://example.invalid/cn.mrs'}
";
        let raw = super::parse_raw_yaml(yaml).expect("merge keys must expand");
        let providers = raw.rule_providers.expect("rule-providers present");
        let cn = providers.get("cn_domain").expect("cn_domain entry");
        // After merge expansion the anchor's `type` and `behavior` fields are
        // materialised on the typed struct — without the parser's merge-key
        // policy these would appear missing and deserialisation would fail
        // with `missing field`.
        assert_eq!(cn.provider_type, "http");
        assert_eq!(cn.behavior, "domain");
        assert_eq!(cn.format.as_deref(), Some("mrs"));
        assert_eq!(cn.interval, Some(86400));
        assert_eq!(cn.url.as_deref(), Some("https://example.invalid/cn.mrs"));
    }

    #[test]
    fn provider_cache_dir_prefers_home_override() {
        let home = PathBuf::from("/tmp/meow-home");
        let got = super::resource_cache_dir_for_config_path_with_home(
            "/elsewhere/config.yaml",
            Some(home.clone()),
        );
        assert_eq!(got, home);
    }

    #[test]
    fn provider_cache_dir_uses_config_parent_without_home_override() {
        let got = super::resource_cache_dir_for_config_path_with_home("/tmp/cfg/config.yaml", None);
        assert_eq!(got, PathBuf::from("/tmp/cfg"));
    }

    #[test]
    fn provider_cache_dir_does_not_fall_back_to_cwd_for_bare_config_name() {
        let got = super::resource_cache_dir_for_config_path_with_home("config.yaml", None);
        assert_eq!(got, meow_common::xdg_home_dir());
        assert_ne!(got, PathBuf::from("."));
    }

    #[test]
    fn missing_asn_mmdb_with_ip_asn_rule_errors_with_path_and_rule() {
        let raw = raw_with_rules(vec!["IP-ASN,13335,PROXY"]);
        let nonexistent_geoip = PathBuf::from("/definitely/not/a/real/path/Country.mmdb");
        let asn = PathBuf::from("/nonexistent-test-path-asn/GeoLite2-ASN.mmdb");
        let err = build_parser_context_at(
            &raw,
            &nonexistent_geoip,
            &asn,
            &nonexistent_geosite(),
            None,
            &rule_provider::PrefetchedPayloads::default(),
        )
        .expect_err("must fail-fast when ASN mmdb is missing");
        let msg = format!("{err}");
        assert!(
            msg.contains(&asn.display().to_string()),
            "error must name the attempted path: {msg}"
        );
        assert!(
            msg.contains("IP-ASN,13335,PROXY"),
            "error must name the triggering rule: {msg}"
        );
    }
}

#[cfg(test)]
mod load_config_encoding_tests {
    use super::load_config;
    use std::io::Write;

    // Minimal config body that parse_raw_yaml accepts; load_config will still
    // fail downstream on missing fields, so we only care that the read+decode
    // step succeeds (i.e. the BOM was stripped and YAML parsing started).
    const MINIMAL_YAML: &str = "port: 7890\n";

    // `tag` must be unique per test: these tests run concurrently in one
    // process, and SystemTime's clock granularity is coarse enough that two
    // tests starting in the same tick collide on a pid+nanos-only name (one
    // test then reads the other's bytes — observed as a flaky failure).
    fn write_tmp(tag: &str, bytes: &[u8]) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        path.push(format!("meow-cfg-{tag}-{pid}-{nanos}.yaml"));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        path
    }

    #[tokio::test]
    async fn invalid_utf8_yields_actionable_error() {
        // 0xFF is never valid in UTF-8.
        let path = write_tmp("invalid-utf8", b"port: 7890\nrubbish: \xFF\xFE\n");
        let Err(err) = load_config(path.to_str().unwrap()).await else {
            panic!("non-UTF-8 config must fail");
        };
        let _ = std::fs::remove_file(&path);
        let msg = format!("{err}");
        assert!(
            msg.contains("not valid UTF-8"),
            "error must mention UTF-8: {msg}"
        );
        assert!(
            msg.contains(path.to_str().unwrap()),
            "error must include the config path: {msg}"
        );
    }

    #[tokio::test]
    async fn utf8_bom_is_stripped() {
        let mut bytes = b"\xEF\xBB\xBF".to_vec();
        bytes.extend_from_slice(MINIMAL_YAML.as_bytes());
        let path = write_tmp("bom", &bytes);
        // We don't assert success of full load_config (it requires more fields),
        // but the error — if any — must NOT be the UTF-8/BOM error path.
        let result = load_config(path.to_str().unwrap()).await;
        let _ = std::fs::remove_file(&path);
        if let Err(e) = result {
            let msg = format!("{e}");
            assert!(
                !msg.contains("not valid UTF-8"),
                "BOM-prefixed UTF-8 must not trigger encoding error: {msg}"
            );
        }
    }
}

#[cfg(test)]
mod socket_address_tests {
    use super::parse_optional_socket_addr;

    #[test]
    fn configured_socket_addresses_are_validated() {
        assert_eq!(
            parse_optional_socket_addr("dns.listen", Some("127.0.0.1:53")).unwrap(),
            Some("127.0.0.1:53".parse().unwrap())
        );
        assert!(parse_optional_socket_addr("dns.listen", Some("localhost")).is_err());
        assert!(parse_optional_socket_addr("dns.listen", Some("127.0.0.1:70000")).is_err());
        assert!(parse_optional_socket_addr("external-controller", Some("[::1]:9090")).is_ok());
        assert_eq!(
            parse_optional_socket_addr("external-controller", Some(":9090")).unwrap(),
            Some("0.0.0.0:9090".parse().unwrap())
        );
        assert_eq!(
            parse_optional_socket_addr("dns.listen", Some("127.0.0.1:0")).unwrap(),
            Some("127.0.0.1:0".parse().unwrap())
        );
        assert_eq!(
            parse_optional_socket_addr("dns.listen", None).unwrap(),
            None
        );
    }
}

#[cfg(test)]
mod listener_bind_tests {
    use super::resolve_listener_bind;

    #[test]
    fn ip_literal_plus_port() {
        assert_eq!(
            resolve_listener_bind("127.0.0.1", Some(7890)).unwrap(),
            ("127.0.0.1".into(), 7890)
        );
        assert_eq!(
            resolve_listener_bind("0.0.0.0", None).unwrap(),
            ("0.0.0.0".into(), 0)
        );
        assert_eq!(
            resolve_listener_bind("::", Some(7890)).unwrap(),
            ("::".into(), 7890)
        );
    }

    #[test]
    fn host_port_ephemeral() {
        assert_eq!(
            resolve_listener_bind("127.0.0.1:0", None).unwrap(),
            ("127.0.0.1".into(), 0)
        );
        assert_eq!(
            resolve_listener_bind("[::1]:0", None).unwrap(),
            ("::1".into(), 0)
        );
    }

    #[test]
    fn host_port_explicit() {
        assert_eq!(
            resolve_listener_bind("0.0.0.0:7891", None).unwrap(),
            ("0.0.0.0".into(), 7891)
        );
        assert_eq!(
            resolve_listener_bind("127.0.0.1:7891", Some(7891)).unwrap(),
            ("127.0.0.1".into(), 7891)
        );
        // listen :0 + explicit port uses the port field
        assert_eq!(
            resolve_listener_bind("127.0.0.1:0", Some(7890)).unwrap(),
            ("127.0.0.1".into(), 7890)
        );
    }

    #[test]
    fn host_port_conflict_errors() {
        let err = resolve_listener_bind("127.0.0.1:7891", Some(7892)).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("conflicts"), "msg: {msg}");
        assert!(msg.contains("7891"), "msg: {msg}");
        assert!(msg.contains("7892"), "msg: {msg}");
    }

    #[test]
    fn hostname_is_rejected() {
        let err = resolve_listener_bind("localhost:0", None).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("invalid bind address"), "msg: {msg}");
    }

    #[test]
    fn bracketed_no_port_ipv6_accepted() {
        assert_eq!(
            resolve_listener_bind("[::]", Some(7893)).unwrap(),
            ("::".into(), 7893)
        );
        assert_eq!(
            resolve_listener_bind("[fd00::1]", None).unwrap(),
            ("fd00::1".into(), 0)
        );
        // Brackets are IPv6-only per RFC 3986.
        assert!(resolve_listener_bind("[127.0.0.1]", Some(7893)).is_err());
    }

    #[test]
    fn tproxy_udp_bracketed_v6_diagnostics() {
        use super::validate_tproxy_udp_listen;

        validate_tproxy_udp_listen("[::]", "gw").expect("[::] is valid dual-stack");
        validate_tproxy_udp_listen("[fd00::1]", "gw").expect("[fd00::1] is valid ULA");

        let mapped = validate_tproxy_udp_listen("[::ffff:1.2.3.4]", "gw").unwrap_err();
        assert!(
            mapped.to_string().contains("IPv4-mapped"),
            "unexpected diagnostic: {mapped}"
        );

        let link_local = validate_tproxy_udp_listen("[fe80::1]", "gw").unwrap_err();
        assert!(
            link_local.to_string().contains("link-local"),
            "unexpected diagnostic: {link_local}"
        );

        for scoped in ["[fe80::1%2]", "[fe80::1%eth0]", "[fe80::1%eth0]:7893"] {
            let err = validate_tproxy_udp_listen(scoped, "gw").unwrap_err();
            assert!(
                err.to_string().contains("scoped IPv6"),
                "expected scoped IPv6 diagnostic for '{scoped}', got: {err}"
            );
        }
    }
}

#[cfg(test)]
mod bind_address_tests {
    use super::load_config_from_str;

    // Regression tests for #388: mihomo/Clash Verge configs use
    // `bind-address: '*'` as the all-interfaces wildcard; feeding the raw
    // `*` to the listener's IpAddr parse was a fatal startup error.

    #[tokio::test]
    async fn wildcard_star_normalizes_to_unspecified_ipv4() {
        let config = load_config_from_str("mixed-port: 7890\nallow-lan: true\nbind-address: '*'\n")
            .await
            .expect("bind-address '*' must be accepted");
        assert_eq!(config.general.bind_address, "0.0.0.0");
        assert_eq!(config.listeners.bind_address, "0.0.0.0");
    }

    #[tokio::test]
    async fn empty_bind_address_normalizes_to_unspecified_ipv4() {
        let config = load_config_from_str("allow-lan: true\nbind-address: ''\n")
            .await
            .expect("empty bind-address must be accepted");
        assert_eq!(config.general.bind_address, "0.0.0.0");
    }

    #[tokio::test]
    async fn explicit_bind_address_is_preserved() {
        let config = load_config_from_str("allow-lan: true\nbind-address: '::'\n")
            .await
            .expect("explicit bind-address must load");
        assert_eq!(config.general.bind_address, "::");
    }

    #[tokio::test]
    async fn default_bind_address_is_loopback() {
        let config = load_config_from_str("mixed-port: 7890\n")
            .await
            .expect("minimal config must load");
        assert_eq!(config.general.bind_address, "127.0.0.1");
    }
}

#[cfg(test)]
mod async_guard_tests {
    // F1: compile-time guard — load_config_from_str must remain async.
    // This test body pins the future; if load_config_from_str is ever de-async-ified
    // the `Box::pin(...)` line below will fail to compile with a type error.
    #[allow(dead_code)] // intentional: compile-time guard, never called at runtime
    fn load_config_from_str_is_async_compile_check() {
        use std::future::Future;
        use std::pin::Pin;
        let _fut: Pin<Box<dyn Future<Output = _>>> = Box::pin(super::load_config_from_str(""));
    }
}

#[cfg(test)]
mod provider_path_safety_tests {
    //! Issue #429: rule-provider `path:` containment — a hostile config (e.g.
    //! via `PUT /configs`) must fail validation before any fetch or write.
    use super::*;

    #[test]
    fn rebuild_rejects_rule_provider_path_escaping_cache_dir() {
        let dir = tempfile::tempdir().unwrap();
        let raw: raw::RawConfig = serde_saphyr::from_str(
            r#"
rule-providers:
  x:
    type: http
    behavior: domain
    format: yaml
    url: "http://127.0.0.1:1/payload"
    path: "/etc/cron.d/pwned"
rules:
  - "MATCH,DIRECT"
"#,
        )
        .unwrap();
        let Err(err) = rebuild_from_raw_with_cache_dir(&raw, Some(dir.path()), None) else {
            panic!("escaping rule-provider path must fail the rebuild");
        };
        assert!(err.to_string().contains("escapes"), "unexpected: {err}");
    }

    #[test]
    fn rebuild_rejects_proxy_provider_path_escaping_cache_dir() {
        // PR #444 review follow-up: proxy-provider containment violations
        // fail the rebuild loudly (rule-provider parity) instead of the
        // provider being warn-skipped and its groups silently degrading.
        let dir = tempfile::tempdir().unwrap();
        let raw: raw::RawConfig = serde_saphyr::from_str(
            r#"
proxy-providers:
  evil:
    type: http
    url: "http://127.0.0.1:1/proxies.yaml"
    path: "/etc/cron.d/pwned"
proxy-groups:
  - name: g
    type: select
    use: [evil]
rules:
  - "MATCH,DIRECT"
"#,
        )
        .unwrap();
        let Err(err) = rebuild_from_raw_with_cache_dir(&raw, Some(dir.path()), None) else {
            panic!("escaping proxy-provider path must fail the rebuild");
        };
        let msg = err.to_string();
        assert!(msg.contains("evil"), "must name the provider: {msg}");
        assert!(msg.contains("escapes"), "unexpected: {msg}");
    }

    #[test]
    fn rebuild_rejects_file_provider_path_without_cache_dir() {
        // `rebuild_from_raw` is the genuinely rootless `cache_dir = None`
        // path (FFI callers with no on-disk config, plain unit tests, …).
        // Trusted daemon rebuilds — subscription refresh, geodata rebuild,
        // and `PUT /configs` via `rebuild_from_raw_runtime` — always thread
        // the real startup provider-cache dir through instead (issue #429
        // follow-up), so they hit the `Some(cache_dir)` path below, not
        // this one.
        //
        // Here there is no containment root at all, so a caller-named file
        // path is a hard error.
        let raw: raw::RawConfig = serde_saphyr::from_str(
            r#"
rule-providers:
  x:
    type: file
    behavior: domain
    path: "/etc/passwd"
rules:
  - "MATCH,DIRECT"
"#,
        )
        .unwrap();
        let Err(err) = rebuild_from_raw(&raw) else {
            panic!("file provider path without a cache dir must fail the rebuild");
        };
        assert!(
            err.to_string().contains("cache directory"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn trusted_runtime_rebuilds_keep_working_with_a_file_rule_provider() {
        // Regression for the PR #444 review finding: a config with a plain
        // file rule-provider (the repo's own
        // `test_file_rule_provider_end_to_end` shape) loads fine at startup
        // and must keep rebuilding fine on every trusted runtime path —
        // subscription refresh, geodata rebuild, and the `PUT /configs`
        // family — once the real cache dir is threaded through instead of
        // `None`.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("ads.yaml"),
            "payload:\n  - '+.ads.example'\n",
        )
        .unwrap();
        let raw: raw::RawConfig = serde_saphyr::from_str(
            r#"
rule-providers:
  ads:
    type: file
    behavior: domain
    format: yaml
    path: ads.yaml
rules:
  - RULE-SET,ads,REJECT
  - "MATCH,DIRECT"
"#,
        )
        .unwrap();

        // `rebuild_from_raw_with_resolver` — used by geodata_fetch's
        // rules-only rebuilds.
        let result = rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("trusted rebuild with the real cache dir must not hard-fail on a file provider");
        assert_eq!(result.rules.len(), 2);

        // `rebuild_from_raw_runtime` — used by meow-api's `PUT /configs`
        // family via `rebuild_from_raw_runtime_async`.
        let result = rebuild_from_raw_runtime(
            &raw,
            None,
            &HashMap::new(),
            Some(dir.path()),
            &Default::default(),
            &meow_proxy::SelectionBacking::unpersisted(),
            &meow_dns::new_dns_outbound_cell(),
        )
        .expect(
            "trusted runtime rebuild with the real cache dir must not hard-fail on a file provider",
        );
        assert_eq!(result.rules.len(), 2);
    }

    /// Issue #533 review: the live rule-provider registry must follow the
    /// committed build — a startup-era provider retained forever would keep
    /// downloading through its own pinned dialer-registry cell even after a
    /// `PUT /configs` rotated or removed the download proxy. The rebuild
    /// therefore RETURNS the candidate provider set on `RebuildResult`;
    /// committing callers swap it into the live registry only after every
    /// validation has passed, so a rejected build never mutates live state.
    #[test]
    fn rebuild_returns_the_candidate_rule_provider_set() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("ads.yaml"),
            "payload:\n  - '+.ads.example'\n",
        )
        .unwrap();
        let raw: raw::RawConfig = serde_saphyr::from_str(
            r#"
rule-providers:
  ads:
    type: file
    behavior: domain
    format: yaml
    path: ads.yaml
rules:
  - RULE-SET,ads,REJECT
  - "MATCH,DIRECT"
"#,
        )
        .unwrap();
        let live: parking_lot::RwLock<HashMap<String, Arc<rule_provider::RuleProvider>>> =
            parking_lot::RwLock::new(HashMap::new());

        // Commit path: swap the returned set in after validation succeeds.
        let result = rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("rebuild ok");
        *live.write() = result.rule_providers;
        assert!(live.read().contains_key("ads"));

        // A candidate that drops `rule-providers:` empties the registry.
        let raw_bare: raw::RawConfig =
            serde_saphyr::from_str("rules:\n  - \"MATCH,DIRECT\"\n").unwrap();
        let result = rebuild_from_raw_with_resolver(
            &raw_bare,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("rebuild ok");
        *live.write() = result.rule_providers;
        assert!(live.read().is_empty());

        // A failing build returns Err — the caller never commits, so the
        // live registry (seeded above via a good build) stays untouched.
        let raw_ok: raw::RawConfig = serde_saphyr::from_str(
            "rule-providers:\n  ads:\n    type: file\n    behavior: domain\n    format: yaml\n    path: ads.yaml\nrules:\n  - RULE-SET,ads,REJECT\n  - \"MATCH,DIRECT\"\n",
        )
        .unwrap();
        let result = rebuild_from_raw_with_resolver(
            &raw_ok,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("rebuild ok");
        *live.write() = result.rule_providers;
        let raw_bad: raw::RawConfig =
            serde_saphyr::from_str("rules:\n  - SUB-RULE,(MATCH,DIRECT),missing\n").unwrap();
        assert!(rebuild_from_raw_with_resolver(
            &raw_bad,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .is_err());
        assert!(
            live.read().contains_key("ads"),
            "a failed rebuild must leave the live provider registry untouched"
        );
    }

    /// The published provider map must be the *same generation* the
    /// RULE-SET matchers hold — a separately loaded copy would diverge on
    /// refresh (issue #543). Matchers retain the provider itself as their
    /// `Arc<dyn RuleSet>` (issue #553 live read-through), so the identity
    /// check is against the provider object, not a snapshot.
    #[test]
    fn rebuild_result_rule_providers_match_the_matcher_generation() {
        let raw: raw::RawConfig = serde_saphyr::from_str(
            r#"
rule-providers:
  doms:
    type: inline
    behavior: domain
    payload:
      - '+.example.com'
rules:
  - RULE-SET,doms,REJECT
  - MATCH,DIRECT
"#,
        )
        .unwrap();
        let result = rebuild_from_raw(&raw).expect("inline rule-provider must rebuild");
        assert!(result.rule_providers.contains_key("doms"));

        let ruleset_rule = result
            .rules
            .iter()
            .find_map(|r| {
                r.as_any()
                    .and_then(|a| a.downcast_ref::<meow_rules::RuleSetRule>())
            })
            .expect("RULE-SET,doms must produce a RuleSetRule");
        let provider = Arc::clone(&result.rule_providers["doms"]);
        let provider: Arc<dyn meow_rules::RuleSet> = provider;
        assert!(
            Arc::ptr_eq(ruleset_rule.rule_set(), &provider),
            "the published provider must be the instance the matcher holds"
        );
    }

    #[test]
    fn rebuild_rejects_traversal_in_rule_provider_path() {
        let dir = tempfile::tempdir().unwrap();
        let raw: raw::RawConfig = serde_saphyr::from_str(
            r#"
rule-providers:
  x:
    type: http
    behavior: domain
    url: "http://127.0.0.1:1/payload"
    path: "../../outside.yaml"
"#,
        )
        .unwrap();
        let Err(err) = rebuild_from_raw_with_cache_dir(&raw, Some(dir.path()), None) else {
            panic!("`..` traversal in rule-provider path must fail the rebuild");
        };
        assert!(err.to_string().contains("escapes"), "unexpected: {err}");
    }
}

#[cfg(test)]
mod rule_admission_default_tests {
    //! Issue #1062: omitted `strict` is strict for operator-authored rules,
    //! sub-rules, and local rule-provider payloads; only `strict: false`
    //! keeps the historical lenient drops.
    use super::*;

    fn raw_config(yaml: &str) -> raw::RawConfig {
        serde_saphyr::from_str(yaml).unwrap()
    }

    fn with_strict(strict: Option<bool>, body: &str) -> String {
        match strict {
            Some(value) => format!("strict: {value}\n{body}"),
            None => body.to_string(),
        }
    }

    #[test]
    fn omitted_strict_rejects_bad_rule_with_original_item_position() {
        let body = r#"
rules:
  - ""
  - '# a comment still occupies an item position'
  - NOSUCHRULE,x,DIRECT
  - MATCH,DIRECT
"#;
        for strict in [None, Some(true)] {
            let Err(err) = rebuild_from_raw(&raw_config(&with_strict(strict, body))) else {
                panic!("strict rule admission must reject the unknown rule type");
            };
            let msg = format!("{err:#}");
            assert!(msg.contains("rules item 3"), "unexpected: {msg}");
            assert!(msg.contains("\"NOSUCHRULE,x,DIRECT\""), "unexpected: {msg}");
            assert!(msg.contains("unknown rule type"), "unexpected: {msg}");
        }

        let raw = raw_config(&with_strict(Some(false), body));
        let result = rebuild_from_raw(&raw).expect("explicit strict false stays lenient");
        assert_eq!(result.rules.len(), 1);
    }

    #[test]
    fn valid_rules_are_accepted_for_every_strict_spelling() {
        let body = r#"
rules:
  - DOMAIN,example.com,DIRECT
  - IP-CIDR,1.1.1.1/32,DIRECT,no-resolve
  - MATCH,DIRECT
"#;
        for strict in [None, Some(false), Some(true)] {
            let result = rebuild_from_raw(&raw_config(&with_strict(strict, body)))
                .expect("valid rules must admit under every strict spelling");
            assert_eq!(result.rules.len(), 3);
        }
    }

    #[test]
    fn omitted_strict_does_not_broaden_non_rule_strictness() {
        let body = r#"
proxies:
  - { name: broken, type: nosuchtype }
rules:
  - MATCH,DIRECT
"#;
        let result = rebuild_from_raw(&raw_config(body))
            .expect("omitted strict must keep broad proxy leniency");
        assert!(result.proxies.contains_key("broken"));

        let strict = raw_config(&with_strict(Some(true), body));
        assert!(
            rebuild_from_raw(&strict).is_err(),
            "explicit strict true keeps its broader proxy admission"
        );
    }

    #[test]
    fn omitted_strict_rejects_missing_rule_provider_reference() {
        let body = r#"
rules:
  - RULE-SET,ads,REJECT
  - MATCH,DIRECT
"#;
        for strict in [None, Some(true)] {
            let Err(err) = rebuild_from_raw(&raw_config(&with_strict(strict, body))) else {
                panic!("a missing provider reference must reject");
            };
            let msg = format!("{err:#}");
            assert!(msg.contains("rules item 1"), "unexpected: {msg}");
            assert!(msg.contains("\"RULE-SET,ads,REJECT\""), "unexpected: {msg}");
            assert!(
                msg.contains("unknown rule-provider 'ads'"),
                "unexpected: {msg}"
            );
        }
        let result = rebuild_from_raw(&raw_config(&with_strict(Some(false), body)))
            .expect("explicit strict false keeps warn-and-skip");
        assert_eq!(result.rules.len(), 1);
    }

    #[test]
    fn omitted_strict_warns_dead_domain_but_explicit_strict_true_rejects() {
        use crate::test_support::WarnCapture;

        let body = r#"
sub-rules:
  blk:
    - DOMAIN,x.com.,DIRECT
rules:
  - DOMAIN-SUFFIX,bücher.example,DIRECT
  - SUB-RULE,blk
  - MATCH,DIRECT
"#;
        for strict in [None, Some(false)] {
            let raw = raw_config(&with_strict(strict, body));
            validate_rule_admission_candidate(&raw, None)
                .expect("force admission must admit non-empty dead domain rules");
            let cap = WarnCapture::start();
            let result = rebuild_from_raw(&raw)
                .expect("omitted/false strict must warn and keep non-empty dead domain rules");
            let warns = cap.take();
            assert_eq!(result.rules.len(), 3);
            assert!(
                warns.contains("bücher.example") && warns.contains("sub-rules 'blk' item 1"),
                "expected warnings for both top-level and sub-rule dead payloads, got: {warns}"
            );
        }

        let strict_raw = raw_config(&with_strict(Some(true), body));
        let Err(err) = rebuild_from_raw(&strict_raw) else {
            panic!("explicit strict: true must still reject a dead domain payload");
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("sub-rules 'blk' item 1"), "unexpected: {msg}");
        assert!(msg.contains("dead domain payload"), "unexpected: {msg}");
        assert!(
            validate_rule_admission_candidate(&strict_raw, None).is_err(),
            "force admission must enforce explicit strict: true on dead domain payloads"
        );
    }

    #[test]
    fn omitted_strict_still_rejects_empty_domain_match_all_payloads() {
        for (rule_line, expected_needle) in [
            ("DOMAIN,,DIRECT", "IP-literal"),
            ("DOMAIN-SUFFIX,,DIRECT", "IP-literal"),
            ("DOMAIN-KEYWORD,,DIRECT", "matches every flow"),
            ("DOMAIN-REGEX,,DIRECT", "matches every flow"),
            ("DOMAIN-WILDCARD,,DIRECT", "dead domain payload"),
        ] {
            let top_body = format!("rules:\n  - {rule_line}\n  - MATCH,DIRECT\n");
            for strict in [None, Some(true)] {
                let raw = raw_config(&with_strict(strict, &top_body));
                let Err(err) = rebuild_from_raw(&raw) else {
                    panic!("empty payload {rule_line:?} must reject under strict={strict:?}");
                };
                assert!(
                    format!("{err:#}").contains(expected_needle),
                    "unexpected error for {rule_line:?}: {err:#}"
                );
                assert!(
                    validate_rule_admission_candidate(&raw, None).is_err(),
                    "force admission must also reject {rule_line:?} under strict={strict:?}"
                );
            }
            rebuild_from_raw(&raw_config(&with_strict(Some(false), &top_body)))
                .expect("explicit strict: false keeps legacy warn behavior on empty payloads");

            let sub_body = format!(
                "sub-rules:\n  blk:\n    - {rule_line}\nrules:\n  - SUB-RULE,blk\n  - MATCH,DIRECT"
            );
            for strict in [None, Some(true)] {
                let raw = raw_config(&with_strict(strict, &sub_body));
                assert!(
                    rebuild_from_raw(&raw).is_err(),
                    "empty sub-rule payload {rule_line:?} must reject under strict={strict:?}"
                );
                assert!(
                    validate_rule_admission_candidate(&raw, None).is_err(),
                    "force admission must reject empty sub-rule payload {rule_line:?}"
                );
            }
        }
    }

    #[test]
    fn omitted_strict_rejects_malformed_inline_provider_entry() {
        let body = r#"
rule-providers:
  local:
    type: inline
    behavior: classical
    payload:
      - DOMAIN,example.com,DIRECT
      - MATCH
rules:
  - RULE-SET,local,DIRECT
"#;
        for strict in [None, Some(true)] {
            let Err(err) = rebuild_from_raw(&raw_config(&with_strict(strict, body))) else {
                panic!("a malformed inline provider entry must reject");
            };
            let msg = format!("{err:#}");
            assert!(
                msg.contains("rule-provider 'local' inline payload item 2"),
                "unexpected: {msg}"
            );
            assert!(msg.contains("\"MATCH\""), "unexpected: {msg}");
        }
        rebuild_from_raw(&raw_config(&with_strict(Some(false), body)))
            .expect("explicit strict false keeps lenient provider-entry drops");
    }

    #[test]
    fn omitted_strict_keeps_subscription_rules_remote_but_checks_local_rules() {
        let mut raw = raw_config(
            r#"
subscriptions:
  - name: feed
    url: https://example.com/feed.yaml
    applied-rules:
      - NOSUCHRULE,remote,DIRECT
rules:
  - NOSUCHRULE,remote,DIRECT
  - MATCH,DIRECT
"#,
        );
        let result = rebuild_from_raw(&raw)
            .expect("a tracked malformed subscription rule remains remote lenient content");
        assert_eq!(result.rules.len(), 1);

        raw.rules
            .as_mut()
            .unwrap()
            .push("NOSUCHRULE,local,DIRECT".into());
        let Err(err) = rebuild_from_raw(&raw) else {
            panic!("the operator-authored invalid rule must still reject");
        };
        let msg = format!("{err:#}");
        assert!(msg.contains("rules item 3"), "unexpected: {msg}");
        assert!(msg.contains("NOSUCHRULE,local"), "unexpected: {msg}");

        raw.strict = Some(true);
        let Err(err) = rebuild_from_raw(&raw) else {
            panic!("explicit strict true keeps strict-checking the merged feed");
        };
        assert!(
            format!("{err:#}").contains("NOSUCHRULE,remote"),
            "unexpected: {err:#}"
        );
    }

    /// Issue #1062 review (F1): the forced-admission stand-in must mirror
    /// the real loader's download-proxy resolution — an http provider whose
    /// `proxy:` names nothing the document builds is dropped leniently at
    /// boot, so a `RULE-SET` reference to it is an unknown-provider
    /// admission failure. Registering it by mere declaration would wave the
    /// candidate through a gate the next boot fails.
    #[test]
    fn force_admission_rejects_provider_with_unresolvable_download_proxy() {
        let body = r#"
rule-providers:
  remote:
    type: http
    behavior: classical
    url: http://127.0.0.1/feed.txt
    proxy: no-such-proxy
rules:
  - RULE-SET,remote,DIRECT
"#;
        let raw = raw_config(body);
        let Err(err) = validate_rule_admission_candidate(&raw, None) else {
            panic!("an unresolvable download-proxy name must not register the provider");
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("unknown rule-provider 'remote'"),
            "unexpected: {msg}"
        );

        // A blank-after-trim override is the same hard resolution error
        // (quoted — bare trailing whitespace would parse as an absent key).
        let raw = raw_config(&body.replace("proxy: no-such-proxy", "proxy: '   '"));
        assert!(
            validate_rule_admission_candidate(&raw, None).is_err(),
            "a blank download-proxy name must not register the provider"
        );

        // Declared targets resolve: DIRECT, built-ins, GLOBAL, a landed
        // static leaf, and a landed group must all register the stand-in.
        for proxy in ["DIRECT", "direct", "REJECT", "GLOBAL", "leaf", "grp"] {
            let raw = raw_config(&format!(
                "proxies:
  - {{ name: leaf, type: direct }}
proxy-groups:
  - {{ name: grp, type: select, proxies: [leaf] }}
{}",
                body.replace("proxy: no-such-proxy", &format!("proxy: {proxy}"))
            ));
            validate_rule_admission_candidate(&raw, None)
                .unwrap_or_else(|e| panic!("proxy '{proxy}' must resolve for the stand-in: {e:#}"));
        }
    }

    /// Issue #1062 review (final): forced admission applies the real
    /// loader's unconditional path gate — the build's `validate_paths`
    /// fails the whole boot on a rule-provider path escaping the cache
    /// directory, referenced or not. Treating the provider as merely missing
    /// would either wave a reference through as an environment failure or,
    /// worse, commit an unreferenced escaping path verbatim.
    #[test]
    fn force_admission_rejects_provider_with_escaping_path() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"
rule-providers:
  p:
    type: file
    behavior: classical
    path: ../outside.yaml
rules:
  - RULE-SET,p,DIRECT
"#;
        let raw = raw_config(body);
        let Err(err) = validate_rule_admission_candidate(&raw, Some(dir.path())) else {
            panic!("an escaping provider path must not register the stand-in");
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("escapes the provider directory"),
            "the unconditional boot-path verdict must propagate: {msg}"
        );

        // A contained path still registers — the gate is containment, not
        // `path:` itself. The file need not exist: acquisition failure
        // registers the provider empty at boot, and the reference resolves.
        let contained = raw_config(&body.replace("../outside.yaml", "sub/inside.yaml"));
        validate_rule_admission_candidate(&contained, Some(dir.path()))
            .expect("a contained path must register the stand-in");

        // The same containment verdict for an http provider's cache path.
        let http = raw_config(
            r#"
rule-providers:
  p:
    type: http
    behavior: classical
    url: http://127.0.0.1/feed.txt
    path: ../outside.yaml
rules:
  - RULE-SET,p,DIRECT
"#,
        );
        assert!(
            validate_rule_admission_candidate(&http, Some(dir.path())).is_err(),
            "an escaping http cache path must not register the stand-in either"
        );
    }

    /// Issue #1062 BREAKER probe: the boot's path gate is unconditional —
    /// it rejects an escaping provider path whether or not any rule references
    /// the provider. Force admission must propagate that verdict instead of
    /// merely withholding the stand-in, which is invisible without a reference.
    #[test]
    fn force_admission_rejects_unreferenced_provider_with_escaping_path() {
        let dir = tempfile::tempdir().unwrap();
        let body = r#"
rule-providers:
  p:
    type: http
    behavior: classical
    url: http://127.0.0.1/feed.txt
    path: ../outside.yaml
rules:
  - MATCH,DIRECT
"#;
        let raw = raw_config(body);
        let Err(err) = validate_rule_admission_candidate(&raw, Some(dir.path())) else {
            panic!("an unreferenced escaping provider path must reject force admission");
        };
        assert!(
            format!("{err:#}").contains("escapes the provider directory"),
            "the propagated boot-gate error must name the containment escape: {err:#}"
        );

        let valid = raw_config(&body.replace("../outside.yaml", "sub/inside.yaml"));
        validate_rule_admission_candidate(&valid, Some(dir.path()))
            .expect("a valid unreferenced provider must still pass admission");
    }

    /// Issue #1062 review (final): the real inline loader defaults an
    /// unparseable or absent `format:` to yaml and accepts the provider —
    /// the key only reports for a config-authored payload. The stand-in
    /// mirror treated it as a definition defect instead, dropping the
    /// provider and false-rejecting every `RULE-SET` reference to it.
    #[test]
    fn force_admission_registers_inline_provider_with_unknown_format() {
        let body = r#"
rule-providers:
  p:
    type: inline
    behavior: classical
    format: bogus-format
    payload:
      - DOMAIN,example.com,DIRECT
rules:
  - RULE-SET,p,DIRECT
"#;
        let raw = raw_config(body);
        validate_rule_admission_candidate(&raw, None)
            .expect("an inline provider's unrecognized format must default to yaml");

        // File/http providers are the opposite verdict: an unparseable
        // `format:` is a definition defect there, dropped leniently at
        // boot, so the reference must stay unknown.
        for ty in ["file", "http"] {
            let vehicle = if ty == "file" {
                "path: sub/inside.yaml"
            } else {
                "url: http://127.0.0.1/feed.txt"
            };
            let raw = raw_config(&format!(
                "rule-providers:\n  p:\n    type: {ty}\n    behavior: classical\n    format: bogus-format\n    {vehicle}\nrules:\n  - RULE-SET,p,DIRECT\n"
            ));
            let dir = tempfile::tempdir().unwrap();
            assert!(
                validate_rule_admission_candidate(&raw, Some(dir.path())).is_err(),
                "a {ty} provider's unrecognized format must keep the stand-in out"
            );
        }
    }

    /// Issue #1062 review (F2): the forced retry clones the candidate with
    /// `strict = Some(false)` for broad leniency — provenance for
    /// subscription-contributed rules must thread as structured data, not
    /// the mutated key. Rebuilding under the override with the original
    /// omission spelled must treat feed rules exactly as the persisted
    /// document would.
    #[test]
    fn forced_retry_preserves_subscription_leniency_provenance() {
        let raw = raw_config(
            r#"
subscriptions:
  - name: feed
    url: https://example.com/feed.yaml
    applied-rules:
      - NOSUCHRULE,remote,DIRECT
rules:
  - NOSUCHRULE,remote,DIRECT
  - MATCH,DIRECT
"#,
        );
        // The document as written: omitted strict, feed rule lenient.
        rebuild_from_raw(&raw).expect("the persisted document itself admits");

        // Simulate the force retry: strict mutated to Some(false) for broad
        // leniency, rule policy overridden to the persisted semantics.
        let mut retry = raw.clone();
        retry.strict = Some(false);
        rebuild_from_raw_impl(
            &retry,
            None,
            None,
            &HashMap::new(),
            None,
            None,
            None,
            &meow_proxy::dialer::ProxyRegistry::default(),
            &meow_proxy::dialer::ProxyRegistry::default(),
            &meow_dns::new_dns_outbound_cell(),
            None,
            None,
            false,
            Some(RuleAdmissionOverride {
                strict: effective_rule_strict(raw.strict),
                strict_key_present: raw.strict.is_some(),
            }),
        )
        .expect("the retry must treat the feed rule as leniently as the persisted document");

        // Without the provenance override the mutated key is authoritative:
        // no leniency is the consistent (if dead-retry) verdict for a clone
        // that really spelled strict.
        let err = rebuild_from_raw_impl(
            &retry,
            None,
            None,
            &HashMap::new(),
            None,
            None,
            None,
            &meow_proxy::dialer::ProxyRegistry::default(),
            &meow_proxy::dialer::ProxyRegistry::default(),
            &meow_dns::new_dns_outbound_cell(),
            None,
            None,
            false,
            Some(RuleAdmissionOverride {
                strict: true,
                strict_key_present: true,
            }),
        );
        assert!(
            err.is_err(),
            "a document that really spells strict strict-checks the merged feed"
        );
    }

    /// Issue #1062 review (F3): leniency never transfers to operator
    /// duplicates — when physical copies outnumber the tracked claims the
    /// whole string strict-checks, fail-closed.
    #[test]
    fn subscription_leniency_never_covers_operator_duplicates() {
        let mut raw = raw_config(
            r#"
subscriptions:
  - name: feed
    url: https://example.com/feed.yaml
    applied-rules:
      - NOSUCHRULE,remote,DIRECT
rules:
  - NOSUCHRULE,remote,DIRECT
  - MATCH,DIRECT
"#,
        );
        rebuild_from_raw(&raw).expect("claim-covered feed copy stays lenient");

        // The operator duplicates the feed rule verbatim: one claim, two
        // physical copies — attribution is ambiguous, so leniency is
        // withheld from BOTH copies rather than laundered onto either.
        raw.rules
            .as_mut()
            .unwrap()
            .insert(0, "NOSUCHRULE,remote,DIRECT".into());
        let Err(err) = rebuild_from_raw(&raw) else {
            panic!("an ambiguously-owned copy must strict-check");
        };
        assert!(
            format!("{err:#}").contains("NOSUCHRULE,remote"),
            "unexpected: {err:#}"
        );

        // Two tracked copies match two physical copies: unambiguous again.
        raw.subscriptions.as_mut().unwrap()[0]
            .applied_rules
            .push("NOSUCHRULE,remote,DIRECT".into());
        rebuild_from_raw(&raw).expect("fully-claimed duplicates stay lenient");
    }

    /// Issue #1062 review (cycle-2): the leniency transfer IS reachable
    /// through deletion — count-based reconciliation cannot tell which
    /// occurrence of a duplicated string went away. Reproduce the exact
    /// sequence: feed and operator copies of one malformed string
    /// coexist (mixed provenance, strict pre-delete), one occurrence is
    /// deleted, and the survivor must strict-check because its
    /// provenance is indistinguishable. Before the fix the survivor
    /// inherited the feed claim — and feed leniency — regardless of
    /// which copy was actually deleted.
    #[test]
    fn deletion_of_mixed_duplicate_does_not_transfer_leniency() {
        let mut raw = raw_config(
            r#"
subscriptions:
  - name: feed
    url: https://example.com/feed.yaml
    applied-rules:
      - NOSUCHRULE,remote,DIRECT
rules:
  - NOSUCHRULE,remote,DIRECT
  - NOSUCHRULE,remote,DIRECT
  - MATCH,DIRECT
"#,
        );
        // Pre-delete the mixed duplicates strict-check: one claim can
        // never cover two physical copies.
        let Err(err) = rebuild_from_raw(&raw) else {
            panic!("mixed duplicates must strict-check pre-delete");
        };
        assert!(
            format!("{err:#}").contains("NOSUCHRULE,remote"),
            "unexpected: {err:#}"
        );

        // The operator deletes one occurrence through the rule-CRUD
        // path's reconciliation. Provenance of the survivor is
        // indistinguishable, so the claim must be invalidated — the
        // survivor strict-checks as operator-authored content.
        let prior = raw.rules.clone().unwrap();
        raw.rules.as_mut().unwrap().remove(0);
        crate::subscription::reconcile_contribution_claims(&mut raw, &prior);
        let Err(err) = rebuild_from_raw(&raw) else {
            panic!("the ambiguous survivor must never inherit feed leniency");
        };
        assert!(
            format!("{err:#}").contains("NOSUCHRULE,remote"),
            "unexpected: {err:#}"
        );
    }

    /// The invalidation cost is fail-closed but bounded: a deletion that
    /// only ever touches pure feed-owned duplicates keeps the survivor's
    /// claim — provenance there is certain — so an unedited (or
    /// feed-only-edited) malformed feed duplicate stays lenient.
    #[test]
    fn deletion_of_pure_feed_duplicate_keeps_leniency() {
        let mut raw = raw_config(
            r#"
subscriptions:
  - name: feed
    url: https://example.com/feed.yaml
    applied-rules:
      - NOSUCHRULE,remote,DIRECT
      - NOSUCHRULE,remote,DIRECT
rules:
  - NOSUCHRULE,remote,DIRECT
  - NOSUCHRULE,remote,DIRECT
  - MATCH,DIRECT
"#,
        );
        rebuild_from_raw(&raw).expect("pure feed duplicates stay lenient pre-delete");

        let prior = raw.rules.clone().unwrap();
        raw.rules.as_mut().unwrap().remove(0);
        crate::subscription::reconcile_contribution_claims(&mut raw, &prior);
        rebuild_from_raw(&raw).expect("the certainly-feed-owned survivor keeps feed leniency");
    }

    #[test]
    fn omitted_strict_rejects_malformed_file_provider_entry_with_path_and_item() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("local.txt"),
            "# comment occupies item one\nDOMAIN,example.com,DIRECT\nMATCH\n",
        )
        .unwrap();
        let body = r#"
rule-providers:
  local:
    type: file
    behavior: classical
    format: text
    path: local.txt
rules:
  - RULE-SET,local,DIRECT
"#;
        for strict in [None, Some(true)] {
            let raw = raw_config(&with_strict(strict, body));
            let Err(err) = rebuild_from_raw_with_resolver(
                &raw,
                None,
                Some(dir.path()),
                &HashMap::new(),
                None,
                &meow_proxy::SelectionBacking::unpersisted(),
            ) else {
                panic!("a malformed file provider entry must reject");
            };
            let msg = format!("{err:#}");
            assert!(msg.contains("rule-provider 'local'"), "unexpected: {msg}");
            assert!(msg.contains("local.txt"), "unexpected: {msg}");
            assert!(msg.contains("item 3"), "unexpected: {msg}");
            assert!(msg.contains("\"MATCH\""), "unexpected: {msg}");
        }
    }
}

#[cfg(test)]
mod strict_mode_tests {
    //! Issue #533: top-level `strict: true` turns warn-skipped entries —
    //! unparseable `proxies:`/`proxy-groups:`/`rules:` items, a bad
    //! `proxy-providers:` definition, and bad nodes inside a provider
    //! payload — into hard config errors.
    use super::*;

    fn raw_config(yaml: &str) -> raw::RawConfig {
        serde_saphyr::from_str(yaml).unwrap()
    }

    const BASE: &str = r#"
strict: {STRICT}
proxies:
  - { name: ok, type: direct }
  - { name: broken, type: nosuchtype }
proxy-groups:
  - { name: g-ok, type: select, proxies: [ok] }
  - { name: g-broken, type: nosuchgrouptype, proxies: [ok] }
rules:
  - "MATCH,DIRECT"
  - "NOSUCHRULE,x,DIRECT"
"#;

    fn build(yaml: &str) -> Result<RebuildResult, anyhow::Error> {
        let raw = raw_config(&yaml.replace("{STRICT}", "true"));
        rebuild_from_raw(&raw)
    }

    fn expect_strict_failure(yaml: &str, ctx: &str) -> anyhow::Error {
        let Err(e) = build(yaml) else {
            panic!("strict must reject {ctx}");
        };
        e
    }

    #[test]
    fn strict_rejects_unparseable_proxy_entry() {
        let yaml = BASE
            .replace(
                "  - { name: g-broken, type: nosuchgrouptype, proxies: [ok] }\n",
                "",
            )
            .replace("  - \"NOSUCHRULE,x,DIRECT\"\n", "");
        let err = expect_strict_failure(&yaml, "a bad proxies: entry");
        assert!(err.to_string().contains("broken"), "unexpected: {err}");
    }

    #[test]
    fn strict_rejects_unparseable_proxy_group() {
        let yaml = BASE
            .replace("  - { name: broken, type: nosuchtype }\n", "")
            .replace("  - \"NOSUCHRULE,x,DIRECT\"\n", "");
        let err = expect_strict_failure(&yaml, "a bad proxy-groups: entry");
        assert!(err.to_string().contains("g-broken"), "unexpected: {err}");
    }

    #[test]
    fn rejects_absurd_group_health_interval() {
        // `interval` seconds reach `tokio::time::interval` in the health
        // supervisor — an out-of-range u64 panics on `Instant + Duration`
        // under `panic = "abort"` (issue #648).
        let yaml = r#"
strict: true
proxies:
  - { name: p, type: direct }
proxy-groups:
  - { name: g, type: url-test, proxies: [p], url: "https://example.com/", interval: 18446744073709551615 }
rules:
  - "MATCH,DIRECT"
"#;
        let Err(err) = rebuild_from_raw(&raw_config(yaml)) else {
            panic!("absurd group interval must be rejected");
        };
        assert!(err.to_string().contains("interval"), "unexpected: {err}");
    }

    #[test]
    fn rejects_duplicate_subscription_names() {
        // Subscription names key the `applied-*` contribution tracking
        // (issue #640): a duplicate would split ownership bookkeeping
        // between entries, so the same-name apply/deletes corrupt each
        // other's tracked sets.
        let yaml = r#"
proxies:
  - { name: p, type: direct }
subscriptions:
  - { name: s, url: "https://a.example.com/" }
  - { name: s, url: "https://b.example.com/" }
rules:
  - "MATCH,DIRECT"
"#;
        let Err(err) = rebuild_from_raw(&raw_config(yaml)) else {
            panic!("duplicate subscription names must be rejected");
        };
        assert!(
            err.to_string().contains("duplicate name") && err.to_string().contains('s'),
            "unexpected: {err}"
        );
    }

    /// A `type: rematch` leaf is a routing control, never a relay
    /// transport hop (issue #974): a declared member naming one is a
    /// structural error in *both* modes — a relaxed warn-drop would
    /// silently remove the chain's fail-closed semantics.
    #[test]
    fn rejects_static_rematch_relay_member() {
        for strict in ["true", "false"] {
            let yaml = format!(
                r#"
strict: {strict}
proxies:
  - {{ name: inspect, type: rematch, target-rematch-name: stage1 }}
  - {{ name: node, type: direct }}
proxy-groups:
  - {{ name: chain, type: relay, proxies: [node, inspect] }}
rules:
  - "MATCH,chain"
"#,
            );
            let Err(err) = rebuild_from_raw(&raw_config(&yaml)) else {
                panic!("strict={strict}: a static rematch relay hop must fail the build");
            };
            assert!(
                err.to_string().contains("cannot be a relay transport hop"),
                "strict={strict}: unexpected: {err}"
            );
        }
    }

    /// The same membership arriving through `include-all-proxies` keeps
    /// the gate — the expansion feeds the member vec `parse_relay_group`
    /// checks.
    #[test]
    fn rejects_include_all_rematch_relay_member() {
        let yaml = r#"
proxies:
  - { name: inspect, type: rematch, target-rematch-name: stage1 }
  - { name: node, type: direct }
proxy-groups:
  - { name: chain, type: relay, include-all-proxies: true }
rules:
  - "MATCH,chain"
"#;
        let Err(err) = rebuild_from_raw(&raw_config(yaml)) else {
            panic!("an include-all rematch relay hop must fail the build");
        };
        assert!(
            err.to_string().contains("cannot be a relay transport hop"),
            "unexpected: {err}"
        );
    }

    /// A `type: dns` leaf beside a transport builds like any other node —
    /// and lands as `AdapterType::Dns`, never wrapped or degraded
    /// (issue #974).
    #[test]
    fn dns_leaf_builds_alongside_transports() {
        let yaml = r#"
proxies:
  - { name: dns-out, type: dns }
  - { name: node, type: direct }
rules:
  - "DST-PORT,53,dns-out"
  - "MATCH,node"
"#;
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw_config(yaml)).expect("a dns leaf beside a transport builds");
        assert_eq!(
            proxies["dns-out"].adapter_type(),
            meow_common::AdapterType::Dns
        );
    }

    /// `dialer-proxy` on a dns node collects no edge and no wrapper —
    /// mihomo reads no chain options off the leaf (issue #974).
    #[test]
    fn dns_leaf_dialer_proxy_collects_no_edge() {
        for strict in ["true", "false"] {
            let yaml = format!(
                r#"
strict: {strict}
proxies:
  - {{ name: dns-out, type: dns, dialer-proxy: front }}
  - {{ name: front, type: direct }}
rules:
  - "MATCH,dns-out"
"#,
            );
            let RebuildResult { proxies, .. } = rebuild_from_raw(&raw_config(&yaml))
                .unwrap_or_else(|e| {
                    panic!("strict={strict}: a dns leaf's dialer-proxy is ignored: {e}")
                });
            let leaf = &proxies["dns-out"];
            assert_eq!(leaf.adapter_type(), meow_common::AdapterType::Dns);
            assert!(
                !leaf
                    .as_any()
                    .is_some_and(<dyn std::any::Any>::is::<meow_proxy::DialerProxyAdapter>),
                "strict={strict}: the dns leaf must not be chain-wrapped"
            );
        }
    }

    /// A `type: dns` leaf is an in-process resolver endpoint — naming it
    /// as a `dialer-proxy` front is a structural error in *both* modes,
    /// exactly like a rematch front (issue #974).
    #[test]
    fn rejects_dns_leaf_as_dialer_front() {
        for strict in ["true", "false"] {
            let yaml = format!(
                r#"
strict: {strict}
proxies:
  - {{ name: node, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: dns-out }}
  - {{ name: dns-out, type: dns }}
rules:
  - "MATCH,node"
"#,
            );
            let Err(err) = rebuild_from_raw(&raw_config(&yaml)) else {
                panic!("strict={strict}: a dns leaf cannot carry a dialer front");
            };
            assert!(
                err.to_string().contains("cannot carry a dialer front"),
                "strict={strict}: unexpected: {err}"
            );
        }
    }

    /// A provider node's `dialer-proxy` binds late — against the finished
    /// registry — so it cannot be shape-checked at edge-collection time.
    /// When that name resolves to a static `type: dns` leaf the verdict is
    /// the same hard failure a static edge gets (issue #974 review).
    #[test]
    fn rejects_provider_dialer_front_on_dns_leaf() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - {name: hop, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: dns-out}\n",
        )
        .unwrap();
        let yaml = r#"
proxies:
  - { name: dns-out, type: dns }
proxy-providers:
  airport:
    type: file
    path: nodes.yaml
rules:
  - "MATCH,DIRECT"
"#;
        let Err(err) = rebuild_from_raw_with_resolver(
            &raw_config(yaml),
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        ) else {
            panic!("a provider dialer front landing on a dns leaf must fail the build");
        };
        assert!(
            err.to_string().contains("cannot carry a dialer front"),
            "unexpected: {err}"
        );
    }

    /// A `type: dns` leaf can never be a relay transport hop — a declared
    /// member naming one is a structural error in *both* modes (issue
    /// #974).
    #[test]
    fn rejects_static_dns_relay_member() {
        for strict in ["true", "false"] {
            let yaml = format!(
                r#"
strict: {strict}
proxies:
  - {{ name: dns-out, type: dns }}
  - {{ name: node, type: direct }}
proxy-groups:
  - {{ name: chain, type: relay, proxies: [node, dns-out] }}
rules:
  - "MATCH,chain"
"#,
            );
            let Err(err) = rebuild_from_raw(&raw_config(&yaml)) else {
                panic!("strict={strict}: a static dns relay hop must fail the build");
            };
            assert!(
                err.to_string().contains("cannot be a relay transport hop"),
                "strict={strict}: unexpected: {err}"
            );
        }
    }

    /// The same membership arriving through `include-all-proxies` keeps
    /// the gate — the expansion feeds the member vec `parse_relay_group`
    /// checks (issue #974).
    #[test]
    fn rejects_include_all_dns_relay_member() {
        let yaml = r#"
proxies:
  - { name: dns-out, type: dns }
  - { name: node, type: direct }
proxy-groups:
  - { name: chain, type: relay, include-all-proxies: true }
rules:
  - "MATCH,chain"
"#;
        let Err(err) = rebuild_from_raw(&raw_config(yaml)) else {
            panic!("an include-all dns relay hop must fail the build");
        };
        assert!(
            err.to_string().contains("cannot be a relay transport hop"),
            "unexpected: {err}"
        );
    }

    /// A `type: rematch` leaf must not become the synthesized GLOBAL's
    /// default pick: a control outbound cannot carry traffic. It still lists
    /// as a member in YAML declaration order (upstream `proxyList` semantics)
    /// so an explicit selection fails closed at dial (issue #974, #1277).
    #[test]
    fn auto_global_never_primes_a_rematch_leaf() {
        let yaml = r#"
proxies:
  - { name: inspect, type: rematch, target-rematch-name: stage1 }
  - { name: node, type: socks5, server: 127.0.0.1, port: 1 }
rules:
  - "MATCH,inspect"
"#;
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw_config(yaml)).expect("a rematch leaf beside a transport builds");
        let members = proxies["GLOBAL"]
            .member_proxies()
            .expect("a select group exposes members");
        let names: Vec<&str> = members.iter().map(|p| p.name()).collect();
        assert_eq!(
            names,
            vec!["DIRECT", "REJECT", "inspect", "node"],
            "the rematch leaf stays a GLOBAL member in YAML declaration order"
        );
        assert_eq!(
            proxies["GLOBAL"].current().as_deref(),
            Some("node"),
            "the default pick is a dialable outbound"
        );
    }

    /// The same verdict for a `type: dns` leaf (issue #974 review, #1277): it
    /// is a resolver endpoint, not a dialable outbound — a `MATCH,dns-out`
    /// rule must not prime it, and the fallback must skip it too. It still
    /// lists as a member in YAML declaration order so an explicit selection
    /// fails closed at dial.
    #[test]
    fn auto_global_never_primes_a_dns_leaf() {
        let yaml = r#"
proxies:
  - { name: dns-out, type: dns }
  - { name: node, type: socks5, server: 127.0.0.1, port: 1 }
rules:
  - "MATCH,dns-out"
"#;
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw_config(yaml)).expect("a dns leaf beside a transport builds");
        let members = proxies["GLOBAL"]
            .member_proxies()
            .expect("a select group exposes members");
        let names: Vec<&str> = members.iter().map(|p| p.name()).collect();
        assert_eq!(
            names,
            vec!["DIRECT", "REJECT", "dns-out", "node"],
            "the dns leaf stays a GLOBAL member in YAML declaration order"
        );
        assert_eq!(
            proxies["GLOBAL"].current().as_deref(),
            Some("node"),
            "the default pick is a dialable outbound even when MATCH names the dns leaf"
        );
    }

    #[test]
    fn auto_global_never_primes_a_reject_or_reject_drop_leaf() {
        let yaml = r#"
proxies:
  - { name: blk, type: reject }
  - { name: drop-it, type: reject-drop }
  - { name: node, type: socks5, server: 127.0.0.1, port: 1 }
rules:
  - "MATCH,blk"
"#;
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw_config(yaml)).expect("reject leaves beside a transport build");
        let members = proxies["GLOBAL"]
            .member_proxies()
            .expect("a select group exposes members");
        let names: Vec<&str> = members.iter().map(|p| p.name()).collect();
        assert_eq!(
            names,
            vec!["DIRECT", "REJECT", "blk", "node"],
            "custom reject stays in GLOBAL.all while reject-drop is excluded like REJECT-DROP"
        );
        assert_eq!(
            proxies["GLOBAL"].current().as_deref(),
            Some("node"),
            "the default pick skips custom reject leaves even when MATCH names one"
        );

        let yaml_drop = r#"
proxies:
  - { name: drop-it, type: reject-drop }
  - { name: node, type: socks5, server: 127.0.0.1, port: 1 }
rules:
  - "MATCH,drop-it"
"#;
        let RebuildResult { proxies, .. } = rebuild_from_raw(&raw_config(yaml_drop))
            .expect("reject-drop leaf beside a transport builds");
        assert_eq!(
            proxies["GLOBAL"].current().as_deref(),
            Some("node"),
            "the default pick skips custom reject-drop leaves even when MATCH names one"
        );
    }

    #[test]
    fn reject_nodes_with_dialer_proxy_never_wrap_in_dialer_adapter() {
        for (strict, malformed) in [("true", false), ("false", true)] {
            let extra = if malformed {
                "\n  - { name: bad-blk, type: reject, dialer-proxy: [a, b] }"
            } else {
                ""
            };
            let yaml = format!(
                r#"
strict: {strict}
proxies:
  - {{ name: front, type: socks5, server: 127.0.0.1, port: 1 }}
  - {{ name: blk, type: reject, dialer-proxy: front }}
  - {{ name: drop-it, type: reject-drop, dialer-proxy: front }}{extra}
rules:
  - "MATCH,DIRECT"
"#
            );
            let RebuildResult { proxies, .. } = rebuild_from_raw(&raw_config(&yaml))
                .expect("dialer-proxy on reject/reject-drop is ignored, not wired or rejected");
            for (name, expected) in [
                ("blk", AdapterType::Reject),
                ("drop-it", AdapterType::RejectDrop),
            ] {
                let p = &proxies[name];
                assert_eq!(p.adapter_type(), expected, "strict={strict}, node={name}");
                assert!(
                    !p.as_any()
                        .is_some_and(<dyn std::any::Any>::is::<meow_proxy::DialerProxyAdapter>),
                    "strict={strict}: {name} must not be wrapped in DialerProxyAdapter"
                );
            }
            if malformed {
                let p = &proxies["bad-blk"];
                assert_eq!(p.adapter_type(), AdapterType::Reject);
                assert!(
                    !p.as_any()
                        .is_some_and(<dyn std::any::Any>::is::<meow_proxy::DialerProxyAdapter>),
                    "malformed dialer-proxy on reject must not bind a sentinel wrapper"
                );
            }
        }
    }

    /// A blank `dialer-proxy` on a `type: rematch` node is unset, not a
    /// malformed edge — `check_rematch_node` treats blank-or-null as
    /// absent, and binding the fail-at-dial sentinel would wrap the leaf
    /// in `DialerProxyAdapter` and hide its rematch action (issue #974).
    #[test]
    fn blank_dialer_proxy_on_rematch_node_is_unset() {
        for strict in ["true", "false"] {
            let yaml = format!(
                r#"
strict: {strict}
proxies:
  - {{ name: inspect, type: rematch, target-rematch-name: stage1, dialer-proxy: " " }}
rules:
  - "MATCH,DIRECT"
"#,
            );
            let RebuildResult { proxies, .. } = rebuild_from_raw(&raw_config(&yaml))
                .expect("a blank dialer-proxy on a rematch node is unset");
            assert!(
                proxies["inspect"].rematch_action().is_some(),
                "strict={strict}: the rematch leaf must keep its action"
            );
        }
    }

    #[test]
    fn rejects_absurd_tcp_connect_timeout() {
        // Same `Instant + Duration` class via `tokio::time::timeout`
        // (issue #648).
        let yaml = r#"
tcp-connect-timeout: 18446744073709551615
proxies:
  - { name: p, type: direct }
rules:
  - "MATCH,DIRECT"
"#;
        let Err(err) = rebuild_from_raw(&raw_config(yaml)) else {
            panic!("absurd tcp-connect-timeout must be rejected");
        };
        assert!(
            err.to_string().contains("tcp-connect-timeout"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn rejects_absurd_udp_timeouts() {
        // tun.udp-timeout feeds `Instant + udp_timeout`; the listeners:
        // variant shares the bound for consumer safety (issue #648).
        let tun = raw::RawTun {
            enable: true,
            udp_timeout: Some(u64::MAX),
            ..raw::RawTun::default()
        };
        let err = parse_tun_config(Some(&tun), None, None)
            .expect_err("absurd tun.udp-timeout must be rejected");
        assert!(err.to_string().contains("udp-timeout"), "unexpected: {err}");

        let raw_l: raw::RawListener = serde_saphyr::from_str(
            "name: t\ntype: tproxy\nport: 7893\nudp: true\nfirewall: false\n\
             udp-timeout: 18446744073709551615\n",
        )
        .unwrap();
        let err = parse_listener_spec(&raw_l, "127.0.0.1", false, false)
            .expect_err("absurd listener udp-timeout must be rejected");
        assert!(err.to_string().contains("udp-timeout"), "unexpected: {err}");
    }

    #[test]
    fn strict_rejects_unparseable_rule() {
        let yaml = BASE
            .replace("  - { name: broken, type: nosuchtype }\n", "")
            .replace(
                "  - { name: g-broken, type: nosuchgrouptype, proxies: [ok] }\n",
                "",
            );
        let err = expect_strict_failure(&yaml, "a bad rules: entry");
        assert!(err.to_string().contains("NOSUCHRULE"), "unexpected: {err}");
    }

    #[test]
    fn lenient_still_skips_unparseable_entries() {
        let raw = raw_config(&BASE.replace("{STRICT}", "false"));
        let RebuildResult { proxies, rules, .. } =
            rebuild_from_raw(&raw).expect("lenient mode must tolerate bad entries");
        assert!(proxies.contains_key("ok"));
        // The unparseable `broken` leaf no longer vanishes: lenient keeps
        // the name bound to a dead placeholder so a rule or group naming it
        // fails the dial instead of sliding past. Bad groups and bad rules
        // keep the old warn-and-drop contract.
        let broken = proxies
            .get("broken")
            .expect("the failed static leaf must stay bound");
        assert!(!broken.alive(), "a placeholder must never look usable");
        assert_eq!(broken.adapter_type(), meow_common::AdapterType::Unavailable);
        assert!(proxies.contains_key("g-ok"));
        assert!(!proxies.contains_key("g-broken"));
        assert_eq!(rules.len(), 1);
    }

    #[tokio::test]
    async fn strict_rejects_bad_proxy_provider_definition() {
        let yaml = r#"
proxy-providers:
  bad:
    type: bogusvehicle
"#;
        let raw = raw_config(yaml);
        let result = proxy_provider::load_proxy_providers(
            raw.proxy_providers.as_ref().unwrap(),
            None,
            false,
            true,
            &Default::default(),
        )
        .await;
        let Err(err) = result else {
            panic!("strict must reject a bad proxy-providers: entry");
        };
        assert!(err.to_string().contains("bad"), "unexpected: {err}");

        // Lenient keeps the provider map empty instead of failing.
        let raw = raw_config(yaml);
        let map = proxy_provider::load_proxy_providers(
            raw.proxy_providers.as_ref().unwrap(),
            None,
            false,
            false,
            &Default::default(),
        )
        .await
        .expect("lenient load never errors");
        assert!(map.is_empty());
    }

    #[tokio::test]
    async fn strict_rejects_unparseable_provider_node() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            r#"proxies:
  - { name: ok, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-128-gcm, password: x }
  - { name: broken, type: nosuchtype }
"#,
        )
        .unwrap();
        let yaml = format!(
            r#"
proxy-providers:
  airport:
    type: file
    path: '{}'
"#,
            dir.path().join("nodes.yaml").display()
        );
        let raw = raw_config(&yaml);
        let result = proxy_provider::load_proxy_providers(
            raw.proxy_providers.as_ref().unwrap(),
            Some(dir.path()),
            false,
            true,
            &Default::default(),
        )
        .await;
        let Err(err) = result else {
            panic!("strict must reject a bad node inside a provider payload");
        };
        assert!(err.to_string().contains("broken"), "unexpected: {err}");

        // Lenient keeps the parseable node and drops the broken one.
        let map = proxy_provider::load_proxy_providers(
            raw.proxy_providers.as_ref().unwrap(),
            Some(dir.path()),
            false,
            false,
            &Default::default(),
        )
        .await
        .expect("lenient load never errors");
        let provider = map.get("airport").expect("provider must still load");
        let proxies = provider.proxies();
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[0].name(), "ok");
    }

    /// Same payload as the `file:` case above, served over HTTP: remote
    /// bytes are third-party content the operator cannot fix by editing the
    /// config, so strict registers the provider empty and owes a background
    /// retry instead of aborting the load (origin split — the `file:` twin
    /// stays fatal).
    #[tokio::test]
    async fn strict_degrades_unparseable_remote_provider_node() {
        crate::test_support::install_global_discard_subscriber();
        let origin = crate::test_support::Origin::spawn(
            Some(
                "proxies:\n  - { name: ok, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-128-gcm, password: x }\n  - { name: broken, type: nosuchtype }\n",
            ),
            true,
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let yaml = format!(
            r#"
proxy-providers:
  remote:
    type: http
    url: '{}'
"#,
            origin.url
        );
        let raw = raw_config(&yaml);
        let map = proxy_provider::load_proxy_providers(
            raw.proxy_providers.as_ref().unwrap(),
            Some(dir.path()),
            false,
            true,
            &Default::default(),
        )
        .await
        .expect("a remote payload defect must degrade under strict, not fail");
        let provider = map.get("remote").expect("provider must be registered");
        assert!(
            provider.proxies().is_empty(),
            "the rejected remote payload registers the provider empty"
        );
        assert!(
            provider.take_deferred_initial(),
            "the degraded load owes a background retry"
        );
    }

    #[test]
    fn strict_rejects_group_with_missing_member() {
        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: ok, type: direct }
proxy-groups:
  - { name: g, type: select, proxies: [ok, typo] }
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a group with a missing member");
        assert!(err.to_string().contains("typo"), "unexpected: {err}");

        // Lenient builds the group with the resolvable members only.
        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw).expect("lenient mode must tolerate a missing member");
        assert!(proxies.contains_key("g"));
    }

    #[test]
    fn strict_rejects_group_with_unknown_use_provider() {
        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: ok, type: direct }
proxy-groups:
  - { name: g, type: select, proxies: [ok], use: [missing-provider] }
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a group with an unknown use: provider");
        assert!(
            err.to_string().contains("missing-provider"),
            "unexpected: {err}"
        );

        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw).expect("lenient mode must tolerate a missing use: provider");
        assert!(proxies.contains_key("g"));
    }

    #[test]
    fn strict_rejects_forward_group_reference_that_dead_ends() {
        // `dep` has an unresolvable member; `dependent` is declared first and
        // forwards to it. Under strict both must be reported — the dependent's
        // error names the failed dep, not a phantom.
        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: ok, type: direct }
proxy-groups:
  - { name: dependent, type: select, proxies: [dep] }
  - { name: dep, type: select, proxies: [ok, typo] }
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a broken group dependency chain");
        let msg = err.to_string();
        assert!(msg.contains("typo"), "unexpected: {err}");
        assert!(msg.contains("dep"), "unexpected: {err}");

        // Lenient still resolves the chain by skipping the bad member.
        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw).expect("lenient mode must resolve the chain");
        assert!(proxies.contains_key("dependent"));
        assert!(proxies.contains_key("dep"));
    }

    #[test]
    fn strict_rejects_builtin_shadowing_entry() {
        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: DIRECT, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-128-gcm, password: x }
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a proxies: entry shadowing a built-in");
        assert!(err.to_string().contains("DIRECT"), "unexpected: {err}");

        // Lenient drops the entry and keeps the built-in.
        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw).expect("lenient mode must tolerate a shadowing entry");
        assert_eq!(
            proxies.get("DIRECT").unwrap().adapter_type(),
            meow_common::AdapterType::Direct
        );
    }

    #[tokio::test]
    async fn strict_rejects_malformed_dialer_proxy() {
        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: front, type: direct }
  - { name: leaf, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: 123 }
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a malformed dialer-proxy value");
        assert!(
            err.to_string().contains("dialer-proxy"),
            "unexpected: {err}"
        );

        // Lenient keeps the node but binds it to a sentinel target that
        // never resolves — the malformed edge can no longer silently
        // degrade the leaf to a direct dial (mihomo's shape too: the node
        // loads and its dial fails "not found").
        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw).expect("lenient mode must tolerate a malformed dialer-proxy");
        let leaf = proxies
            .get("leaf")
            .expect("node must be kept in lenient mode");
        let Err(err) = leaf.dial_tcp(&meow_common::Metadata::default()).await else {
            panic!("a malformed dialer-proxy must fail at dial time, not dial direct");
        };
        assert!(
            err.to_string().contains("__malformed_dialer_proxy__leaf"),
            "unexpected: {err}"
        );
    }

    /// A `dialer-proxy` on an adapter that cannot carry an injected dialer
    /// (`direct`, SS + external SIP003) fails the
    /// by-name re-parse. Lenient falls back to the relay-based
    /// `DialerProxyAdapter` wrapper; strict surfaces the defect at load
    /// (issue #533 review).
    #[test]
    fn strict_rejects_uninjectable_dialer_reparse() {
        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: front, type: direct }
  - { name: leaf, type: direct, dialer-proxy: front }
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a dialer-proxy on an uninjectable adapter type");
        assert!(err.to_string().contains("leaf"), "unexpected: {err}");
        assert!(
            err.to_string().contains("dialer-proxy"),
            "unexpected: {err}"
        );

        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw).expect("lenient falls back to the relay-based wrapper");
        assert!(proxies.contains_key("leaf"));
    }

    #[test]
    fn shadowed_dialer_edge_does_not_wrap_builtin() {
        // A leaf named DIRECT is dropped for shadowing; its `dialer-proxy`
        // edge must be skipped too — otherwise the *built-in* DIRECT gets
        // wrapped/re-parsed and global direct traffic is chained through the
        // shadowed node's dialer.
        let yaml = r#"
strict: false
proxies:
  - { name: front, type: direct }
  - { name: DIRECT, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: front }
rules:
  - "MATCH,DIRECT"
"#;
        let raw = raw_config(yaml);
        let RebuildResult { proxies, .. } =
            rebuild_from_raw(&raw).expect("lenient build must succeed");
        // If the shadowed entry's edge were collected, `DIRECT` would be
        // re-parsed as the entry's real type (Socks5) with the dialer
        // injected — the built-in must instead stay the Direct adapter.
        assert_eq!(
            proxies
                .get("DIRECT")
                .expect("built-in DIRECT present")
                .adapter_type(),
            meow_common::AdapterType::Direct
        );
    }

    #[tokio::test]
    async fn strict_fetch_failure_stays_lenient() {
        // A `file` provider whose path does not exist is an acquisition
        // failure, not a parse defect: strict mode still starts it empty.
        let dir = tempfile::tempdir().unwrap();
        let yaml = format!(
            r#"
proxy-providers:
  gone:
    type: file
    path: '{}'
"#,
            dir.path().join("missing.yaml").display()
        );
        let raw = raw_config(&yaml);
        let map = proxy_provider::load_proxy_providers(
            raw.proxy_providers.as_ref().unwrap(),
            Some(dir.path()),
            false,
            true,
            &Default::default(),
        )
        .await
        .expect("an unfetchable provider must stay lenient even under strict");
        let provider = map.get("gone").expect("provider must be registered");
        assert!(provider.proxies().is_empty());
    }

    #[test]
    fn strict_rejects_bad_rule_provider_definition() {
        let yaml = r#"
strict: {STRICT}
rule-providers:
  bad:
    type: bogusvehicle
    behavior: domain
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a bad rule-providers: entry");
        assert!(err.to_string().contains("bad"), "unexpected: {err}");

        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        rebuild_from_raw(&raw).expect("lenient mode must tolerate a bad rule-provider");
    }

    /// Issue #533 review: a `PUT /configs` candidate that DECLARES a new
    /// provider must satisfy `use:` under strict — the live registry is not
    /// the authority, the candidate's own `proxy-providers:` section is.
    #[test]
    fn strict_use_resolves_candidate_declared_provider() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nodes.yaml"), "proxies: []\n").unwrap();
        let yaml = r#"
strict: true
proxy-providers:
  airport:
    type: file
    path: nodes.yaml
proxy-groups:
  - { name: g, type: select, use: [airport] }
rules:
  - "MATCH,DIRECT"
"#;
        let raw = raw_config(yaml);
        // Empty live map — the declaration itself must authorize `use:`.
        let result = rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("strict must accept use: of a candidate-declared provider");
        assert!(result.proxies.contains_key("g"));
        assert!(result.proxy_providers.contains_key("airport"));
    }

    /// The mirror image: a candidate that DROPS a provider declaration must
    /// fail `use:` under strict even while the live registry still holds the
    /// object — otherwise the removal would zombie-bind for one generation.
    #[test]
    fn strict_use_fails_when_candidate_removes_provider() {
        let live_def: raw::RawProxyProvider =
            serde_saphyr::from_str("type: http\nurl: http://127.0.0.1:1/x.yaml").unwrap();
        let live_provider =
            ProxyProvider::new("airport", &live_def, None, false, false, Default::default())
                .unwrap();
        let live: HashMap<String, Arc<ProxyProvider>> =
            HashMap::from([("airport".to_string(), Arc::new(live_provider))]);

        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: ok, type: direct }
proxy-groups:
  - { name: g, type: select, proxies: [ok], use: [airport] }
rules:
  - "MATCH,DIRECT"
"#;
        let raw = raw_config(&yaml.replace("{STRICT}", "true"));
        let Err(err) = rebuild_from_raw_with_resolver(
            &raw,
            None,
            None,
            &live,
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        ) else {
            panic!("use: of a removed provider must fail strict");
        };
        assert!(err.to_string().contains("airport"), "unexpected: {err}");

        // Lenient keeps the group — the zombie Arc is not consulted.
        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let result = rebuild_from_raw_with_resolver(
            &raw,
            None,
            None,
            &live,
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("lenient mode must tolerate the removal");
        assert!(result.proxies.contains_key("g"));
        assert!(
            result.proxy_providers.is_empty(),
            "the candidate must not resurrect an undeclared provider"
        );
    }

    /// A malformed `proxy-providers:` def in a CANDIDATE is a strict defect
    /// even when nothing references it — committing it would fail the next
    /// startup, so the rebuild must fail now.
    #[test]
    fn strict_rejects_malformed_candidate_provider_def() {
        let yaml = r#"
strict: {STRICT}
proxy-providers:
  bad:
    type: bogusvehicle
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a malformed proxy-providers def");
        assert!(err.to_string().contains("bad"), "unexpected: {err}");

        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let result = rebuild_from_raw(&raw).expect("lenient mode must skip a bad provider def");
        assert!(result.proxy_providers.is_empty());
    }

    /// `use:` is never consulted under `include-all*` — an unknown name in
    /// the ignored list must not fail strict (issue #533 review).
    #[test]
    fn strict_tolerates_unknown_use_when_include_all_supplies_members() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("nodes.yaml"), "proxies: []\n").unwrap();
        for flag in ["include-all: true", "include-all-providers: true"] {
            let yaml = format!(
                r#"
strict: true
proxy-providers:
  airport:
    type: file
    path: nodes.yaml
proxy-groups:
  - {{ name: g, type: select, use: [nonexistent], {flag} }}
rules:
  - "MATCH,DIRECT"
"#
            );
            let raw = raw_config(&yaml);
            rebuild_from_raw_with_resolver(
                &raw,
                None,
                Some(dir.path()),
                &HashMap::new(),
                None,
                &meow_proxy::SelectionBacking::unpersisted(),
            )
            .unwrap_or_else(|e| panic!("strict must ignore inert use: under {flag}: {e}"));
        }
    }

    /// `type: relay` chains only static `proxies:` members — provider slots
    /// are dropped with a warn — so an unknown `use:` name is inert there
    /// too (issue #533 review).
    #[test]
    fn strict_tolerates_unknown_use_on_relay_group() {
        let yaml = r#"
strict: true
proxies:
  - { name: a, type: direct }
  - { name: b, type: direct }
proxy-groups:
  - { name: r, type: relay, proxies: [a, b], use: [nonexistent] }
rules:
  - "MATCH,DIRECT"
"#;
        let raw = raw_config(yaml);
        rebuild_from_raw(&raw).expect("strict must ignore inert use: on a relay group");
    }

    /// A rule-provider whose payload can't be acquired is transient — the
    /// provider registers empty in BOTH modes so `RULE-SET` references
    /// resolve and a later refresh can heal it (issue #533 review).
    #[test]
    fn strict_rule_provider_acquisition_failure_registers_empty() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = r#"
strict: {STRICT}
rule-providers:
  remote:
    type: file
    behavior: domain
    format: yaml
    path: missing.yaml
rules:
  - RULE-SET,remote,REJECT
  - "MATCH,DIRECT"
"#;
        let raw = raw_config(&yaml.replace("{STRICT}", "true"));
        let result = rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("strict must keep an unreadable provider as a known-empty set");
        assert!(result.rule_providers.contains_key("remote"));
        assert_eq!(
            result.rules.len(),
            2,
            "RULE-SET must resolve to the empty set"
        );
    }

    /// An unparseable provider `url:` is a permanent defect, not a
    /// transient acquisition failure — under strict it fails the definition
    /// rather than registering an empty provider that retries the same bad
    /// URL on every interval (issue #533 review).
    #[test]
    fn strict_rejects_invalid_provider_url() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = r#"
strict: {STRICT}
proxy-providers:
  bad-proxy:
    type: http
    url: 'not a url'
rule-providers:
  bad-rule:
    type: http
    behavior: domain
    url: 'not a url'
"#;
        let raw = raw_config(&yaml.replace("{STRICT}", "true"));
        let Err(err) = rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        ) else {
            panic!("strict must reject an unparseable provider url");
        };
        assert!(err.to_string().contains("url"), "unexpected: {err}");

        // Lenient keeps the acquisition-failure contract: the bad URL is a
        // fetch-time error → empty registered provider.
        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("lenient registers an empty provider on bad url");
    }

    /// A bad `format:` is a DEFECT in the definition, not an acquisition
    /// failure — strict rejects it even though no bytes were ever fetched.
    #[test]
    fn strict_rejects_bad_rule_provider_format() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("r.yaml"), "payload: []\n").unwrap();
        let yaml = r#"
strict: {STRICT}
rule-providers:
  bad:
    type: file
    behavior: domain
    format: bogus
    path: r.yaml
rules:
  - "MATCH,DIRECT"
"#;
        let raw = raw_config(&yaml.replace("{STRICT}", "true"));
        let Err(err) = rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        ) else {
            panic!("a bogus format: is a defect — strict must reject");
        };
        assert!(err.to_string().contains("bad"), "unexpected: {err}");
    }

    /// A malformed line inside a provider payload fails strict instead of
    /// silently installing a partial set; lenient keeps the good lines.
    #[test]
    fn strict_rejects_malformed_rule_provider_payload_line() {
        let dir = tempfile::tempdir().unwrap();
        // A non-string `payload:` item is dropped leniently (mihomo parity)
        // but is a malformed payload under strict.
        std::fs::write(
            dir.path().join("mixed.yaml"),
            "payload:\n  - example.com\n  - 123\n",
        )
        .unwrap();
        let yaml = r#"
strict: {STRICT}
rule-providers:
  mixed:
    type: file
    behavior: domain
    format: yaml
    path: mixed.yaml
rules:
  - RULE-SET,mixed,REJECT
  - "MATCH,DIRECT"
"#;
        let raw = raw_config(&yaml.replace("{STRICT}", "true"));
        if rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .is_ok()
        {
            panic!("strict must reject a non-string payload item");
        }

        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        let result = rebuild_from_raw_with_resolver(
            &raw,
            None,
            Some(dir.path()),
            &HashMap::new(),
            None,
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("lenient drops the non-string item and keeps the provider");
        assert!(result.rule_providers.contains_key("mixed"));
    }

    /// A `file` rule-provider without `path:` must name the missing field —
    /// not an implicit name-derived location the user never wrote.
    #[test]
    fn file_rule_provider_without_path_names_the_field() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = r#"
rule-providers:
  p:
    type: file
    behavior: domain
    format: yaml
"#;
        let raw = raw_config(yaml);
        let providers = raw.rule_providers.as_ref().unwrap();
        let ctx = meow_rules::ParserContext::empty();
        let err = rule_provider::load_providers(providers, Some(dir.path()), &ctx, None, true)
            .map(|_| ())
            .expect_err("strict must reject a file provider without path");
        assert!(
            err.to_string().contains("requires a 'path'"),
            "unexpected: {err}"
        );
    }

    /// `set_strict` follows the committed generation: a provider built
    /// leniently must honor strict parsing after the flag flips — and a
    /// torn payload must keep the last-good slot contents (issue #533
    /// review).
    #[tokio::test]
    async fn provider_strict_flag_governs_refresh_parsing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - { name: ok, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-128-gcm, password: x }\n  - { name: broken, type: nosuchtype }\n",
        )
        .unwrap();
        let def: raw::RawProxyProvider = serde_saphyr::from_str(&format!(
            "type: file\npath: '{}'",
            dir.path().join("nodes.yaml").display()
        ))
        .unwrap();
        let provider = ProxyProvider::new(
            "p",
            &def,
            Some(dir.path()),
            false,
            false,
            Default::default(),
        )
        .unwrap();

        // Lenient refresh: bad node skipped, good node lands.
        provider
            .refresh()
            .await
            .expect("lenient refresh tolerates a bad node");
        assert_eq!(provider.proxies().len(), 1);

        // Strict generation: the same payload now fails the refresh and the
        // last-good set is retained.
        provider.set_strict(true);
        provider
            .refresh()
            .await
            .expect_err("strict refresh must reject a bad node");
        assert_eq!(provider.proxies().len(), 1, "torn refresh keeps last-good");

        provider.set_strict(false);
        provider.refresh().await.expect("lenient again");
    }

    /// A group named the same as a `proxies:` leaf silently overwrites it —
    /// every reference then resolves to the group, not the leaf. The
    /// declaration-level check rejects the collision in both modes
    /// (issues #533, #561).
    #[test]
    fn strict_rejects_group_leaf_name_collision() {
        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: dup, type: direct }
proxy-groups:
  - { name: dup, type: select, proxies: [DIRECT] }
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "a group shadowing a proxies: leaf");
        assert!(err.to_string().contains("'dup'"), "unexpected: {err}");

        // Lenient rejects too since #561 — a group shadowing a leaf makes
        // every reference resolve ambiguously in both modes.
        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        match rebuild_from_raw(&raw) {
            Err(err) => assert!(err.to_string().contains("'dup'"), "unexpected: {err}"),
            Ok(_) => panic!("lenient also rejects a group shadowing a leaf"),
        }
    }

    /// `ech-opts.enable: true` with no `config:`, no `query-server-name:`,
    /// and no `server:` is a defect — strict turns it into an error while
    /// lenient just skips ECH (issue #533 review).
    #[tokio::test]
    async fn strict_rejects_ech_enable_with_no_query_source() {
        let mut proxies = vec![
            serde_saphyr::from_str::<HashMap<String, serde_json::Value>>(
                "{ name: p, type: ss, ech-opts: { enable: true } }",
            )
            .unwrap(),
        ];
        let err = ech_dns::preresolve_ech(&mut proxies, true)
            .await
            .expect_err("strict must reject enable:true with no query source");
        assert!(err.contains("p"), "unexpected: {err}");

        let mut proxies = vec![
            serde_saphyr::from_str::<HashMap<String, serde_json::Value>>(
                "{ name: p, type: ss, ech-opts: { enable: true } }",
            )
            .unwrap(),
        ];
        ech_dns::preresolve_ech(&mut proxies, false)
            .await
            .expect("lenient skips ECH silently");
    }

    /// Two groups with the same name: both decls build, but a dependent
    /// declared between them captures the first object while the committed
    /// map holds the second — a silent divergence (issue #533 review).
    #[test]
    fn strict_rejects_duplicate_group_name() {
        let yaml = r#"
strict: {STRICT}
proxies:
  - { name: ok, type: direct }
proxy-groups:
  - { name: dup, type: select, proxies: [ok] }
  - { name: mid, type: select, proxies: [dup] }
  - { name: dup, type: select, proxies: [ok, DIRECT] }
rules:
  - "MATCH,DIRECT"
"#;
        let err = expect_strict_failure(yaml, "duplicate group names");
        assert!(err.to_string().contains("'dup'"), "unexpected: {err}");

        // Lenient rejects too — upstream has no lenient mode for this and
        // the multi-pass capture makes duplicates ambiguous in both modes
        // (a parent may hold a different instance than the registry).
        let raw = raw_config(&yaml.replace("{STRICT}", "false"));
        match rebuild_from_raw(&raw) {
            Err(err) => assert!(err.to_string().contains("'dup'"), "unexpected: {err}"),
            Ok(_) => panic!("lenient also rejects duplicates"),
        }
    }

    /// A re-declared provider whose definition changed must NOT reuse the
    /// live object — it would keep fetching the old source forever while the
    /// committed config claims otherwise (issue #533 review).
    #[test]
    fn provider_def_change_rebuilds_instead_of_reusing() {
        let yaml = r#"
strict: false
proxy-providers:
  p:
    type: file
    path: nodes.yaml
proxies:
  - { name: ok, type: direct }
rules:
  - "MATCH,DIRECT"
"#;
        let cache_dir = std::path::Path::new("/tmp");
        let raw = raw_config(yaml);
        let loopback_cell = meow_common::DirectPolicyCell::default();
        let first = materialize_proxy_providers(
            &raw,
            &HashMap::new(),
            Some(cache_dir),
            false,
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
            &loopback_cell,
            &mut DroppedProviders::default(),
        )
        .expect("provider materializes");
        let provider = Arc::clone(first.get("p").unwrap());

        // Unchanged def → same Arc reused.
        let again = materialize_proxy_providers(
            &raw,
            &first,
            Some(cache_dir),
            false,
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
            &loopback_cell,
            &mut DroppedProviders::default(),
        )
        .expect("reuse");
        assert!(Arc::ptr_eq(again.get("p").unwrap(), &provider));

        // Changed def (filter added) → a new object materializes.
        let changed_yaml = yaml.replace("path: nodes.yaml", "path: nodes.yaml\n    filter: '^ok'");
        let changed_raw = raw_config(&changed_yaml);
        let rebuilt = materialize_proxy_providers(
            &changed_raw,
            &first,
            Some(cache_dir),
            false,
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
            &loopback_cell,
            &mut DroppedProviders::default(),
        )
        .expect("changed def materializes fresh");
        assert!(
            !Arc::ptr_eq(rebuilt.get("p").unwrap(), &provider),
            "a changed provider def must not reuse the live object"
        );
    }

    /// `interval` is excluded from provider identity — it configures the
    /// refresh *schedule*, not the payload source. An interval-only
    /// `PUT /configs` must reuse the live provider (no refetch); the
    /// supervisor respawns the task from the committed declarations
    /// (issue #625). A regression that re-added `interval` to
    /// `def_identity` would silently refetch on every interval change.
    #[test]
    fn provider_interval_only_change_reuses_provider() {
        let yaml = r#"
strict: false
proxy-providers:
  p:
    type: file
    path: nodes.yaml
    interval: 60
proxies:
  - { name: ok, type: direct }
rules:
  - "MATCH,DIRECT"
"#;
        let cache_dir = std::path::Path::new("/tmp");
        let raw = raw_config(yaml);
        let loopback_cell = meow_common::DirectPolicyCell::default();
        let first = materialize_proxy_providers(
            &raw,
            &HashMap::new(),
            Some(cache_dir),
            false,
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
            &loopback_cell,
            &mut DroppedProviders::default(),
        )
        .expect("provider materializes");
        let provider = Arc::clone(first.get("p").unwrap());

        let changed = raw_config(&yaml.replace("interval: 60", "interval: 120"));
        let again = materialize_proxy_providers(
            &changed,
            &first,
            Some(cache_dir),
            false,
            &Default::default(),
            &meow_dns::new_dns_outbound_cell(),
            &loopback_cell,
            &mut DroppedProviders::default(),
        )
        .expect("interval-only change must reuse the provider");
        assert!(
            Arc::ptr_eq(again.get("p").unwrap(), &provider),
            "interval is a schedule knob, not provider identity"
        );
    }

    /// A `global-client-fingerprint` flip rebuilds the provider (its
    /// adapters bake the profile), but the rebuild must not serve an
    /// empty slot until a fetch lands: the predecessor's last committed
    /// payload is re-parsed under the new fingerprint instead — with no
    /// cache directory (the `--config-string` shape) there is nothing
    /// else to serve from, and `origin.hits()` proves no request ran
    /// (issue #974 review). A `vmess` `tls: true` node reports its baked
    /// fingerprint, so `client_fingerprint()` reads which global the
    /// parse ran under.
    #[cfg(feature = "vmess")]
    #[tokio::test]
    async fn fingerprint_only_rebuild_inherits_last_good_payload() {
        const PAYLOAD: &str = "proxies:\n  - {name: n1, type: vmess, server: 127.0.0.1, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, alterId: 0, cipher: auto, tls: true}\n";
        let origin = crate::test_support::Origin::spawn(Some(PAYLOAD), true).await;
        let yaml = |fp: &str| {
            format!(
                "global-client-fingerprint: {fp}\nproxy-providers:\n  p:\n    type: http\n    url: '{}'\n",
                origin.url
            )
        };
        let registry: meow_proxy::dialer::ProxyRegistry = Default::default();

        // The live provider fetches once and commits the payload.
        let raw = raw_config(&yaml("chrome"));
        let loopback_cell = meow_common::DirectPolicyCell::default();
        let live = materialize_proxy_providers(
            &raw,
            &HashMap::new(),
            None,
            false,
            &registry,
            &meow_dns::new_dns_outbound_cell(),
            &loopback_cell,
            &mut DroppedProviders::default(),
        )
        .expect("provider materializes");
        live["p"]
            .acquire_initial()
            .await
            .expect("the initial fetch lands");
        assert_eq!(live["p"].proxies().len(), 1);
        assert_eq!(origin.hits(), 1);

        // Fingerprint-only candidate — identical def, new global: rebuilt,
        // but populated from the predecessor's retained payload rather
        // than serving empty until the detached post-commit fetch.
        let next = materialize_proxy_providers(
            &raw_config(&yaml("firefox")),
            &live,
            None,
            false,
            &registry,
            &meow_dns::new_dns_outbound_cell(),
            &loopback_cell,
            &mut DroppedProviders::default(),
        )
        .expect("fingerprint-only rebuild materializes");
        let rebuilt = &next["p"];
        assert!(
            !Arc::ptr_eq(rebuilt, &live["p"]),
            "a changed global fingerprint must rebuild the provider"
        );
        assert_eq!(
            rebuilt.proxies().len(),
            1,
            "the rebuild inherits the predecessor's payload instead of starting empty"
        );
        assert_eq!(
            rebuilt.proxies()[0].client_fingerprint(),
            Some("firefox"),
            "the payload re-parsed under the candidate fingerprint, not the old adapters"
        );
        assert_eq!(
            origin.hits(),
            1,
            "no request ran — the payload transferred without a fetch"
        );

        // A def change is not fingerprint-only: no transfer, the provider
        // keeps the detached-fetch contract (empty until one lands).
        let changed = materialize_proxy_providers(
            &raw_config(&yaml("firefox").replace(&origin.url, "http://127.0.0.1:9/dead")),
            &next,
            None,
            false,
            &registry,
            &meow_dns::new_dns_outbound_cell(),
            &loopback_cell,
            &mut DroppedProviders::default(),
        )
        .expect("def change materializes fresh");
        assert!(
            changed["p"].proxies().is_empty(),
            "a changed def must not inherit the predecessor's payload"
        );
    }

    /// A malformed `proxy-groups`/`rules`/`proxies` section in a fetched
    /// subscription is remote-controlled content — under strict it fails the
    /// fetch instead of silently emptying the committed lists (issue #533
    /// review).
    #[test]
    fn strict_rejects_malformed_subscription_shape() {
        let bad_groups =
            "proxies:\n  - {name: ok, type: direct}\nproxy-groups:\n  - {name: g, proxies: [ok]}\n"; // group missing `type`
        let Err(err) = crate::subscription::parse_subscription_yaml(bad_groups, true) else {
            panic!("strict must reject a malformed proxy-groups entry");
        };
        assert!(
            err.to_string().contains("proxy-groups"),
            "unexpected: {err}"
        );
        // Lenient warn-skips the malformed entry instead of wiping all groups.
        crate::subscription::parse_subscription_yaml(bad_groups, false).expect("lenient");

        let bad_shape = "proxies:\n  - {name: ok, type: direct}\nproxy-groups: not-a-list\n";
        assert!(
            crate::subscription::parse_subscription_yaml(bad_shape, false).is_err(),
            "a non-sequence proxy-groups section is a hard error in both modes"
        );

        let bad_proxy = "proxies:\n  - {name: ok, type: direct}\n  - 42\n";
        let Err(err) = crate::subscription::parse_subscription_yaml(bad_proxy, true) else {
            panic!("non-mapping proxy entry must fail strict");
        };
        assert!(
            err.to_string().contains("not a mapping"),
            "unexpected: {err}"
        );

        // `rules:` shape defects gate the same way: a non-sequence section
        // is a hard error in both modes; a non-string entry is strict-only.
        let bad_rules = "proxies:\n  - {name: ok, type: direct}\nrules: not-a-list\n";
        assert!(
            crate::subscription::parse_subscription_yaml(bad_rules, false).is_err(),
            "a non-sequence rules section is a hard error in both modes"
        );

        let bad_entry =
            "proxies:\n  - {name: ok, type: direct}\nrules:\n  - MATCH,DIRECT\n  - 42\n";
        let Err(err) = crate::subscription::parse_subscription_yaml(bad_entry, true) else {
            panic!("non-string rule entry must fail strict");
        };
        assert!(
            err.to_string().contains("not a string"),
            "unexpected: {err}"
        );
        crate::subscription::parse_subscription_yaml(bad_entry, false)
            .expect("lenient skips a non-string rule entry");
    }

    /// An empty or comments-only provider file is `Value::Null` — treated as
    /// an empty provider (parity with the missing-file acquisition path),
    /// not a payload defect (issue #533 review).
    #[tokio::test]
    async fn empty_provider_file_is_an_empty_provider() {
        let dir = std::env::temp_dir().join(format!("meow-empty-prov-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("empty.yaml"), "# nothing here\n").unwrap();
        let raw: raw::RawProxyProvider =
            serde_saphyr::from_str("type: file\npath: empty.yaml\n").unwrap();
        let provider = ProxyProvider::new("p", &raw, Some(&dir), false, true, Default::default())
            .expect("file provider constructs");
        provider
            .refresh()
            .await
            .expect("a Null document refreshes to an empty provider even under strict");
        assert!(provider.proxies().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod yaml_depth_tests {
    //! Remote YAML (subscriptions, provider payloads, PUT /configs) must not
    //! drive the recursive deserializers past a bounded depth — `[[[[…` or
    //! ever-deepening indentation overflows a blocking-thread stack inside the
    //! fetch-size caps (issue #533 review). The depth bound is enforced by
    //! `yaml_options`' `budget.max_depth` inside `serde_saphyr`, made
    //! reachable from any caller stack by the dedicated parse thread
    //! (`meow_common::yaml::run_on_parse_stack`).
    use super::{parse_raw_yaml, parse_yaml_value};

    #[test]
    fn deep_flow_nesting_is_rejected() {
        let doc = format!("k: {}{}", "[".repeat(64), "]".repeat(64));
        assert!(parse_raw_yaml(&doc).is_err());
        assert!(parse_yaml_value(&doc).is_err());
    }

    #[test]
    fn deep_block_indentation_is_rejected() {
        let mut doc = String::from("a:");
        for i in 1..64 {
            doc.push('\n');
            doc.push_str(&" ".repeat(i * 2));
            doc.push_str("a:");
        }
        assert!(parse_raw_yaml(&doc).is_err());
        assert!(parse_yaml_value(&doc).is_err());
    }

    #[test]
    fn real_config_shapes_and_brackets_in_scalars_pass() {
        let doc = r#"
mixed-port: 7890
proxies:
  - { name: a, type: direct }
proxy-groups:
  - name: g
    type: select
    proxies: [a, DIRECT]
rules:
  - MATCH,g
"#;
        assert!(parse_raw_yaml(doc).is_ok());
        // Brackets inside a scalar string are data, not YAML nesting — even
        // >128 openers inside a quoted value must parse cleanly.
        let scalar = format!(
            "proxies:\n  - {{ name: \"{}x\", type: direct }}\n",
            "[".repeat(200)
        );
        assert!(parse_raw_yaml(&scalar).is_ok());
    }
}

#[cfg(test)]
mod dns_provider_sharing_tests {
    use super::*;

    /// `dns:` with a `rule-set:p` nameserver-policy key (so the DNS parse
    /// needs providers) plus a file-backed `p` provider.
    fn dns_raw_with_file_provider(path: &std::path::Path, behavior: &str) -> raw::RawConfig {
        let yaml = format!(
            "dns:\n  enable: true\n  nameserver:\n    - 127.0.0.1\n  nameserver-policy:\n    rule-set:p: 127.0.0.1\nrule-providers:\n  p:\n    type: file\n    behavior: {behavior}\n    path: '{}'\nrules:\n  - MATCH,DIRECT\n",
            path.display()
        );
        serde_saphyr::from_str(&yaml).unwrap()
    }

    /// Issue #543 — the DNS rebuild must share the commit's prefetched
    /// payload bytes instead of fetching again. The
    /// `(rule_providers=None, payloads=Some)` combination pinned here is
    /// defensive — commit paths pass the two in lockstep — but any caller
    /// without the shared map must still not refetch.
    ///
    /// Discrimination: under `strict`, a payload *parse* defect is a hard
    /// error while a missing file is only an acquisition failure (the
    /// provider registers empty). So a malformed shared payload must fail
    /// even while the on-disk file is valid — iff the private load
    /// consumes the shared bytes.
    #[tokio::test]
    async fn dns_rebuild_reuses_prefetched_payloads_without_refetch() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("p.yaml");
        std::fs::write(&file, b"payload:\n  - '+.example.com'\n").unwrap();
        let mut raw = dns_raw_with_file_provider(&file, "domain");
        raw.strict = Some(true);
        let proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();

        let mut payloads = rule_provider::PrefetchedPayloads::new();
        payloads.insert("p".to_string(), b"not: [valid: yaml".to_vec());
        let payloads = Arc::new(payloads);

        let err = parse_dns_from_raw(
            &raw,
            Some(dir.path()),
            &proxies,
            None, // no preloaded map → private load
            Some(&payloads),
            None,
            None,
        )
        .await
        .err()
        .expect("a malformed shared payload must fail strict parsing");
        assert!(
            format!("{err:#}").contains("rule-provider 'p'"),
            "error must name the provider whose payload failed: {err:#}"
        );

        // The same raw with no shared map parses the on-disk file fine —
        // the error above came from the shared bytes, not the config.
        parse_dns_from_raw(&raw, Some(dir.path()), &proxies, None, None, None, None)
            .await
            .expect("the on-disk payload must parse cleanly");

        // And with the file gone, a valid shared payload still satisfies
        // the load — the bytes the routing rebuild fetched are the ones
        // the DNS rebuild parses. `Ok` alone is too weak: a missing file
        // is an acquisition failure that registers the provider *empty*,
        // so assert the policy actually matches the payload's domain.
        let mut payloads = rule_provider::PrefetchedPayloads::new();
        payloads.insert("p".to_string(), std::fs::read(&file).unwrap());
        let payloads = Arc::new(payloads);
        std::fs::remove_file(&file).unwrap();
        let dns = parse_dns_from_raw(
            &raw,
            Some(dir.path()),
            &proxies,
            None,
            Some(&payloads),
            None,
            None,
        )
        .await
        .expect("shared payloads must satisfy the private provider load");
        let policy = dns
            .resolver
            .nameserver_policy()
            .expect("rule-set:p policy must be built");
        assert!(
            policy.lookup("x.example.com").is_some(),
            "the shared payload's domain must reach the nameserver policy"
        );
        assert!(policy.lookup("unrelated.test").is_none());
    }

    /// Issue #543 — the DNS rebuild's geo scan must see `GEOSITE`/`GEOIP`/
    /// `IP-ASN` rules that live only inside provider payloads. Observable
    /// as the fail-fast missing-MMDB error naming the payload line that
    /// triggered it.
    #[tokio::test]
    async fn dns_rebuild_geo_scan_sees_provider_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("p.yaml");
        std::fs::write(&file, b"payload:\n  - GEOIP,CN,DIRECT\n").unwrap();
        let mut raw = dns_raw_with_file_provider(&file, "classical");
        raw.geodata =
            Some(serde_saphyr::from_str("mmdb-path: nonexistent-543/Country.mmdb").unwrap());
        let proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();

        let mut payloads = rule_provider::PrefetchedPayloads::new();
        payloads.insert("p".to_string(), std::fs::read(&file).unwrap());
        let payloads = Arc::new(payloads);

        let err = parse_dns_from_raw(
            &raw,
            Some(dir.path()),
            &proxies,
            None,
            Some(&payloads),
            None,
            None,
        )
        .await
        .err()
        .expect("a payload GEOIP rule must trigger the mmdb load");
        let msg = format!("{err}");
        let expected_path = std::path::Path::new("nonexistent-543").join("Country.mmdb");
        assert!(
            msg.contains(&expected_path.display().to_string()),
            "error must name the attempted mmdb path: {msg}"
        );
        assert!(
            msg.contains("GEOIP,CN"),
            "error must name the payload line that triggered the load: {msg}"
        );

        // The payload-blind call never attempts the mmdb load — the scan
        // saw no geo reference (the provider's GEOIP rule is itself
        // warn-skipped by the classical ruleset builder with no ctx), so
        // the build succeeds on the on-disk file.
        parse_dns_from_raw(&raw, Some(dir.path()), &proxies, None, None, None, None)
            .await
            .expect("the payload-blind call must not attempt the mmdb load");
    }

    /// Issue #1062 review (cycle-2): the standalone DNS lane's provider
    /// load is lenient about matcher *construction* (its scan can lack
    /// the geo databases the admission authority resolved against), but
    /// the shape of operator-authored local payload entries is strict
    /// under an omitted `strict` exactly as in the main build — a bare
    /// `MATCH` or a bad arity must reject here too, or an externally
    /// mutated file payload the commit admitted as valid could launder
    /// garbage into the DNS matchers after commit.
    #[tokio::test]
    async fn dns_lane_strict_rejects_malformed_local_payload_shape() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("p.yaml");
        std::fs::write(&file, b"payload:\n  - MATCH\n").unwrap();
        let raw = dns_raw_with_file_provider(&file, "classical");
        let proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();

        let err = parse_dns_from_raw(&raw, Some(dir.path()), &proxies, None, None, None, None)
            .await
            .err()
            .expect("a bare-MATCH payload entry must strict-reject in the DNS lane");
        let msg = format!("{err:#}");
        assert!(msg.contains("MATCH"), "error must name the entry: {msg}");

        // Explicit `strict: false` is the operator's opt-out here exactly
        // as in the main build: the malformed entry is warn-skipped.
        let mut lenient_raw = dns_raw_with_file_provider(&file, "classical");
        lenient_raw.strict = Some(false);
        parse_dns_from_raw(
            &lenient_raw,
            Some(dir.path()),
            &proxies,
            None,
            None,
            None,
            None,
        )
        .await
        .expect("explicit strict false keeps the lenient skip in the DNS lane");
    }

    /// Issue #1062 review (final): the DNS lane's shape validation must
    /// judge the exact bytes the matcher build consumes — the prefetched
    /// snapshot when one is shared, the on-disk file only otherwise.
    /// Rereading the file while the build parses the prefetch validates a
    /// document the lane never installs: prefetched-malformed bytes with
    /// an on-disk-valid file must reject under omitted strict.
    #[tokio::test]
    async fn dns_lane_validates_the_prefetched_bytes_it_installs() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("p.yaml");
        // The file on disk is VALID — only the prefetched snapshot is
        // malformed. Omitted strict: the lane load is lenient, so the
        // shape validation is the only strictness enforcement.
        std::fs::write(&file, b"payload:\n  - DOMAIN-SUFFIX,example.com\n").unwrap();
        let raw = dns_raw_with_file_provider(&file, "classical");
        assert!(raw.strict.is_none(), "the probe is the omitted-key lane");
        let proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();

        let mut payloads = rule_provider::PrefetchedPayloads::new();
        payloads.insert("p".to_string(), b"payload:\n  - MATCH\n".to_vec());
        let payloads = Arc::new(payloads);

        let err = parse_dns_from_raw(
            &raw,
            Some(dir.path()),
            &proxies,
            None,
            Some(&payloads),
            None,
            None,
        )
        .await
        .err()
        .expect("the malformed prefetched bytes the build installs must strict-reject");
        assert!(
            format!("{err:#}").contains("MATCH"),
            "error must name the malformed entry: {err:#}"
        );

        // The inverse precedence arm: valid prefetched bytes with an
        // on-disk-malformed file must PASS — the file is never the bytes
        // this lane installs when a snapshot is shared.
        std::fs::write(&file, b"payload:\n  - MATCH\n").unwrap();
        let mut payloads = rule_provider::PrefetchedPayloads::new();
        payloads.insert(
            "p".to_string(),
            b"payload:\n  - DOMAIN-SUFFIX,example.com\n".to_vec(),
        );
        let payloads = Arc::new(payloads);
        parse_dns_from_raw(
            &raw,
            Some(dir.path()),
            &proxies,
            None,
            Some(&payloads),
            None,
            None,
        )
        .await
        .expect("the valid prefetched snapshot must admit even over a malformed file");
    }

    /// Issue #1062 review: in the no-shared-prefetch lane the
    /// file bytes are acquired once into a snapshot, then both the strict
    /// shape check and the lenient matcher construction consume that same
    /// snapshot. Mutating the file between those phases must neither
    /// invalidate the validated document nor install replacement bytes.
    #[test]
    fn dns_lane_file_snapshot_freezes_validation_and_install_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("p.yaml");
        std::fs::write(&file, b"payload:\n  - DOMAIN-SUFFIX,example.com\n").unwrap();
        let raw = dns_raw_with_file_provider(&file, "classical");

        let snapshot = dns_lane_payload_snapshot(&raw, Some(dir.path()), None);
        // The first read validated clean. Make the on-disk file malformed
        // immediately afterwards: neither consumer may observe these bytes.
        std::fs::write(&file, b"payload:\n  - MATCH\n").unwrap();
        validate_dns_lane_local_payload_shapes(&raw, Some(dir.path()), &snapshot)
            .expect("validation consumes the frozen valid snapshot");

        let lookup: for<'a> fn(&'a str) -> Option<Arc<dyn Proxy>> = |_| None;
        let mut dropped = DroppedProviders::default();
        let providers = rule_provider::load_providers_prefetched_split(
            raw.rule_providers.as_ref().unwrap(),
            Some(dir.path()),
            &meow_rules::ParserContext::empty(),
            None,
            &lookup,
            &snapshot,
            None,
            false,
            false,
            &mut dropped,
        )
        .expect("the frozen valid payload loads");
        assert_eq!(
            providers["p"].rule_count(),
            1,
            "the matcher install consumes the validated bytes, not the mutated file"
        );
    }

    /// The same single-acquisition rule applies to a read failure: the
    /// failure verdict is part of the snapshot, so a file appearing before
    /// the matcher load is not an unvalidated second acquisition.
    #[test]
    fn dns_lane_file_snapshot_freezes_read_failures() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("missing.yaml");
        let raw = dns_raw_with_file_provider(&file, "classical");

        let snapshot = dns_lane_payload_snapshot(&raw, Some(dir.path()), None);
        std::fs::write(&file, b"payload:\n  - DOMAIN-SUFFIX,example.com\n").unwrap();

        let lookup: for<'a> fn(&'a str) -> Option<Arc<dyn Proxy>> = |_| None;
        let mut dropped = DroppedProviders::default();
        let providers = rule_provider::load_providers_prefetched_split(
            raw.rule_providers.as_ref().unwrap(),
            Some(dir.path()),
            &meow_rules::ParserContext::empty(),
            None,
            &lookup,
            &snapshot,
            None,
            false,
            false,
            &mut dropped,
        )
        .expect("an acquisition failure still registers the provider empty");
        assert_eq!(
            providers["p"].rule_count(),
            0,
            "the matcher load must not re-read bytes the shape check never validated"
        );
    }

    /// `shared_providers` rebuilds bind live provider objects — nothing
    /// re-parses payloads, so prefetching would only re-fetch every http
    /// provider per geodata tick for bytes nothing reads. Pin the
    /// early-out: a shared rebuild over an http provider whose URL is
    /// served by a counting listener must open zero connections and carry
    /// an empty snapshot.
    #[tokio::test]
    async fn shared_providers_rebuild_never_prefetches() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });

        let raw: raw::RawConfig = serde_saphyr::from_str(&format!(
            "rule-providers:\n  p:\n    type: http\n    behavior: domain\n    url: http://127.0.0.1:{port}/p.yaml\nrules:\n  - RULE-SET,p,DIRECT\n"
        ))
        .unwrap();
        let mut shared: HashMap<String, Arc<rule_provider::RuleProvider>> = HashMap::new();
        shared.insert(
            "p".to_string(),
            rule_provider::test_provider("p", rule_provider::ProviderType::Http, 0),
        );

        let result = rebuild_from_raw_with_resolver(
            &raw,
            None,
            None,
            &HashMap::new(),
            Some(shared),
            &meow_proxy::SelectionBacking::unpersisted(),
        )
        .expect("a shared rebuild must not need the network");
        // Any would-be fetch attempt gets a beat to reach the listener.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a shared rebuild must not prefetch provider payloads"
        );
        assert!(
            result.prefetched_payloads.is_empty(),
            "a shared rebuild carries no payload snapshot"
        );
    }
}

#[cfg(test)]
mod default_geo_path_tests {
    //! The default GeoIP / ASN paths take the database a mihomo GUI copies
    //! into the home directory (`country.mmdb`, `ASN.mmdb`) instead of
    //! downloading a second copy under meow's own names.
    use super::*;

    const GEOIP: &[&str] = &["Country.mmdb"];
    const ASN: &[&str] = &["GeoLite2-ASN.mmdb", "ASN.mmdb"];

    fn touch(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), b"mmdb").unwrap();
    }

    #[test]
    fn missing_database_falls_back_to_the_download_name() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            existing_or_first(dir.path(), GEOIP),
            dir.path().join("Country.mmdb")
        );
        assert_eq!(
            existing_or_first(dir.path(), ASN),
            dir.path().join("GeoLite2-ASN.mmdb")
        );
        let gone = dir.path().join("not-there");
        assert_eq!(existing_or_first(&gone, GEOIP), gone.join("Country.mmdb"));
    }

    #[test]
    fn existing_database_is_matched_ignoring_case() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "country.mmdb");
        touch(dir.path(), "asn.mmdb");
        assert_eq!(
            existing_or_first(dir.path(), GEOIP),
            dir.path().join("country.mmdb")
        );
        assert_eq!(
            existing_or_first(dir.path(), ASN),
            dir.path().join("asn.mmdb")
        );
    }

    #[test]
    fn earlier_name_wins_over_a_later_one() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "ASN.mmdb");
        touch(dir.path(), "GeoLite2-ASN.mmdb");
        assert_eq!(
            existing_or_first(dir.path(), ASN),
            dir.path().join("GeoLite2-ASN.mmdb")
        );
    }

    #[test]
    fn exact_name_wins_over_a_case_variant() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "country.mmdb");
        touch(dir.path(), "Country.mmdb");
        // On a case-insensitive filesystem the second write lands on the
        // first file, leaving nothing to choose between.
        if std::fs::read_dir(dir.path()).unwrap().count() == 2 {
            assert_eq!(
                existing_or_first(dir.path(), GEOIP),
                dir.path().join("Country.mmdb")
            );
        }
    }

    #[test]
    fn a_directory_is_not_a_database() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("asn.mmdb")).unwrap();
        assert_eq!(
            existing_or_first(dir.path(), ASN),
            dir.path().join("GeoLite2-ASN.mmdb")
        );
    }
}

#[cfg(test)]
mod connection_limit_tests {
    use super::*;

    #[test]
    fn oversized_global_connection_limit_is_a_config_error() {
        let raw = raw::RawConfig {
            mixed_port: Some(1080),
            max_connections: Some(tokio::sync::Semaphore::MAX_PERMITS + 1),
            ..Default::default()
        };
        assert!(build_named_listeners(&raw, "127.0.0.1", false).is_err());
    }

    #[test]
    fn oversized_named_connection_limit_is_a_config_error() {
        let raw: raw::RawConfig = crate::parse_raw_yaml(&format!(
            "listeners:\n  - name: test\n    type: mixed\n    port: 0\n    max-connections: {}\n",
            tokio::sync::Semaphore::MAX_PERMITS + 1
        ))
        .unwrap();
        assert!(build_named_listeners(&raw, "127.0.0.1", false).is_err());
    }

    #[test]
    fn tun_parser_rejects_unrepresentable_connection_limit() {
        let oversized = Some(tokio::sync::Semaphore::MAX_PERMITS + 1);
        assert!(parse_tun_config(None, oversized, None).is_err());
        assert!(parse_tun_config(Some(&raw::RawTun::default()), oversized, None).is_err());
    }

    #[test]
    fn connection_limit_boundaries_preserve_existing_semantics() {
        for limit in [0, 256, tokio::sync::Semaphore::MAX_PERMITS] {
            let raw = raw::RawConfig {
                mixed_port: Some(1080),
                max_connections: Some(limit),
                ..Default::default()
            };
            let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
            assert_eq!(listeners[0].max_connections, limit);
            assert_eq!(
                parse_tun_config(None, Some(limit), None)
                    .unwrap()
                    .max_connections,
                limit
            );
        }
        let raw = raw::RawConfig {
            mixed_port: Some(1080),
            ..Default::default()
        };
        assert_eq!(
            build_named_listeners(&raw, "127.0.0.1", false).unwrap()[0].max_connections,
            256
        );
        assert_eq!(
            parse_tun_config(None, None, None).unwrap().max_connections,
            256
        );
    }
}

#[cfg(test)]
mod listener_surface_tests {
    use super::*;

    fn proxies_with_direct() -> HashMap<SmolStr, Arc<dyn Proxy>> {
        HashMap::from([(
            SmolStr::from("DIRECT"),
            Arc::new(proxy_parser::WrappedProxy::new(Box::new(
                meow_proxy::DirectAdapter::new(),
            ))) as Arc<dyn Proxy>,
        )])
    }

    #[test]
    fn routing_mark_zero_normalizes_to_unset() {
        // `0` is the firewall-exempt wildcard, not a real mark — it must
        // never reach `setsockopt`.
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: m\n    type: mixed\n    port: 0\n    routing-mark: 0\n",
        )
        .unwrap();
        let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
        assert_eq!(listeners[0].routing_mark, None);
    }

    #[test]
    fn routing_mark_drops_on_transparent_and_responder_listeners() {
        // Marking a TPROXY/WireGuard socket would tag the steered reply
        // packets the policy rules must route back — the key is ignored
        // there even when nonzero.
        for ty in ["tproxy", "redir"] {
            let raw: raw::RawConfig = crate::parse_raw_yaml(&format!(
                "listeners:\n  - name: t\n    type: {ty}\n    port: 0\n    routing-mark: 7\n"
            ))
            .unwrap();
            let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
            assert_eq!(listeners[0].routing_mark, None, "{ty}");
        }
        // WireGuard responder: same drop arm, a real key pair is needed to
        // reach the mark resolution (RFC 7748 Alice scalar + Bob public).
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: w\n    type: wireguard\n    port: 0\n    routing-mark: 7\n    private-key: \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\"\n    peers:\n      - public-key: \"3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\"\n        allowed-ips: [10.0.0.0/8]\n",
        )
        .unwrap();
        let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
        assert_eq!(listeners[0].routing_mark, None, "wireguard");
    }

    #[test]
    fn routing_mark_survives_on_socket_listeners() {
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: m\n    type: mixed\n    port: 0\n    routing-mark: 7\n",
        )
        .unwrap();
        let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
        assert_eq!(listeners[0].routing_mark, Some(7));
    }

    #[test]
    fn routing_mark_negative_is_a_parse_error() {
        // Upstream rejected nonnumeric marks; a negative one is no "unset"
        // spelling and must not coerce — u32 decode fails outright.
        let err = crate::parse_raw_yaml(
            "listeners:\n  - name: m\n    type: mixed\n    port: 0\n    routing-mark: -1\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("routing-mark"), "{err}");
    }

    /// Admission accepts the references the listener surface supports: a
    /// `proxy:` naming a rebuilt group and a `rule:` naming a `sub-rules:`
    /// block — the pair a `-t`/startup/PUT pass must let through
    /// (spec §2).
    #[test]
    fn listener_group_and_block_references_admit() {
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "proxy-groups:\n  - name: pick\n    type: select\n    proxies: [DIRECT]\nsub-rules:\n  side:\n    - DOMAIN,example.com,DIRECT\nlisteners:\n  - name: m\n    type: mixed\n    port: 0\n    proxy: pick\n    rule: side\n",
        )
        .unwrap();
        let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
        let over = listeners[0].route_override.as_ref().unwrap();
        assert_eq!(over.proxy.as_deref(), Some("pick"));
        assert_eq!(over.rule.as_deref(), Some("side"));
        // The map-level gate admits the same pair — no false positive
        // from validating `proxy` against leaf names only.
        let built = rebuild_from_raw(&raw).unwrap();
        validate_listener_proxy_targets(&raw, &built.proxies, &built.proxy_providers).unwrap();
    }

    #[test]
    fn listener_proxy_target_err_names_only_built_targets() {
        let proxies = proxies_with_direct();
        let dir = tempfile::tempdir().unwrap();
        let raw_def: raw::RawProxyProvider =
            serde_saphyr::from_str("type: file\npath: p.yaml\n").unwrap();
        let provider = ProxyProvider::new(
            "feed",
            &raw_def,
            Some(dir.path()),
            false,
            true,
            Default::default(),
        )
        .unwrap();
        let providers: HashMap<String, Arc<ProxyProvider>> =
            HashMap::from([("feed".to_string(), Arc::new(provider))]);
        // A missing name and a provider name fail; a built adapter passes.
        assert!(listener_proxy_target_err("ghost", &proxies, &providers).is_some());
        let err = listener_proxy_target_err("feed", &proxies, &providers).unwrap();
        assert!(err.contains("proxy-provider"), "{err}");
        assert!(listener_proxy_target_err("DIRECT", &proxies, &providers).is_none());
    }

    /// The PUT `force`-floor half: an undeclared name or a provider name
    /// fails at the document level, while every *declared* name — leaf,
    /// group, built-in, auto GLOBAL — is admitted so a name that merely
    /// fails to build stays force-degradable (environment, not shape).
    #[test]
    fn listener_proxy_target_shape_err_gates_undeclared_names() {
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "proxies:\n  - {name: leaf, type: direct}\nproxy-groups:\n  - name: g\n    type: select\n    proxies: [leaf]\nproxy-providers:\n  feed:\n    type: file\n    path: p.yaml\nlisteners:\n  - name: bad\n    type: mixed\n    port: 0\n    proxy: ghost\n  - name: worse\n    type: mixed\n    port: 0\n    proxy: feed\n",
        )
        .unwrap();
        for (decl, want) in [
            ("ghost", true),
            ("feed", true),
            ("leaf", false),
            ("g", false),
            ("DIRECT", false),
            ("GLOBAL", false),
        ] {
            let mut probe = raw.clone();
            probe.listeners.as_mut().unwrap()[0].proxy = Some(decl.to_string());
            probe.listeners.as_mut().unwrap()[1].proxy = None;
            assert_eq!(
                listener_proxy_target_shape_err(&probe).is_some(),
                want,
                "{decl}"
            );
        }
    }

    // ── `type: anytls` listener spec ─────────────────────────────────
    //
    // The C1/W1 config matrix of the inbound spec: user table, security
    // modes, opaque front layers, `enable`/`udp`, padding, multi-address
    // `listen`, and the duplicate-port registry's reach into extra
    // addresses.

    fn anytls_named(extra: &str) -> Result<Vec<NamedListener>, anyhow::Error> {
        let yaml = format!("listeners:\n  - name: a\n    type: anytls\n    port: 0\n{extra}");
        let raw: raw::RawConfig = crate::parse_raw_yaml(&yaml).unwrap();
        build_named_listeners(&raw, "127.0.0.1", false)
    }

    fn anytls_named_err(extra: &str) -> String {
        anytls_named(extra)
            .map(|l| format!("BUILT {l:?}"))
            .unwrap_err()
            .to_string()
    }

    const ANYTLS_USERS: &str = "    users: {alice: pw1, bob: pw2}\n";
    const ANYTLS_INSECURE: &str = "    allow-insecure: true\n";
    const ANYTLS_CERT: &str =
        "    certificate: \"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\"\n    private-key: \"-----BEGIN PRIVATE KEY-----\\nMIIB\\n-----END PRIVATE KEY-----\"\n";

    #[test]
    fn anytls_users_multi_in_declaration_order() {
        let listeners = anytls_named(&format!("{ANYTLS_USERS}{ANYTLS_INSECURE}")).unwrap();
        let ListenerSpec::Anytls(cfg) = &listeners[0].spec else {
            panic!("expected anytls spec");
        };
        assert_eq!(
            cfg.users
                .iter()
                .map(|u| u.name.as_str())
                .collect::<Vec<_>>(),
            ["alice", "bob"]
        );
        assert_ne!(cfg.users[0].password_sha256, cfg.users[1].password_sha256);
        assert_eq!(cfg.users[0].password_sha256.len(), 32);
        assert!(cfg.allow_insecure);
        assert_eq!(cfg.addresses.len(), 1);
        assert_eq!(cfg.addresses[0].listen, "127.0.0.1");
    }

    #[test]
    fn anytls_users_empty_is_reject_all_not_an_error() {
        // Upstream's `userMap` empty state: the listener still serves
        // and every authentication fails — warn-only at build.
        let listeners = anytls_named(ANYTLS_INSECURE).unwrap();
        let ListenerSpec::Anytls(cfg) = &listeners[0].spec else {
            panic!("expected anytls spec");
        };
        assert!(cfg.users.is_empty());
    }

    #[test]
    fn anytls_users_empty_name_and_password_error() {
        let err = anytls_named_err(&format!("    users: {{\"\": x}}\n{ANYTLS_INSECURE}"));
        assert!(err.contains("empty username"), "{err}");
        let err = anytls_named_err(&format!("    users: {{a: \"\"}}\n{ANYTLS_INSECURE}"));
        assert!(err.contains("empty password"), "{err}");
    }

    #[test]
    fn anytls_users_duplicate_name_and_password_error() {
        // serde-saphyr's duplicate-key policy rejects a repeated
        // `users:` key at parse time, before the builder runs.
        let err = crate::parse_raw_yaml(
            "listeners:\n  - name: a\n    type: anytls\n    port: 0\n    allow-insecure: true\n    users:\n      alice: one\n      alice: two\n",
        )
        .map(|_: raw::RawConfig| "PARSED".to_string())
        .unwrap_err()
        .to_string();
        assert!(err.contains("alice"), "{err}");

        let err = anytls_named_err(&format!(
            "    users: {{alice: same, bob: same}}\n{ANYTLS_INSECURE}"
        ));
        assert!(err.contains("distinct passwords"), "{err}");
    }

    #[test]
    fn anytls_users_nonstring_password_is_parse_error() {
        assert!(crate::parse_raw_yaml(
            "listeners:\n  - name: a\n    type: anytls\n    port: 0\n    users: {a: 5}\n"
        )
        .is_err());
    }

    #[test]
    fn anytls_security_mode_matrix() {
        // Nothing at all → hard error naming both escapes.
        let err = anytls_named_err(ANYTLS_USERS);
        assert!(err.contains("certificate"), "{err}");
        assert!(err.contains("allow-insecure"), "{err}");

        // Full pair → TLS; `allow-insecure` is not counted into the
        // mode exclusivity (upstream's TLS-layer enumeration).
        let listeners =
            anytls_named(&format!("{ANYTLS_USERS}{ANYTLS_CERT}{ANYTLS_INSECURE}")).unwrap();
        let ListenerSpec::Anytls(cfg) = &listeners[0].spec else {
            panic!("expected anytls spec");
        };
        assert!(cfg.certificate.is_some() && cfg.private_key.is_some());

        // Half pairs → hard error either way.
        let err = anytls_named_err(
            "    users: {a: x}\n    certificate: \"-----BEGIN CERTIFICATE-----\\nM\\n-----END CERTIFICATE-----\"\n",
        );
        assert!(err.contains("provided together"), "{err}");
        let err = anytls_named_err(
            "    users: {a: x}\n    private-key: \"-----BEGIN PRIVATE KEY-----\\nM\\n-----END PRIVATE KEY-----\"\n",
        );
        assert!(err.contains("provided together"), "{err}");

        // PEM literal in one half, path in the other → mixed forms.
        let err = anytls_named_err(
            "    users: {a: x}\n    certificate: /etc/cert.pem\n    private-key: \"-----BEGIN PRIVATE KEY-----\\nM\\n-----END PRIVATE KEY-----\"\n",
        );
        assert!(err.contains("same"), "{err}");
    }

    #[test]
    fn anytls_mtls_and_ech_hard_error_only_when_non_empty() {
        for key in ["client-auth-type", "client-auth-cert", "ech-key"] {
            let err = anytls_named_err(&format!("{ANYTLS_USERS}{ANYTLS_CERT}    {key}: present\n"));
            assert!(err.contains(key), "{err}");
            assert!(err.contains("not supported"), "{err}");
        }
        // Emptiness is judged on the RAW value (spec §2.1): a
        // whitespace-only request is still a request meow cannot honour.
        let err = anytls_named_err(&format!(
            "{ANYTLS_USERS}{ANYTLS_CERT}    client-auth-type: \"  \"\n"
        ));
        assert!(err.contains("client-auth-type"), "{err}");
        // Literal "" IS the empty case — the build passes.
        anytls_named(&format!("{ANYTLS_USERS}{ANYTLS_CERT}    ech-key: \"\"\n")).unwrap();
    }

    #[test]
    fn anytls_front_layers_enabled_error_disabled_warn() {
        // Enabled front layer alone → exclusivity gate, then the
        // unsupported-layer hard error.
        for key in ["shadow-tls", "res-tls", "jls-config"] {
            let err = anytls_named_err(&format!(
                "{ANYTLS_USERS}{ANYTLS_CERT}    {key}: {{enable: true}}\n"
            ));
            assert!(err.contains("at most one"), "{err}");
            let err = anytls_named_err(&format!("{ANYTLS_USERS}    {key}: {{enable: true}}\n"));
            assert!(err.contains("not supported"), "{err}");
            // Disabled → warn-ignore, TLS still required.
            anytls_named(&format!(
                "{ANYTLS_USERS}{ANYTLS_CERT}    {key}: {{enable: false}}\n"
            ))
            .unwrap();
            // Non-mapping shape errors.
            let err = anytls_named_err(&format!("{ANYTLS_USERS}{ANYTLS_CERT}    {key}: 5\n"));
            assert!(err.contains("mapping"), "{err}");
        }
    }

    #[test]
    fn anytls_enable_and_udp_flags() {
        let err = anytls_named_err(&format!(
            "{ANYTLS_USERS}{ANYTLS_INSECURE}    enable: false\n"
        ));
        assert!(err.contains("enable"), "{err}");
        let err = anytls_named_err(&format!("{ANYTLS_USERS}{ANYTLS_INSECURE}    udp: false\n"));
        assert!(err.contains("udp"), "{err}");
        // `true` spellings pass with a redundancy warn.
        anytls_named(&format!(
            "{ANYTLS_USERS}{ANYTLS_INSECURE}    enable: true\n    udp: true\n"
        ))
        .unwrap();
    }

    #[test]
    fn anytls_padding_scheme_validated_by_shared_contract() {
        let listeners = anytls_named(&format!(
            "{ANYTLS_USERS}{ANYTLS_INSECURE}    padding-scheme: \"stop=9\\n0=30-30\"\n"
        ))
        .unwrap();
        let ListenerSpec::Anytls(cfg) = &listeners[0].spec else {
            panic!("expected anytls spec");
        };
        assert_eq!(cfg.padding_scheme.as_deref(), Some("stop=9\n0=30-30"));

        for bad in ["stop=abc", "0=30-30", "stop=1\\n0=0-30"] {
            let err = anytls_named_err(&format!(
                "{ANYTLS_USERS}{ANYTLS_INSECURE}    padding-scheme: \"{bad}\"\n"
            ));
            assert!(err.contains("padding-scheme"), "{err}");
        }
    }

    #[test]
    fn anytls_multi_address_listen_and_port_registry() {
        // Comma-separated `listen` — each segment resolves with the
        // entry's `port` like a single address does.
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: a\n    type: anytls\n    port: 1080\n    allow-insecure: true\n    users: {a: x}\n    listen: \"127.0.0.1,::1\"\n",
        )
        .unwrap();
        let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
        let ListenerSpec::Anytls(cfg) = &listeners[0].spec else {
            panic!("expected anytls spec");
        };
        assert_eq!(cfg.addresses.len(), 2);
        assert_eq!(cfg.addresses[0].listen, "127.0.0.1");
        assert_eq!(cfg.addresses[1].listen, "::1");
        assert!(cfg.addresses.iter().all(|a| a.port == 1080));
        // NamedListener keeps the first address as its endpoint pair.
        assert_eq!(listeners[0].listen, "127.0.0.1");
        assert_eq!(listeners[0].port, 1080);

        // Different ports per segment need `port` unset — a segment's
        // explicit `listen:port` merges exactly like the single-address
        // case, and a mismatching entry `port` is a conflict error.
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: a\n    type: anytls\n    port: 0\n    allow-insecure: true\n    users: {a: x}\n    listen: \"127.0.0.1:2080,0.0.0.0:3080\"\n",
        )
        .unwrap();
        let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
        let ListenerSpec::Anytls(cfg) = &listeners[0].spec else {
            panic!("expected anytls spec");
        };
        assert_eq!(cfg.addresses[0].port, 2080);
        assert_eq!(cfg.addresses[1].port, 3080);

        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: a\n    type: anytls\n    port: 1080\n    allow-insecure: true\n    users: {a: x}\n    listen: \"127.0.0.1:2080\"\n",
        )
        .unwrap();
        let err = build_named_listeners(&raw, "127.0.0.1", false)
            .map(|l| format!("BUILT {l:?}"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("conflicts with port"), "{err}");

        // A secondary address's port joins the duplicate-port registry:
        // another listener on it must conflict like the primary does.
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: a\n    type: anytls\n    port: 0\n    allow-insecure: true\n    users: {a: x}\n    listen: \"127.0.0.1:2080,0.0.0.0:3080\"\n  - name: m\n    type: mixed\n    port: 3080\n",
        )
        .unwrap();
        let err = build_named_listeners(&raw, "127.0.0.1", false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("3080"), "{err}");

        // An empty segment between commas is a shape error.
        let err = anytls_named_err(&format!(
            "{ANYTLS_USERS}{ANYTLS_INSECURE}    listen: \"127.0.0.1:1,,0.0.0.0:2\"\n"
        ));
        assert!(err.contains("empty address"), "{err}");
    }

    #[test]
    fn anytls_foreign_keys_and_type_name() {
        assert_eq!(
            anytls_named(&format!("{ANYTLS_USERS}{ANYTLS_INSECURE}")).unwrap()[0]
                .spec
                .type_name(),
            "anytls"
        );
        // `users:`/`certificate:` on a non-anytls type warn, not error.
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: m\n    type: mixed\n    port: 0\n    users: {a: x}\n    allow-insecure: true\n    enable: true\n",
        )
        .unwrap();
        build_named_listeners(&raw, "127.0.0.1", false).unwrap();
        // `cipher:`/`kcp-tun:` on anytls warn, not error.
        anytls_named(&format!(
            "{ANYTLS_USERS}{ANYTLS_INSECURE}    cipher: aes-256-gcm\n    kcp-tun: {{}}\n"
        ))
        .unwrap();
    }

    // ── `type: vless` listener spec ──────────────────────────────────
    //
    // The vision-inbound spec's config matrix: users list shape and
    // strictness, the TLS/REALITY security-mode union, deferred-key and
    // unknown-key rejection, ALPN, `decryption`, multi-address `listen`
    // and the static REALITY self-loop gate.

    const VLESS_USER_A: &str =
        "      - username: alice\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n";
    const VLESS_CERT: &str =
        "    certificate: \"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\"\n    private-key: \"-----BEGIN PRIVATE KEY-----\\nMIIB\\n-----END PRIVATE KEY-----\"\n";
    // RFC 7748 Alice scalar — a real X25519 private key, unpadded
    // URL-safe base64 exactly as `xray x25519` prints it.
    const REALITY_KEY: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo";
    const REALITY_BLOCK: &str = "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo\"\n      short-id: [\"0123456789abcdef\"]\n      server-names: [\"example.com\"]\n";

    fn vless_yaml(extra: &str) -> String {
        format!("listeners:\n  - name: v\n    type: vless\n    port: 0\n{extra}")
    }

    fn vless_named(extra: &str) -> Result<Vec<NamedListener>, anyhow::Error> {
        let raw: raw::RawConfig = crate::parse_raw_yaml(&vless_yaml(extra))?;
        build_named_listeners(&raw, "127.0.0.1", false)
    }

    fn vless_named_err(extra: &str) -> String {
        vless_named(extra)
            .map(|l| format!("BUILT {l:?}"))
            .unwrap_err()
            .to_string()
    }

    fn vless_tls_yaml() -> String {
        format!("{VLESS_CERT}    users:\n{VLESS_USER_A}")
    }

    fn vless_reality_yaml() -> String {
        format!("{REALITY_BLOCK}    users:\n{VLESS_USER_A}")
    }

    #[test]
    fn vless_users_and_security_happy_paths() {
        // Standard TLS mode.
        let listeners = vless_named(&vless_tls_yaml()).unwrap();
        let ListenerSpec::Vless(cfg) = &listeners[0].spec else {
            panic!("expected vless spec");
        };
        assert_eq!(cfg.users.len(), 1);
        assert_eq!(cfg.users[0].username, "alice");
        assert_ne!(cfg.users[0].uuid, [0u8; 16]);
        assert!(cfg.udp, "udp defaults to true");
        assert_eq!(cfg.addresses.len(), 1);
        let VlessSecurity::StandardTls {
            certificate, alpn, ..
        } = &cfg.security
        else {
            panic!("expected standard TLS mode");
        };
        assert!(certificate.contains("BEGIN CERTIFICATE"));
        assert!(alpn.is_empty(), "alpn defaults to empty");

        // REALITY mode — defaults filled.
        let listeners = vless_named(&vless_reality_yaml()).unwrap();
        let ListenerSpec::Vless(cfg) = &listeners[0].spec else {
            panic!("expected vless spec");
        };
        let VlessSecurity::Reality(rc) = &cfg.security else {
            panic!("expected REALITY mode");
        };
        assert_eq!(rc.dest, "www.example.com:443");
        assert_eq!(rc.short_ids.len(), 1);
        assert_eq!(rc.short_ids[0], {
            let mut id = [0u8; 8];
            id[..8].copy_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
            id
        });
        assert_eq!(rc.server_names, ["example.com"]);
        assert_eq!(rc.max_time_difference_us, 120_000_000);
        assert_eq!(rc.limit_fallback_upload, RealityLimitFallback::default());

        // `type_name` and the named-listener endpoint pair.
        assert_eq!(listeners[0].spec.type_name(), "vless");
        assert_eq!(listeners[0].listen, "127.0.0.1");
    }

    #[test]
    fn vless_no_plaintext_and_mode_exclusivity() {
        // Neither TLS nor REALITY → hard error naming both escapes.
        let err = vless_named_err(&format!("    users:\n{VLESS_USER_A}"));
        assert!(err.contains("no plaintext mode"), "{err}");
        assert!(err.contains("certificate"), "{err}");
        assert!(err.contains("reality-config"), "{err}");

        // REALITY + any flat certificate field → hard error, even a half pair.
        let err = vless_named_err(&format!(
            "{REALITY_BLOCK}    certificate: \"-----BEGIN CERTIFICATE-----\\nM\\n-----END CERTIFICATE-----\"\n    users:\n{VLESS_USER_A}"
        ));
        assert!(err.contains("mutually exclusive"), "{err}");

        // Half pairs alone → hard error.
        let err = vless_named_err(&format!(
            "    certificate: \"-----BEGIN CERTIFICATE-----\\nM\\n-----END CERTIFICATE-----\"\n    users:\n{VLESS_USER_A}"
        ));
        assert!(err.contains("provided together"), "{err}");

        // Mixed PEM/path forms → hard error.
        let err = vless_named_err(&format!(
            "    certificate: /etc/cert.pem\n    private-key: \"-----BEGIN PRIVATE KEY-----\\nM\\n-----END PRIVATE KEY-----\"\n    users:\n{VLESS_USER_A}"
        ));
        assert!(err.contains("same"), "{err}");

        // `allow-insecure: true` is never a plaintext escape — even with TLS.
        let err = vless_named_err(&format!(
            "{VLESS_CERT}    allow-insecure: true\n    users:\n{VLESS_USER_A}"
        ));
        assert!(err.contains("allow-insecure"), "{err}");
        assert!(err.contains("no plaintext"), "{err}");
        // …but `false` is accepted as the explicit default.
        vless_named(&format!(
            "{VLESS_CERT}    allow-insecure: false\n    users:\n{VLESS_USER_A}"
        ))
        .unwrap();

        // mTLS / ECH non-empty values hard-error; empty strings pass.
        for key in ["client-auth-type", "client-auth-cert", "ech-key"] {
            let err = vless_named_err(&format!(
                "{VLESS_CERT}    {key}: present\n    users:\n{VLESS_USER_A}"
            ));
            assert!(err.contains(key), "{err}");
        }
        vless_named(&format!(
            "{VLESS_CERT}    ech-key: \"\"\n    users:\n{VLESS_USER_A}"
        ))
        .unwrap();
    }

    #[test]
    fn vless_users_strictness_matrix() {
        let base = VLESS_CERT;
        // Absent users / empty list → hard error.
        let err = vless_named_err(VLESS_CERT);
        assert!(err.contains("users"), "{err}");
        let err = vless_named_err(&format!("{base}    users: []\n"));
        assert!(err.contains("must not be empty"), "{err}");
        // The anytls mapping shape on vless → hard error with the hint.
        let err = vless_named_err(&format!("{base}    users: {{alice: pw}}\n"));
        assert!(err.contains("LIST"), "{err}");

        // Missing fields.
        let err = vless_named_err(&format!(
            "{base}    users:\n      - uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n"
        ));
        assert!(err.contains("username"), "{err}");
        let err = vless_named_err(&format!(
            "{base}    users:\n      - username: a\n        flow: xtls-rprx-vision\n"
        ));
        assert!(err.contains("uuid"), "{err}");
        let err = vless_named_err(&format!(
            "{base}    users:\n      - username: a\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n"
        ));
        assert!(err.contains("flow"), "{err}");

        // Unknown user sub-key → hard error.
        let err = vless_named_err(&format!(
            "{base}    users:\n      - username: a\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n        email: x@y\n"
        ));
        assert!(err.contains("unknown key"), "{err}");

        // Duplicate username / duplicate normalized UUID (dashed vs bare).
        let dup = format!("{base}    users:\n{VLESS_USER_A}{VLESS_USER_A}");
        let err = vless_named_err(&dup);
        assert!(err.contains("duplicates an earlier entry"), "{err}");
        let err = vless_named_err(&format!(
            "{base}    users:\n      - username: a\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n      - username: b\n        uuid: \"71884BD4D6A04E1998953E1D8B469317\"\n        flow: xtls-rprx-vision\n"
        ));
        assert!(err.contains("duplicates an earlier user"), "{err}");

        // UUID strictness: bare 32-hex accepted; all-zero rejected;
        // misplaced hyphens / bad chars / wrong length rejected.
        vless_named(&format!(
            "{base}    users:\n      - username: a\n        uuid: \"71884bd4d6a04e1998953e1d8b469317\"\n        flow: xtls-rprx-vision\n"
        ))
        .unwrap();
        for bad in [
            "00000000-0000-0000-0000-000000000000",
            "71884bd4-d6a04-e19-9895-3e1d8b469317",
            "71884bd4-d6a0-4e19-9895-3e1d8b46931",
            "zz884bd4-d6a0-4e19-9895-3e1d8b469317",
        ] {
            let err = vless_named_err(&format!(
                "{base}    users:\n      - username: a\n        uuid: \"{bad}\"\n        flow: xtls-rprx-vision\n"
            ));
            assert!(err.contains("uuid"), "{err} for {bad}");
        }

        // Flow strictness: only the literal; the udp443 suffix and other
        // flows are rejected with their explanations.
        let err = vless_named_err(&format!(
            "{base}    users:\n      - username: a\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision-udp443\n"
        ));
        assert!(err.contains("client-local"), "{err}");
        let err = vless_named_err(&format!(
            "{base}    users:\n      - username: a\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: \"\"\n"
        ));
        assert!(err.contains("empty flow"), "{err}");
        let err = vless_named_err(&format!(
            "{base}    users:\n      - username: a\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-direct\n"
        ));
        assert!(err.contains("xtls-rprx-vision"), "{err}");
    }

    #[test]
    fn vless_decryption_and_deferred_keys() {
        let users = format!("    users:\n{VLESS_USER_A}");
        // decryption absent/""/none pass; anything else errors.
        vless_named(&format!("{VLESS_CERT}{users}    decryption: none\n")).unwrap();
        vless_named(&format!("{VLESS_CERT}{users}    decryption: \"\"\n")).unwrap();
        let secret = "xray_inbound_private_key_9f8e7d6c5b4a";
        let err = vless_named_err(&format!("{VLESS_CERT}{users}    decryption: {secret}\n"));
        assert!(err.contains("decryption"), "{err}");
        assert!(err.contains("`none`"), "{err}");
        assert!(
            !err.contains(secret),
            "decryption value leaked into the config error: {err}"
        );

        // `encryption` (outbound key) errors with the decryption hint.
        let err = vless_named_err(&format!("{VLESS_CERT}{users}    encryption: none\n"));
        assert!(err.contains("decryption"), "{err}");

        // Deferred upstream keys hard-error even as empty maps.
        for key in ["shadow-tls", "res-tls", "jls-config", "mux-option"] {
            let err = vless_named_err(&format!("{VLESS_CERT}{users}    {key}: {{}}\n"));
            assert!(err.contains(key), "{err}");
            let err = vless_named_err(&format!(
                "{VLESS_CERT}{users}    {key}: {{enable: false}}\n"
            ));
            assert!(err.contains("native TCP"), "{err}");
        }
        for key in ["ws-path", "xhttp-config", "grpc-service-name"] {
            let err = vless_named_err(&format!("{VLESS_CERT}{users}    {key}: x\n"));
            assert!(err.contains("native TCP"), "{err}");
        }

        // Migration-hint keys: tls/certificates/fallback/network/flow/reality-opts.
        for (key, hint) in [
            ("tls", "flat `certificate`"),
            ("fallback", "no fallback"),
            ("network", "native TCP"),
            ("flow", "per-user"),
            ("reality-opts", "reality-config"),
        ] {
            let err = vless_named_err(&format!("{VLESS_CERT}{users}    {key}: true\n"));
            assert!(err.contains(hint), "{err} for {key}");
        }

        // Truly unknown keys hard-error — no silent ignore on this inbound.
        let err = vless_named_err(&format!("{VLESS_CERT}{users}    obfs: tls\n"));
        assert!(err.contains("unknown key"), "{err}");
    }

    #[test]
    fn vless_alpn_rules() {
        let users = format!("    users:\n{VLESS_USER_A}");
        // Valid list under standard TLS.
        let listeners = vless_named(&format!(
            "{VLESS_CERT}{users}    alpn: [h2, \"http/1.1\"]\n"
        ))
        .unwrap();
        let ListenerSpec::Vless(cfg) = &listeners[0].spec else {
            panic!("expected vless spec");
        };
        let VlessSecurity::StandardTls { alpn, .. } = &cfg.security else {
            panic!("expected standard TLS");
        };
        assert_eq!(alpn, &["h2", "http/1.1"]);

        // Shape violations.
        for (alpn_yaml, hint) in [
            ("    alpn: h2\n", "list"),
            ("    alpn: [\"\"]\n", "empty"),
            ("    alpn: [h2, h2]\n", "duplicates"),
            ("    alpn: [5]\n", "string"),
            ("    alpn: [\"h2é\"]\n", "printable ASCII"),
        ] {
            let err = vless_named_err(&format!("{VLESS_CERT}{users}{alpn_yaml}"));
            assert!(err.contains(hint), "{err} for {alpn_yaml}");
        }
        // Over 16 entries.
        let many = (0..17)
            .map(|i| format!("p{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let err = vless_named_err(&format!("{VLESS_CERT}{users}    alpn: [{many}]\n"));
        assert!(err.contains("16"), "{err}");

        // Non-empty ALPN under REALITY errors; empty passes.
        let err = vless_named_err(&format!("{REALITY_BLOCK}{users}    alpn: [h2]\n"));
        assert!(err.contains("REALITY"), "{err}");
        vless_named(&format!("{REALITY_BLOCK}{users}    alpn: []\n")).unwrap();
    }

    #[test]
    fn vless_reality_config_matrix() {
        let users = format!("    users:\n{VLESS_USER_A}");
        // Empty map → hard error.
        let err = vless_named_err(&format!("    reality-config: {{}}\n{users}"));
        assert!(err.contains("empty map"), "{err}");
        // Non-map shape → hard error.
        let err = vless_named_err(&format!("    reality-config: 5\n{users}"));
        assert!(err.contains("mapping"), "{err}");

        // Missing required keys.
        for missing in ["dest", "private-key", "short-id", "server-names"] {
            let block = format!(
                "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n"
            );
            // Remove the line for `missing`.
            let block: String = block
                .lines()
                .filter(|l| !l.trim_start().starts_with(&format!("{missing}:")))
                .map(|l| format!("{l}\n"))
                .collect();
            let err = vless_named_err(&format!("{block}{users}"));
            assert!(err.contains(missing), "{err} for missing {missing}");
        }

        // `target` errors with the dest migration hint; xver/minClientVer
        // and nested proxy are explicit rejections.
        let err = vless_named_err(&format!(
            "    reality-config:\n      target: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n{users}"
        ));
        assert!(err.contains("dest"), "{err}");
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n      xver: 1\n{users}"
        ));
        assert!(err.contains("xver"), "{err}");
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n      proxy: out\n{users}"
        ));
        assert!(err.contains("proxy"), "{err}");

        // dest shape matrix.
        for (dest, hint) in [
            ("www.example.com", "missing `:port`"),
            ("www.example.com:0", "port 0"),
            ("www.example.com:99999", "1..=65535"),
            ("https://www.example.com:443", "URL"),
            ("::1:443", "bracketed"),
            ("[::1", "close"),
        ] {
            let err = vless_named_err(&format!(
                "    reality-config:\n      dest: \"{dest}\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n{users}"
            ));
            assert!(err.contains(hint), "{err} for dest {dest}");
        }
        // Bracketed IPv6 passes shape validation.
        vless_named(&format!(
            "    reality-config:\n      dest: \"[2001:db8::1]:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n{users}"
        ))
        .unwrap();

        // private-key shape: padded/base64-standard/short all rejected.
        for bad in [
            "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=", // padded
            "MDEyMzQ1Njc4OTAxMjM0NQ",                       // 16 bytes
            "not base64!!!",
        ] {
            let err = vless_named_err(&format!(
                "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{bad}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n{users}"
            ));
            assert!(err.contains("private-key"), "{err} for key {bad}");
        }

        // short-id matrix: odd length, >16 chars, non-hex, empty,
        // all-zero, padded-duplicate all rejected.
        for (id, hint) in [
            ("abc", "even"),
            ("0123456789abcdef00", "at most 16"),
            ("zz", "hex"),
        ] {
            let err = vless_named_err(&format!(
                "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"{id}\"]\n      server-names: [\"example.com\"]\n{users}"
            ));
            assert!(err.contains(hint), "{err} for short-id {id}");
        }
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"\"]\n      server-names: [\"example.com\"]\n{users}"
        ));
        assert!(err.contains("empty string"), "{err}");
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"00\"]\n      server-names: [\"example.com\"]\n{users}"
        ));
        assert!(err.contains("all-zero"), "{err}");
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\", \"ab00\"]\n      server-names: [\"example.com\"]\n{users}"
        ));
        assert!(err.contains("zero-padding"), "{err}");

        // server-names matrix: wildcard, IP, trailing dot, uppercase
        // duplicate, non-ASCII all rejected.
        for (name, hint) in [
            ("*.example.com", "wildcards"),
            ("1.2.3.4", "IP literals"),
            ("example.com.", "trailing"),
            ("-bad.com", "hyphen"),
        ] {
            let err = vless_named_err(&format!(
                "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"{name}\"]\n{users}"
            ));
            assert!(err.contains(hint), "{err} for server-name {name}");
        }
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\", \"EXAMPLE.com\"]\n{users}"
        ));
        assert!(err.contains("duplicates"), "{err}");

        // max-time-difference: negative/float rejected, 0 disables,
        // large values accepted.
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n      max-time-difference: -5\n{users}"
        ));
        assert!(err.contains("non-negative integer"), "{err}");
        let listeners = vless_named(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n      max-time-difference: 0\n{users}"
        ))
        .unwrap();
        let ListenerSpec::Vless(cfg) = &listeners[0].spec else {
            panic!("expected vless spec");
        };
        let VlessSecurity::Reality(rc) = &cfg.security else {
            panic!("expected REALITY");
        };
        assert_eq!(rc.max_time_difference_us, 0);

        // limit-fallback sub-keys validate; unknown sub-key errors.
        let listeners = vless_named(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n      limit-fallback-upload:\n        after-bytes: 1024\n        bytes-per-sec: 512\n      limit-fallback-download: {{}}\n{users}"
        ))
        .unwrap();
        let ListenerSpec::Vless(cfg) = &listeners[0].spec else {
            panic!("expected vless spec");
        };
        let VlessSecurity::Reality(rc) = &cfg.security else {
            panic!("expected REALITY");
        };
        assert_eq!(rc.limit_fallback_upload.after_bytes, 1024);
        assert_eq!(rc.limit_fallback_upload.bytes_per_sec, 512);
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n      limit-fallback-upload: {{rate: 5}}\n{users}"
        ));
        assert!(err.contains("unknown key"), "{err}");
    }

    #[test]
    fn vless_reality_runtime_cardinality_is_config_shape() {
        let users = format!("    users:\n{VLESS_USER_A}");
        // 64 legal entries pass; the 65th is a hard error even though every
        // item is individually valid.
        let ids64 = (1..=64)
            .map(|i| format!("\"{i:02x}\""))
            .collect::<Vec<_>>()
            .join(", ");
        vless_named(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [{ids64}]\n      server-names: [\"example.com\"]\n{users}"
        ))
        .unwrap();
        let ids65 = (1..=65)
            .map(|i| format!("\"{i:02x}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [{ids65}]\n      server-names: [\"example.com\"]\n{users}"
        ));
        assert!(err.contains("short-id"), "{err}");
        assert!(err.contains("64"), "{err}");

        let names65 = (1..=65)
            .map(|i| format!("\"n{i}.example.com\""))
            .collect::<Vec<_>>()
            .join(", ");
        let err = vless_named_err(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [{names65}]\n{users}"
        ));
        assert!(err.contains("server-names"), "{err}");
        assert!(err.contains("64"), "{err}");
    }

    #[test]
    fn vless_reality_nonfinite_numbers_never_become_null_defaults() {
        let users = format!("    users:\n{VLESS_USER_A}");
        for block in [
            "      max-time-difference: .nan\n",
            "      max-time-difference: .inf\n",
            "      max-time-difference: 1e999\n",
            "      limit-fallback-upload: .nan\n",
            "      limit-fallback-download: .inf\n",
        ] {
            let err = vless_named_err(&format!(
                "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n{block}{users}"
            ));
            assert!(err.contains("non-finite"), "{err} for {block}");
        }

        // Explicit null remains the documented absent-equivalent spelling.
        let listeners = vless_named(&format!(
            "    reality-config:\n      dest: \"www.example.com:443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n      max-time-difference: null\n      limit-fallback-upload: null\n{users}"
        ))
        .unwrap();
        let ListenerSpec::Vless(cfg) = &listeners[0].spec else {
            panic!("expected vless spec");
        };
        let VlessSecurity::Reality(rc) = &cfg.security else {
            panic!("expected REALITY");
        };
        assert_eq!(rc.max_time_difference_us, 120_000_000);
        assert_eq!(rc.limit_fallback_upload, RealityLimitFallback::default());
    }

    #[test]
    fn vless_reality_self_loop_static_gate() {
        let users = format!("    users:\n{VLESS_USER_A}");
        // dest at the listener's own bind (exact loopback match).
        let err = vless_named_err(&format!(
            "    listen: \"127.0.0.1:8443\"\n    reality-config:\n      dest: \"127.0.0.1:8443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n{users}"
        ));
        assert!(err.contains("self"), "{err}");
        // Wildcard bind + loopback dest at the same port.
        let err = vless_named_err(&format!(
            "    listen: \"0.0.0.0:8443\"\n    reality-config:\n      dest: \"127.0.0.1:8443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n{users}"
        ));
        assert!(err.contains("cover"), "{err}");
        // Different port → not a loop, passes.
        vless_named(&format!(
            "    listen: \"127.0.0.1:8443\"\n    reality-config:\n      dest: \"127.0.0.1:9443\"\n      private-key: \"{REALITY_KEY}\"\n      short-id: [\"ab\"]\n      server-names: [\"example.com\"]\n{users}"
        ))
        .unwrap();
        // Domain dest never triggers the static gate (runtime's job).
        vless_named(&vless_reality_yaml()).unwrap();
    }

    #[test]
    fn vless_multi_address_and_foreign_keys() {
        // Comma-separated listen shares the AnyTLS resolution contract in
        // order and keeps canonical IPv6 spellings distinct only when they
        // really are distinct addresses.
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: v\n    type: vless\n    port: 1080\n    listen: \"127.0.0.1,::1\"\n    certificate: \"-----BEGIN CERTIFICATE-----\\nM\\n-----END CERTIFICATE-----\"\n    private-key: \"-----BEGIN PRIVATE KEY-----\\nM\\n-----END PRIVATE KEY-----\"\n    users:\n      - username: a\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n",
        )
        .unwrap();
        let listeners = build_named_listeners(&raw, "127.0.0.1", false).unwrap();
        let ListenerSpec::Vless(cfg) = &listeners[0].spec else {
            panic!("expected vless spec");
        };
        assert_eq!(cfg.addresses.len(), 2);
        assert_eq!(cfg.addresses[0].listen, "127.0.0.1");
        assert_eq!(cfg.addresses[1].listen, "::1");
        assert!(cfg.addresses.iter().all(|a| a.port == 1080));

        let err = vless_named_err(&format!(
            "{VLESS_CERT}    listen: \"::1,0:0:0:0:0:0:0:1\"\n    users:\n{VLESS_USER_A}"
        ));
        assert!(err.contains("duplicate bind address"), "{err}");
        let err = vless_named_err(&format!(
            "{VLESS_CERT}    listen: \"127.0.0.1:1,,0.0.0.0:2\"\n    users:\n{VLESS_USER_A}"
        ));
        assert!(err.contains("empty address"), "{err}");

        // Comma-separated listen like anytls; ports join the registry.
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: v\n    type: vless\n    port: 1080\n    listen: \"127.0.0.1,::1\"\n    certificate: \"-----BEGIN CERTIFICATE-----\\nM\\n-----END CERTIFICATE-----\"\n    private-key: \"-----BEGIN PRIVATE KEY-----\\nM\\n-----END PRIVATE KEY-----\"\n    users:\n      - username: a\n        uuid: \"71884bd4-d6a0-4e19-9895-3e1d8b469317\"\n        flow: xtls-rprx-vision\n  - name: m\n    type: mixed\n    port: 1080\n",
        )
        .unwrap();
        let err = build_named_listeners(&raw, "127.0.0.1", false)
            .map(|l| format!("BUILT {l:?}"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("1080"), "{err}");

        // `udp: false` is stored (XUDP gate); default stays true.
        let listeners = vless_named(&format!(
            "{VLESS_CERT}    udp: false\n    users:\n{VLESS_USER_A}"
        ))
        .unwrap();
        let ListenerSpec::Vless(cfg) = &listeners[0].spec else {
            panic!("expected vless spec");
        };
        assert!(!cfg.udp);

        // Schema-known foreign keys warn-and-ignore instead of erroring.
        vless_named(&format!(
            "{VLESS_CERT}    cipher: aes-256-gcm\n    mtu: 1400\n    users:\n{VLESS_USER_A}"
        ))
        .unwrap();

        // vless keys on a non-vless listener warn, not error.
        let raw: raw::RawConfig = crate::parse_raw_yaml(
            "listeners:\n  - name: m\n    type: mixed\n    port: 0\n    decryption: none\n    alpn: [h2]\n    reality-config: {}\n",
        )
        .unwrap();
        build_named_listeners(&raw, "127.0.0.1", false).unwrap();
    }

    #[test]
    fn vless_users_roundtrip_and_redaction() {
        // The typed spec round-trips through serde with credentials intact
        // (persistence), while Debug redacts them (diagnostics).
        let redaction_yaml = vless_reality_yaml()
            .replace("www.example.com:443", "cover-target.invalid:443")
            .replace("\"example.com\"", "\"sni-hidden.invalid\"");
        let listeners = vless_named(&redaction_yaml).unwrap();
        let spec = listeners[0].spec.clone();
        let json = serde_json::to_string(&spec).unwrap();
        let back: ListenerSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(spec, back);

        let debug = format!("{:?}", listeners[0].spec);
        assert!(
            !debug.contains("71884bd4"),
            "uuid leaked into Debug: {debug}"
        );
        assert!(
            !debug.contains("dwdtCnMY"),
            "private key leaked into Debug: {debug}"
        );
        assert!(
            !debug.contains("0123456789abcdef"),
            "short-id leaked into Debug: {debug}"
        );
        assert!(debug.contains("REDACTED"), "{debug}");
        for leaked in [
            "alice",
            "cover-target.invalid",
            "cover-target.invalid:443",
            "sni-hidden.invalid",
        ] {
            assert!(
                !debug.contains(leaked),
                "{leaked:?} leaked into Debug: {debug}"
            );
        }

        let tls_listeners = vless_named(&vless_tls_yaml()).unwrap();
        let tls_debug = format!("{:?}", tls_listeners[0].spec);
        for leaked in [
            "alice",
            "-----BEGIN CERTIFICATE-----",
            "-----BEGIN PRIVATE KEY-----",
        ] {
            assert!(
                !tls_debug.contains(leaked),
                "{leaked:?} leaked into standard-TLS Debug: {tls_debug}"
            );
        }
    }

    #[test]
    fn strict_uuid_errors_never_echo_the_candidate() {
        for candidate in [
            "71884bd4d6a0-4e19-9895-3e1d8b469317-",
            "71884bd4-d6a04e19-9895-3e1d8b469317",
            "71884bd4-d6a0-4e19-9895-3e1d8b46931",
        ] {
            let err = parse_strict_uuid(candidate).unwrap_err();
            assert!(
                !err.contains(candidate),
                "uuid candidate leaked into parse error: {err}"
            );
        }
    }
}

#[cfg(test)]
mod single_pass_startup_build_tests {
    use super::*;
    use tracing::instrument::WithSubscriber;

    #[tokio::test]
    async fn startup_build_runs_proxy_and_validation_once_and_shares_resolver_slot() {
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

        let yaml = r#"
not-a-real-startup-key: 1
dns:
  enable: true
  nameserver:
    - rcode://success
hosts:
  single-pass.invalid: 127.0.0.1
proxies:
  - name: p1
    type: direct
rules:
  - MATCH,DIRECT
"#;
        let cfg = load_config_from_str(yaml)
            .with_subscriber(subscriber)
            .await
            .unwrap();

        // Unknown-key warning must be emitted exactly ONCE (not twice as in the
        // old two-pass build).
        let output = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        let hits = output.matches("not-a-real-startup-key").count();
        assert_eq!(
            hits, 1,
            "startup build must run validation once, got {hits} warnings:\n{output}"
        );

        // `Config.dns.resolver_slot` and `provider_dns_cell` must share the
        // exact same slot populated with the built enabled resolver.
        let cell_slot = cfg
            .provider_dns_cell
            .read()
            .clone()
            .expect("provider_dns_cell must be bound");
        assert!(Arc::ptr_eq(&cell_slot, &cfg.dns.resolver_slot));
        {
            let guard = cfg.dns.resolver_slot.read();
            assert!(guard.enabled);
            assert!(Arc::ptr_eq(&guard.resolver, &cfg.dns.resolver));
        }
        assert!(cfg.proxies.contains_key("DIRECT"));
        assert!(cfg.proxies.contains_key("p1"));
    }

    /// Regression (Bug #2A): in lenient mode, if an earlier duplicate `proxies:`
    /// block is valid and declares `dialer-proxy: front`, and a later same-name
    /// block has NO `dialer-proxy` and fails to parse, the surviving earlier
    /// binding MUST retain its `dialer-proxy` (never silently strip it to direct).
    #[test]
    fn lenient_broken_duplicate_does_not_strip_earlier_dialer_proxy() {
        let yaml = r#"
proxies:
  - { name: front, type: socks5, server: 127.0.0.1, port: 1080 }
  - { name: nodeA, type: socks5, server: 192.0.2.1, port: 1081, dialer-proxy: front }
  - { name: nodeA, type: socks5, server: 192.0.2.2 }
rules:
  - MATCH,nodeA
"#;
        let raw: raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
        let res = rebuild_from_raw(&raw).expect("lenient build must succeed");
        let node = res.proxies.get("nodeA").expect("nodeA bound");
        assert_eq!(node.addr(), "192.0.2.1:1081");
        assert!(
            node.has_configured_dialer(),
            "surviving earlier duplicate must keep its declared dialer-proxy"
        );
        assert_eq!(
            node.dialer_front().map(|p| p.name().to_string()).as_deref(),
            Some("front")
        );
    }

    /// Regression (Bug #2B): in lenient mode, if an earlier duplicate is valid
    /// WITHOUT `dialer-proxy` and a later same-name block declares `dialer-proxy`
    /// but fails to parse, the surviving earlier binding must NOT be wrapped in
    /// `DialerProxyAdapter` with the broken block's dialer.
    #[test]
    fn lenient_broken_dialered_duplicate_does_not_wrap_earlier_unchained_node() {
        let yaml = r#"
proxies:
  - { name: front, type: socks5, server: 127.0.0.1, port: 1080 }
  - { name: nodeA, type: socks5, server: 192.0.2.1, port: 1081, udp: true }
  - { name: nodeA, type: socks5, server: 192.0.2.2, dialer-proxy: front }
rules:
  - MATCH,nodeA
"#;
        let raw: raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
        let res = rebuild_from_raw(&raw).expect("lenient build must succeed");
        let node = res.proxies.get("nodeA").expect("nodeA bound");
        assert_eq!(node.addr(), "192.0.2.1:1081");
        assert!(
            !node.has_configured_dialer(),
            "unparseable later duplicate must not graft dialer-proxy onto earlier node"
        );
        assert!(node.support_udp());
    }

    /// Regression (Bug #6): a `type: hysteria2` node using an integer `ports:`
    /// scalar without `port:` must still record `DialerHop` via `adapter.addr()`,
    /// so `has_configured_dialer`, `dialer_front`, and `dialer_hop` all work.
    #[cfg(feature = "hysteria2")]
    #[test]
    fn hysteria2_integer_ports_only_records_dialer_hop() {
        let yaml = r#"
proxies:
  - { name: front, type: socks5, server: 127.0.0.1, port: 1080, udp: true }
  - { name: hy2, type: hysteria2, server: 192.0.2.9, ports: 443, password: pw, dialer-proxy: front }
rules:
  - MATCH,hy2
"#;
        let raw: raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
        let res = rebuild_from_raw(&raw).expect("hysteria2 integer ports parses");
        let hy2 = res.proxies.get("hy2").expect("hy2 bound");
        assert!(hy2.has_configured_dialer());
        assert_eq!(
            hy2.dialer_front().map(|p| p.name().to_string()).as_deref(),
            Some("front")
        );
        assert_eq!(
            hy2.dialer_hop(&meow_common::Metadata::default())
                .map(|p| p.name().to_string())
                .as_deref(),
            Some("front")
        );
    }

    /// Regression (Bug #9): `reaches_dialer_chain` must inspect the last-wins
    /// duplicate static leaf, not the first shadowed entry.
    #[test]
    fn reaches_dialer_chain_uses_last_wins_duplicate() {
        let yaml = r#"
proxies:
  - { name: front, type: socks5, server: 127.0.0.1, port: 1080 }
  - { name: dup, type: socks5, server: 192.0.2.1, port: 1081 }
  - { name: dup, type: socks5, server: 192.0.2.2, port: 1082, dialer-proxy: front }
"#;
        let raw: raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
        assert!(
            reaches_dialer_chain(&raw, "dup", &Default::default()),
            "last-wins duplicate declaring dialer-proxy must report chained"
        );
    }

    #[test]
    fn external_ui_path_rejects_escape_and_anytls_debug_redacts_secrets() {
        let base = tempfile::tempdir().unwrap();
        assert!(validate_external_ui_path(Some("ui"), Some(base.path())).is_ok());
        assert!(validate_external_ui_path(Some("/etc"), Some(base.path())).is_err());
        assert!(validate_external_ui_path(Some("../outside"), Some(base.path())).is_err());

        let cfg = AnytlsListenerConfig {
            users: vec![AnytlsUser {
                name: "alice".into(),
                password_sha256: [0xab; 32],
            }],
            certificate: Some("-----BEGIN CERTIFICATE-----\nCERT".into()),
            private_key: Some("-----BEGIN PRIVATE KEY-----\nTOPSECRETKEY".into()),
            allow_insecure: false,
            padding_scheme: None,
            addresses: vec![],
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("TOPSECRETKEY"), "private key leaked: {dbg}");
        assert!(!dbg.contains("171"), "digest bytes leaked: {dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }
}
