//! Configuration and Class A validation contracts for Tailscale (`type: tailscale`
//! proxy and listener, `ts` nameserver scheme, `TAILSCALE` and `IN-TYPE,TAILSCALE`
//! rules, 3-way split dialer-proxy DAG checks, and transactional hot-reload reuse).

use std::collections::HashMap;

fn ts_scheme_url(node: &str) -> String {
    format!("{}://{node}", "ts")
}

fn hs_url(host_port: &str) -> String {
    format!("{}://{host_port}", "http")
}

fn base_node(extra: &str) -> HashMap<String, serde_json::Value> {
    let url = hs_url("hs.corp.example:8080");
    serde_saphyr::from_str(&format!(
        "name: ts-office\ntype: tailscale\ncontrol-url: \"{url}\"\nauth-key: tskey-auth-fixture\n{extra}"
    ))
    .unwrap()
}

#[cfg(not(feature = "tailscale"))]
mod disabled {
    use super::{base_node, hs_url, ts_scheme_url};

    #[test]
    fn disabled_feature_rejects_proxy_node_parsing() {
        let err = meow_config::proxy_parser::parse_proxy(&base_node(""), false)
            .err()
            .expect("tailscale proxy must fail when feature is disabled");
        assert!(err.contains("tailscale"), "{err}");
        assert!(err.contains("not compiled into this build"), "{err}");
        assert!(err.contains("--features tailscale"), "{err}");
    }

    #[tokio::test]
    async fn disabled_feature_rejects_full_config_proxy_listener_and_ts_dns() {
        let url = hs_url("hs.corp.example:8080");
        let proxy_doc = format!(
            "proxies:\n  - name: ts-office\n    type: tailscale\n    control-url: \"{url}\"\nrules:\n  - MATCH,DIRECT\n"
        );
        let err = meow_config::load_config_from_str(&proxy_doc)
            .await
            .err()
            .expect("tailscale proxy in document must fail without feature")
            .to_string();
        assert!(err.contains("tailscale"), "{err}");

        let listener_doc =
            "listeners:\n  - name: ts-in\n    type: tailscale\n    proxy: ts-office\nrules:\n  - MATCH,DIRECT\n";
        let l_err = meow_config::load_config_from_str(listener_doc)
            .await
            .err()
            .expect("tailscale listener must fail without feature")
            .to_string();
        assert!(l_err.contains("tailscale"), "{l_err}");

        let ts_ns = ts_scheme_url("ts-office");
        let dns_doc = format!(
            "dns:\n  enable: true\n  nameserver:\n    - 1.1.1.1\n  nameserver-policy:\n    '+.tailnet.example': '{ts_ns}'\nrules:\n  - MATCH,DIRECT\n"
        );
        let d_err = meow_config::load_config_from_str(&dns_doc)
            .await
            .err()
            .expect("ts nameserver must fail without feature")
            .to_string();
        assert!(d_err.contains("tailscale"), "{d_err}");
    }
}

#[cfg(feature = "tailscale")]
mod enabled {
    use super::{base_node, hs_url, ts_scheme_url};
    use meow_common::AdapterType;
    use meow_config::proxy_parser::{parse_proxy, parse_proxy_with_dialer};
    use meow_config::ListenerSpec;
    use meow_proxy::dialer::{DialerTarget, NamedProxyDialer, ProxyRegistry, TcpDialer};
    use std::sync::Arc;

    #[test]
    fn valid_tailscale_proxy_parses_with_zero_disk_io() {
        let tmp = tempfile::tempdir().unwrap();
        let state_path = tmp.path().join("nested/ts-office.json");
        let extra = format!(
            "state-file: \"{}\"\nmtu: 1280\nudp: true\nipv6: true\naccept-routes: true\n\
             magic-dns: true\naccept-search-domain: true\nadvertise-tags:\n  - tag:router\n\
             advertise-routes:\n  - 192.168.50.0/24\nadvertise-exit-node: true\n",
            state_path.display()
        );
        let proxy = parse_proxy(&base_node(&extra), true).unwrap();
        assert_eq!(proxy.name(), "ts-office");
        assert_eq!(proxy.adapter_type(), AdapterType::Tailscale);
        assert_eq!(proxy.addr(), "hs.corp.example:8080");
        assert!(proxy.support_udp());
        assert!(
            !state_path.exists(),
            "config parsing must perform zero disk writes"
        );

        let registry = ProxyRegistry::default();
        let target = DialerTarget::new("front-hop", &registry);
        let dialer: Arc<dyn TcpDialer> =
            Arc::new(NamedProxyDialer::new(target).owned_by("ts-office"));
        let chained =
            parse_proxy_with_dialer(&base_node("dialer-proxy: front-hop\n"), &dialer, true)
                .unwrap();
        assert!(chained.has_configured_dialer());
    }

    #[tokio::test]
    async fn full_document_with_listener_dns_and_rules_loads_without_side_effects() {
        let tmp = tempfile::tempdir().unwrap();
        let state_file = tmp.path().join("ts-state/office.json");
        let cfg_file = tmp.path().join("config.yaml");
        let url = hs_url("hs.corp.example:8080");
        let ts_ns = ts_scheme_url("ts-office");
        let yaml = format!(
            "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  nameserver:\n    - 1.1.1.1\n  nameserver-policy:\n    '+.tailnet.example': '{ts_ns}'\n\
             proxies:\n  - name: ts-office\n    type: tailscale\n    control-url: '{url}'\n    auth-key: tskey-auth-fixture\n    state-file: '{}'\n    accept-routes: true\n    magic-dns: true\n\
             listeners:\n  - name: ts-office-in\n    type: tailscale\n    proxy: ts-office\n    mtu: 1280\n    udp: true\n\
             rules:\n  - TAILSCALE,ts-office,ts-office\n  - IN-TYPE,TAILSCALE,DIRECT\n  - MATCH,DIRECT\n",
            state_file.display()
        );
        std::fs::write(&cfg_file, &yaml).unwrap();

        let cfg = meow_config::load_config(cfg_file.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(
            cfg.proxies["ts-office"].adapter_type(),
            AdapterType::Tailscale
        );
        assert_eq!(cfg.tailscale_nodes.len(), 1);
        assert!(
            !state_file.exists(),
            "unstarted config load must not create state-file on disk"
        );
        assert!(
            meow_common::global_tailscale_registry()
                .get("ts-office")
                .is_none(),
            "uncommitted config load must not pollute global TailscaleRegistry"
        );

        let ts_listener = cfg
            .listeners
            .named
            .iter()
            .find(|l| l.name == "ts-office-in")
            .expect("named tailscale listener present");
        match &ts_listener.spec {
            ListenerSpec::Tailscale(spec) => {
                assert_eq!(spec.proxy_node, "ts-office");
                assert_eq!(spec.mtu, 1280);
                assert!(spec.udp);
            }
            other => panic!("expected ListenerSpec::Tailscale, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn duplicate_state_file_and_path_traversal_are_rejected() {
        let url = hs_url("hs.corp.example:8080");
        let dup_yaml = format!(
            "proxies:\n  - name: ts-a\n    type: tailscale\n    control-url: '{url}'\n    state-file: tailscale/shared.json\n  - name: ts-b\n    type: tailscale\n    control-url: '{url}'\n    state-file: ./tailscale/shared.json\nrules:\n  - MATCH,DIRECT\n"
        );
        let err = meow_config::load_config_from_str(&dup_yaml)
            .await
            .err()
            .expect("duplicate state-file must fail")
            .to_string();
        assert!(err.contains("state-file"), "{err}");

        let escape_yaml = format!(
            "proxies:\n  - name: ts-escape\n    type: tailscale\n    control-url: '{url}'\n    state-file: ../outside.json\nrules:\n  - MATCH,DIRECT\n"
        );
        let esc_err = meow_config::load_config_from_str(&escape_yaml)
            .await
            .err()
            .expect("parent traversal in relative state-file must fail")
            .to_string();
        assert!(esc_err.contains("state-file"), "{esc_err}");
    }

    #[tokio::test]
    async fn dual_inbound_and_invalid_listener_target_are_rejected() {
        let url = hs_url("hs.corp.example:8080");
        let dual_yaml = format!(
            "proxies:\n  - name: ts-office\n    type: tailscale\n    control-url: '{url}'\n    inbound: true\n\
             listeners:\n  - name: ts-in\n    type: tailscale\n    proxy: ts-office\n\
             rules:\n  - MATCH,DIRECT\n"
        );
        let err = meow_config::load_config_from_str(&dual_yaml)
            .await
            .err()
            .expect("dual inbound on same tailscale node must fail")
            .to_string();
        assert!(err.contains("second inbound responder"), "{err}");

        let double_listener_yaml = format!(
            "proxies:\n  - name: ts-office\n    type: tailscale\n    control-url: '{url}'\n\
             listeners:\n  - name: ts-in-1\n    type: tailscale\n    proxy: ts-office\n  - name: ts-in-2\n    type: tailscale\n    proxy: ts-office\n\
             rules:\n  - MATCH,DIRECT\n"
        );
        let err2 = meow_config::load_config_from_str(&double_listener_yaml)
            .await
            .err()
            .expect("two tailscale listeners targeting same node must fail")
            .to_string();
        assert!(err2.contains("second inbound responder"), "{err2}");

        let non_ts_yaml =
            "proxies:\n  - name: plain-socks\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n\
             listeners:\n  - name: ts-in\n    type: tailscale\n    proxy: plain-socks\n\
             rules:\n  - MATCH,DIRECT\n";
        let err3 = meow_config::load_config_from_str(non_ts_yaml)
            .await
            .err()
            .expect("tailscale listener targeting non-tailscale proxy must fail")
            .to_string();
        assert!(err3.contains("not a `type: tailscale` proxy"), "{err3}");
    }

    #[tokio::test]
    async fn three_way_split_dialer_cycles_are_rejected_across_leaves_and_groups() {
        let url = hs_url("hs.corp.example:8080");
        for field in [
            "dialer-proxy",
            "control-dialer-proxy",
            "derp-dialer-proxy",
            "wg-dialer-proxy",
        ] {
            // 2-hop leaf cycle: ts-office -> hop-socks -> ts-office
            let leaf_cycle = format!(
                "proxies:\n  - name: ts-office\n    type: tailscale\n    control-url: '{url}'\n    {field}: hop-socks\n  - name: hop-socks\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n    dialer-proxy: ts-office\nrules:\n  - MATCH,DIRECT\n"
            );
            let err = meow_config::load_config_from_str(&leaf_cycle)
                .await
                .err()
                .unwrap_or_else(|| panic!("{field} leaf cycle must fail"))
                .to_string();
            assert!(err.contains("cycle"), "{field}: {err}");

            // Group membership cycle: ts-office -> grp -> ts-office
            let group_cycle = format!(
                "proxies:\n  - name: ts-office\n    type: tailscale\n    control-url: '{url}'\n    {field}: grp\nproxy-groups:\n  - name: grp\n    type: select\n    proxies:\n      - ts-office\nrules:\n  - MATCH,DIRECT\n"
            );
            let g_err = meow_config::load_config_from_str(&group_cycle)
                .await
                .err()
                .unwrap_or_else(|| panic!("{field} group cycle must fail"))
                .to_string();
            assert!(g_err.contains("route back"), "{field}: {g_err}");
        }
    }

    #[test]
    fn invalid_mtu_control_url_and_advertise_routes_are_class_a_errors() {
        let mtu_low = parse_proxy(&base_node("mtu: 400\n"), true).err().unwrap();
        assert!(mtu_low.contains("mtu"), "{mtu_low}");

        let mtu_high = parse_proxy(&base_node("mtu: 9000\n"), true).err().unwrap();
        assert!(mtu_high.contains("mtu"), "{mtu_high}");

        let mut bad_url = base_node("");
        bad_url.insert(
            "control-url".into(),
            format!("{}://hs.corp.example", "ftp").into(),
        );
        let url_err = parse_proxy(&bad_url, true).err().unwrap();
        assert!(url_err.contains("control-url"), "{url_err}");

        let bad_cidr = parse_proxy(&base_node("advertise-routes: ['not-a-cidr']\n"), true)
            .err()
            .unwrap();
        assert!(bad_cidr.contains("advertise-routes"), "{bad_cidr}");

        let bad_tag = parse_proxy(&base_node("advertise-tags: ['router']\n"), true)
            .err()
            .unwrap();
        assert!(bad_tag.contains("advertise-tags"), "{bad_tag}");
    }

    #[test]
    fn hot_reload_reuses_matching_fingerprint_and_leaves_live_node_untouched_on_reject() {
        let tmp = tempfile::tempdir().unwrap();
        let state_file = tmp.path().join("ts/reusable.json");
        let url = hs_url("hs.corp.example:8080");
        let doc1 = format!(
            "proxies:\n  - name: ts-reload\n    type: tailscale\n    control-url: '{url}'\n    auth-key: tskey-auth-1\n    state-file: '{}'\n    exit-node: ''\nrules:\n  - TAILSCALE,ts-reload,ts-reload\n  - MATCH,DIRECT\n",
            state_file.display()
        );
        let raw1 = meow_config::parse_raw_yaml(&doc1).unwrap();
        let selection = meow_proxy::SelectionBacking::new(None);
        let p_reg = ProxyRegistry::default();
        let dns_cell = meow_dns::new_dns_outbound_cell();

        let built1 = meow_config::rebuild_from_raw_runtime(
            &raw1,
            None,
            &std::collections::HashMap::new(),
            Some(tmp.path()),
            &p_reg,
            &selection,
            &dns_cell,
        )
        .unwrap();
        let orig_handle = Arc::clone(built1.tailscale_nodes.get("ts-reload").unwrap());
        let retired0 = built1
            .tailscale_nodes
            .commit_into(meow_common::global_tailscale_registry());
        assert!(retired0.is_empty());

        // Candidate reload with mutable exit-node change + INVALID rule must fail WITHOUT mutating live node.
        let rejected_doc = format!(
            "strict: true\nproxies:\n  - name: ts-reload\n    type: tailscale\n    control-url: '{url}'\n    auth-key: tskey-auth-1\n    state-file: '{}'\n    hostname: mutated-on-failed-reload\nrules:\n  - NONEXISTENT-RULE,foo,DIRECT\n  - MATCH,DIRECT\n",
            state_file.display()
        );
        let raw_bad = meow_config::parse_raw_yaml(&rejected_doc).unwrap();
        assert!(meow_config::rebuild_from_raw_runtime(
            &raw_bad,
            None,
            &std::collections::HashMap::new(),
            Some(tmp.path()),
            &p_reg,
            &selection,
            &dns_cell,
        )
        .is_err());
        assert_eq!(
            orig_handle.detail().hostname,
            "",
            "rejected candidate reload must not mutate live reused node"
        );

        // Valid reload changing only mutable hostname reuses exact Arc pointer and commits hostname update.
        let doc2 = format!(
            "proxies:\n  - name: ts-reload\n    type: tailscale\n    control-url: '{url}'\n    auth-key: tskey-auth-1\n    state-file: '{}'\n    hostname: updated-gw\nrules:\n  - TAILSCALE,ts-reload,ts-reload\n  - MATCH,DIRECT\n",
            state_file.display()
        );
        let raw2 = meow_config::parse_raw_yaml(&doc2).unwrap();
        let built2 = meow_config::rebuild_from_raw_runtime(
            &raw2,
            None,
            &std::collections::HashMap::new(),
            Some(tmp.path()),
            &p_reg,
            &selection,
            &dns_cell,
        )
        .unwrap();
        let reused_handle = Arc::clone(built2.tailscale_nodes.get("ts-reload").unwrap());
        assert!(
            Arc::ptr_eq(&orig_handle, &reused_handle),
            "unchanged identity fingerprint must reuse live TailscaleNode"
        );
        let retired1 = built2
            .tailscale_nodes
            .commit_into(meow_common::global_tailscale_registry());
        assert!(retired1.is_empty());
        assert_eq!(orig_handle.detail().hostname, "updated-gw");

        // Changing identity-bearing auth-key rotates the node and retires the old instance.
        let doc3 = format!(
            "proxies:\n  - name: ts-reload\n    type: tailscale\n    control-url: '{url}'\n    auth-key: tskey-auth-2-rotated\n    state-file: '{}'\nrules:\n  - MATCH,DIRECT\n",
            state_file.display()
        );
        let raw3 = meow_config::parse_raw_yaml(&doc3).unwrap();
        let built3 = meow_config::rebuild_from_raw_runtime(
            &raw3,
            None,
            &std::collections::HashMap::new(),
            Some(tmp.path()),
            &p_reg,
            &selection,
            &dns_cell,
        )
        .unwrap();
        let rotated_handle = Arc::clone(built3.tailscale_nodes.get("ts-reload").unwrap());
        assert!(!Arc::ptr_eq(&orig_handle, &rotated_handle));
        let retired2 = built3
            .tailscale_nodes
            .commit_into(meow_common::global_tailscale_registry());
        assert_eq!(retired2.len(), 1);
        assert!(Arc::ptr_eq(&retired2[0], &orig_handle));

        // Clean global registry after test.
        let _ = meow_common::global_tailscale_registry().reconcile(Vec::new());
    }

    #[tokio::test]
    async fn mihomo_state_dir_and_dns_ipv6_override_contract() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("ts-states");
        let url = hs_url("hs.corp.example:8443");
        let ts_dns = ts_scheme_url("ts-one");

        // 1. Two Tailscale nodes sharing `state-dir` resolve to `<state-dir>/<name>.json`
        //    without colliding, and `dns.ipv6: true` overrides top-level `ipv6: false`.
        let yaml = format!(
            "ipv6: false\ndns:\n  enable: true\n  ipv6: true\n  nameserver:\n    - '{ts_dns}'\nproxies:\n  - name: ts-one\n    type: tailscale\n    control-url: '{url}'\n    state-dir: '{}'\n    on-demand: true\n  - name: ts-two\n    type: tailscale\n    control-url: '{url}'\n    state-dir: '{}'\n    on-demand: true\nrules:\n  - MATCH,DIRECT\n",
            state_dir.display(),
            state_dir.display(),
        );
        let cfg = meow_config::load_config_from_str(&yaml)
            .await
            .expect("shared state-dir and dns.ipv6: true must parse cleanly");
        assert!(
            cfg.dns.resolver.ipv6_enabled(),
            "dns.ipv6: true must enable AAAA resolution even when top-level ipv6 is false"
        );

        // 2. Specifying both `state-file` and `state-dir` on the same node fails cleanly.
        let conflict_yaml = format!(
            "proxies:\n  - name: ts-both\n    type: tailscale\n    control-url: '{url}'\n    state-file: '{}'\n    state-dir: '{}'\nrules:\n  - MATCH,DIRECT\n",
            state_dir.join("a.json").display(),
            state_dir.display(),
        );
        let err = meow_config::load_config_from_str(&conflict_yaml)
            .await
            .err()
            .expect("setting both state-file and state-dir must be rejected")
            .to_string();
        assert!(
            err.contains("cannot specify both `state-file` and `state-dir`"),
            "unexpected error: {err}"
        );
    }
}
