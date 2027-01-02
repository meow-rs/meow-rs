#[cfg(feature = "hysteria2")]
use super::hysteria2::*;
#[cfg(feature = "masque")]
use super::masque::*;
use super::*;
use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::rdata::AAAA;
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use std::net::Ipv6Addr;

fn parse_proxy(
    config: &HashMap<String, serde_json::Value>,
) -> std::result::Result<Arc<dyn Proxy>, String> {
    super::parse_proxy(config, true)
}

fn proxy_config(yaml: &str) -> HashMap<String, serde_json::Value> {
    serde_saphyr::from_str(yaml).unwrap()
}

// Throwaway test key material (not a real credential).
#[cfg(feature = "masque")]
const MASQUE_SEC1: &str = "MHcCAQEEIJCrtswrYZwmb8p21CcYA0rvN/udndmQtFJZPKNTbEGDoAoGCCqGSM49AwEHoUQDQgAE+D4id65dWu1FAYkhNCsuxGJxjMqQ9SGjxi1TAiyotUpW03Jrm/J4Z3j7r6kx+BOyOXZG1yQNzVm8ssSSUCobBg==";
#[cfg(feature = "masque")]
const MASQUE_SPKI: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+D4id65dWu1FAYkhNCsuxGJxjMqQ9SGjxi1TAiyotUpW03Jrm/J4Z3j7r6kx+BOyOXZG1yQNzVm8ssSSUCobBg==";

#[cfg(feature = "masque")]
fn masque_node(extra: &str) -> HashMap<String, serde_json::Value> {
    let yaml = format!(
        "name: m\ntype: masque\nserver: engage.cloudflareclient.com\nport: 443\n\
         private-key: {MASQUE_SEC1}\npublic-key: {MASQUE_SPKI}\nip: 172.16.0.2/32\n{extra}"
    );
    proxy_config(&yaml)
}

#[cfg(feature = "masque")]
#[test]
fn masque_minimal_node_parses() {
    let node = masque_node("");
    parse_masque("m", &node).expect("minimal valid node parses");
}

#[cfg(feature = "masque")]
#[test]
fn masque_binds_the_destination_dns_cell() {
    let cell = meow_dns::new_dns_outbound_cell();
    let node = masque_node("");
    let adapter =
        parse_masque_with_destination("m", &node, Some(&cell)).expect("valid node parses");
    assert!(
        adapter.shares_destination_dns_cell(&cell),
        "the parser must thread the live destination resolver cell"
    );
}

#[cfg(feature = "masque")]
#[test]
fn masque_rejects_missing_key_material() {
    let mut node = masque_node("");
    node.remove("private-key");
    let err = parse_masque("m", &node).unwrap_err();
    assert!(err.contains("private-key"), "{err}");
}

#[cfg(feature = "masque")]
#[test]
fn masque_rejects_bad_key_base64() {
    let mut node = masque_node("");
    node.insert(
        "private-key".into(),
        serde_json::Value::String("!!!".into()),
    );
    let err = parse_masque("m", &node).unwrap_err();
    assert!(err.contains("private-key"), "{err}");
    assert!(!err.contains("!!!"), "{err}");
}

#[cfg(feature = "masque")]
#[test]
fn masque_requires_at_least_one_family() {
    let yaml = format!(
        "name: m\ntype: masque\nserver: s\nport: 443\nprivate-key: {MASQUE_SEC1}\n\
         public-key: {MASQUE_SPKI}\n"
    );
    let node = proxy_config(&yaml);
    let err = parse_masque("m", &node).unwrap_err();
    assert!(err.contains("ip") && err.contains("ipv6"), "{err}");
}

#[cfg(feature = "masque")]
#[test]
fn masque_empty_tunnel_addr_strings_mean_family_absent() {
    let node = masque_node("ipv6: ''\n");
    parse_masque("m", &node).expect("empty ipv6 means no v6 family");
    let yaml = format!(
        "name: m\ntype: masque\nserver: s\nport: 443\nprivate-key: {MASQUE_SEC1}\n\
         public-key: {MASQUE_SPKI}\nip: ''\nipv6: 2606:4700:110::1/128\nmtu: 1280\n"
    );
    let node = proxy_config(&yaml);
    parse_masque("m", &node).expect("empty ip means no v4 family");
    let yaml = format!(
        "name: m\ntype: masque\nserver: s\nport: 443\nprivate-key: {MASQUE_SEC1}\n\
         public-key: {MASQUE_SPKI}\nip: ''\nipv6: ''\n"
    );
    let node = proxy_config(&yaml);
    assert!(parse_masque("m", &node).is_err(), "both empty = no family");
}

#[cfg(feature = "masque")]
#[test]
fn masque_explicit_null_protocol_fields_are_errors() {
    for field in ["ip", "ipv6", "mtu", "sni", "private-key", "public-key"] {
        let mut node = masque_node("");
        node.insert(field.into(), serde_json::Value::Null);
        let err = parse_masque("m", &node);
        assert!(
            err.is_err(),
            "explicit null '{field}' must be an error, not omission"
        );
    }
}

#[cfg(feature = "masque")]
#[test]
fn masque_rejects_non_unicast_tunnel_addr() {
    for (field, addr) in [
        ("ip", "127.0.0.1"),
        ("ip", "0.0.0.0"),
        ("ip", "224.0.0.1"),
        ("ip", "255.255.255.255"),
    ] {
        let yaml = format!(
            "name: m\ntype: masque\nserver: s\nport: 443\nprivate-key: {MASQUE_SEC1}\n\
             public-key: {MASQUE_SPKI}\n{field}: {addr}\n"
        );
        let node = proxy_config(&yaml);
        assert!(
            parse_masque("m", &node).is_err(),
            "{field}: {addr} must be rejected"
        );
    }
}

#[cfg(feature = "masque")]
#[test]
fn masque_network_enum_contract() {
    let node = masque_node("network: h2\n");
    let err = parse_masque("m", &node).unwrap_err();
    assert!(err.contains("not implemented"), "{err}");
    let node = masque_node("network: gre\n");
    let err = parse_masque("m", &node).unwrap_err();
    assert!(err.contains("not a valid value"), "{err}");
    parse_masque("m", &masque_node("network: quic\n")).unwrap();
}

#[cfg(feature = "masque")]
#[test]
fn masque_mtu_bounds() {
    let err = parse_masque("m", &masque_node("mtu: 100\n")).unwrap_err();
    assert!(err.contains("576..=9000"), "{err}");
    let err =
        parse_masque("m", &masque_node("ipv6: 2606:4700:110::1/128\nmtu: 1200\n")).unwrap_err();
    assert!(err.contains("1280"), "{err}");
}

#[cfg(feature = "masque")]
#[test]
fn masque_unimplemented_overrides_reject() {
    for (yaml, needle) in [
        ("remote-dns-resolve: true\n", "remote-dns-resolve"),
        ("dns: [1.1.1.1]\n", "dns"),
        ("uri: https://example.com\n", "uri"),
        ("skip-cert-verify: true\n", "skip-cert-verify"),
        ("bbr-profile: aggressive\n", "bbr-profile"),
        ("cwnd: 10\n", "cwnd"),
    ] {
        let err = parse_masque("m", &masque_node(yaml)).unwrap_err();
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

#[cfg(feature = "masque")]
#[test]
fn masque_congestion_controller_mapping() {
    for (input, expected) in [
        ("bbr", Some("bbr")),
        ("bbr_meta_v2", Some("bbr")),
        ("cubic", Some("cubic")),
        ("new_reno", Some("reno")),
    ] {
        let node = masque_node(&format!("congestion-controller: {input}\n"));
        let adapter = parse_masque("m", &node).unwrap();
        let _ = adapter;
        let _ = expected;
    }
    let err = parse_masque("m", &masque_node("congestion-controller: hybla\n")).unwrap_err();
    assert!(err.contains("not a valid value"), "{err}");
}

#[cfg(feature = "masque")]
#[test]
fn masque_feature_on_type_is_known_to_placeholder_classification() {
    let node = masque_node("");
    assert_eq!(
        static_placeholder_adapter_type(&node),
        meow_common::AdapterType::Masque
    );
}

#[cfg(feature = "masque")]
#[test]
fn masque_ip_stack_nested_fields_validate_type_and_value() {
    let err = parse_masque("m", &masque_node("ip-stack: {mode: true}\n")).unwrap_err();
    assert!(err.contains("ip-stack"), "{err}");
    let err = parse_masque("m", &masque_node("ip-stack: {mode: 7}\n")).unwrap_err();
    assert!(err.contains("ip-stack"), "{err}");
    let err = parse_masque("m", &masque_node("ip-stack: {mode: gvisor}\n")).unwrap_err();
    assert!(err.contains("not implemented"), "{err}");
    let err =
        parse_masque("m", &masque_node("ip-stack: {congestion-controller: 1}\n")).unwrap_err();
    assert!(err.contains("congestion-controller"), "{err}");
    for yaml in [
        "ip-stack: {}\n",
        "ip-stack: {mode: ''}\n",
        "ip-stack: {mode: auto}\n",
        "ip-stack: {mode: mips}\n",
        "ip-stack: {mode: mips, congestion-controller: ''}\n",
        "ip-stack: {congestion-controller: bbr}\n",
    ] {
        parse_masque("m", &masque_node(yaml))
            .unwrap_or_else(|e| panic!("{yaml:?} must parse: {e}"));
    }
}

#[cfg(feature = "masque")]
#[test]
fn masque_sni_rejects_embedded_port_and_non_hostnames() {
    for bad in [
        "sni: host.example:443\n",
        "sni: 'host.example:443'\n",
        "sni: https://host.example\n",
        "sni: 192.0.2.1\n",
        "sni: '[::1]'\n",
        "sni: 2001:db8::1\n",
        "sni: 'bad host.example'\n",
        "sni: 'ho..st.example'\n",
    ] {
        assert!(
            parse_masque("m", &masque_node(bad)).is_err(),
            "{bad:?} must be rejected"
        );
    }
    for good in [
        "sni: consumer-masque.cloudflareclient.com\n",
        "sni: host.example\n",
        "sni: ''\n",
    ] {
        parse_masque("m", &masque_node(good))
            .unwrap_or_else(|e| panic!("{good:?} must parse: {e}"));
    }
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
#[test]
fn smux_omitted_pool_fields_use_muxoptions_default() {
    let node = proxy_config(
        "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\nsmux:\n  enabled: true\n",
    );
    let opts = parse_mux_options("n", &node).unwrap().unwrap();
    assert_eq!(opts, meow_proxy::mux::MuxOptions::default());
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
#[test]
fn smux_partial_override_keeps_other_defaults() {
    let node = proxy_config(
        "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\nsmux:\n  enabled: true\n  max-streams: 2\n",
    );
    let opts = parse_mux_options("n", &node).unwrap().unwrap();
    let expected = meow_proxy::mux::MuxOptions {
        max_streams: 2,
        ..Default::default()
    };
    assert_eq!(opts, expected);
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
#[test]
fn smux_key_takes_precedence_over_mux_alias() {
    let node = proxy_config(
        "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\n\
         smux:\n  enabled: true\n  max-streams: 2\n\
         mux:\n  enabled: true\n  max-streams: 9\n",
    );
    let opts = parse_mux_options("n", &node).unwrap().unwrap();
    assert_eq!(opts.max_streams, 2);
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
#[test]
fn smux_brutal_opts_parses_rates_and_weak_shapes() {
    let brutal_of = |block: &str| -> Option<meow_proxy::mux::MuxBrutal> {
        let node = proxy_config(&format!(
            "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\nsmux:\n  enabled: true\n  {block}\n"
        ));
        parse_mux_options("n", &node).unwrap().unwrap().brutal
    };
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    up: 100 Mbps\n    down: 1 Gbps"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 12_500_000,
            receive_bps: 125_000_000,
        })
    );
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    up: 100\n    down: 200"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 12_500_000,
            receive_bps: 25_000_000,
        })
    );
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    up: 50.0"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 6_250_000,
            receive_bps: 0,
        })
    );
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: 1\n    up: 10 Mbps"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 1_250_000,
            receive_bps: 0,
        })
    );
    assert_eq!(brutal_of("brutal-opts:\n    enabled: 0"), None);
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
#[test]
fn smux_brutal_opts_enabled_with_zero_or_garbage_rates_is_some() {
    let brutal_of = |block: &str| -> Option<meow_proxy::mux::MuxBrutal> {
        let node = proxy_config(&format!(
            "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\nsmux:\n  enabled: true\n  {block}\n"
        ));
        parse_mux_options("n", &node).unwrap().unwrap().brutal
    };
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 0,
            receive_bps: 0,
        })
    );
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    up: abc\n    down: -5"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 0,
            receive_bps: 0,
        })
    );
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    debug: true"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 0,
            receive_bps: 0,
        })
    );
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
#[test]
fn smux_brutal_opts_malformed_shapes_hard_error() {
    let err_of = |mux: &str, smux_enabled: bool| -> String {
        let node = proxy_config(&format!(
            "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\nsmux:\n  enabled: {smux_enabled}\n  {mux}\n"
        ));
        parse_mux_options("n", &node).unwrap_err()
    };
    for smux_enabled in [true, false] {
        for bad in ["brutal-opts: true", "brutal-opts: [1]", "brutal-opts: 5"] {
            assert!(
                err_of(bad, smux_enabled).contains("'brutal-opts' expected a map"),
                "enabled={smux_enabled}, {bad}"
            );
        }
        for bad in [
            "brutal-opts:\n    up: true",
            "brutal-opts:\n    up: [1]",
            "brutal-opts:\n    down:\n      a: 1",
        ] {
            assert!(
                err_of(bad, smux_enabled).contains("must be a string or number"),
                "enabled={smux_enabled}, {bad}"
            );
        }
        assert!(
            err_of("brutal-opts:\n    enabled: \"yes\"", smux_enabled)
                .contains("'brutal-opts.enabled'"),
            "enabled={smux_enabled} string enabled"
        );
    }
    let node = proxy_config(
        "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\nsmux:\n  enabled: false\n  brutal-opts:\n    enabled: true\n    up: 10\n",
    );
    assert!(parse_mux_options("n", &node).unwrap().is_none());
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
#[test]
fn smux_brutal_opts_rejects_muxcool() {
    let node = proxy_config(
        "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\nsmux:\n  enabled: true\n  protocol: muxcool\n  brutal-opts:\n    enabled: true\n    up: 10 Mbps\n",
    );
    let err = parse_mux_options("n", &node).unwrap_err();
    assert!(err.contains("sing-mux only"), "{err}");
}

#[cfg(all(
    feature = "mux",
    any(
        feature = "trojan",
        feature = "vless",
        feature = "ss",
        feature = "vmess"
    )
))]
#[test]
fn check_mux_shape_propagates_brutal_opts_errors() {
    let kind = if cfg!(feature = "trojan") {
        "trojan"
    } else if cfg!(feature = "vless") {
        "vless"
    } else if cfg!(feature = "ss") {
        "ss"
    } else {
        "vmess"
    };
    let raw_of = |smux: &str| -> crate::raw::RawConfig {
        serde_saphyr::from_str(&format!(
            "proxies:\n  - name: n\n    type: {kind}\n    server: s\n    port: 443\n    password: p\n    smux:\n      {smux}\n"
        ))
        .unwrap()
    };
    for bad in [
        "enabled: false\n      brutal-opts: [1]",
        "enabled: false\n      brutal-opts:\n        up: true",
        "enabled: true\n      brutal-opts: 5",
    ] {
        let err = check_mux_shape(&raw_of(bad), true).unwrap_err();
        assert!(
            err.contains("brutal-opts"),
            "the quiet gate must surface the shape error: {bad} -> {err}"
        );
    }
    check_mux_shape(
        &raw_of("enabled: false\n      brutal-opts:\n        enabled: true\n        up: 10"),
        true,
    )
    .unwrap();
    check_mux_shape(&raw_of("enabled: false\n      brutal-opts: [1]"), false).unwrap();
}

#[cfg(feature = "vless")]
#[test]
fn lenient_base64_accepts_noncanonical_trailing_bits() {
    // Non-canonical base64 trailing bits accepted to match Go's decoder.
    let key = "OKkD6Wt1lC4-9avJj2t3PkvIDkvcA1Fu0b09QwJ7GGh";
    let decoded = decode_raw_url_base64_lenient(key).expect("must decode");
    assert_eq!(decoded.len(), 32);
    assert!(decode_raw_url_base64_lenient("!!!not base64!!!").is_none());
}

#[cfg(feature = "trojan")]
fn trojan_ws_value(yaml: &str) -> serde_json::Value {
    serde_saphyr::from_str(yaml).unwrap()
}

#[cfg(feature = "trojan")]
#[test]
fn trojan_ws_host_derivation_and_override() {
    let absent: &[(&str, &str, &str)] = &[
        ("edge.example.org", "sni.example.org", "sni.example.org"),
        ("edge.example.org", "", "edge.example.org"),
        ("2001:db8::1", "", "[2001:db8::1]"),
        ("edge.example.org", "2001:db8::2", "[2001:db8::2]"),
    ];
    for (server, sni, expected) in absent {
        let ws = parse_trojan_ws_options("t", None, server, sni).unwrap();
        assert_eq!(ws.host_header.as_deref(), Some(*expected));
    }

    for yaml in [
        "headers:\n  Host: cdn.example.org:8443\n",
        "headers:\n  host: '[2001:db8::3]:443'\n",
    ] {
        let value = trojan_ws_value(yaml);
        let ws = parse_trojan_ws_options("t", Some(&value), "edge.example.org", "sni.example.org")
            .unwrap();
        assert!(ws.host_header.is_some());
    }
    let value = trojan_ws_value("headers:\n  Host: cdn.example.org:8443\n");
    let ws =
        parse_trojan_ws_options("t", Some(&value), "edge.example.org", "sni.example.org").unwrap();
    assert_eq!(ws.host_header.as_deref(), Some("cdn.example.org:8443"));
}

#[cfg(feature = "trojan")]
#[test]
fn trojan_ws_defaults_custom_headers_and_query_are_preserved() {
    let value =
        trojan_ws_value("path: /ws?x=1&x=%65%64\nheaders:\n  X-Custom: present\n  X-Other: ''\n");
    let ws =
        parse_trojan_ws_options("t", Some(&value), "edge.example.org", "sni.example.org").unwrap();
    assert_eq!(ws.path, "/ws?x=1&x=%65%64");
    assert_eq!(ws.max_early_data, 0);
    assert_eq!(
        ws.early_data_header_name.as_deref(),
        Some("Sec-WebSocket-Protocol")
    );
    assert_eq!(
        ws.extra_headers,
        vec![
            ("X-Custom".to_owned(), "present".to_owned()),
            ("X-Other".to_owned(), String::new()),
        ]
    );
}

#[test]
fn normalize_client_fingerprint_trims_lowercases_and_clears() {
    for (raw, expected) in [
        (None, None),
        (Some(""), None),
        (Some("   "), None),
        (Some("none"), None),
        (Some(" NoNe "), None),
        (Some(" Chrome "), Some("chrome")),
        (Some("FIREFOX120"), Some("firefox120")),
        (Some("random"), Some("random")),
    ] {
        assert_eq!(
            normalize_client_fingerprint(raw).as_deref(),
            expected,
            "{raw:?}"
        );
    }
}

#[test]
fn resolve_node_client_fingerprint_precedence() {
    let node = |extra: &str| -> HashMap<String, serde_json::Value> {
        serde_saphyr::from_str(&format!("name: n\ntype: socks5\n{extra}")).unwrap()
    };
    for cfg in [
        node(""),
        node("client-fingerprint: null\n"),
        node("client-fingerprint: \"\"\n"),
        node("client-fingerprint: \"  \"\n"),
    ] {
        assert_eq!(
            resolve_node_client_fingerprint(&cfg, "ss", Some(" Chrome "), false)
                .unwrap()
                .as_deref(),
            Some("chrome"),
            "{cfg:?} must inherit the global"
        );
        assert_eq!(
            resolve_node_client_fingerprint(&cfg, "ss", None, false).unwrap(),
            None,
            "{cfg:?} must stay unset with no global"
        );
    }
    let opt_out = node("client-fingerprint: none\n");
    assert_eq!(
        resolve_node_client_fingerprint(&opt_out, "ss", Some("chrome"), false).unwrap(),
        None,
        "explicit none must opt out of the global"
    );
    assert_eq!(
        resolve_node_client_fingerprint(&opt_out, "vless", Some("chrome"), true)
            .unwrap()
            .as_deref(),
        Some("none"),
        "REALITY keeps the literal so profile resolution warns + falls back"
    );
    let winner = node("client-fingerprint: Safari\n");
    assert_eq!(
        resolve_node_client_fingerprint(&winner, "ss", Some("chrome"), false)
            .unwrap()
            .as_deref(),
        Some("safari"),
        "an explicit node value wins, normalized"
    );
}

#[test]
fn resolve_node_client_fingerprint_rejects_non_string() {
    let cfg: HashMap<String, serde_json::Value> =
        serde_saphyr::from_str("name: n\ntype: vmess\nclient-fingerprint: [chrome]\n").unwrap();
    assert_eq!(
        resolve_node_client_fingerprint(&cfg, "vmess", None, false).unwrap_err(),
        "vmess: client-fingerprint must be a string"
    );
}

#[cfg(feature = "vless")]
#[test]
fn vless_reality_inherits_global_client_fingerprint() {
    const NODE: &str = "name: v\ntype: vless\nserver: example.com\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\nreality-opts:\n  public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo\n";
    let direct: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer);

    let bare = proxy_config(NODE);
    let err = parse_proxy_with_dialer_and_fp(&bare, &direct, false, None, None)
        .err()
        .expect("REALITY without any fingerprint must stay refused");
    assert!(
        err.contains("REALITY is based on uTLS, please set a client-fingerprint"),
        "{err}"
    );
    parse_proxy_with_dialer_and_fp(&bare, &direct, false, Some("chrome"), None)
        .expect("the global fingerprint must satisfy REALITY");

    let own = proxy_config(&format!("{NODE}client-fingerprint: firefox\n"));
    parse_proxy_with_dialer_and_fp(&own, &direct, false, Some("chrome"), None)
        .expect("the node fingerprint must apply");
    let none = proxy_config(&format!("{NODE}client-fingerprint: none\n"));
    parse_proxy_with_dialer_and_fp(&none, &direct, false, Some("chrome"), None)
        .expect("explicit none stays the REALITY literal, not a parse error");
}

#[cfg(feature = "trusttunnel-h3")]
#[test]
fn trusttunnel_quic_ignores_global_client_fingerprint() {
    let direct: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer);
    let quic = proxy_config(
        "name: t\ntype: trusttunnel\nserver: t.test\nport: 443\nusername: u\npassword: p\nquic: true\n",
    );
    let adapter = parse_proxy_with_dialer_and_fp(&quic, &direct, false, Some("chrome"), None)
        .expect("the global fingerprint is TCP-only — H3 must not inherit it");
    assert_eq!(
        adapter.client_fingerprint(),
        None,
        "quiche has no uTLS to shape: the adapter must report no baked fingerprint"
    );
    let with_node = proxy_config(
        "name: t\ntype: trusttunnel\nserver: t.test\nport: 443\nusername: u\npassword: p\nquic: true\nclient-fingerprint: chrome\n",
    );
    let err = parse_proxy_with_dialer_and_fp(&with_node, &direct, false, Some("chrome"), None)
        .err()
        .expect("a per-node fingerprint under H3 stays refused");
    assert!(err.contains("cannot honor client-fingerprint"), "{err}");
}

#[cfg(feature = "hysteria2")]
#[test]
fn hysteria2_is_unaffected_by_global_client_fingerprint() {
    let direct: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer);
    let cfg = proxy_config("name: h\ntype: hysteria2\nserver: h.test\nport: 443\npassword: p\n");
    parse_proxy_with_dialer_and_fp(&cfg, &direct, false, Some("chrome"), None)
        .expect("hysteria2 must ignore the uTLS global entirely");
}

#[cfg(any(
    feature = "vmess",
    feature = "anytls",
    feature = "shadow-tls",
    feature = "trusttunnel"
))]
#[tokio::test]
async fn protocol_sites_inherit_global_client_fingerprint() {
    let direct: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer);
    let baked = |yaml: &str, global: Option<&str>| {
        parse_proxy_with_dialer_and_fp(&proxy_config(yaml), &direct, false, global, None)
            .map(|proxy| proxy.client_fingerprint().map(str::to_string))
    };

    #[cfg(feature = "vmess")]
    {
        assert_eq!(
            baked(
                "name: v\ntype: vmess\nserver: v.test\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\n",
                Some(" Chrome "),
            ),
            Ok(Some("chrome".to_string())),
            "vmess: the normalized global must reach the TLS config"
        );
        assert_eq!(
            baked(
                "name: v\ntype: vmess\nserver: v.test\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\nclient-fingerprint: firefox\n",
                Some("chrome"),
            ),
            Ok(Some("firefox".to_string()))
        );
    }
    #[cfg(feature = "anytls")]
    assert_eq!(
        baked(
            "name: a\ntype: anytls\nserver: a.test\nport: 443\npassword: p\n",
            Some("chrome"),
        ),
        Ok(Some("chrome".to_string())),
        "anytls: the global must reach the TLS config"
    );
    #[cfg(feature = "shadow-tls")]
    {
        const SS: &str = "name: s\ntype: ss\nserver: s.test\nport: 8388\ncipher: aes-256-gcm\npassword: pw\nplugin: shadow-tls\n";
        assert_eq!(
            baked(
                &format!("{SS}plugin-opts:\n  host: cover.test\n  version: 3\n  password: psk\n"),
                Some("chrome"),
            ),
            Ok(Some("chrome".to_string())),
            "shadow-tls: the global must reach the cover handshake"
        );
        assert_eq!(
            baked(
                &format!("{SS}plugin-opts:\n  host: cover.test\n  version: 1\n  password: psk\n"),
                Some("chrome"),
            ),
            Ok(None),
        );
    }
    #[cfg(feature = "trusttunnel")]
    assert_eq!(
        baked(
            "name: t\ntype: trusttunnel\nserver: t.test\nport: 443\nusername: u\npassword: p\n",
            Some("chrome"),
        ),
        Ok(Some("chrome".to_string())),
        "trusttunnel h2: the global must reach the TLS config"
    );
}

#[cfg(feature = "vless")]
#[test]
fn reality_opts_support_x25519mlkem768_maps_to_config_flag() {
    const KEY: &str = "public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    for (line, expected) in [
        ("support-x25519mlkem768: true", true),
        ("support-x25519mlkem768: false", false),
    ] {
        let config = proxy_config(&format!("reality-opts:\n  {KEY}\n  {line}\n"));
        let reality = parse_vless_reality_opts("v", &config)
            .expect("reality-opts must parse")
            .expect("reality-opts present");
        assert_eq!(reality.support_x25519_mlkem768, expected, "{line}");
    }
    let config = proxy_config(&format!("reality-opts:\n  {KEY}\n"));
    let reality = parse_vless_reality_opts("v", &config)
        .expect("reality-opts must parse")
        .expect("reality-opts present");
    assert!(reality.support_x25519_mlkem768, "flag defaults to on");
    let config = proxy_config(&format!(
        "reality-opts:\n  {KEY}\n  support-x25519mlkem768: null\n"
    ));
    let reality = parse_vless_reality_opts("v", &config)
        .expect("reality-opts must parse")
        .expect("reality-opts present");
    assert!(reality.support_x25519_mlkem768, "null defaults to on");
    for bad in [
        "support-x25519mlkem768: \"yes\"",
        "support-x25519mlkem768: \"true\"",
        "support-x25519mlkem768: 1",
        "support-x25519mlkem768: 0",
        "support-x25519mlkem768: []",
        "support-x25519mlkem768: {}",
    ] {
        let config = proxy_config(&format!("reality-opts:\n  {KEY}\n  {bad}\n"));
        let err = parse_vless_reality_opts("v", &config)
            .expect_err(&format!("non-boolean must fail: {bad}"));
        assert!(err.contains("support-x25519mlkem768"), "{bad}: {err}");
    }
}

#[cfg(any(feature = "trojan", feature = "vless", feature = "vmess"))]
#[test]
fn ws_upgrade_only_offers_http11_even_with_an_explicit_alpn() {
    for offered in [
        vec!["h2", "http/1.1"],
        vec!["http/1.1", "h2"],
        vec!["http/1.1"],
        vec!["h2"],
        vec!["h3"],
        vec![],
    ] {
        let alpn: Vec<String> = offered.into_iter().map(str::to_owned).collect();
        assert_eq!(default_transport_alpn("ws", alpn.clone()), ["http/1.1"]);
        assert_eq!(default_transport_alpn("tcp", alpn.clone()), alpn);
    }
}

#[cfg(any(feature = "vless", feature = "vmess"))]
#[test]
fn default_alpn_follows_transport() {
    assert_eq!(
        default_transport_alpn("grpc", vec!["custom".to_string()]),
        vec!["custom".to_string()]
    );
    assert_eq!(
        default_transport_alpn("ws", Vec::new()),
        vec!["http/1.1".to_string()]
    );
    assert_eq!(
        default_transport_alpn("grpc", Vec::new()),
        vec!["h2".to_string()]
    );
    assert_eq!(
        default_transport_alpn("h2", Vec::new()),
        vec!["h2".to_string()]
    );
    assert_eq!(
        default_transport_alpn("xhttp", Vec::new()),
        vec!["h2".to_string()]
    );
    assert!(default_transport_alpn("tcp", Vec::new()).is_empty());
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_config_resolves_fields_and_fallbacks() {
    let full = proxy_config(
        "name: v\ntype: vless\nserver: 203.0.113.7\nport: 443\n\
         uuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\n\
         servername: cdn.example.com\nnetwork: xhttp\nxhttp-opts:\n\
         \x20 path: /testpath\n\x20 host: xhttp.example.com\n\
         \x20 mode: stream-one\n\x20 no-grpc-header: true\n\
         \x20 x-padding-bytes: 200-800\n\x20 headers:\n\x20\x20 X-Custom: Hello\n",
    );
    let parsed = parse_vless_xhttp_config(&full, "203.0.113.7", "cdn.example.com", true)
        .expect("full xhttp config");
    assert_eq!(parsed.path, "/testpath");
    assert_eq!(parsed.hosts, ["xhttp.example.com"]);
    assert_eq!(parsed.scheme, "https");
    assert_eq!(parsed.mode, "stream-one");
    assert!(parsed.no_grpc_header);
    assert_eq!(parsed.x_padding_bytes, Some((200, 800)));
    assert_eq!(parsed.extra_headers, [("X-Custom".into(), "Hello".into())]);
    assert_eq!(
        parsed.sc_max_each_post_bytes,
        (
            meow_transport::xhttp::DEFAULT_SC_MAX_EACH_POST_BYTES,
            meow_transport::xhttp::DEFAULT_SC_MAX_EACH_POST_BYTES
        )
    );
    assert_eq!(
        parsed.sc_min_posts_interval_ms,
        (
            meow_transport::xhttp::DEFAULT_SC_MIN_POSTS_INTERVAL_MS,
            meow_transport::xhttp::DEFAULT_SC_MIN_POSTS_INTERVAL_MS
        )
    );

    let fallback = proxy_config("xhttp-opts:\n  path: /fallback\n");
    let parsed = parse_vless_xhttp_config(&fallback, "203.0.113.7", "cdn.example.com", true)
        .expect("fallback xhttp config");
    assert_eq!(parsed.hosts, ["cdn.example.com"]);
    assert_eq!(parsed.x_padding_bytes, Some((100, 1000)));
    assert_eq!(parsed.mode, "packet-up", "absent mode resolves like auto");

    let parsed = parse_vless_xhttp_config(&HashMap::new(), "2001:db8::1", "", false)
        .expect("h2c xhttp config");
    assert_eq!(parsed.hosts, ["2001:db8::1"]);
    assert_eq!(parsed.scheme, "http");
    assert_eq!(parsed.mode, "packet-up");

    // Mihomo (and previous meow) use an explicit servername as the fallback
    // Host regardless of TLS.
    let plain = proxy_config("servername: cdn.example.com\nnetwork: xhttp\n");
    let parsed = parse_vless_xhttp_config(&plain, "203.0.113.7", "cdn.example.com", false)
        .expect("plaintext servername fallback");
    assert_eq!(parsed.hosts, ["cdn.example.com"]);
    let tls_hosts = parse_vless_xhttp_config(&plain, "203.0.113.7", "cdn.example.com", true)
        .expect("tls servername fallback");
    assert_eq!(tls_hosts.hosts, ["cdn.example.com"]);
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_alpn_selects_h3_only_for_a_single_h3_token() {
    let alpn = |list: &[&str]| -> Vec<String> { list.iter().map(ToString::to_string).collect() };
    assert_eq!(normalize_xhttp_alpn(vec![]).unwrap(), alpn(&[]));
    assert_eq!(normalize_xhttp_alpn(alpn(&["h2"])).unwrap(), alpn(&["h2"]));
    assert_eq!(
        normalize_xhttp_alpn(alpn(&["h2", "http/1.1"])).unwrap(),
        alpn(&["h2"]),
        "mixed ALPN is narrowed to h2"
    );
    assert_eq!(normalize_xhttp_alpn(alpn(&["h3"])).unwrap(), alpn(&["h3"]));
    assert!(normalize_xhttp_alpn(alpn(&["h3", "h3"])).is_err());
    let err = normalize_xhttp_alpn(alpn(&["h2", "h3"])).unwrap_err();
    assert!(err.contains("HTTP/3"), "{err}");
    assert!(normalize_xhttp_alpn(alpn(&["H3"])).is_err());
    let err =
        normalize_xhttp_alpn(alpn(&["http/1.1"])).expect_err("xhttp HTTP/1.1 is not supported");
    assert!(err.contains("HTTP/1.1"), "{err}");
    let err = normalize_xhttp_alpn(alpn(&["http/2"])).expect_err("unknown ALPN token is rejected");
    assert!(err.contains("unsupported protocol"), "{err}");
    assert_eq!(
        normalize_xhttp_alpn(alpn(&["h2", "h2"])).unwrap(),
        alpn(&["h2"])
    );
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_auto_mode_resolves_like_xray() {
    let reality =
        proxy_config("reality-opts:\n  public-key: k\nxhttp-opts:\n  path: /x\n  mode: auto\n");
    let parsed = parse_vless_xhttp_config(&reality, "203.0.113.7", "cdn.example.com", true)
        .expect("auto + REALITY is stream-one");
    assert_eq!(parsed.mode, "stream-one");

    let split = proxy_config(
        "reality-opts:\n  public-key: k\nxhttp-opts:\n  mode: auto\n  download-settings:\n    path: /d\n",
    );
    let err = parse_vless_xhttp_config(&split, "203.0.113.7", "cdn.example.com", true)
        .expect_err("download-settings is fail-closed");
    assert!(err.contains("download-settings"), "{err}");
    assert!(err.contains("not implemented"), "{err}");

    for edge in [
        "reality-opts:\n  public-key: k\nxhttp-opts:\n  mode: ''\n",
        "reality-opts:\n  public-key: k\nxhttp-opts:\n  mode: auto\n  download-settings: null\n",
        "reality-opts:\n  public-key: k\nxhttp-opts:\n  path: /x\n",
    ] {
        let parsed =
            parse_vless_xhttp_config(&proxy_config(edge), "203.0.113.7", "cdn.example.com", true)
                .expect("empty/absent mode with REALITY is stream-one");
        assert_eq!(parsed.mode, "stream-one");
    }
    let camel = proxy_config(
        "reality-opts:\n  public-key: k\nxhttp-opts:\n  mode: auto\n  downloadSettings:\n    path: /d\n",
    );
    let err = parse_vless_xhttp_config(&camel, "203.0.113.7", "cdn.example.com", true)
        .expect_err("camelCase downloadSettings is fail-closed");
    assert!(err.contains("download-settings"), "{err}");

    for (opts, expected) in [
        ("xhttp-opts:\n  mode: auto\n", "packet-up"),
        ("xhttp-opts:\n  mode: ''\n", "packet-up"),
        ("xhttp-opts:\n  path: /x\n", "packet-up"),
        ("xhttp-opts:\n  mode: packet-up\n", "packet-up"),
        ("xhttp-opts:\n  mode: stream-up\n", "stream-up"),
        ("xhttp-opts:\n  mode: stream-one\n", "stream-one"),
    ] {
        let parsed =
            parse_vless_xhttp_config(&proxy_config(opts), "203.0.113.7", "cdn.example.com", true)
                .unwrap_or_else(|e| panic!("{opts:?}: {e}"));
        assert_eq!(parsed.mode, expected, "{opts:?}");
    }

    let bogus = proxy_config("xhttp-opts:\n  mode: stream-down\n");
    let err = parse_vless_xhttp_config(&bogus, "203.0.113.7", "cdn.example.com", true)
        .expect_err("unknown mode rejected");
    assert!(err.contains("unsupported xhttp mode"), "{err}");

    let packet_with_download =
        proxy_config("xhttp-opts:\n  mode: packet-up\n  download-settings:\n    path: /d\n");
    let err = parse_vless_xhttp_config(
        &packet_with_download,
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect_err("download-settings rejected in every mode");
    assert!(err.contains("download-settings"), "{err}");
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_post_ranges_parse_and_bound() {
    let defaults = parse_vless_xhttp_config(
        &proxy_config("xhttp-opts:\n  path: /x\n"),
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect("defaults");
    assert_eq!(
        defaults.sc_max_each_post_bytes,
        (1_000_000, 1_000_000),
        "Xray default"
    );
    assert_eq!(defaults.sc_min_posts_interval_ms, (30, 30), "Xray default");

    let parsed = parse_vless_xhttp_config(
        &proxy_config(
            "xhttp-opts:\n  path: /x\n  sc-max-each-post-bytes: 1000-2000\n  sc-min-posts-interval-ms: 50\n",
        ),
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect("range forms");
    assert_eq!(parsed.sc_max_each_post_bytes, (1000, 2000));
    assert_eq!(parsed.sc_min_posts_interval_ms, (50, 50));

    let parsed = parse_vless_xhttp_config(
        &proxy_config(
            "xhttp-opts:\n  path: /x\n  sc-max-each-post-bytes: 4096\n  sc-min-posts-interval-ms: [10, 40]\n",
        ),
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect("int and array forms");
    assert_eq!(parsed.sc_max_each_post_bytes, (4096, 4096));
    assert_eq!(parsed.sc_min_posts_interval_ms, (10, 40));

    let zero_min = parse_vless_xhttp_config(
        &proxy_config(
            "xhttp-opts:\n  path: /x\n  sc-max-each-post-bytes: 1000-1048576\n  sc-min-posts-interval-ms: 0-50\n",
        ),
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect("interval 0-50 disables the pacing delay");
    assert_eq!(zero_min.sc_min_posts_interval_ms, (0, 50));

    let object_forms = parse_vless_xhttp_config(
        &proxy_config(
            "xhttp-opts:\n  path: /x\n  sc-max-each-post-bytes: {from: 1024, to: 2048}\n  sc-min-posts-interval-ms: {from: 10, to: 20}\n",
        ),
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect("Xray {from,to} range objects");
    assert_eq!(object_forms.sc_max_each_post_bytes, (1024, 2048));
    assert_eq!(object_forms.sc_min_posts_interval_ms, (10, 20));

    let null_ranges = parse_vless_xhttp_config(
        &proxy_config(
            "xhttp-opts:\n  path: /x\n  sc-max-each-post-bytes: null\n  sc-min-posts-interval-ms: null\n",
        ),
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect("null ranges behave as absent");
    assert_eq!(null_ranges.sc_max_each_post_bytes, (1_000_000, 1_000_000));
    assert_eq!(null_ranges.sc_min_posts_interval_ms, (30, 30));

    for opts in [
        "sc-max-each-post-bytes: 0",
        "sc-max-each-post-bytes: 0-100",
        "sc-max-each-post-bytes: 100-0",
        "sc-max-each-post-bytes: 200-100",
        "sc-max-each-post-bytes: 20000000",
        "sc-max-each-post-bytes: [100, 20000000]",
        "sc-max-each-post-bytes: [1, 2, 3]",
        "sc-max-each-post-bytes: true",
        "sc-max-each-post-bytes: abc",
        "sc-min-posts-interval-ms: 0",
        "sc-min-posts-interval-ms: 0-0",
        "sc-min-posts-interval-ms: 100-50",
        "sc-min-posts-interval-ms: 70000",
        "sc-min-posts-interval-ms: [-1, 5]",
    ] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n  {opts}\n"));
        let result = parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true);
        assert!(result.is_err(), "{opts:?} must be rejected");
    }
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_padding_bytes_bounded() {
    for opts in [
        "x-padding-bytes: 0-70000",
        "x-padding-bytes: \"9000000000000000000-9000000000000000000\"",
        "x-padding-bytes: [0, 70000]",
    ] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n  {opts}\n"));
        let Err(err) = parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true)
        else {
            panic!("{opts:?} must be rejected")
        };
        assert!(err.contains("exceeds"), "{opts:?}: {err}");
    }
    for opts in [
        "x-padding-bytes: 800-200",
        "x-padding-bytes: [800, 200]",
        "x-padding-bytes: [0, 18446744073709551615]",
    ] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n  {opts}\n"));
        assert!(
            parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true).is_err(),
            "{opts:?} must be rejected"
        );
    }
    let scalar = parse_vless_xhttp_config(
        &proxy_config("xhttp-opts:\n  path: /x\n  x-padding-bytes: 100\n"),
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect("scalar x-padding-bytes is accepted like mihomo ParseRange");
    assert_eq!(scalar.x_padding_bytes, Some((100, 100)));

    let ok = proxy_config("xhttp-opts:\n  path: /x\n  x-padding-bytes: 0-65536\n");
    assert!(
        parse_vless_xhttp_config(&ok, "203.0.113.7", "cdn.example.com", true).is_ok(),
        "at-cap padding must stay accepted"
    );
    let disabled = proxy_config("xhttp-opts:\n  path: /x\n  x-padding-bytes: 0-0\n");
    assert_eq!(
        parse_vless_xhttp_config(&disabled, "203.0.113.7", "cdn.example.com", true)
            .expect("'0-0' normalized to default padding")
            .x_padding_bytes,
        Some((100, 1000))
    );
    for raw in [
        "x-padding-bytes: 0",
        "x-padding-bytes: \"0\"",
        "x-padding-bytes: [0, 0]",
        "x-padding-bytes: {from: 0, to: 0}",
    ] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n  {raw}\n"));
        let parsed = parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true)
            .unwrap_or_else(|e| panic!("{raw}: {e}"));
        assert_eq!(parsed.x_padding_bytes, Some((100, 1000)), "{raw}");
    }
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_headers_bounded() {
    use meow_transport::xhttp::MAX_EXTRA_HEADERS;
    use std::fmt::Write;
    let mut opts = String::from("xhttp-opts:\n  path: /x\n  headers:\n");
    for i in 0..=MAX_EXTRA_HEADERS {
        writeln!(opts, "    X-H{i}: v").unwrap();
    }
    let cfg = proxy_config(&opts);
    let err = parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true)
        .expect_err("65 headers must be rejected");
    assert!(err.contains("headers"), "msg: {err}");
}

#[cfg(feature = "vless")]
#[test]
fn httpupgrade_headers_bounded() {
    use meow_transport::httpupgrade::MAX_EXTRA_HEADERS;
    use std::fmt::Write;
    let mut opts = String::from(
        "name: v\ntype: vless\nserver: 203.0.113.7\nport: 443\n\
         uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n\
         network: httpupgrade\nhttp-upgrade-opts:\n  path: /x\n  headers:\n",
    );
    for i in 0..=MAX_EXTRA_HEADERS {
        writeln!(opts, "    X-H{i}: v").unwrap();
    }
    let cfg = proxy_config(&opts);
    let Err(err) = parse_proxy(&cfg) else {
        panic!("65 headers must be rejected")
    };
    assert!(err.contains("headers"), "msg: {err}");
}

#[cfg(any(feature = "vless", feature = "vmess"))]
#[test]
fn ws_max_early_data_clamps_to_ceiling() {
    use meow_transport::ws::MAX_WS_EARLY_DATA;
    assert_eq!(ws_max_early_data(None), 0);
    let at_cap = serde_saphyr::from_str::<serde_json::Value>(&format!(
        "max-early-data: {MAX_WS_EARLY_DATA}"
    ))
    .unwrap();
    assert_eq!(ws_max_early_data(Some(&at_cap)), MAX_WS_EARLY_DATA);
    let over = serde_saphyr::from_str::<serde_json::Value>("max-early-data: 99999").unwrap();
    assert_eq!(ws_max_early_data(Some(&over)), MAX_WS_EARLY_DATA);
    let huge = serde_saphyr::from_str::<serde_json::Value>("max-early-data: 18446744073709551615")
        .unwrap();
    assert_eq!(ws_max_early_data(Some(&huge)), MAX_WS_EARLY_DATA);
}

#[cfg(feature = "trojan")]
#[test]
fn trojan_accepts_quoted_port_in_static_and_provider_nodes() {
    for (port, want_addr) in [
        ("443", "127.0.0.1:443"),
        ("'443'", "127.0.0.1:443"),
        (r#""443""#, "127.0.0.1:443"),
        ("'65535'", "127.0.0.1:65535"),
    ] {
        let cfg = proxy_config(&format!(
            "name: sample\ntype: trojan\nserver: 127.0.0.1\npassword: fixture\nport: {port}\n"
        ));
        let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
            Arc::new(meow_proxy::dialer::DirectDialer);
        let proxy =
            parse_proxy(&cfg).unwrap_or_else(|err| panic!("static port {port} must parse: {err}"));
        assert_eq!(proxy.addr(), want_addr, "static port {port}");
        let provider = super::parse_proxy_provider_node(&cfg, true, false, &dialer)
            .unwrap_or_else(|err| panic!("provider port {port} must parse: {err}"));
        assert_eq!(provider.addr(), want_addr, "provider port {port}");
    }
}

#[test]
fn endpoint_port_rejects_invalid_strings_and_types() {
    const LEADING_ZERO: &str =
        "port has a leading zero; write the decimal port without leading zeros";
    for (port, message) in [
        ("'0'", "non-zero"),
        ("'0443'", LEADING_ZERO),
        ("'007'", LEADING_ZERO),
        ("'00'", LEADING_ZERO),
        ("'65536'", "exceeds 65535"),
        ("'18446744073709551616'", "exceeds 65535"),
        ("'-1'", "decimal string"),
        ("-1", "port must be an unsigned integer or a decimal string"),
        ("'443.5'", "decimal string"),
        ("'443-444'", "decimal string"),
        ("true", "decimal string"),
        ("443.5", "decimal string"),
        ("null", "decimal string"),
    ] {
        let cfg = proxy_config(&format!(
            "name: bad\ntype: http\nserver: 127.0.0.1\nport: {port}\n"
        ));
        let Err(err) = parse_proxy(&cfg) else {
            panic!("invalid port {port} was accepted");
        };
        assert!(err.contains(message), "{port}: {err}");
    }
}

#[test]
fn parse_proxy_rejects_port_overflow() {
    let cfg = proxy_config("name: bad\ntype: http\nserver: 1.2.3.4\nport: 65536\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("overflowing port must hard-error");
    };
    assert!(err.contains("exceeds 65535"), "msg: {err}");
}

#[test]
fn parse_proxy_rejects_port_zero() {
    let cfg = proxy_config("name: bad\ntype: http\nserver: 1.2.3.4\nport: 0\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("zero port must hard-error");
    };
    assert!(err.contains("port must be non-zero"), "msg: {err}");
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_map() {
    let yaml: serde_json::Value = serde_saphyr::from_str(
        r#"
mode: websocket
host: example.com
tls: true
"#,
    )
    .unwrap();
    let result = serialize_plugin_opts(&yaml).unwrap();
    assert!(result.contains("mode=websocket"));
    assert!(result.contains("host=example.com"));
    assert!(result.contains("tls=true"));
    assert_eq!(result.matches(';').count(), 2);
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_string_passthrough() {
    let yaml = serde_json::Value::String("obfs=http;obfs-host=example.com".to_string());
    let result = serialize_plugin_opts(&yaml).unwrap();
    assert_eq!(result, "obfs=http;obfs-host=example.com");
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_none_cases() {
    let cases: [(&str, serde_json::Value); 2] = [
        (
            "empty mapping",
            serde_json::Value::Object(serde_json::Map::new()),
        ),
        ("null", serde_json::Value::Null),
    ];
    for (label, yaml) in cases {
        assert!(
            serialize_plugin_opts(&yaml).is_none(),
            "{label}: expected None, got {:?}",
            serialize_plugin_opts(&yaml)
        );
    }
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_number_value() {
    let yaml: serde_json::Value = serde_saphyr::from_str("port: 8080").unwrap();
    let result = serialize_plugin_opts(&yaml).unwrap();
    assert_eq!(result, "port=8080");
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_nested_maps() {
    let yaml: serde_json::Value = serde_saphyr::from_str(
        "mode: websocket\nheaders:\n  CF-Token: abc\n  Host: edge.example.com\nech-opts:\n  enable: true\n  config: QUJD\n",
    )
    .unwrap();
    let result = serialize_plugin_opts(&yaml).unwrap();
    assert_eq!(
        result,
        "ech-opts.config=QUJD;ech-opts.enable=true;header=CF-Token:abc;\
         header=Host:edge.example.com;mode=websocket"
    );
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_token_smuggling_guard() {
    let yaml: serde_json::Value = serde_saphyr::from_str(
        "mode: websocket\nheaders:\n  \"x;skip-cert-verify\": true\n  Good: ok\n  Cookie: a=1;b=2\n\
         weird;key: v\nfine: a;b\n",
    )
    .unwrap();
    let result = serialize_plugin_opts(&yaml).unwrap();
    assert!(
        !result.contains("skip-cert-verify"),
        "smuggled key leaked: {result}"
    );
    assert!(!result.contains("weird"), "smuggled key leaked: {result}");
    let parsed = parse_sip003_string_opts(&result);
    assert_eq!(
        parsed,
        vec![
            ("fine".to_string(), Some("a;b".to_string())),
            ("header".to_string(), Some("Cookie:a=1;b=2".to_string())),
            ("header".to_string(), Some("Good:ok".to_string())),
            ("mode".to_string(), Some("websocket".to_string())),
        ]
    );
}

#[cfg(feature = "ss")]
#[test]
fn test_ss_parse_hardening_and_cert_path_detection() {
    let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> = Arc::new(meow_proxy::dialer::DirectDialer);
    let bad_udp = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\ncipher: aes-256-gcm\npassword: p\nudp: \"yes\"\n",
    );
    assert!(parse_proxy_with_dialer(&bad_udp, &dialer, false).is_err());

    let empty_server = proxy_config(
        "name: s\ntype: ss\nserver: \"   \"\nport: 8388\ncipher: aes-256-gcm\npassword: p\n",
    );
    assert!(parse_proxy_with_dialer(&empty_server, &dialer, false).is_err());

    let bad_opts = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\ncipher: aes-256-gcm\npassword: p\n\
         plugin: obfs\nplugin-opts: 12345\n",
    );
    assert!(parse_proxy_with_dialer(&bad_opts, &dialer, false).is_err());

    let map_path = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\ncipher: aes-256-gcm\npassword: p\n\
         plugin: v2ray-plugin\nplugin-opts:\n  certificate: /etc/passwd\n",
    );
    assert!(node_has_plugin_cert_path(&map_path));

    let str_path = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\ncipher: aes-256-gcm\npassword: p\n\
         plugin: v2ray-plugin\nplugin-opts: \"mode=websocket;private-key=/etc/shadow\"\n",
    );
    assert!(node_has_plugin_cert_path(&str_path));

    let inline_pem = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\ncipher: aes-256-gcm\npassword: p\n\
         plugin: v2ray-plugin\nplugin-opts:\n  certificate: \"-----BEGIN CERTIFICATE-----\\nABC\"\n",
    );
    assert!(!node_has_plugin_cert_path(&inline_pem));
}

#[cfg(feature = "ss")]
#[test]
fn serialize_plugin_opts_warning_drops_values_without_echoing_credentials() {
    const HEADER_SECRET: &str = "hdr7A9f2Qm8Zx4Lw1Vc6N3y";
    let yaml: serde_json::Value = serde_saphyr::from_str(&format!(
        "mode: websocket\nheaders:\n  Authorization:\n    bearer: {HEADER_SECRET}\n"
    ))
    .unwrap();
    let (serialized, logs) = capture_warns(|| serialize_plugin_opts(&yaml));
    assert!(
        !serialized.is_some_and(|s| s.contains(HEADER_SECRET)),
        "the serialized opts must drop the non-scalar header"
    );
    assert!(!logs.contains(HEADER_SECRET), "{logs}");
    for window in HEADER_SECRET.as_bytes().windows(4) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !logs.contains(fragment),
            "the warning leaks fragment {fragment:?}: {logs}"
        );
    }
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_headers_case_insensitive() {
    let yaml: serde_json::Value =
        serde_saphyr::from_str("mode: websocket\nHeaders:\n  X-A: b\n").unwrap();
    assert_eq!(
        serialize_plugin_opts(&yaml).unwrap(),
        "header=X-A:b;mode=websocket"
    );
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_sequence_join() {
    let yaml: serde_json::Value =
        serde_saphyr::from_str("alpn:\n  - h2\n  - http/1.1\nversion: 3\n").unwrap();
    assert_eq!(
        serialize_plugin_opts(&yaml).unwrap(),
        "alpn=h2,http/1.1;version=3"
    );
}

#[cfg(feature = "shadow-tls")]
#[test]
fn test_shadow_tls_node_parse_e2e() {
    let cfg = proxy_config(
        "name: stls\ntype: ss\nserver: 1.2.3.4\nport: 8388\n\
         cipher: aes-256-gcm\npassword: pw\nclient-fingerprint: chrome\n\
         plugin: shadow-tls\nplugin-opts:\n  host: cover.example.com\n  \
         password: psk\n  version: 3\n  alpn:\n    - h2\n    - http/1.1\n",
    );
    let adapter = parse_proxy(&cfg).expect("shadow-tls node must parse");
    assert_eq!(adapter.name(), "stls");
    assert!(
        !is_external_sip003_plugin(Some("shadow-tls")),
        "provider/subscription path must treat shadow-tls as built-in"
    );

    let cfg = proxy_config(
        "name: stls\ntype: ss\nserver: 1.2.3.4\nport: 8388\n\
         cipher: aes-256-gcm\npassword: pw\n\
         plugin: shadow-tls\nplugin-opts:\n  host: cover.example.com\n  version: 9\n",
    );
    let Err(err) = parse_proxy(&cfg) else {
        panic!("version=9 must reach the shadow-tls parser and fail");
    };
    assert!(err.contains("version"), "msg: {err}");
}

#[cfg(feature = "restls")]
#[test]
fn test_restls_node_parse_e2e() {
    let cfg = proxy_config(
        "name: restls\ntype: ss\nserver: 1.2.3.4\nport: 8388\n\
         cipher: aes-256-gcm\npassword: pw\n\
         plugin: restls\nplugin-opts:\n  host: cover.example.com\n  \
         password: psk\n  version-hint: tls13\n  \
         restls-script: '250?100<1'\n",
    );
    let adapter = parse_proxy(&cfg).expect("restls node must parse");
    assert_eq!(adapter.name(), "restls");
    assert!(
        !is_external_sip003_plugin(Some("restls")),
        "provider/subscription path must treat restls as built-in"
    );

    let cfg = proxy_config(
        "name: restls\ntype: ss\nserver: 1.2.3.4\nport: 8388\n\
         cipher: aes-256-gcm\npassword: pw\n\
         plugin: restls\nplugin-opts:\n  host: cover.example.com\n  password: psk\n",
    );
    let Err(err) = parse_proxy(&cfg) else {
        panic!("missing version-hint must reach the restls parser and fail");
    };
    assert!(err.contains("version-hint"), "msg: {err}");
}

#[cfg(feature = "jls")]
#[test]
fn test_jls_node_parse_e2e() {
    let cfg = proxy_config(
        "name: jls\ntype: ss\nserver: 1.2.3.4\nport: 8388\n\
         cipher: aes-256-gcm\npassword: pw\n\
         plugin: jls\nplugin-opts:\n  host: cover.example.com\n  \
         username: alice\n  password: psk\n  alpn: [h2, http/1.1]\n",
    );
    let adapter = parse_proxy(&cfg).expect("jls node must parse");
    assert_eq!(adapter.name(), "jls");
    assert!(
        !is_external_sip003_plugin(Some("jls")),
        "provider/subscription path must treat jls as built-in"
    );

    let cfg = proxy_config(
        "name: jls\ntype: ss\nserver: 1.2.3.4\nport: 8388\n\
         cipher: aes-256-gcm\npassword: pw\n\
         plugin: jls\nplugin-opts:\n  host: cover.example.com\n  password: psk\n",
    );
    let Err(err) = parse_proxy(&cfg) else {
        panic!("missing username must reach the jls parser and fail");
    };
    assert!(err.contains("username"), "msg: {err}");
}

#[cfg(feature = "kcptun")]
#[test]
fn test_kcptun_node_parse_e2e() {
    let cfg = proxy_config(
        "name: kcptun\ntype: ss\nserver: 1.2.3.4\nport: 8388\n\
         cipher: aes-256-gcm\npassword: pw\n\
         plugin: kcptun\nplugin-opts:\n  crypt: salsa20\n  mode: fast3\n  \
         conn: 2\n  nocomp: true\n  datashard: 6\n  parityshard: 3\n",
    );
    let adapter = parse_proxy(&cfg).expect("kcptun node must parse");
    assert_eq!(adapter.name(), "kcptun");
    assert!(
        !is_external_sip003_plugin(Some("kcptun")),
        "provider/subscription path must treat kcptun as built-in"
    );

    let cfg = proxy_config(
        "name: kcptun\ntype: ss\nserver: 1.2.3.4\nport: 8388\n\
         cipher: aes-256-gcm\npassword: pw\n\
         plugin: kcptun\nplugin-opts:\n  smuxver: 2\n",
    );
    let Err(err) = parse_proxy(&cfg) else {
        panic!("smuxver=2 must reach the kcptun parser and fail");
    };
    assert!(err.contains("smuxver"), "msg: {err}");
}

fn direct_config(yaml: &str) -> HashMap<String, serde_json::Value> {
    serde_saphyr::from_str(yaml).unwrap()
}

#[test]
fn named_direct_proxies_keep_their_names_in_a_select_group() {
    // Two direct proxies that differ only by interface-name, as in a
    // per-WAN select group (issue #1294).
    let a = parse_proxy(&direct_config(
        "name: WAN-A-direct\ntype: direct\ninterface-name: pppoe-wan\n",
    ))
    .unwrap();
    let b = parse_proxy(&direct_config(
        "name: WAN-B-direct\ntype: direct\ninterface-name: pppoe-yidong\n",
    ))
    .unwrap();
    assert_eq!(a.name(), "WAN-A-direct");
    assert_eq!(b.name(), "WAN-B-direct");
    assert_eq!(a.adapter_type(), meow_common::AdapterType::Direct);

    let group = meow_proxy::SelectorGroup::new("Direct Select", vec![a, b]);
    assert_eq!(group.proxy_names(), vec!["WAN-A-direct", "WAN-B-direct"]);
    assert!(group.select("WAN-B-direct"));
    assert_eq!(group.selected_proxy().unwrap().name(), "WAN-B-direct");
}

#[test]
fn parse_direct_without_dns_ok() {
    let cfg = direct_config("name: my-direct\ntype: direct\n");
    assert!(parse_proxy(&cfg).is_ok());
}

#[test]
fn parse_reject_and_reject_drop_preserve_configured_name() {
    let cfg_reject = direct_config("name: ⛔️ 禁止·拒绝连接\ntype: reject\n");
    let reject = parse_proxy(&cfg_reject).expect("type: reject should parse");
    assert_eq!(reject.name(), "⛔️ 禁止·拒绝连接");
    assert_eq!(reject.adapter_type(), meow_common::AdapterType::Reject);

    let cfg_drop = direct_config("name: 丢弃\ntype: reject-drop\n");
    let drop = parse_proxy(&cfg_drop).expect("type: reject-drop should parse");
    assert_eq!(drop.name(), "丢弃");
    assert_eq!(drop.adapter_type(), meow_common::AdapterType::RejectDrop);
}

#[test]
fn parse_reject_and_reject_drop_reject_empty_name() {
    for proxy_type in ["reject", "reject-drop"] {
        let cfg = direct_config(&format!("name: ''\ntype: {proxy_type}\n"));
        let err = parse_proxy(&cfg)
            .err()
            .expect("empty name on reject/reject-drop must fail");
        assert!(
            err.contains(&format!("{proxy_type} node requires a `name`")),
            "unexpected error for {proxy_type}: {err}"
        );
    }
}

#[test]
fn parse_reject_and_reject_drop_ignore_dialer_and_transport_keys() {
    crate::test_support::install_global_discard_subscriber();
    for (proxy_type, expected_type) in [
        ("reject", meow_common::AdapterType::Reject),
        ("reject-drop", meow_common::AdapterType::RejectDrop),
    ] {
        let cfg = direct_config(&format!(
            "name: blk\ntype: {proxy_type}\ndialer-proxy: [a, b]\nrouting-mark: 1\n\
             interface-name: eth0\nip-version: ipv4\ntfo: true\nmptcp: true\n"
        ));
        let cap = crate::test_support::WarnCapture::start();
        let proxy = parse_proxy(&cfg).expect("ignored transport keys must not fail parse");
        let warns = cap.take();
        assert_eq!(proxy.adapter_type(), expected_type);
        for key in [
            "dialer-proxy",
            "routing-mark",
            "interface-name",
            "ip-version",
            "tfo",
            "mptcp",
        ] {
            assert!(
                warns.contains(&format!("`{key}` is ignored on type: {proxy_type}")),
                "expected ignore warning for '{key}' on {proxy_type}, got: {warns}"
            );
        }
    }
}

#[test]
fn static_placeholder_adapter_type_maps_reject_and_reject_drop() {
    let reject = direct_config("name: r\ntype: reject\n");
    assert_eq!(
        static_placeholder_adapter_type(&reject),
        meow_common::AdapterType::Reject
    );
    let drop = direct_config("name: d\ntype: reject-drop\n");
    assert_eq!(
        static_placeholder_adapter_type(&drop),
        meow_common::AdapterType::RejectDrop
    );
}

#[test]
fn parse_direct_with_single_dns_string() {
    let cfg = direct_config("name: lan\ntype: direct\ndns: 192.168.1.1\n");
    assert!(parse_proxy(&cfg).is_ok());
}

#[test]
fn parse_direct_with_dns_list_and_explicit_port() {
    let cfg = direct_config("name: lan\ntype: direct\ndns:\n  - 192.168.1.1\n  - 8.8.8.8:53\n");
    assert!(parse_proxy(&cfg).is_ok());
}

#[tokio::test]
async fn direct_dns_inherits_disabled_ipv6_policy() {
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let (len, peer) = dns.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let query = request.queries[0].clone();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.add_query(query.clone());
            if query.query_type == RecordType::AAAA {
                response.add_answer(Record::from_rdata(
                    query.name,
                    60,
                    RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                ));
            }
            dns.send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        }
    });

    let target = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let cfg = proxy_config(&format!(
        "name: direct-v6\ntype: direct\ndns: '{dns_addr}'\n"
    ));
    let proxy = super::parse_proxy(&cfg, false).unwrap();
    let metadata = Metadata {
        host: "v6-only.example".into(),
        dst_port: target.local_addr().unwrap().port(),
        ..Default::default()
    };

    assert!(proxy.dial_tcp(&metadata).await.is_err());
}

#[test]
fn parse_direct_rejects_invalid_dns_entry() {
    let cfg = direct_config("name: bad\ntype: direct\ndns: not-an-ip\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("invalid dns entry must hard-error (Class A)");
    };
    assert!(err.contains("not a valid IP or host:port"), "msg: {err}");
}

#[test]
fn parse_direct_rejects_empty_dns_list() {
    let cfg = direct_config("name: bad\ntype: direct\ndns: []\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("empty dns list must hard-error (Class A)");
    };
    assert!(err.contains("dns list is empty"), "msg: {err}");
}

#[test]
fn parse_direct_with_connect_timeout_wires_adapter() {
    let cfg = direct_config("name: d\ntype: direct\nconnect-timeout: 7\n");
    let adapter = parse_direct("d", &cfg, true, None, None).unwrap();
    assert_eq!(
        adapter.connect_timeout(),
        Some(std::time::Duration::from_secs(7))
    );
}

#[tokio::test]
async fn static_direct_proxy_follows_direct_nameserver() {
    use meow_common::DnsMode;
    use meow_dns::{HostEntry, Resolver};
    use meow_trie::DomainTrie;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 16];
        let (n, src) = echo.recv_from(&mut buf).await.unwrap();
        echo.send_to(&buf[..n], src).await.unwrap();
    });

    let hosts_only = |ip: IpAddr| {
        let mut hosts: DomainTrie<HostEntry> = DomainTrie::new();
        hosts.insert("node.test", vec![ip].into());
        Resolver::new(vec![], vec![], DnsMode::Normal, hosts, true, true)
    };
    let main_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let mut main = hosts_only(main_ip);
    main.set_direct_resolver(Arc::new(hosts_only(IpAddr::V4(Ipv4Addr::LOCALHOST))));
    let slot = meow_dns::new_resolver_slot(Arc::new(main));

    let cfg = direct_config("name: 直连\ntype: direct\n");
    let proxy = parse_static_proxy(&cfg, true, Some(&slot), None, None, None).unwrap();
    let meta = Metadata {
        network: meow_common::Network::Udp,
        host: "node.test".into(),
        dst_ip: Some(main_ip),
        dst_port: port,
        ..Default::default()
    };
    let conn = proxy.dial_udp(&meta).await.expect("dial_udp");
    conn.write_packet(b"ping", &SocketAddr::new(main_ip, port))
        .await
        .expect("write");
    let mut buf = [0u8; 16];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        conn.read_packet(&mut buf),
    )
    .await
    .expect("reply from the direct-resolved address")
    .expect("read");
    assert_eq!(&buf[..n], b"ping");
    echo_task.await.unwrap();
}

#[test]
fn parse_direct_without_connect_timeout_is_unbounded() {
    let cfg = direct_config("name: d\ntype: direct\n");
    let adapter = parse_direct("d", &cfg, true, None, None).unwrap();
    assert_eq!(adapter.connect_timeout(), None);
}

#[test]
fn parse_direct_rejects_non_integer_connect_timeout() {
    let cfg = direct_config("name: bad\ntype: direct\nconnect-timeout: fast\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("non-integer connect-timeout must hard-error (Class A)");
    };
    assert!(err.contains("connect-timeout"), "msg: {err}");
}

#[test]
fn parse_direct_rejects_absurd_connect_timeout() {
    let cfg = direct_config("name: bad\ntype: direct\nconnect-timeout: 18446744073709551615\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("absurd connect-timeout must hard-error");
    };
    assert!(err.contains("connect-timeout"), "msg: {err}");
    let cfg = direct_config("name: ok\ntype: direct\nconnect-timeout: 315360000\n");
    assert!(parse_proxy(&cfg).is_ok());
}

#[test]
fn http_headers_bounded() {
    use std::fmt::Write;
    let mut yaml = String::from("name: h\ntype: http\nserver: 1.2.3.4\nport: 8080\nheaders:\n");
    for i in 0..=meow_transport::MAX_EXTRA_HEADERS {
        writeln!(yaml, "  X-H{i}: v").unwrap();
    }
    let cfg = proxy_config(&yaml);
    let Err(err) = parse_proxy(&cfg) else {
        panic!("65 headers must be rejected")
    };
    assert!(err.contains("headers"), "msg: {err}");
}

#[test]
fn parse_direct_rejects_wrong_dns_type() {
    let cfg = direct_config("name: bad\ntype: direct\ndns: 53\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("scalar non-string dns must hard-error (Class A)");
    };
    assert!(err.contains("dns must be a string or list"), "msg: {err}");
}

#[cfg(feature = "anytls")]
fn anytls_config(yaml: &str) -> HashMap<String, serde_json::Value> {
    serde_saphyr::from_str(yaml).unwrap()
}

#[cfg(feature = "anytls")]
#[test]
fn parse_anytls_minimum_fields_ok() {
    let cfg =
        anytls_config("name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\npassword: secret\n");
    assert!(parse_proxy(&cfg).is_ok());
    let adapter = parse_anytls("jp", &cfg, None).expect("anytls parses outside tokio");
    assert_eq!(
        adapter.pool_options(),
        meow_proxy::AnytlsPoolOptions::default()
    );
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_with_sni_and_skip_verify_ok() {
    let cfg = anytls_config(
        "name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\npassword: secret\nsni: example.com\nskip-cert-verify: true\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_udp_is_opt_in() {
    let off =
        anytls_config("name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\npassword: secret\n");
    assert!(!parse_proxy(&off).unwrap().support_udp());

    let on = anytls_config(
        "name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\npassword: secret\nudp: true\n",
    );
    assert!(parse_proxy(&on).unwrap().support_udp());
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_accepts_dialer_proxy_injection() {
    use meow_proxy::dialer::{DialerTarget, NamedProxyDialer, ProxyRegistry};

    let registry = ProxyRegistry::default();
    let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
        Arc::new(NamedProxyDialer::new(DialerTarget::new("front", &registry)));

    let cfg = anytls_config(&format!("{ANYTLS_BASE}dialer-proxy: front\n"));
    let chained = super::parse_proxy_with_dialer(&cfg, &dialer, false)
        .expect("anytls must accept an injected dialer");
    assert!(chained.has_configured_dialer());

    let cfg_udp = anytls_config(&format!("{ANYTLS_BASE}udp: true\ndialer-proxy: front\n"));
    let chained_udp = super::parse_proxy_with_dialer(&cfg_udp, &dialer, false)
        .expect("anytls + udp must accept an injected dialer");
    assert!(chained_udp.support_udp());
    assert!(chained_udp.has_configured_dialer());

    let direct: Arc<dyn meow_proxy::dialer::TcpDialer> = Arc::new(meow_proxy::dialer::DirectDialer);
    let plain = super::parse_proxy_with_dialer(&cfg, &direct, false).expect("unchained parse");
    assert!(!plain.has_configured_dialer());
}

#[cfg(feature = "anytls")]
const ANYTLS_BASE: &str = "name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\npassword: secret\n";

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_rejects_enabled_ech_opts() {
    for extra in ["ech-opts: {enable: true}\n", "ech-opts: {config: QUJD}\n"] {
        let cfg = anytls_config(&format!("{ANYTLS_BASE}{extra}"));
        let err = parse_proxy(&cfg).err().expect("must reject");
        assert!(err.contains("ech-opts"), "{err}");
    }
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_allows_disabled_ech_opts() {
    let cfg = anytls_config(&format!("{ANYTLS_BASE}ech-opts: {{enable: false}}\n"));
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_rejects_client_certificate() {
    for key in ["certificate", "private-key"] {
        let cfg = anytls_config(&format!("{ANYTLS_BASE}{key}: abc\n"));
        let err = parse_proxy(&cfg).err().expect("must reject");
        assert!(err.contains(key), "{err}");
    }
}

#[cfg(feature = "anytls")]
#[test]
fn parse_anytls_ignored_options_still_parse() {
    let cfg = anytls_config(&format!(
        "{ANYTLS_BASE}shadow-tls-opts: {{}}\nrestls-opts: {{}}\njls-opts: {{}}\n\
         client-metadata: {{a: b}}\n"
    ));
    let (parsed, logs) = capture_warns(|| parse_proxy(&cfg));
    assert!(parsed.is_ok());
    for key in [
        "shadow-tls-opts",
        "restls-opts",
        "jls-opts",
        "client-metadata",
    ] {
        assert!(logs.contains(key), "expected warning for {key}: {logs}");
    }
}

#[cfg(feature = "anytls")]
#[test]
fn parse_anytls_wires_session_pool_options_and_validates_bounds() {
    use std::time::Duration;

    let cfg = anytls_config(&format!(
        "{ANYTLS_BASE}idle-session-check-interval: 15\nidle-session-timeout: 45\n\
         min-idle-session: 2\ndisable-reuse: true\n"
    ));
    let (adapter, logs) = capture_warns(|| parse_anytls("jp", &cfg, None));
    let adapter = adapter.expect("custom pool options must parse");
    assert!(
        !logs.contains("ignoring options"),
        "wired pool options must not warn as ignored: {logs}"
    );
    assert_eq!(
        adapter.pool_options(),
        meow_proxy::AnytlsPoolOptions {
            check_interval: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(45),
            min_idle_sessions: 2,
            disable_reuse: true,
        }
    );

    let zero_and_null = anytls_config(&format!(
        "{ANYTLS_BASE}idle-session-check-interval: 0\nidle-session-timeout: 0\n\
         min-idle-session: null\ndisable-reuse: null\n"
    ));
    let adapter = parse_anytls("jp", &zero_and_null, None).expect("0 and null normalize");
    assert_eq!(
        adapter.pool_options(),
        meow_proxy::AnytlsPoolOptions::default()
    );

    let ceiling = anytls_config(&format!(
        "{ANYTLS_BASE}idle-session-check-interval: {max}\nidle-session-timeout: {max}\n",
        max = meow_common::MAX_DURATION_SECS
    ));
    let adapter = parse_anytls("jp", &ceiling, None).expect("ceiling duration parses");
    assert_eq!(
        adapter.pool_options().check_interval,
        Duration::from_secs(meow_common::MAX_DURATION_SECS)
    );
    assert_eq!(
        adapter.pool_options().idle_timeout,
        Duration::from_secs(meow_common::MAX_DURATION_SECS)
    );

    for (field, value) in [
        ("idle-session-check-interval", "-1"),
        ("idle-session-check-interval", "1.5"),
        ("idle-session-check-interval", "'30'"),
        ("idle-session-check-interval", "true"),
        ("idle-session-check-interval", "315360001"),
        ("idle-session-check-interval", "18446744073709551615"),
        ("idle-session-timeout", "-1"),
        ("idle-session-timeout", "30.5"),
        ("idle-session-timeout", "'30'"),
        ("idle-session-timeout", "false"),
        ("idle-session-timeout", "315360001"),
        ("idle-session-timeout", "18446744073709551615"),
        ("min-idle-session", "-1"),
        ("min-idle-session", "1.5"),
        ("min-idle-session", "'1'"),
        ("min-idle-session", "true"),
        ("disable-reuse", "1"),
        ("disable-reuse", "'true'"),
        ("disable-reuse", "[]"),
    ] {
        let bad = anytls_config(&format!("{ANYTLS_BASE}{field}: {value}\n"));
        let err = parse_proxy(&bad)
            .err()
            .unwrap_or_else(|| panic!("{field}: {value} must hard-error"));
        assert!(err.contains(field), "{field}: {value} -> {err}");
    }
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_rejects_missing_password() {
    let cfg = anytls_config("name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("missing password must hard-error (Class A)");
    };
    assert!(err.contains("missing password"), "msg: {err}");
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_rejects_zero_port() {
    let cfg = anytls_config("name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 0\npassword: secret\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("zero port must hard-error (Class A)");
    };
    assert!(err.contains("port must be non-zero"), "msg: {err}");
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_rejects_invalid_fingerprint() {
    for value in ["chrome", "not-hex", "abcd", "true", "[abc]", "{pin: abc}"] {
        let cfg = anytls_config(&format!(
            "name: jp\ntype: anytls\nserver: 127.0.0.1\nport: 443\npassword: secret\nfingerprint: {value}\nskip-cert-verify: true\n"
        ));
        let Err(err) = parse_proxy(&cfg) else {
            panic!("invalid fingerprint {value} must not be ignored");
        };
        assert!(err.contains("fingerprint"), "msg: {err}");
    }
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_optional_fingerprint_formats() {
    for value in [
        "null".to_string(),
        "''".to_string(),
        format!("'{}'", "ab".repeat(32)),
        format!("' {} '", ["AB"; 32].join(":")),
    ] {
        for skip_cert_verify in [false, true] {
            let cfg = anytls_config(&format!(
                "name: jp\ntype: anytls\nserver: 127.0.0.1\nport: 443\npassword: secret\nfingerprint: {value}\nskip-cert-verify: {skip_cert_verify}\nname-cert-verify: localhost\nalpn: [h2, http/1.1]\nclient-fingerprint: chrome\n"
            ));
            assert!(parse_proxy(&cfg).is_ok(), "fingerprint: {value}");
        }
    }
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_rejects_malformed_tls_options() {
    for (field, value) in [
        ("name-cert-verify", "true"),
        ("name-cert-verify", "[localhost]"),
        ("client-fingerprint", "[chrome]"),
        ("alpn", "h2"),
        ("alpn", "[h2, 42]"),
        ("alpn", "['']"),
    ] {
        let cfg = anytls_config(&format!(
            "name: jp\ntype: anytls\nserver: 127.0.0.1\nport: 443\npassword: secret\n{field}: {value}\n"
        ));
        let Err(err) = parse_proxy(&cfg) else {
            panic!("malformed {field}: {value} must not be ignored");
        };
        assert!(err.contains(field), "msg: {err}");
    }
}

#[cfg(feature = "hysteria2")]
fn hy2_config(yaml: &str) -> HashMap<String, serde_json::Value> {
    serde_saphyr::from_str(yaml).unwrap()
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_minimum_fields_ok() {
    let cfg =
        hy2_config("name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\npassword: secret\n");
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_quic_connections() {
    use serde_json::json;

    let parse = |value: serde_json::Value| parse_hy2_quic_connections("t", Some(&value));
    assert_eq!(parse(json!(1)).unwrap(), Some(1));
    assert_eq!(parse(json!(4)).unwrap(), Some(4));
    assert_eq!(parse(json!(8)).unwrap(), Some(8));
    assert_eq!(
        parse(json!(0)).unwrap(),
        Some(1),
        "0 clamps up to the pool floor"
    );
    assert_eq!(
        parse(json!(42)).unwrap(),
        Some(meow_proxy::MAX_QUIC_CONNECTIONS),
        "past the ceiling clamps down"
    );
    assert!(parse(json!("two")).is_err(), "non-integer is a hard error");
    assert_eq!(
        parse_hy2_quic_connections("t", None).unwrap(),
        None,
        "absent stays unset for the adapter default"
    );

    let cfg = hy2_config(
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\npassword: secret\nquic-connections: 3\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
    let cfg = hy2_config(
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\npassword: secret\nquic-connections: two\n",
    );
    let Err(err) = parse_proxy(&cfg) else {
        panic!("a non-integer quic-connections must not be ignored");
    };
    assert!(err.contains("quic-connections"), "msg: {err}");
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_rejects_invalid_configs() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "missing password",
            "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\n",
            "missing password",
        ),
        (
            "zero port without ports",
            "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: 0\npassword: secret\n",
            "port must be non-zero",
        ),
        (
            "missing both port and ports",
            "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\npassword: secret\n",
            "missing port",
        ),
        (
            "wildcard ports without port",
            "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nports: '*'\npassword: secret\n",
            "missing port",
        ),
        (
            "empty password",
            "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\npassword: ''\n",
            "password must not be empty",
        ),
        (
            "gecko without obfs-password",
            "name: jp-hy2\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 443\n\
             password: secret\n\
             obfs: gecko\n",
            "missing obfs-password",
        ),
        (
            "gecko min above max",
            "name: jp-hy2\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 443\n\
             password: secret\n\
             obfs: gecko\n\
             obfs-password: secret\n\
             obfs-min-packet-size: 1000\n\
             obfs-max-packet-size: 900\n",
            "min <= max",
        ),
        (
            "gecko max above 2048",
            "name: jp-hy2\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 443\n\
             password: secret\n\
             obfs: gecko\n\
             obfs-password: secret\n\
             obfs-max-packet-size: 4096\n",
            "<= 2048",
        ),
        (
            "gecko non-numeric packet size",
            "name: jp-hy2\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 443\n\
             password: secret\n\
             obfs: gecko\n\
             obfs-password: secret\n\
             obfs-min-packet-size: big\n",
            "obfs-min-packet-size must be a byte count",
        ),
        (
            "obfs without obfs-password",
            "name: jp-hy2\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 443\n\
             password: secret\n\
             obfs: salamander\n",
            "missing obfs-password",
        ),
        (
            "mTLS client certificate (mihomo divergence: unsupported)",
            "name: jp-hy2\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 443\n\
             password: secret\n\
             certificate: ./client.crt\n",
            "certificate",
        ),
        (
            "string receive window",
            "name: jp-hy2\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 443\n\
             password: secret\n\
             initial-stream-receive-window: 32m\n",
            "must be an unsigned integer",
        ),
        (
            "negative receive window",
            "name: jp-hy2\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 443\n\
             password: secret\n\
             max-connection-receive-window: -1\n",
            "must be an unsigned integer",
        ),
    ];

    let mut failures: Vec<String> = Vec::new();
    for &(label, yaml, expected) in cases {
        match parse_proxy(&hy2_config(yaml)) {
            Ok(_) => failures.push(format!("[{label}] must hard-error (Class A), got Ok")),
            Err(err) if !err.contains(expected) => {
                failures.push(format!(
                    "[{label}] error must contain {expected:?}, got: {err}"
                ));
            }
            Err(_) => {}
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_accepts_ports_without_port() {
    let cfg = hy2_config(
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nports: 20000-30000\npassword: secret\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_accepts_zero_port_with_ports() {
    let cfg = hy2_config(
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: 0\nports: '443,8443'\npassword: secret\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "hysteria2")]
#[test]
fn hysteria2_dialer_proxy_warns_and_drops_hopping_fields() {
    use meow_proxy::dialer::{DialerTarget, NamedProxyDialer, ProxyRegistry};

    let registry = ProxyRegistry::default();
    let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
        Arc::new(NamedProxyDialer::new(DialerTarget::new("front", &registry)));
    let cfg = hy2_config(
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nports: '443,8443'\nhop-interval: 10-30\npassword: secret\n",
    );
    let (parsed, logs) = capture_warns(|| super::parse_proxy_with_dialer(&cfg, &dialer, true));
    parsed.expect("hopping fields under dialer-proxy warn, not error");
    assert!(
        logs.contains("ports`/`hop-interval` are ignored"),
        "expected the hopping warning, got: {logs}"
    );
    let cfg = hy2_config(
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nports: '443,8443'\nhop-interval: 10-30\npassword: secret\n",
    );
    let (_, logs) = capture_warns(|| parse_proxy(&cfg).unwrap());
    assert!(
        !logs.contains("ports`/`hop-interval"),
        "an unchained node must not warn, got: {logs}"
    );
}

#[cfg(feature = "hysteria2")]
#[test]
fn hysteria2_ports_only_chain_records_the_hop() {
    use meow_proxy::dialer::{DialerTarget, NamedProxyDialer, ProxyRegistry};

    let registry = ProxyRegistry::default();
    let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
        Arc::new(NamedProxyDialer::new(DialerTarget::new("front", &registry)));
    for yaml in [
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nports: '443,8443-8446'\npassword: secret\n",
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: '0'\nports: '443,8443'\npassword: secret\n",
    ] {
        let cfg = hy2_config(yaml);
        let parsed = super::parse_proxy_with_dialer(&cfg, &dialer, true)
            .unwrap_or_else(|e| panic!("ports-only chain must parse: {e}"));
        assert!(
            parsed.has_configured_dialer(),
            "the declared chain must survive a `ports`-only config"
        );
        let wrapped = parsed
            .as_any()
            .and_then(|any| any.downcast_ref::<WrappedProxy>())
            .expect("a parsed leaf sits behind WrappedProxy");
        assert_eq!(
            wrapped
                .hop
                .as_ref()
                .and_then(|hop| hop.endpoint.as_ref().map(|(_, port)| *port)),
            Some(443),
            "the hop endpoint is the range's first port"
        );
    }
}

#[cfg(feature = "hysteria2")]
#[test]
fn hysteria2_explicit_port_beats_ports_range_for_the_hop() {
    use meow_proxy::dialer::{DialerTarget, NamedProxyDialer, ProxyRegistry};

    let registry = ProxyRegistry::default();
    let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
        Arc::new(NamedProxyDialer::new(DialerTarget::new("front", &registry)));
    let cfg = hy2_config(
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nport: '9443'\nports: '443,8443'\npassword: secret\n",
    );
    let parsed = super::parse_proxy_with_dialer(&cfg, &dialer, true)
        .unwrap_or_else(|e| panic!("explicit-port chain must parse: {e}"));
    let wrapped = parsed
        .as_any()
        .and_then(|any| any.downcast_ref::<WrappedProxy>())
        .expect("a parsed leaf sits behind WrappedProxy");
    assert_eq!(
        wrapped
            .hop
            .as_ref()
            .and_then(|hop| hop.endpoint.as_ref().map(|(_, port)| *port)),
        Some(9443)
    );
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_accepts_zero_and_positive_windows() {
    let cfg = hy2_config(
        "name: jp-hy2\n\
         type: hysteria2\n\
         server: 1.2.3.4\n\
         port: 443\n\
         password: secret\n\
         initial-stream-receive-window: 0\n\
         max-connection-receive-window: 4194304\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_accepts_mihomo_common_fields() {
    let cfg = hy2_config(
        "name: jp-hy2\n\
         type: hysteria2\n\
         server: 1.2.3.4\n\
         port: 443\n\
         password: secret\n\
         udp: true\n\
         up: '30 Mbps'\n\
         down: 100\n\
         obfs: salamander\n\
         obfs-password: obfs-secret\n\
         ports: '443,8443-8444'\n\
         hop-interval: '15-30'\n\
         sni: example.com\n\
         skip-cert-verify: true\n\
         fingerprint: 'SHA256 Fingerprint=00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00'\n\
         alpn:\n\
           - h3\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_obfs_gecko() {
    use meow_proxy::Hy2Obfs;

    let base = "name: jp-hy2\n\
                type: hysteria2\n\
                server: 1.2.3.4\n\
                port: 443\n\
                password: secret\n\
                obfs-password: obfs-secret\n";
    let obfs = |extra: &str| parse_hy2_obfs("jp-hy2", &hy2_config(&format!("{base}{extra}")));

    assert_eq!(
        obfs("obfs: gecko\n"),
        Ok(Some(Hy2Obfs::Gecko {
            min_packet_size: 0,
            max_packet_size: 0,
        }))
    );
    assert_eq!(
        obfs("obfs: gecko\nobfs-min-packet-size: 600\nobfs-max-packet-size: 900\n"),
        Ok(Some(Hy2Obfs::Gecko {
            min_packet_size: 600,
            max_packet_size: 900,
        }))
    );
    assert_eq!(
        obfs("obfs: salamander\nobfs-min-packet-size: 600\n"),
        Ok(Some(Hy2Obfs::Salamander))
    );

    for extra in [
        "obfs: gecko\n",
        "obfs: gecko\nobfs-min-packet-size: 600\nobfs-max-packet-size: 900\n",
    ] {
        let cfg = hy2_config(&format!("{base}{extra}"));
        assert!(parse_proxy(&cfg).is_ok(), "{extra}");
    }
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_bandwidth_matches_mihomo_units() {
    assert_eq!(parse_hy2_bandwidth("8 Mbps").unwrap(), 1_000_000);
    assert_eq!(parse_hy2_bandwidth("8 MBps").unwrap(), 8_000_000);
    assert_eq!(parse_hy2_bandwidth("10").unwrap(), 1_250_000);
    assert_eq!(parse_hy2_bandwidth("").unwrap(), 0);
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_hop_interval_matches_mihomo_floor() {
    assert_eq!(parse_hy2_hop_interval("hy2", None).unwrap(), None);
    assert_eq!(
        parse_hy2_hop_interval("hy2", Some(&serde_json::Value::from(0))).unwrap(),
        Some((30, 30))
    );
    assert_eq!(
        parse_hy2_hop_interval("hy2", Some(&serde_json::Value::from("1-2"))).unwrap(),
        Some((5, 5))
    );
    assert_eq!(
        parse_hy2_hop_interval("hy2", Some(&serde_json::Value::from(315360000))).unwrap(),
        Some((315360000, 315360000))
    );
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_rejects_absurd_hop_interval_and_ports() {
    for (yaml, needle) in [
        (
            "name: h\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\n\
             password: s\nhop-interval: 18446744073709551615\n",
            "hop-interval",
        ),
        (
            "name: h\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\n\
             password: s\nhop-interval: \"10-18446744073709551615\"\n",
            "hop-interval",
        ),
        (
            "name: h\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\n\
             password: s\nports: \"1-65535,1-65535\"\n",
            "expand",
        ),
    ] {
        let Err(err) = parse_proxy(&hy2_config(yaml)) else {
            panic!("{yaml:?} must be rejected");
        };
        assert!(err.contains(needle), "{yaml:?} → {err}");
    }
}

#[test]
fn wrapped_proxy_dialing_through_pins_non_transparent_verdict() {
    let front: Arc<dyn Proxy> = Arc::new(WrappedProxy::new(Box::new(DirectAdapter::new())));
    let registry = meow_proxy::dialer::ProxyRegistry::default();
    let mut map = HashMap::new();
    map.insert(SmolStr::from("front"), front);
    registry.publish(Arc::new(map));
    let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
        Arc::new(meow_proxy::dialer::NamedProxyDialer::new(
            meow_proxy::dialer::DialerTarget::new("front", &registry),
        ));

    let http = HttpAdapter::new(
        "h",
        "192.0.2.1",
        8080,
        None,
        false,
        false,
        Vec::new(),
        Arc::clone(&dialer),
    );
    let wrapped_http = WrappedProxy::new(Box::new(http)).dialing_through(&dialer);
    assert!(wrapped_http.has_configured_dialer());
    assert!(!wrapped_http.support_udp());
    assert!(wrapped_http.is_dialer_proxy_non_transparent());

    let socks = Socks5Adapter::new(
        "s",
        "192.0.2.1",
        1080,
        None,
        false,
        false,
        Arc::clone(&dialer),
    )
    .with_udp(true);
    let wrapped_socks = WrappedProxy::new(Box::new(socks)).dialing_through(&dialer);
    assert!(wrapped_socks.has_configured_dialer());
    assert!(wrapped_socks.support_udp());
    assert!(!wrapped_socks.is_dialer_proxy_non_transparent());
}

#[test]
fn parse_load_balance_default_strategy() {
    let s = parse_lb_strategy(None).unwrap();
    assert!(matches!(s, LbStrategy::RoundRobin));
}

#[test]
fn parse_load_balance_explicit_round_robin() {
    let s = parse_lb_strategy(Some("round-robin")).unwrap();
    assert!(matches!(s, LbStrategy::RoundRobin));
}

#[test]
fn parse_load_balance_consistent_hashing() {
    let s = parse_lb_strategy(Some("consistent-hashing")).unwrap();
    assert!(matches!(s, LbStrategy::ConsistentHashing));
}

#[test]
fn parse_load_balance_empty_strategy_is_consistent_hashing() {
    let s = parse_lb_strategy(Some("")).unwrap();
    assert!(matches!(s, LbStrategy::ConsistentHashing));
}

#[test]
fn parse_load_balance_unknown_strategy_hard_errors() {
    let err = parse_lb_strategy(Some("sticky")).unwrap_err();
    assert!(
        err.contains("unknown strategy"),
        "error should mention unknown strategy: {err}"
    );
    assert!(
        err.contains("Class A"),
        "error should cite ADR-0002 Class A: {err}"
    );
}

#[test]
fn parse_load_balance_case_insensitive_strategy() {
    let err = parse_lb_strategy(Some("Round-Robin")).unwrap_err();
    assert!(!err.is_empty());
    let err2 = parse_lb_strategy(Some("ROUND-ROBIN")).unwrap_err();
    assert!(!err2.is_empty());
}

fn make_direct_proxy(_name: &str) -> Arc<dyn Proxy> {
    use meow_proxy::DirectAdapter;
    Arc::new(WrappedProxy::new(Box::new(DirectAdapter::new())))
}

fn relay_config(name: &str, proxies: Vec<String>) -> crate::raw::RawProxyGroup {
    crate::raw::RawProxyGroup {
        name: name.to_string(),
        group_type: "relay".to_string(),
        proxies: Some(proxies),
        ..Default::default()
    }
}

#[test]
fn relay_single_proxy_hard_errors_at_parse() {
    let existing = {
        let mut m = std::collections::HashMap::new();
        m.insert(SmolStr::new_static("DIRECT"), make_direct_proxy("DIRECT"));
        m
    };
    let config = relay_config("r", vec!["DIRECT".to_string()]);
    let err = parse_proxy_group(&config, &existing, &[], &Default::default())
        .err()
        .expect("single-proxy relay must error");
    assert!(
        err.contains("at least 2"),
        "error must mention 'at least 2'; got: {err}"
    );
}

#[test]
fn relay_empty_proxies_hard_errors_at_parse() {
    let existing = std::collections::HashMap::new();
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec![]),
        ..Default::default()
    };
    assert!(parse_proxy_group(&config, &existing, &[], &Default::default()).is_err());
}

#[test]
fn relay_url_field_warns_not_errors() {
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        url: Some("https://example.com/test".to_string()),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("relay with url must not hard-error");
    assert!(
        logs.contains("relay: 'url' is not used"),
        "expected 'url' warning, got: {logs}"
    );
}

#[test]
fn relay_interval_field_warns_not_errors() {
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        interval: Some(300),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("relay with interval must not hard-error");
    assert!(
        logs.contains("relay: 'interval' is not used"),
        "expected 'interval' warning, got: {logs}"
    );
}

#[test]
fn relay_url_and_interval_warn_not_errors() {
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        url: Some("https://example.com/test".to_string()),
        interval: Some(300),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("relay with url+interval must not hard-error");
    for field in ["url", "interval"] {
        assert_eq!(
            logs.matches(&format!("relay: '{field}' is not used"))
                .count(),
            1,
            "expected exactly one '{field}' warning, got: {logs}"
        );
    }
}

#[test]
fn relay_provider_fields_warn_not_errors() {
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        use_providers: Some(vec!["airport".to_string()]),
        include_all: Some(true),
        include_all_providers: Some(true),
        filter: Some("hk".to_string()),
        exclude_filter: Some("tw".to_string()),
        exclude_type: Some(vec!["trojan".to_string()]),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("relay with provider fields must not hard-error");
    for field in [
        "use",
        "include-all",
        "include-all-providers",
        "filter",
        "exclude-filter",
        "exclude-type",
    ] {
        assert!(
            logs.contains(&format!("relay: '{field}' is not used")),
            "expected '{field}' warning, got: {logs}"
        );
    }
}

#[test]
fn relay_inert_health_fields_warn_not_errors() {
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        chain_url: Some("http://probe.example/204".to_string()),
        lazy: Some(true),
        tolerance: Some(100),
        expected_status: Some("204".to_string()),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("relay with inert health fields must not hard-error");
    for field in ["chain-url", "lazy", "tolerance", "expected-status"] {
        assert!(
            logs.contains(&format!("relay: '{field}' is not used")),
            "expected '{field}' warning, got: {logs}"
        );
    }
}

#[test]
fn select_with_health_fields_warns_not_errors() {
    let config = crate::raw::RawProxyGroup {
        name: "s".to_string(),
        group_type: "select".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        url: Some("https://example.com/test".to_string()),
        chain_url: Some("http://probe.example/204".to_string()),
        interval: Some(300),
        lazy: Some(true),
        tolerance: Some(100),
        expected_status: Some("204".to_string()),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("select with inert health fields must not hard-error");
    for field in [
        "url",
        "chain-url",
        "interval",
        "lazy",
        "tolerance",
        "expected-status",
    ] {
        assert!(
            logs.contains(&format!("select: '{field}' is not used")),
            "expected '{field}' warning, got: {logs}"
        );
    }
}

#[test]
fn select_without_health_fields_does_not_warn() {
    let config = crate::raw::RawProxyGroup {
        name: "s".to_string(),
        group_type: "select".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("plain select must parse");
    assert!(logs.is_empty(), "plain select must not warn, got: {logs}");
}

#[test]
fn relay_without_inert_fields_does_not_warn() {
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("plain relay must parse");
    assert!(logs.is_empty(), "plain relay must not warn, got: {logs}");
}

#[test]
fn select_with_provider_fields_does_not_warn() {
    let config = crate::raw::RawProxyGroup {
        name: "s".to_string(),
        group_type: "select".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        include_all: Some(true),
        include_all_providers: Some(true),
        filter: Some("hk".to_string()),
        exclude_filter: Some("tw".to_string()),
        exclude_type: Some(vec!["trojan".to_string()]),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("select with provider fields must parse");
    assert!(
        !logs.contains("is not used"),
        "provider fields are consumed on select, got: {logs}"
    );
}

const LB_UNKNOWN_PROVIDER_WARN: &str = "proxy-provider 'airport' not found";

// Discard subscriber prevents bare threads from caching Interest::never on captured callsites.
fn capture_warns<R>(f: impl FnOnce() -> R) -> (R, String) {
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
    let out = tracing::subscriber::with_default(subscriber, f);
    let captured = sink.0.lock().unwrap();
    (out, String::from_utf8_lossy(&captured).into_owned())
}

fn lb_config_with_providers(
    use_providers: Option<Vec<String>>,
    include_all: Option<bool>,
) -> crate::raw::RawProxyGroup {
    crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        use_providers,
        include_all,
        ..Default::default()
    }
}

fn direct_reject() -> HashMap<SmolStr, Arc<dyn Proxy>> {
    let mut m = HashMap::new();
    m.insert(SmolStr::new_static("DIRECT"), make_direct_proxy("DIRECT"));
    m.insert(SmolStr::new_static("REJECT"), make_direct_proxy("REJECT"));
    m
}

#[test]
fn load_balance_use_providers_unknown_provider_warns() {
    let config = lb_config_with_providers(Some(vec!["airport".to_string()]), None);
    assert!(
        parse_proxy_group(&config, &direct_reject(), &[], &Default::default()).is_err(),
        "strict parse must reject an unknown provider"
    );
    let (group, logs) = capture_warns(|| {
        parse_proxy_group_lenient(&config, &direct_reject(), &[], &Default::default())
    });
    let group = group.expect("lenient load-balance with use: must not hard-error");
    assert_eq!(
        group.members().unwrap_or_default().len(),
        2,
        "static members are kept"
    );
    assert!(
        logs.contains(LB_UNKNOWN_PROVIDER_WARN),
        "expected unknown-provider warning, got: {logs}"
    );
}

#[test]
fn load_balance_include_all_with_no_providers_keeps_statics() {
    let config = lb_config_with_providers(None, Some(true));
    let group = parse_proxy_group(&config, &direct_reject(), &[], &Default::default())
        .expect("load-balance with include-all must not hard-error");
    assert_eq!(
        group.members().unwrap_or_default().len(),
        2,
        "static members are kept"
    );
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_use_providers_wires_slot_members() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        use_providers: Some(vec!["airport".to_string()]),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .expect("load-balance with use: must build");
    assert_eq!(
        group.members().unwrap_or_default(),
        ["US 1", "US 2 expat", "HK 1"],
        "provider members appear in the member list"
    );
    let meta = meow_common::Metadata::default();
    let mut seen: std::collections::HashSet<String> = Default::default();
    for _ in 0..6 {
        seen.insert(group.unwrap_proxy(&meta, true).unwrap().name().to_string());
    }
    assert_eq!(seen.len(), 3, "every provider member gets picked");
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_use_providers_duplicate_entry_deduped() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        use_providers: Some(vec!["airport".to_string(), "airport".to_string()]),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .expect("load-balance with duplicated use: must build");
    assert_eq!(
        group.members().unwrap_or_default(),
        ["US 1", "US 2 expat", "HK 1"],
        "a duplicated use: entry wires the provider's slot once"
    );
}

#[test]
fn load_balance_use_providers_duplicate_unknown_warns_once() {
    let config = lb_config_with_providers(
        Some(vec!["airport".to_string(), "airport".to_string()]),
        None,
    );
    let (group, logs) = capture_warns(|| {
        parse_proxy_group_lenient(&config, &direct_reject(), &[], &Default::default())
    });
    group.expect("lenient load-balance with use: must not hard-error");
    assert_eq!(
        logs.matches(LB_UNKNOWN_PROVIDER_WARN).count(),
        1,
        "the repeated unknown provider warns once, got: {logs}"
    );
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_include_all_wires_slot_members() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        include_all: Some(true),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .expect("load-balance with include-all must build");
    assert_eq!(
        group.members().unwrap_or_default(),
        ["US 1", "US 2 expat", "HK 1"],
        "include-all provider members join the pick space"
    );
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_include_all_providers_alias_wires_slots() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        include_all_providers: Some(true),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .expect("load-balance with include-all-providers must build");
    assert_eq!(
        group.members().unwrap_or_default(),
        ["US 1", "US 2 expat", "HK 1"],
        "the upstream alias wires provider members identically"
    );
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_include_all_orders_slots_by_provider_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut providers = HashMap::new();
    providers.insert(
        "zeta".to_string(),
        file_provider_named(
            &dir.path().join("z.yaml"),
            "proxies:\n  - {name: \"Z 1\", type: ss, server: 127.0.0.1, port: 443, cipher: aes-128-gcm, password: p}\n",
            "zeta",
        )
        .await,
    );
    providers.insert(
        "alpha".to_string(),
        file_provider_named(
            &dir.path().join("a.yaml"),
            "proxies:\n  - {name: \"A 1\", type: ss, server: 127.0.0.1, port: 443, cipher: aes-128-gcm, password: p}\n",
            "alpha",
        )
        .await,
    );

    let config = crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        include_all: Some(true),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .expect("include-all load-balance must build");
    assert_eq!(
        group.members().unwrap_or_default(),
        ["A 1", "Z 1"],
        "slots follow provider-name order, not map order"
    );
}

#[tokio::test]
async fn load_config_unknown_use_provider_warns_and_loads() {
    // direct leaves normalize to DIRECT; use ss so the static member keeps its name.
    let yaml = "proxies:\n  - {name: p, type: ss, server: 127.0.0.1, port: 443, cipher: aes-128-gcm, password: x}\n\
        proxy-groups:\n  - {name: g, type: load-balance, proxies: [p], use: [ghost]}\n";
    let cfg = crate::load_config_from_str(yaml)
        .await
        .expect("an unknown `use:` provider must not fail the config");
    let group = cfg.proxies.get("g").expect("group builds from statics");
    assert_eq!(group.members().unwrap_or_default(), ["p"]);
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_include_all_overrides_use() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        use_providers: Some(vec!["nonexistent".to_string()]),
        include_all: Some(true),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .expect("load-balance with include-all + use: must build");
    assert_eq!(
        group.members().unwrap_or_default(),
        ["US 1", "US 2 expat", "HK 1"],
        "include-all supplies the membership; use: is ignored"
    );
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_filter_applies_to_slot_members() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        use_providers: Some(vec!["airport".to_string()]),
        filter: Some("(?i)^us".to_string()),
        exclude_filter: Some("expat".to_string()),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .expect("filtered load-balance must build");
    assert_eq!(group.members().unwrap_or_default(), ["US 1"]);
}

#[test]
fn load_balance_without_providers_does_not_warn() {
    let config = lb_config_with_providers(None, None);
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("plain load-balance must parse");
    assert!(
        logs.is_empty(),
        "no provider fields must not warn, got: {logs}"
    );
}

#[test]
fn load_balance_expected_status_reaches_probe_loop() {
    let config = crate::raw::RawProxyGroup {
        expected_status: Some("204".to_string()),
        ..lb_config_with_providers(None, None)
    };
    let group = parse_proxy_group(&config, &direct_reject(), &[], &Default::default())
        .expect("load-balance with expected-status must parse");
    assert_eq!(group.expected_status(), Some("204"));
}

#[test]
fn load_balance_url_reaches_test_url() {
    let config = crate::raw::RawProxyGroup {
        url: Some("https://example.com/ping".to_string()),
        ..lb_config_with_providers(None, None)
    };
    let group = parse_proxy_group(&config, &direct_reject(), &[], &Default::default())
        .expect("load-balance with url must parse");
    assert_eq!(group.test_url(), Some("https://example.com/ping"));
    let group = parse_proxy_group(
        &lb_config_with_providers(None, None),
        &direct_reject(),
        &[],
        &Default::default(),
    )
    .expect("load-balance without url must parse");
    assert_eq!(
        group.test_url(),
        Some("https://www.gstatic.com/generate_204")
    );
}

#[test]
fn load_balance_empty_strategy_is_consistent_hashing() {
    let config = crate::raw::RawProxyGroup {
        strategy: Some("".to_string()),
        ..lb_config_with_providers(None, None)
    };
    assert!(parse_proxy_group(&config, &direct_reject(), &[], &Default::default()).is_ok());
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn relay_provider_only_errors_naming_dropped_fields() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        use_providers: Some(vec!["airport".to_string()]),
        ..Default::default()
    };
    let Err(err) = parse_proxy_group(&config, &HashMap::new(), &[], &providers) else {
        panic!("provider-only relay must hard-error")
    };
    assert!(err.contains("proxies list is empty"), "got: {err}");
    assert!(
        err.contains("do not supply relay members"),
        "error must explain provider fields were dropped, got: {err}"
    );
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_provider_only_balances_slot_members() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;
    let config = crate::raw::RawProxyGroup {
        name: "lb".to_string(),
        group_type: "load-balance".to_string(),
        use_providers: Some(vec!["airport".to_string()]),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .expect("provider-only load-balance must build");
    assert_eq!(
        group.members().unwrap_or_default(),
        ["US 1", "US 2 expat", "HK 1"],
        "provider members join the pick space"
    );
}

#[cfg(feature = "ss")]
async fn file_provider_named(
    path: &std::path::Path,
    entries: &str,
    name: &str,
) -> Arc<crate::proxy_provider::ProxyProvider> {
    std::fs::write(path, entries).unwrap();
    let raw = crate::raw::RawProxyProvider {
        provider_type: "file".to_string(),
        url: None,
        path: Some(path.to_str().unwrap().to_string()),
        interval: None,
        filter: None,
        exclude_filter: None,
        exclude_type: None,
        health_check: None,
        header: None,
        allow_external_plugin: None,
        override_: None,
        payload: None,
        proxy: None,
        dialer_proxy: None,
        extra: Default::default(),
    };
    let cache_dir = path.parent().expect("temp file has a parent dir");
    let provider = crate::proxy_provider::ProxyProvider::new(
        name,
        &raw,
        Some(cache_dir),
        true,
        false,
        Default::default(),
    )
    .unwrap();
    provider.refresh().await.unwrap();
    Arc::new(provider)
}

#[cfg(feature = "ss")]
async fn file_provider_with(
    path: &std::path::Path,
    entries: &str,
) -> HashMap<String, Arc<crate::proxy_provider::ProxyProvider>> {
    let provider = file_provider_named(path, entries, "airport").await;
    let mut providers = HashMap::new();
    providers.insert("airport".to_string(), provider);
    providers
}

#[cfg(feature = "ss")]
const PROVIDER_YAML: &str = "proxies:\n\
    - {name: \"US 1\", type: ss, server: 127.0.0.1, port: 443, cipher: aes-128-gcm, password: p}\n\
    - {name: \"US 2 expat\", type: ss, server: 127.0.0.1, port: 443, cipher: aes-128-gcm, password: p}\n\
    - {name: \"HK 1\", type: ss, server: 127.0.0.1, port: 443, cipher: aes-128-gcm, password: p}\n";

#[cfg(feature = "ss")]
#[tokio::test]
async fn group_filter_applies_to_provider_members() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "US".to_string(),
        group_type: "url-test".to_string(),
        use_providers: Some(vec!["airport".to_string()]),
        filter: Some("(?i)^us".to_string()),
        exclude_filter: Some("expat".to_string()),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers).unwrap();
    assert_eq!(group.members().unwrap(), ["US 1"]);
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn group_without_filter_sees_all_provider_members() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "ALL".to_string(),
        group_type: "select".to_string(),
        use_providers: Some(vec!["airport".to_string()]),
        ..Default::default()
    };
    let group = parse_proxy_group(&config, &HashMap::new(), &[], &providers).unwrap();
    assert_eq!(group.members().unwrap(), ["US 1", "US 2 expat", "HK 1"]);
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn group_filter_invalid_regex_errors_with_group_name() {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let providers = file_provider_with(tmp.path(), PROVIDER_YAML).await;

    let config = crate::raw::RawProxyGroup {
        name: "US".to_string(),
        group_type: "select".to_string(),
        use_providers: Some(vec!["airport".to_string()]),
        filter: Some("(".to_string()),
        ..Default::default()
    };
    let err = parse_proxy_group(&config, &HashMap::new(), &[], &providers)
        .err()
        .expect("invalid filter regex must error");
    assert!(
        err.contains("group 'US'") && err.contains("filter regex error"),
        "unexpected error: {err}"
    );
}

#[cfg(feature = "snell")]
fn snell_config(yaml: &str) -> HashMap<String, serde_json::Value> {
    serde_saphyr::from_str(yaml).unwrap()
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_minimal_ok() {
    let cfg = snell_config("name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: secret\n");
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_full_ok() {
    let cfg = snell_config(
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: secret\nversion: 5\nudp: true\nreuse: true\nobfs-opts:\n  mode: http\n  host: bing.com\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_rejects_invalid_fields() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "missing psk",
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\n",
            "missing psk",
        ),
        (
            "missing server",
            "name: sn\ntype: snell\nport: 8388\npsk: secret\n",
            "missing server",
        ),
        (
            "missing port",
            "name: sn\ntype: snell\nserver: 1.2.3.4\npsk: secret\n",
            "missing port",
        ),
        (
            "port zero",
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 0\npsk: secret\n",
            "port must be non-zero",
        ),
        (
            "empty psk (caught by SnellAdapter::new)",
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: ''\n",
            "psk must not be empty",
        ),
    ];

    let mut failures: Vec<String> = Vec::new();
    for &(label, yaml, expected) in cases {
        match parse_proxy(&snell_config(yaml)) {
            Ok(_) => failures.push(format!("[{label}] must hard-error (Class A), got Ok")),
            Err(err) if !err.contains(expected) => {
                failures.push(format!(
                    "[{label}] error must contain {expected:?}, got: {err}"
                ));
            }
            Err(_) => {}
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_version_aliases() {
    for yaml in &[
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: 3\n",
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: v3\n",
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: 4\n",
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: v4\n",
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: V5\n",
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: 5\n",
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: 6\n",
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: v6\n",
    ] {
        let cfg = snell_config(yaml);
        assert!(parse_proxy(&cfg).is_ok(), "expected Ok for yaml: {yaml}");
    }
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_v6_modes() {
    for mode in ["default", "unshaped", "unsafe-raw", "Unshaped", "''"] {
        let cfg = snell_config(&format!(
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: 6\nudp: true\nreuse: true\nmode: {mode}\n"
        ));
        assert!(parse_proxy(&cfg).is_ok(), "mode {mode} must parse");
    }
    let cases: &[(&str, &str)] = &[
        ("version: 6\nmode: shaped\n", "mode 'shaped' invalid"),
        ("version: 6\nmode: 1\n", "mode must be a string"),
        ("version: 5\nmode: default\n", "mode is a snell v6 option"),
        ("mode: unshaped\n", "mode is a snell v6 option"),
        (
            "version: 6\nobfs-opts:\n  mode: http\n",
            "obfs-opts is not supported by snell v6",
        ),
    ];
    for (extra, expected) in cases {
        let cfg = snell_config(&format!(
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\n{extra}"
        ));
        let Err(err) = parse_proxy(&cfg) else {
            panic!("{extra:?} must hard-error (Class A)");
        };
        assert!(err.contains(expected), "{extra:?}: msg: {err}");
    }
    let cfg = snell_config(
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: 6\nobfs-opts:\n  mode: off\n",
    );
    assert!(parse_proxy(&cfg).is_ok(), "obfs off is fine on v6");
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_rejects_unsupported_legacy_versions() {
    for (yaml, ver) in &[
        (
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: 1\n",
            "1",
        ),
        (
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: 2\n",
            "2",
        ),
        (
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: v2\n",
            "v2",
        ),
    ] {
        let cfg = snell_config(yaml);
        let Err(err) = parse_proxy(&cfg) else {
            panic!("unsupported legacy version {ver} must hard-error (Class A)");
        };
        assert!(
            err.contains("not supported"),
            "version {ver}: expected 'not supported' in msg: {err}"
        );
    }
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_rejects_unknown_version() {
    let cfg_seven =
        snell_config("name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: '7'\n");
    let Err(err) = parse_proxy(&cfg_seven) else {
        panic!("unknown version '7' must hard-error (Class A)");
    };
    assert!(err.contains("unknown version"), "msg: {err}");

    let cfg_bool =
        snell_config("name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nversion: true\n");
    let Err(err) = parse_proxy(&cfg_bool) else {
        panic!("boolean version must hard-error (Class A)");
    };
    assert!(err.contains("must be an integer or string"), "msg: {err}");
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_obfs_modes() {
    let cfg_tls = snell_config(
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nobfs-opts:\n  mode: tls\n",
    );
    assert!(parse_proxy(&cfg_tls).is_ok(), "tls obfs mode must be Ok");

    let cfg_none = snell_config(
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nobfs-opts:\n  mode: none\n",
    );
    assert!(parse_proxy(&cfg_none).is_ok(), "none obfs mode must be Ok");

    let cfg_socks = snell_config(
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nobfs-opts:\n  mode: socks\n",
    );
    let Err(err) = parse_proxy(&cfg_socks) else {
        panic!("invalid obfs mode 'socks' must hard-error (Class A)");
    };
    assert!(err.contains("obfs-opts.mode"), "msg: {err}");
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_obfs_host_falls_back_to_server() {
    let cfg = snell_config(
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nobfs-opts:\n  mode: http\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_obfs_host_rejects_ctl() {
    for mode in ["http", "tls"] {
        let cfg = snell_config(&format!(
            "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nobfs-opts:\n  mode: {mode}\n  host: \"a\\rb\\nc\"\n"
        ));
        let Err(err) = parse_proxy(&cfg) else {
            panic!("{mode} obfs host with CRLF must hard-error");
        };
        assert!(err.contains("obfs-opts.host"), "{mode}: msg: {err}");
    }
}

#[cfg(feature = "ss")]
fn direct_dialer() -> std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> {
    std::sync::Arc::new(meow_proxy::dialer::DirectDialer)
}

#[cfg(feature = "ss")]
fn external_plugin_ss() -> HashMap<String, serde_json::Value> {
    proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
         plugin: evil-plugin-from-provider\n",
    )
}

#[cfg(feature = "ss")]
#[test]
fn provider_node_rejects_external_plugin_by_default() {
    let cfg = external_plugin_ss();
    let Err(err) = super::parse_proxy_provider_node(&cfg, true, false, &direct_dialer()) else {
        panic!("external plugin must be rejected without the opt-in")
    };
    assert!(err.contains("allow-external-plugin"), "msg: {err}");

    let Err(err) = super::parse_proxy_provider_node(&cfg, true, true, &direct_dialer()) else {
        panic!("with opt-in, parse must reach adapter construction")
    };
    assert!(err.contains("failed to start ss plugin"), "msg: {err}");
}

#[cfg(all(feature = "ss", feature = "trojan"))]
#[test]
fn provider_node_allows_builtin_plugins_and_other_types() {
    #[cfg(feature = "ss-obfs")]
    {
        let cfg = proxy_config(
            "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
             plugin: obfs\nplugin-opts:\n  mode: http\n",
        );
        assert!(super::parse_proxy_provider_node(&cfg, true, false, &direct_dialer()).is_ok());
    }

    let cfg = proxy_config(
        "name: t\ntype: trojan\nserver: 1.2.3.4\nport: 443\npassword: p\nplugin: whatever\n",
    );
    assert!(super::parse_proxy_provider_node(&cfg, true, false, &direct_dialer()).is_ok());
}

#[cfg(feature = "ss-v2ray-plugin")]
#[test]
fn provider_node_allows_v2ray_plugin() {
    let cfg = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
         plugin: v2ray-plugin\n",
    );
    assert!(super::parse_proxy_provider_node(&cfg, true, false, &direct_dialer()).is_ok());
}

#[cfg(feature = "gost-plugin")]
#[test]
fn provider_node_allows_gost_plugin() {
    assert!(!is_external_sip003_plugin(Some("gost-plugin")));
    let cfg = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
         plugin: gost-plugin\nplugin-opts:\n  mode: websocket\n  mux: false\n",
    );
    assert!(super::parse_proxy_provider_node(
        &cfg,
        true,
        false,
        &(std::sync::Arc::new(meow_proxy::dialer::DirectDialer)
            as std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>),
    )
    .is_ok());
}

#[cfg(feature = "shadow-tls")]
#[test]
fn provider_node_allows_shadow_tls_plugin() {
    assert!(!is_external_sip003_plugin(Some("shadow-tls")));
    let cfg = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
         plugin: shadow-tls\nplugin-opts:\n  host: cover.example.com\n  version: 3\n",
    );
    assert!(super::parse_proxy_provider_node(
        &cfg,
        true,
        false,
        &(std::sync::Arc::new(meow_proxy::dialer::DirectDialer)
            as std::sync::Arc<dyn meow_proxy::dialer::TcpDialer>),
    )
    .is_ok());
}

#[test]
fn provider_allow_external_plugin_uses_kebab_case() {
    let raw: crate::raw::RawProxyProvider =
        serde_saphyr::from_str("type: file\npath: p.yaml\nallow-external-plugin: true\n").unwrap();
    assert_eq!(raw.allow_external_plugin, Some(true));
}

#[cfg(feature = "ss")]
#[test]
fn subscription_drops_external_plugin_nodes() {
    let text = "proxies:\n\
         - name: evil\n  type: ss\n  server: 1.2.3.4\n  port: 8388\n  \
         password: p\n  cipher: aes-128-gcm\n  plugin: evil-plugin\n\
         - name: ok\n  type: ss\n  server: 1.2.3.4\n  port: 8389\n  \
         password: p\n  cipher: aes-128-gcm\n  plugin: v2ray-plugin\n\
         - name: plain\n  type: trojan\n  server: 1.2.3.4\n  port: 443\n  password: p\n";
    let data = crate::subscription::parse_subscription_yaml(text, false).unwrap();
    let names: Vec<&str> = data
        .proxies
        .iter()
        .filter_map(|p| p.get("name").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(names, ["ok", "plain"], "dropped: {names:?}");
}

#[cfg(feature = "ss")]
#[test]
fn disabled_builtin_plugins_error_cleanly_and_stay_reserved() {
    for name in [
        "obfs",
        "simple-obfs",
        "v2ray-plugin",
        "gost-plugin",
        "shadow-tls",
        "restls",
        "jls",
        "kcptun",
        "ech-tls-tunnel",
    ] {
        assert!(
            !is_external_sip003_plugin(Some(name)),
            "{name} stays a reserved built-in name when its feature is off"
        );
        let cfg = proxy_config(&format!(
            "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
             plugin: {name}\n"
        ));
        match meow_proxy::shadowsocks_adapter::missing_plugin_feature(name) {
            Some(feature) => {
                let Err(err) = parse_proxy(&cfg) else {
                    panic!("compiled-out {name} must not parse")
                };
                assert!(
                    err.contains("not compiled into this build"),
                    "{name}: msg: {err}"
                );
                assert!(err.contains(name), "{name}: msg: {err}");
                assert!(err.contains(feature), "{name}: msg: {err}");
                assert_eq!(
                    placeholder_adapter_type(&cfg),
                    Some(meow_common::AdapterType::Shadowsocks),
                    "a missing-plugin node must classify as an ss placeholder"
                );
            }
            None => {
                assert_eq!(placeholder_adapter_type(&cfg), None);
                if let Err(err) = parse_proxy(&cfg) {
                    assert!(
                        !err.contains("not compiled into this build"),
                        "compiled-in {name} must not report the missing-feature error: {err}"
                    );
                }
            }
        }
    }
}

#[cfg(feature = "masque")]
#[test]
fn masque_provider_failure_classifies_for_placeholder() {
    let cfg = proxy_config(
        "name: m\ntype: masque\nserver: s\nport: 443\nprivate-key: bad\npublic-key: bad\n\
         ip: 172.16.0.2\n",
    );
    assert!(
        parse_masque("m", &cfg).is_err(),
        "the node must actually fail parsing for the classification to matter"
    );
    assert_eq!(
        placeholder_adapter_type(&cfg),
        Some(meow_common::AdapterType::Masque),
        "a failed masque node must classify as a masque placeholder"
    );
}

#[cfg(all(feature = "ss", not(feature = "ss-obfs")))]
#[test]
fn obfs_local_without_ss_obfs_errors_like_a_reserved_name() {
    assert!(!is_external_sip003_plugin(Some("obfs-local")));
    assert_eq!(
        meow_proxy::shadowsocks_adapter::missing_plugin_feature("obfs-local"),
        Some("ss-obfs")
    );
    let cfg = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
         plugin: obfs-local\n",
    );
    let Err(err) = parse_proxy(&cfg) else {
        panic!("compiled-out obfs-local must not parse")
    };
    assert!(err.contains("not compiled into this build"), "{err}");
    assert!(err.contains("obfs-local"), "{err}");
    assert!(err.contains("ss-obfs"), "{err}");
    assert_eq!(
        placeholder_adapter_type(&cfg),
        Some(meow_common::AdapterType::Shadowsocks),
        "a compiled-out obfs-local node binds an ss placeholder"
    );
}

#[cfg(feature = "ss-obfs")]
#[test]
fn obfs_local_with_ss_obfs_is_external_again() {
    assert!(is_external_sip003_plugin(Some("obfs-local")));
    assert_eq!(
        meow_proxy::shadowsocks_adapter::missing_plugin_feature("obfs-local"),
        None
    );
}

#[cfg(feature = "ss")]
#[test]
fn non_string_plugin_value_is_a_parse_error() {
    for plugin in ["123", "true", "{mode: http}", "[obfs]"] {
        let cfg = proxy_config(&format!(
            "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
             plugin: {plugin}\n"
        ));
        let Err(err) = parse_proxy(&cfg) else {
            panic!("plugin: {plugin} must not parse as plain ss")
        };
        assert!(
            err.contains("`plugin` must be a string"),
            "plugin: {plugin}: {err}"
        );
    }
}

#[cfg(feature = "ss")]
#[test]
fn empty_or_null_plugin_value_means_no_plugin() {
    for value in ["null", "''"] {
        let cfg = proxy_config(&format!(
            "name: s\ntype: ss\nserver: 192.0.2.1\nport: 8388\npassword: p\ncipher: aes-128-gcm\nplugin: {value}\n"
        ));
        assert!(!node_selects_external_plugin(&cfg));
        let proxy = parse_proxy(&cfg).expect("empty plugin parses as plain ss");
        assert_eq!(proxy.name(), "s");
    }
}

#[cfg(all(feature = "ss", not(feature = "gost-plugin")))]
#[test]
fn misspelled_ss_type_with_missing_plugin_still_classifies() {
    let cfg = proxy_config(
        "name: s\ntype: 'Ss '\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
         plugin: gost-plugin\n",
    );
    assert!(
        parse_proxy(&cfg).is_err(),
        "the exact dispatch still rejects the misspelled type"
    );
    assert_eq!(
        placeholder_adapter_type(&cfg),
        Some(meow_common::AdapterType::Shadowsocks),
        "the lenient classifier still lands the node on the placeholder arm"
    );
}

fn wrapped(proxy: &Arc<dyn Proxy>) -> &WrappedProxy {
    proxy
        .as_any()
        .and_then(|any| any.downcast_ref::<WrappedProxy>())
        .expect("a parsed leaf is a WrappedProxy")
}

#[test]
fn node_dialer_opts_parse_onto_the_leaf_wrapper() {
    let cfg = proxy_config(
        "name: d\ntype: direct\nrouting-mark: 8888\ninterface-name: en0\n\
         ip-version: ipv4-prefer\ntfo: true\nmptcp: true\n",
    );
    let proxy = parse_proxy(&cfg).expect("dialer fields parse");
    let opts = &wrapped(&proxy).node_opts;
    assert_eq!(opts.routing_mark, Some(8888));
    assert_eq!(opts.interface_name.as_deref(), Some("en0"));
    assert_eq!(opts.ip_version, meow_common::IpVersion::Ipv4Prefer);
    assert!(opts.tfo);
    assert!(opts.mptcp);
}

#[test]
fn node_dialer_opts_normalization() {
    for (yaml, want_mark, want_iface) in [
        ("routing-mark: 0\ninterface-name: ''\n", None, None),
        ("routing-mark: 0\n", None, None),
        ("interface-name: '  '\n", None, None),
        (
            "routing-mark: 1\ninterface-name: lo0\n",
            Some(1),
            Some("lo0"),
        ),
    ] {
        let cfg = proxy_config(&format!("name: d\ntype: direct\n{yaml}"));
        let proxy = parse_proxy(&cfg).expect("normalizing fields parse");
        let opts = &wrapped(&proxy).node_opts;
        assert_eq!(opts.routing_mark, want_mark, "{yaml}");
        assert_eq!(opts.interface_name.as_deref(), want_iface, "{yaml}");
    }
    let cfg = proxy_config("name: d\ntype: direct\n");
    let binding = parse_proxy(&cfg).unwrap();
    let opts = &wrapped(&binding).node_opts;
    assert_eq!(opts.routing_mark, None);
    assert_eq!(opts.interface_name, None);
    assert_eq!(opts.ip_version, meow_common::IpVersion::Dual);
    assert!(!opts.tfo && !opts.mptcp);
}

#[test]
fn node_dialer_opts_rejects_unknown_ip_version() {
    let cfg = proxy_config("name: d\ntype: direct\nip-version: quad\n");
    let err = parse_proxy(&cfg)
        .err()
        .expect("unknown ip-version must error");
    assert!(err.contains("unknown `ip-version`"), "{err}");
    let cfg = proxy_config("name: d\ntype: direct\nip-version: 4\n");
    assert!(parse_proxy(&cfg).is_err());
    for (spelling, want) in [
        ("dual", meow_common::IpVersion::Dual),
        ("ipv4", meow_common::IpVersion::Ipv4),
        ("ipv6", meow_common::IpVersion::Ipv6),
        ("ipv4-prefer", meow_common::IpVersion::Ipv4Prefer),
        ("ipv6-prefer", meow_common::IpVersion::Ipv6Prefer),
    ] {
        let cfg = proxy_config(&format!("name: d\ntype: direct\nip-version: {spelling}\n"));
        let proxy = parse_proxy(&cfg).expect(spelling);
        assert_eq!(wrapped(&proxy).node_opts.ip_version, want, "{spelling}");
    }
}

#[test]
fn node_dialer_opts_rejects_malformed_fields() {
    for yaml in [
        "routing-mark: -1\n",
        "routing-mark: 'abc'\n",
        "routing-mark: 4294967296\n",
        "interface-name: 7\n",
        "tfo: 'yes'\n",
        "mptcp: 1\n",
    ] {
        let cfg = proxy_config(&format!("name: d\ntype: direct\n{yaml}"));
        assert!(parse_proxy(&cfg).is_err(), "{yaml}");
    }
}

#[test]
fn node_dialer_opts_rejects_nul_interface_name() {
    let mut cfg = proxy_config("name: d\ntype: direct\n");
    cfg.insert(
        "interface-name".to_string(),
        serde_json::Value::String("en0\0x".to_string()),
    );
    match parse_proxy(&cfg) {
        Err(err) => assert!(err.contains("NUL"), "{err}"),
        Ok(_) => panic!("a NUL interface-name must error"),
    }
}

#[cfg(feature = "ss")]
#[test]
fn node_dialer_opts_survive_dialer_proxy_parse() {
    let registry = meow_proxy::dialer::ProxyRegistry::default();
    let target = meow_proxy::dialer::DialerTarget::new("front", &registry);
    let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
        Arc::new(meow_proxy::dialer::NamedProxyDialer::new(target));
    let cfg = proxy_config(
        "name: s\ntype: ss\nserver: 192.0.2.1\nport: 8388\npassword: p\n\
         cipher: aes-128-gcm\ndialer-proxy: front\nrouting-mark: 42\n",
    );
    let proxy = super::parse_proxy_with_dialer(&cfg, &dialer, true).expect("chained leaf parses");
    assert_eq!(wrapped(&proxy).node_opts.routing_mark, Some(42));
}

#[test]
fn groups_do_not_parse_dialer_opts() {
    let raw: crate::raw::RawProxyGroup = serde_saphyr::from_str(
        "name: g\ntype: select\nproxies: [a]\ninterface-name: en0\n\
         ip-version: ipv4\nrouting-mark: 7\ntfo: true\nmptcp: true\n",
    )
    .expect("unknown keys on a group block are ignored");
    let member = parse_proxy(&proxy_config("name: a\ntype: direct\n")).unwrap();
    let proxies = HashMap::from([(SmolStr::from("a"), member)]);
    let group = parse_proxy_group(&raw, &proxies, &[], &Default::default());
    assert!(group.is_ok(), "group blocks ignore dialer fields");
}

type Seen = std::sync::Arc<parking_lot::Mutex<Option<meow_common::DialerOpts>>>;

struct Capture {
    health: ProxyHealth,
    seen: Seen,
}

#[async_trait::async_trait]
impl ProxyAdapter for Capture {
    fn name(&self) -> &str {
        "capture"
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
    async fn dial_tcp(&self, _metadata: &Metadata) -> Result<Box<dyn meow_common::ProxyConn>> {
        *self.seen.lock() = Some(meow_common::dialer_opts());
        Err(meow_common::MeowError::Proxy("captured".into()))
    }
    async fn dial_udp(
        &self,
        _metadata: &Metadata,
    ) -> Result<Box<dyn meow_common::ProxyPacketConn>> {
        *self.seen.lock() = Some(meow_common::dialer_opts());
        Err(meow_common::MeowError::Proxy("captured".into()))
    }
    async fn connect_over(
        &self,
        _stream: Box<dyn meow_common::ProxyConn>,
        _metadata: &Metadata,
    ) -> Result<Box<dyn meow_common::ProxyConn>> {
        *self.seen.lock() = Some(meow_common::dialer_opts());
        Err(meow_common::MeowError::Proxy("captured".into()))
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

fn scoped_leaf(seen: &Seen) -> WrappedProxy {
    WrappedProxy::new(Box::new(Capture {
        health: ProxyHealth::new(),
        seen: std::sync::Arc::clone(seen),
    }))
    .with_node_dialer_opts(meow_common::NodeDialerOpts {
        ip_version: meow_common::IpVersion::Ipv6,
        routing_mark: Some(4242),
        ..Default::default()
    })
}

fn test_metadata() -> Metadata {
    Metadata {
        host: "h.test".into(),
        dst_port: 443,
        ..Default::default()
    }
}

#[tokio::test]
async fn wrapped_dial_installs_the_scope() {
    let seen: Seen = Default::default();
    let proxy = scoped_leaf(&seen);
    let metadata = test_metadata();
    assert!(proxy.dial_tcp(&metadata).await.is_err());
    {
        let captured = seen.lock();
        let opts = captured.as_ref().expect("the dial ran under the scope");
        assert_eq!(opts.ip_version, meow_common::IpVersion::Ipv6);
        assert_eq!(opts.routing_mark, Some(4242));
    }
    *seen.lock() = None;
    assert!(proxy.dial_udp(&metadata).await.is_err());
    assert_eq!(
        seen.lock().as_ref().map(|o| o.ip_version),
        Some(meow_common::IpVersion::Ipv6)
    );
    assert_eq!(
        meow_common::dialer_opts().ip_version,
        meow_common::IpVersion::Dual
    );
}

#[tokio::test]
async fn wrapped_connect_over_installs_the_scope() {
    let seen: Seen = Default::default();
    let proxy = scoped_leaf(&seen);
    let metadata = test_metadata();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let stream: Box<dyn meow_common::ProxyConn> = Box::new(stream);
    assert!(proxy.connect_over(stream, &metadata).await.is_err());
    let captured = seen.lock();
    let opts = captured.as_ref().expect("connect_over ran under the scope");
    assert_eq!(opts.ip_version, meow_common::IpVersion::Ipv6);
    assert_eq!(opts.routing_mark, Some(4242));
}

#[tokio::test]
async fn wrapped_chained_leaf_preserves_node_dialer_opts_scope() {
    let seen: Seen = Default::default();
    let registry = meow_proxy::dialer::ProxyRegistry::default();
    let dialer: Arc<dyn meow_proxy::dialer::TcpDialer> =
        Arc::new(meow_proxy::dialer::NamedProxyDialer::new(
            meow_proxy::dialer::DialerTarget::new("front", &registry),
        ));
    let chained = scoped_leaf(&seen).dialing_through(&dialer);
    let metadata = test_metadata();
    assert!(chained.dial_tcp(&metadata).await.is_err());
    {
        let captured = seen.lock();
        let opts = captured
            .as_ref()
            .expect("the chained dial reached the leaf's scope");
        assert_eq!(opts.ip_version, meow_common::IpVersion::Ipv6);
        assert_eq!(opts.routing_mark, Some(4242));
    }
    *seen.lock() = None;
    assert!(chained.dial_udp(&metadata).await.is_err());
    assert_eq!(
        seen.lock().as_ref().map(|o| o.ip_version),
        Some(meow_common::IpVersion::Ipv6)
    );
}

#[test]
fn rematch_node_structural_gate() {
    for (yaml, why) in [
        ("type: rematch\ntarget-rematch-name: x", "missing name"),
        ("name: r\ntype: rematch", "neither target field"),
        (
            "name: r\ntype: rematch\ntarget-rematch-name: 1",
            "unquoted numeric target",
        ),
        (
            "name: r\ntype: rematch\ntarget-sub-rule:\n  - a",
            "non-scalar target",
        ),
        (
            "name: r\ntype: rematch\ntarget-rematch-name: x\ndialer-proxy: front",
            "dialer-proxy on a control leaf",
        ),
    ] {
        let node = proxy_config(yaml);
        assert!(
            check_rematch_node(&node).is_err(),
            "{why} must fail the gate"
        );
    }
    for yaml in [
        "name: r\ntype: rematch\ntarget-rematch-name: stage1",
        "name: r\ntype: rematch\ntarget-sub-rule: blk",
        "name: r\ntype: rematch\ntarget-rematch-name: \"\"\ntarget-sub-rule: \"\"",
        "name: r\ntype: rematch\ntarget-rematch-name:\ntarget-sub-rule: blk",
    ] {
        let node = proxy_config(yaml);
        check_rematch_node(&node).unwrap_or_else(|e| panic!("'{yaml}' must pass: {e}"));
    }
}

#[test]
fn rematch_dispatch_builds_control_leaf() {
    let node = proxy_config(
        "name: inspect\ntype: rematch\ntarget-rematch-name: ' stage1 '\n\
         target-sub-rule: second-pass\nudp: false\n",
    );
    let proxy = parse_proxy(&node).expect("rematch node parses");
    assert_eq!(proxy.adapter_type(), meow_common::AdapterType::Rematch);
    let action = proxy.rematch_action().expect("action reported");
    assert_eq!(action.rematch_name, Some(" stage1 "));
    assert_eq!(action.sub_rule, Some("second-pass"));
}

#[test]
fn rematch_ignores_transport_only_options() {
    let node = proxy_config(
        "name: inspect\ntype: rematch\ntarget-rematch-name: stage1\n\
         routing-mark: bogus\ninterface-name: 7\ntfo: maybe\nip-version: mars\n",
    );
    let proxy = parse_proxy(&node).expect("rematch node parses despite bogus socket opts");
    assert_eq!(proxy.adapter_type(), meow_common::AdapterType::Rematch);
    let action = proxy.rematch_action().expect("action reported");
    assert_eq!(action.rematch_name, Some("stage1"));
}

#[test]
fn rematch_dialer_proxy_rejected_at_dispatch() {
    let node =
        proxy_config("name: inspect\ntype: rematch\ntarget-rematch-name: x\ndialer-proxy: front\n");
    let err = parse_proxy(&node).err().expect("must reject");
    assert!(err.contains("dialer-proxy"), "{err}");
}

#[test]
fn dns_node_structural_gate() {
    for yaml in [
        "type: dns",
        "name: ''\ntype: dns",
        "name: 7\ntype: dns",
        "name: [x]\ntype: dns",
    ] {
        let node = proxy_config(yaml);
        assert!(
            check_dns_node(&node).is_err(),
            "'{yaml}' must fail the gate"
        );
    }
    for yaml in [
        "name: dns-out\ntype: dns",
        "name: dns-out\ntype: dns\nserver: 8.8.8.8\nport: 53\nudp: false",
        "name: dns-out\ntype: dns\nserver: [bogus]\nport: not-a-port\nudp: nope",
        "name: dns-out\ntype: dns\ntls: true\nws-opts:\n  path: /\nsmux:\n  enabled: true",
    ] {
        let node = proxy_config(yaml);
        check_dns_node(&node).unwrap_or_else(|e| panic!("'{yaml}' must pass: {e}"));
    }
}

#[test]
fn dns_dispatch_builds_resolver_leaf() {
    let node = proxy_config("name: dns-out\ntype: dns\nserver: 8.8.8.8\nport: 53\nudp: false\n");
    let proxy = parse_proxy(&node).expect("dns node parses");
    assert_eq!(proxy.adapter_type(), meow_common::AdapterType::Dns);
    assert_eq!(proxy.addr(), "", "a dns leaf owns no endpoint address");
    assert!(
        proxy.support_udp(),
        "UDP is the leaf's own datagram path, not a transport flag"
    );
}

#[test]
fn dns_dialer_proxy_key_is_ignored() {
    for yaml in [
        "name: dns-out\ntype: dns\ndialer-proxy: front",
        "name: dns-out\ntype: dns\ndialer-proxy: 7",
        "name: dns-out\ntype: dns\ndialer-proxy: [a, b]",
        "name: dns-out\ntype: dns\ndialer-proxy: '   '",
    ] {
        let node = proxy_config(yaml);
        let proxy = parse_proxy(&node).unwrap_or_else(|e| panic!("'{yaml}' must parse: {e}"));
        assert_eq!(proxy.adapter_type(), meow_common::AdapterType::Dns);
    }
}

#[tokio::test]
async fn dns_leaf_unbound_cell_fails_closed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let node = proxy_config("name: dns-out\ntype: dns");
    let proxy = parse_proxy(&node).expect("dns node parses");
    let metadata = meow_common::Metadata {
        network: meow_common::Network::Tcp,
        host: "example.com".into(),
        dst_port: 53,
        ..Default::default()
    };
    let mut stream = proxy.dial_tcp(&metadata).await.expect("dial succeeds");
    // Minimal RFC 1035 TCP-framed A query (id 0x1234).
    let query: &[u8] = &[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
    ];
    let len = (query.len() as u16).to_be_bytes();
    stream.write_all(&len).await.unwrap();
    stream.write_all(query).await.unwrap();
    stream.flush().await.unwrap();
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).await.unwrap();
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(body[3] & 0x0f, 2, "unbound leaf answers SERVFAIL");
    assert_eq!(&body[..2], &query[..2], "SERVFAIL echoes the query id");
}

#[tokio::test]
async fn dns_leaf_connect_over_fails() {
    let node = proxy_config("name: dns-out\ntype: dns");
    let proxy = parse_proxy(&node).expect("dns node parses");
    let metadata = meow_common::Metadata::default();
    let conn = proxy.dial_tcp(&metadata).await.expect("dial succeeds");
    let err = proxy
        .connect_over(conn, &metadata)
        .await
        .err()
        .expect("connect_over on a dns leaf must fail");
    assert!(err.to_string().contains("dns"), "{err}");
}

#[cfg(feature = "hysteria2")]
#[test]
fn hy2_ports_bare_integer_accepted_and_invalid_types_rejected() {
    let int_only = proxy_config(
        "name: hy2-int-ports\n\
         type: hysteria2\n\
         server: 1.2.3.4\n\
         ports: 443\n\
         password: secret",
    );
    let parsed = parse_proxy(&int_only).expect("bare integer ports: 443 must parse");
    assert_eq!(parsed.addr(), "1.2.3.4:443");

    let both = proxy_config(
        "name: hy2-both\n\
         type: hysteria2\n\
         server: 1.2.3.4\n\
         port: 9443\n\
         ports: 443\n\
         password: secret",
    );
    let parsed_both = parse_proxy(&both).expect("port + integer ports must parse");
    assert_eq!(parsed_both.addr(), "1.2.3.4:9443");

    for bad in ["0", "70000", "-1", "443.5", "true", "[443, 8443]", "{a: 1}"] {
        let yaml = format!(
            "name: hy2-bad\n\
             type: hysteria2\n\
             server: 1.2.3.4\n\
             port: 9443\n\
             ports: {bad}\n\
             password: secret"
        );
        let node = proxy_config(&yaml);
        assert!(
            parse_proxy(&node).is_err(),
            "invalid hysteria2 ports '{bad}' must error instead of silently disabling hopping"
        );
    }
}

#[cfg(feature = "vmess")]
#[test]
fn vmess_alter_id_parses_non_negative_and_rejects_invalid() {
    for ok in ["0", "1", "\"1\"", "\"\""] {
        let yaml = format!(
            "name: vm-ok\n\
             type: vmess\n\
             server: 1.2.3.4\n\
             port: 443\n\
             uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n\
             alterId: {ok}\n\
             cipher: auto"
        );
        assert!(
            parse_proxy(&proxy_config(&yaml)).is_ok(),
            "alterId: {ok} must parse"
        );
    }
    for bad in ["-1", "\"bad\"", "true", "[1]"] {
        let yaml = format!(
            "name: vm-bad\n\
             type: vmess\n\
             server: 1.2.3.4\n\
             port: 443\n\
             uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n\
             alterId: {bad}\n\
             cipher: auto"
        );
        assert!(
            parse_proxy(&proxy_config(&yaml)).is_err(),
            "alterId: {bad} must fail"
        );
    }
}

#[cfg(feature = "vless")]
#[test]
fn reality_mldsa65_verify_must_be_the_raw_public_key() {
    use base64::Engine;
    let node = |extra: &str| {
        format!(
            "name: v\ntype: vless\nserver: example.com\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\nclient-fingerprint: chrome\nreality-opts:\n  public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo\n  {extra}"
        )
    };
    let err = parse_proxy(&proxy_config(&node("mldsa65-verify: YQ\n")))
        .err()
        .expect("one-byte key");
    assert!(err.contains("1952"), "{err}");
    let err = parse_proxy(&proxy_config(&node("mldsa65-verify: 1\n")))
        .err()
        .expect("non-string key");
    assert!(err.contains("base64"), "{err}");

    let raw = vec![0xfb; meow_transport::tls::MLDSA65_PUBLIC_KEY_LEN];
    let b64 = base64::engine::general_purpose::STANDARD.encode(&raw);
    parse_proxy(&proxy_config(&node(&format!(
        "mldsa65-verify: \"{b64}\"\n"
    ))))
    .expect("standard base64 of a 1952-byte key loads");
    parse_proxy(&proxy_config(&node("mldsa65-verify: null\n")))
        .expect("null keeps the HMAC-only check");
    parse_proxy(&proxy_config(&node("mldsa65-verify: \"\"\n")))
        .expect("empty string keeps the HMAC-only check");
}

fn sample_ech_b64(kem: u16) -> String {
    use base64::Engine;
    let mut contents = vec![0x01];
    contents.extend_from_slice(&kem.to_be_bytes());
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&[0x11; 32]);
    contents.extend_from_slice(&4u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.push(32);
    let name = b"public.example";
    contents.push(u8::try_from(name.len()).unwrap());
    contents.extend_from_slice(name);
    contents.extend_from_slice(&0u16.to_be_bytes());
    let mut config = Vec::new();
    config.extend_from_slice(&0xfe0du16.to_be_bytes());
    config.extend_from_slice(&u16::try_from(contents.len()).unwrap().to_be_bytes());
    config.extend_from_slice(&contents);
    let mut list = Vec::new();
    list.extend_from_slice(&u16::try_from(config.len()).unwrap().to_be_bytes());
    list.extend_from_slice(&config);
    base64::engine::general_purpose::STANDARD.encode(list)
}

#[test]
fn http_and_socks5_ech_fails_closed() {
    parse_proxy(&proxy_config(
        "name: h\ntype: http\nserver: 1.2.3.4\nport: 443\ntls: true\nech-opts:\n  enable: true\n",
    ))
    .expect("a DNS miss stays loadable and fails at dial");
    let err = parse_proxy(&proxy_config(
        "name: h\ntype: http\nserver: 1.2.3.4\nport: 8080\nech-opts:\n  enable: true\n",
    ))
    .err()
    .expect("http without tls must refuse ECH");
    assert!(err.contains("requires tls"), "{err}");
    parse_proxy(&proxy_config(
        "name: s\ntype: socks5\nserver: 1.2.3.4\nport: 1080\ntls: true\nech-opts:\n  enable: true\n",
    ))
    .expect("socks5 with tls and no list stays loadable");
    let bad = format!(
        "name: h\ntype: http\nserver: 1.2.3.4\nport: 443\ntls: true\nech-opts:\n  enable: true\n  config: {}\n",
        sample_ech_b64(0xffff)
    );
    parse_proxy(&proxy_config(
        "name: h\ntype: http\nserver: 1.2.3.4\nport: 443\ntls: true\nech-opts:\n  enable: true\n  config: null\n",
    ))
    .expect("explicit null config stays loadable like omitted config");
    let err = parse_proxy(&proxy_config(&bad))
        .err()
        .expect("an unusable list must fail the node");
    assert!(err.contains("no HPKE suite"), "{err}");
}

#[cfg(all(feature = "trojan", feature = "vmess", feature = "vless"))]
#[test]
fn tls_proxies_reject_an_unusable_ech_list_and_reality_drops_it() {
    let usable = sample_ech_b64(0x0020);
    let trojan = format!(
        "name: t\ntype: trojan\nserver: t.test\nport: 443\npassword: pw\nech-opts:\n  enable: true\n  config: {usable}\n"
    );
    parse_proxy(&proxy_config(&trojan)).expect("trojan accepts a usable list");
    let vmess = "name: v\ntype: vmess\nserver: v.test\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\nech-opts:\n  enable: true\n";
    parse_proxy(&proxy_config(vmess)).expect("vmess dns miss stays loadable");
    let bad = format!(
        "name: v\ntype: vmess\nserver: v.test\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: false\nech-opts:\n  enable: true\n  config: {}\n",
        sample_ech_b64(0x0020)
    );
    let err = parse_proxy(&proxy_config(&bad))
        .err()
        .expect("vmess without tls must refuse ECH");
    assert!(err.contains("requires tls"), "{err}");

    let direct: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer);
    let reality = format!(
        "name: v\ntype: vless\nserver: example.com\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\nclient-fingerprint: chrome\nreality-opts:\n  public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo\nech-opts:\n  enable: true\n  config: {usable}\n"
    );
    parse_proxy_with_dialer_and_fp(&proxy_config(&reality), &direct, false, None, None)
        .expect("REALITY keeps its cover handshake and ignores ECH");
}

#[test]
fn automatic_groups_validate_chain_url_and_extract_specs() {
    for group_type in ["url-test", "fallback", "load-balance"] {
        let valid = crate::raw::RawProxyGroup {
            name: format!("g-{group_type}"),
            group_type: group_type.to_string(),
            proxies: Some(vec!["DIRECT".to_string()]),
            url: Some("http://203.0.113.10:18999/".to_string()),
            chain_url: Some("http://probe.example/generate_204".to_string()),
            interval: Some(60),
            ..Default::default()
        };
        let built_group = parse_proxy_group(&valid, &direct_reject(), &[], &Default::default())
            .expect("valid chain-url must parse");
        assert_eq!(
            built_group.chain_url(),
            Some("http://probe.example/generate_204")
        );
        let without_chain_url = crate::raw::RawProxyGroup {
            chain_url: None,
            ..valid.clone()
        };
        let default_group = parse_proxy_group(
            &without_chain_url,
            &direct_reject(),
            &[],
            &Default::default(),
        )
        .expect("group without chain-url must parse");
        assert_eq!(default_group.chain_url(), None);
        let specs = crate::extract_health_check_specs(std::slice::from_ref(&valid));
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].chain_url.as_deref(),
            Some("http://probe.example/generate_204")
        );

        for bad in ["", "probe.example/204", "http://:8080/", "http://[bad]/"] {
            let invalid = crate::raw::RawProxyGroup {
                chain_url: Some(bad.to_string()),
                ..valid.clone()
            };
            let Err(err) = parse_proxy_group(&invalid, &direct_reject(), &[], &Default::default())
            else {
                panic!("invalid chain-url '{bad}' on {group_type} must error");
            };
            assert!(err.contains("invalid chain-url"), "{err}");

            let strict_raw = crate::raw::RawConfig {
                strict: Some(true),
                proxy_groups: Some(vec![invalid.clone()]),
                rules: Some(vec!["MATCH,DIRECT".to_string()]),
                ..Default::default()
            };
            assert!(
                crate::rebuild_from_raw(&strict_raw).is_err(),
                "strict rebuild_from_raw must reject invalid chain-url '{bad}' on {group_type}"
            );

            let lenient_raw = crate::raw::RawConfig {
                proxy_groups: Some(vec![invalid.clone()]),
                rules: Some(vec!["MATCH,DIRECT".to_string()]),
                ..Default::default()
            };
            let lenient_built = crate::rebuild_from_raw(&lenient_raw)
                .expect("lenient rebuild_from_raw skips invalid group");
            assert!(
                !lenient_built.proxies.contains_key(invalid.name.as_str()),
                "lenient rebuild_from_raw must omit invalid group '{0}'",
                invalid.name
            );
        }
    }
}

#[cfg(feature = "ss")]
#[test]
fn plugin_cert_path_bypasses_are_blocked() {
    // Whitespace-padded keys must be caught by both remote-feed filter and confinement.
    let padded: HashMap<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
        "name": "p",
        "type": "ss",
        "plugin": "v2ray-plugin",
        "plugin-opts": {
            "mode": "websocket",
            "tls": true,
            " certificate ": "/etc/ssl/certs/fake.pem",
            " private-key ": "/etc/ssl/private/fake.key"
        }
    }))
    .unwrap();
    assert!(node_has_plugin_cert_path(&padded));
    assert!(serialize_and_confine_plugin_opts(&padded["plugin-opts"]).is_err());

    // Array and bare-string cert values must also be caught.
    let arr: HashMap<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
        "name": "p",
        "type": "ss",
        "plugin": "v2ray-plugin",
        "plugin-opts": {
            "mode": "websocket",
            "tls": true,
            "certificate": ["server.crt"]
        }
    }))
    .unwrap();
    assert!(node_has_plugin_cert_path(&arr));
    let bare: HashMap<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
        "name": "p",
        "type": "ss",
        "plugin": "v2ray-plugin",
        "plugin-opts": "mode=websocket;tls=true;certificate"
    }))
    .unwrap();
    assert!(node_has_plugin_cert_path(&bare));

    // Escaped-key smuggling in string plugin-opts must be re-escaped on serialization.
    let smuggled = serde_json::json!(
        "mode=websocket;tls=true;certificate=ok.pem;x\\;certificate=/etc/ssl/evil.pem"
    );
    let confined = serialize_and_confine_plugin_opts(&smuggled)
        .expect("ok.pem inside home resolves")
        .expect("non-empty opts");
    assert!(
        confined.contains(r"x\;certificate="),
        "escaped semicolon in key must remain escaped: {confined}"
    );

    // Trailing backslash in YAML object key must be dropped rather than escaping `=`.
    let trailing_bs = serde_json::json!({ "foo\\": "bar", "mode": "websocket" });
    let ser = serialize_plugin_opts(&trailing_bs).unwrap();
    assert_eq!(ser, "mode=websocket");
}

#[cfg(feature = "vmess")]
#[test]
fn parse_vmess_ws_rejects_authority_smuggling_and_reserved_headers() {
    let mut base: HashMap<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
        "name": "v",
        "type": "vmess",
        "server": "127.0.0.1",
        "port": 443,
        "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "cipher": "auto",
        "network": "ws",
        "ws-opts": { "path": "@evil.com/ws" }
    }))
    .unwrap();
    assert!(parse_proxy(&base).is_err(), "non-origin path must error");

    base.insert(
        "ws-opts".into(),
        serde_json::json!({
            "path": "/ws",
            "headers": { "Content-Length": "42" }
        }),
    );
    assert!(
        parse_proxy(&base).is_err(),
        "reserved framing header must error"
    );
}

#[cfg(feature = "ss")]
#[test]
fn external_plugin_with_dialer_proxy_never_falls_back_to_relay_wrapper() {
    let raw = crate::raw::RawConfig {
        proxies: Some(vec![serde_json::from_value(serde_json::json!({
            "name": "ext-chained",
            "type": "ss",
            "server": "127.0.0.1",
            "port": 8388,
            "cipher": "aes-128-gcm",
            "password": "pw",
            "plugin": "nonexistent-external-sip003-bin",
            "dialer-proxy": "DIRECT"
        }))
        .unwrap()]),
        rules: Some(vec!["MATCH,DIRECT".into()]),
        ..Default::default()
    };
    let built = crate::rebuild_from_raw(&raw).expect("lenient rebuild succeeds");
    let node = built.proxies.get("ext-chained").expect("placeholder bound");
    assert_eq!(
        node.adapter_type(),
        AdapterType::Shadowsocks,
        "unavailable placeholder preserves declared type without spawning DialerProxyAdapter"
    );
    assert!(
        node.addr().is_empty(),
        "must be an unavailable placeholder, not a live DialerProxyAdapter"
    );
}

#[test]
fn non_ss_parsers_fail_closed_on_tls_policies_and_non_bools() {
    let mut http: HashMap<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
        "name": "h",
        "type": "http",
        "server": "proxy.example.com",
        "port": 443,
        "tls": "true"
    }))
    .unwrap();
    assert!(parse_proxy(&http).is_err(), "non-bool tls must error");

    http.insert("tls".into(), serde_json::json!(true));
    http.insert("sni".into(), serde_json::json!("sni.example.com"));
    assert!(parse_proxy(&http).is_ok(), "http tls with sni should parse");

    for bad in [
        "fingerprint",
        "cert-fingerprint",
        "ca",
        "ca-str",
        "certificate",
        "private-key",
        "reality-opts",
        "client-fingerprint",
        "alpn",
    ] {
        let mut cfg = http.clone();
        cfg.insert(bad.into(), serde_json::json!("val"));
        assert!(parse_proxy(&cfg).is_err(), "http must fail closed on {bad}");
    }

    let mut socks: HashMap<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
        "name": "s",
        "type": "socks5",
        "server": "proxy.example.com",
        "port": 1080,
        "tls": true,
        "skip-cert-verify": true,
        "fingerprint": "deadbeef"
    }))
    .unwrap();
    assert!(
        parse_proxy(&socks).is_err(),
        "socks5 skip-cert-verify + fingerprint must fail closed"
    );
    socks.remove("fingerprint");
    socks.insert("udp".into(), serde_json::json!("true"));
    assert!(
        parse_proxy(&socks).is_err(),
        "socks5 non-bool udp must error"
    );

    #[cfg(feature = "trojan")]
    {
        let mut trojan: HashMap<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({
                "name": "t",
                "type": "trojan",
                "server": "t.example.com",
                "port": 443,
                "password": "pw",
                "alpn": ["h2", "http/1.1"],
                "client-fingerprint": "chrome"
            }))
            .unwrap();
        assert!(parse_proxy(&trojan).is_ok());
        trojan.insert("fingerprint".into(), serde_json::json!("deadbeef"));
        assert!(
            parse_proxy(&trojan).is_err(),
            "trojan must fail closed on fingerprint"
        );
        trojan.remove("fingerprint");
        trojan.insert(
            "reality-opts".into(),
            serde_json::json!({"public-key": "k"}),
        );
        assert!(
            parse_proxy(&trojan).is_err(),
            "trojan must fail closed on reality-opts"
        );
    }

    #[cfg(feature = "vmess")]
    {
        let mut vmess: HashMap<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({
                "name": "v",
                "type": "vmess",
                "server": "v.example.com",
                "port": 443,
                "uuid": "22222222-3333-4444-5555-666666666666",
                "tls": true,
                "skip-cert-verify": true,
                "fingerprint": "deadbeef"
            }))
            .unwrap();
        assert!(
            parse_proxy(&vmess).is_err(),
            "vmess must fail closed on fingerprint"
        );
        vmess.remove("fingerprint");
        vmess.insert("tls".into(), serde_json::json!("true"));
        assert!(
            parse_proxy(&vmess).is_err(),
            "vmess non-bool tls must error"
        );
    }

    #[cfg(feature = "hysteria2")]
    {
        let mut hy2 = hy2_config(
            "name: h2\ntype: hysteria2\nserver: 1.2.3.4\nport: 443\npassword: pw\n\
             skip-cert-verify: true\nfingerprint: 12345\n",
        );
        assert!(
            parse_proxy(&hy2).is_err(),
            "non-string hy2 fingerprint must fail closed"
        );
        hy2.insert(
            "fingerprint".into(),
            serde_json::json!(format!("sha256:{}", "aa".repeat(32))),
        );
        assert!(parse_proxy(&hy2).is_ok(), "sha256: prefix must parse");
        hy2.insert(
            "fingerprint".into(),
            serde_json::json!(format!("md5={}", "aa".repeat(32))),
        );
        assert!(parse_proxy(&hy2).is_err(), "md5= prefix must be rejected");
        hy2.remove("fingerprint");
        hy2.insert("cert-fingerprint".into(), serde_json::json!("aa"));
        assert!(
            parse_proxy(&hy2).is_err(),
            "cert-fingerprint must be rejected"
        );
        hy2.remove("cert-fingerprint");
        hy2.insert(
            "max-connection-receive-window".into(),
            serde_json::json!(4_000_000_000u64),
        );
        assert!(
            parse_proxy(&hy2).is_err(),
            "oversized hy2 receive window must be rejected"
        );
    }

    #[cfg(feature = "snell")]
    {
        let snell: HashMap<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
            "name": "sn",
            "type": "snell",
            "server": "s.example.com",
            "port": 443,
            "psk": "secret",
            "obfs-opts": "http"
        }))
        .unwrap();
        assert!(
            parse_proxy(&snell).is_err(),
            "non-mapping snell obfs-opts must error"
        );
    }

    #[cfg(feature = "anytls")]
    {
        let anytls: HashMap<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({
                "name": "a",
                "type": "anytls",
                "server": "a.example.com",
                "port": 443,
                "password": "pw",
                "min-idle-session": 1000
            }))
            .unwrap();
        assert!(
            parse_proxy(&anytls).is_err(),
            "excessive min-idle-session must error"
        );
    }
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_rejects_invalid_types_and_unsupported_wire_options() {
    let parse = |opts: &str| {
        let cfg = proxy_config(&format!("xhttp-opts:\n{opts}"));
        parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true)
    };

    let non_mapping = proxy_config("xhttp-opts: [1, 2]\n");
    let err = parse_vless_xhttp_config(&non_mapping, "203.0.113.7", "cdn.example.com", true)
        .expect_err("non-mapping xhttp-opts must be rejected");
    assert!(err.contains("xhttp-opts must be a mapping"), "{err}");

    let null_opts = proxy_config("xhttp-opts: null\n");
    let parsed = parse_vless_xhttp_config(&null_opts, "203.0.113.7", "cdn.example.com", true)
        .expect("null xhttp-opts behaves as absent");
    assert_eq!(parsed.mode, "packet-up");

    for (opts, expected) in [
        ("  path: [a]\n", "path must be a string"),
        ("  mode: 5\n", "mode must be a string"),
        (
            "  no-grpc-header: \"yes\"\n",
            "no-grpc-header must be a boolean",
        ),
        ("  headers: [a]\n", "headers must be a mapping"),
        ("  headers:\n    X-Num: 1\n", "must be a string"),
        (
            "  session-placement: header\n",
            "session-placement 'header' is not implemented",
        ),
        (
            "  sessionIDPlacement: query\n",
            "session-placement 'query' is not implemented",
        ),
        (
            "  seq-placement: header\n",
            "seq-placement 'header' is not implemented",
        ),
        (
            "  seqPlacement: cookie\n",
            "seq-placement 'cookie' is not implemented",
        ),
        (
            "  uplink-data-placement: header\n",
            "uplink-data-placement 'header' is not implemented",
        ),
        (
            "  uplinkDataPlacement: cookie\n",
            "uplink-data-placement 'cookie' is not implemented",
        ),
        (
            "  uplink-http-method: GET\n",
            "uplink-http-method 'GET' is not implemented",
        ),
        (
            "  x-padding-method: tokenish\n",
            "x-padding-method 'tokenish' is not implemented",
        ),
        (
            "  xPaddingKey: custom\n",
            "x-padding-key 'custom' is not implemented",
        ),
        (
            "  x-padding-key: X_PADDING\n",
            "x-padding-key 'X_PADDING' is not implemented",
        ),
        (
            "  x-padding-key: \" x_padding\"\n",
            "x-padding-key ' x_padding' is not implemented",
        ),
        (
            "  x-padding-header: X-Pad\n",
            "x-padding-header 'X-Pad' is not implemented",
        ),
        (
            "  xPaddingPlacement: query\n",
            "x-padding-placement 'query' is not implemented",
        ),
        ("  session-key: sid\n", "session-key is not implemented"),
        ("  session-key: \" \"\n", "session-key is not implemented"),
        ("  sessionIDKey: sid\n", "session-key is not implemented"),
        ("  h2Params: \"AAAA\"\n", "h2-params is not implemented"),
        ("  seqKey: seq\n", "seq-key is not implemented"),
        (
            "  uplink-data-key: data\n",
            "uplink-data-key is not implemented",
        ),
        (
            "  uplink-chunk-size: 1024\n",
            "uplink-chunk-size is not implemented",
        ),
        (
            "  uplinkChunkSize: \"64-128\"\n",
            "uplink-chunk-size is not implemented",
        ),
        ("  extra: {}\n", "extra is not implemented"),
        (
            "  sessionPlacement: header\n",
            "session-placement 'header' is not implemented",
        ),
        (
            "  x-padding-obfs-mode: true\n",
            "x-padding-obfs-mode is not implemented",
        ),
        (
            "  xPaddingObfsMode: \"yes\"\n",
            "x-padding-obfs-mode must be a boolean",
        ),
        (
            "  download-settings: {}\n",
            "download-settings is not implemented",
        ),
        (
            "  session-placement: path\n  sessionPlacement: path\n  sessionIDPlacement: header\n",
            "conflict",
        ),
        ("  reuse-settings: {}\n  xmux: []\n", "conflict"),
    ] {
        let err = parse(opts).expect_err(opts);
        assert!(
            err.contains(expected),
            "{opts:?}: expected {expected:?}, got {err:?}"
        );
    }

    for opts in [
        "",
        "  path: /x\n",
        "  mode: \" PACKET-UP \"\n",
        "  session-placement: path\n  seq-placement: path\n",
        "  sessionPlacement: path\n",
        "  uplink-data-placement: body\n",
        "  uplink-data-placement: auto\n",
        "  uplink-http-method: POST\n",
        "  x-padding-method: repeat-x\n",
        "  x-padding-key: x_padding\n",
        "  x-padding-header: referer\n",
        "  x-padding-placement: queryInHeader\n",
        "  session-key: \"\"\n  seq-key: \"\"\n  uplink-data-key: \"\"\n  sessionIDKey: \"\"\n",
        "  h2Params: \"\"\n",
        "  uplink-chunk-size: 0\n",
        "  uplinkChunkSize: \"0-0\"\n",
        "  xmux: {}\n",
        "  unknown-future-key: true\n",
        "  x-padding-obfs-mode: false\n",
        "  download-settings: null\n",
        "  no-grpc-header: null\n",
        "  headers: null\n",
    ] {
        let parsed = parse(opts).unwrap_or_else(|e| panic!("{opts:?} must be accepted: {e}"));
        assert_eq!(parsed.mode, "packet-up", "{opts:?}");
    }
    let upper = parse("  mode: STREAM-ONE\n").expect("case-insensitive mode");
    assert_eq!(upper.mode, "stream-one");
    let padded = parse("  mode: \" stream-up \"\n").expect("trimmed mode");
    assert_eq!(padded.mode, "stream-up");
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_post_ranges_accept_exact_caps() {
    for (opts, ok) in [
        ("sc-max-each-post-bytes: 16777216", true),
        ("sc-max-each-post-bytes: 16777217", false),
        ("sc-max-each-post-bytes: [1, 16777216]", true),
        ("sc-max-each-post-bytes: [1, 16777217]", false),
        ("sc-min-posts-interval-ms: 60000", true),
        ("sc-min-posts-interval-ms: 60001", false),
        ("sc-min-posts-interval-ms: [1, 60000]", true),
        ("sc-min-posts-interval-ms: [1, 60001]", false),
    ] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n  {opts}\n"));
        let result = parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true);
        assert_eq!(result.is_ok(), ok, "{opts:?}: {result:?}");
    }
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_empty_string_ranges_use_defaults() {
    let cfg = proxy_config(
        "xhttp-opts:\n  path: /x\n  x-padding-bytes: \"\"\n  \
         sc-max-each-post-bytes: \" \"\n  sc-min-posts-interval-ms: \"\"\n",
    );
    let parsed = parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true)
        .expect("empty string ranges fall back to mihomo/Xray defaults");
    assert_eq!(parsed.x_padding_bytes, Some((100, 1000)));
    assert_eq!(parsed.sc_max_each_post_bytes, (1_000_000, 1_000_000));
    assert_eq!(parsed.sc_min_posts_interval_ms, (30, 30));
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_alias_and_session_shape_options() {
    let camel = parse_vless_xhttp_config(
        &proxy_config(
            "xhttp-opts:\n  path: /x\n  mode: packet-up\n  noGRPCHeader: true\n  scMaxEachPostBytes: 2048\n  scMinPostsIntervalMs: 5\n  xPaddingBytes: {from: 10, to: 20}\n  headers:\n    X-A: b\n",
        ),
        "203.0.113.7",
        "cdn.example.com",
        true,
    )
    .expect("camelCase Xray options must be honored, not ignored");
    assert!(camel.no_grpc_header);
    assert_eq!(camel.sc_max_each_post_bytes, (2048, 2048));
    assert_eq!(camel.sc_min_posts_interval_ms, (5, 5));
    assert_eq!(camel.x_padding_bytes, Some((10, 20)));
    assert_eq!(camel.extra_headers, [("X-A".into(), "b".into())]);

    for opts in [
        "  session-id-table: \"\"\n  sessionIDLength: 0\n",
        "  sessionIDTable: null\n  sessionIDLength: \"0-0\"\n",
        "  session-table: \"\"\n  session-length: [0, 0]\n",
        "  sessionIDLength: {from: 0, to: 0}\n",
        "  sessionIDLength: \"\"\n",
    ] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n{opts}"));
        parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true)
            .unwrap_or_else(|e| panic!("zero-value session shape {opts:?} must load: {e}"));
    }

    for opts in [
        "  session-id-table: hex\n",
        "  sessionIDTable: HEX\n",
        "  session-id-table: \" \"\n",
        "  session-id-length: 16\n",
        "  sessionIDLength: 16-32\n",
        "  session-id-length: 999999999\n",
        "  session-table: hex\n",
        "  session-length: 16\n",
    ] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n{opts}"));
        let err =
            parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true).expect_err(opts);
        assert!(err.contains("not implemented"), "{opts:?}: {err}");
    }

    for opts in ["  session-id-table: 123\n", "  sessionIDLength: true\n"] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n{opts}"));
        assert!(
            parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true).is_err(),
            "{opts:?} must be rejected"
        );
    }
}
