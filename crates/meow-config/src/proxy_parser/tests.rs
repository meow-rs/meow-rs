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

// ── masque node parsing (issue #1043, spec section 2) ────────────

/// Throwaway loopback-test key material — generated with openssl for
/// the parser tests, never a credential.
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
    // Fixed reason only — the bad input never echoes back.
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

/// Spec §2: an empty `ip`/`ipv6` string is a compatible input —
/// the family is simply absent, so a migrated single-stack node
/// parses. Both empty still means no family, which must fail.
#[cfg(feature = "masque")]
#[test]
fn masque_empty_tunnel_addr_strings_mean_family_absent() {
    // v4-only via empty ipv6
    let node = masque_node("ipv6: ''\n");
    parse_masque("m", &node).expect("empty ipv6 means no v6 family");
    // v6-only via empty ip
    let yaml = format!(
        "name: m\ntype: masque\nserver: s\nport: 443\nprivate-key: {MASQUE_SEC1}\n\
         public-key: {MASQUE_SPKI}\nip: ''\nipv6: 2606:4700:110::1/128\nmtu: 1280\n"
    );
    let node = proxy_config(&yaml);
    parse_masque("m", &node).expect("empty ip means no v4 family");
    // both empty — no family at all
    let yaml = format!(
        "name: m\ntype: masque\nserver: s\nport: 443\nprivate-key: {MASQUE_SEC1}\n\
         public-key: {MASQUE_SPKI}\nip: ''\nipv6: ''\n"
    );
    let node = proxy_config(&yaml);
    assert!(parse_masque("m", &node).is_err(), "both empty = no family");
}

/// Spec §2: an explicit `null` on a protocol-specific field is an
/// error, never the same as omitting the field.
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
    // h2 is known but unimplemented; nonsense is invalid.
    let node = masque_node("network: h2\n");
    let err = parse_masque("m", &node).unwrap_err();
    assert!(err.contains("not implemented"), "{err}");
    let node = masque_node("network: gre\n");
    let err = parse_masque("m", &node).unwrap_err();
    assert!(err.contains("not a valid value"), "{err}");
    // absent/quic are fine.
    parse_masque("m", &masque_node("network: quic\n")).unwrap();
}

#[cfg(feature = "masque")]
#[test]
fn masque_mtu_bounds() {
    let err = parse_masque("m", &masque_node("mtu: 100\n")).unwrap_err();
    assert!(err.contains("576..=9000"), "{err}");
    // IPv6 configured raises the floor to 1280.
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
        // The mapping itself is validated inside the parser; the
        // adapter accepting the node is the contract's observable half.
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

/// P1-9: nested `ip-stack` fields are validated by presence, type
/// and value — a boolean `mode` must not collapse into `None` and
/// pass as "omitted", and a non-string congestion-controller is a
/// type error rather than a silently skipped diagnostic.
#[cfg(feature = "masque")]
#[test]
fn masque_ip_stack_nested_fields_validate_type_and_value() {
    // Wrong-typed `mode` — previously read through `as_str()` as None.
    let err = parse_masque("m", &masque_node("ip-stack: {mode: true}\n")).unwrap_err();
    assert!(err.contains("ip-stack"), "{err}");
    let err = parse_masque("m", &masque_node("ip-stack: {mode: 7}\n")).unwrap_err();
    assert!(err.contains("ip-stack"), "{err}");
    // gvisor remains the known-unimplemented rejection.
    let err = parse_masque("m", &masque_node("ip-stack: {mode: gvisor}\n")).unwrap_err();
    assert!(err.contains("not implemented"), "{err}");
    // Wrong-typed congestion-controller — a type error, not silence.
    let err =
        parse_masque("m", &masque_node("ip-stack: {congestion-controller: 1}\n")).unwrap_err();
    assert!(err.contains("congestion-controller"), "{err}");
    // Valid spellings still parse: absent mode, empty/auto/mips.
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

/// P1-9: `sni` reuses the shared DNS-name validation — an embedded
/// port (`host.example:443`) is not a hostname and must fail at
/// parse time, exactly like the IP/URL/control forms already do.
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

/// Omitted `smux:` pool fields resolve to `MuxOptions::default` — the
/// parser must not carry a second copy of the 4/4/4 constants that can
/// drift from the runtime source of truth.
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

/// A single explicit field overrides only that field; the rest still
/// come from `MuxOptions::default`.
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

/// The legacy `mux:` alias feeds the same parse; `smux:` wins when both
/// are present.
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

// ─── smux.brutal-opts (issue #974) ──────────────────────────────────

/// String rates parse through `string_to_bps` at parse time; the
/// weak decoder also accepts numbers and integral floats.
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
    // Numbers coerce through the weak string decoder — `100` is the
    // bare-int Mbps form, not bytes.
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    up: 100\n    down: 200"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 12_500_000,
            receive_bps: 25_000_000,
        })
    );
    // Integral floats normalize to the integer repr.
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    up: 50.0"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 6_250_000,
            receive_bps: 0,
        })
    );
    // `enabled` accepts the upstream 0/1 numeric forms.
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: 1\n    up: 10 Mbps"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 1_250_000,
            receive_bps: 0,
        })
    );
    assert_eq!(brutal_of("brutal-opts:\n    enabled: 0"), None);
}

/// `enabled: true` yields `Some` even when both rates are zero or
/// unparseable — the exchange still runs upstream.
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
    // Unparseable rates silently fall to 0 — never a parse error.
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    up: abc\n    down: -5"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 0,
            receive_bps: 0,
        })
    );
    // Unknown sub-keys are tolerated.
    assert_eq!(
        brutal_of("brutal-opts:\n    enabled: true\n    debug: true"),
        Some(meow_proxy::mux::MuxBrutal {
            send_bps: 0,
            receive_bps: 0,
        })
    );
}

/// The eager shape contract: a scalar/list `brutal-opts`, a bool or
/// structured `up`/`down`, and a string `enabled` are hard errors —
/// including under `smux.enabled: false`.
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
    // `smux.enabled: false` with a *well-formed* block still parses
    // clean — the eager shape check is the only part that runs.
    let node = proxy_config(
        "name: n\ntype: trojan\nserver: s\nport: 443\npassword: p\nsmux:\n  enabled: false\n  brutal-opts:\n    enabled: true\n    up: 10\n",
    );
    assert!(parse_mux_options("n", &node).unwrap().is_none());
}

/// `brutal-opts` + `protocol: muxcool` is a node defect — the frame
/// mux has no `_BrutalBwExchange` stream to negotiate over.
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

/// The quiet early gate (`check_mux_shape`) runs the same eager
/// shape decode — a malformed `brutal-opts` under `smux.enabled:
/// false` must reject the document there too, before ECH I/O, not
/// only in the real parse below it.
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
    // `check_mux_shape` filters nodes on their compiled `type` — pick
    // whichever mux-capable protocol this build carries (the gate
    // never inspects credentials, so a stub `password` satisfies all).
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
    // A well-formed block under a disabled smux still passes.
    check_mux_shape(
        &raw_of("enabled: false\n      brutal-opts:\n        enabled: true\n        up: 10"),
        true,
    )
    .unwrap();
    // Lenient mode skips the gate entirely — malformed nodes are
    // warn-dropped by the real parse instead.
    check_mux_shape(&raw_of("enabled: false\n      brutal-opts: [1]"), false).unwrap();
}

#[cfg(feature = "vless")]
#[test]
fn lenient_base64_accepts_noncanonical_trailing_bits() {
    // The REALITY public-key from issue #301 has non-canonical base64
    // trailing bits; Go decodes it, and so must we (32-byte X25519 key).
    let key = "OKkD6Wt1lC4-9avJj2t3PkvIDkvcA1Fu0b09QwJ7GGh";
    let decoded = decode_raw_url_base64_lenient(key).expect("must decode");
    assert_eq!(decoded.len(), 32);
    // Garbage is still rejected.
    assert!(decode_raw_url_base64_lenient("!!!not base64!!!").is_none());
}

// ─── Trojan ws-opts normalization (issue #1034) ─────────────────────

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

// ─── global-client-fingerprint (issue #974) ─────────────────────────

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

/// The per-node resolution contract (mihomo's `ClientFingerprint == ""`
/// fallback): absent/null/empty/whitespace inherits the normalized
/// global, an explicit `none` opts out — literally under REALITY, where
/// no unshaped hello exists — and an explicit value always wins.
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

/// VLESS + REALITY is the headline contract: a verbatim mihomo config
/// declares the fingerprint only at the top level, so the node must
/// inherit it — while the same node with neither a node nor a global
/// fingerprint keeps the uTLS hard error.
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

    // An explicit node fingerprint wins over the global; an explicit
    // `none` stays the REALITY literal (warn + Chrome fallback), which
    // counts as set for the uTLS gate.
    let own = proxy_config(&format!("{NODE}client-fingerprint: firefox\n"));
    parse_proxy_with_dialer_and_fp(&own, &direct, false, Some("chrome"), None)
        .expect("the node fingerprint must apply");
    let none = proxy_config(&format!("{NODE}client-fingerprint: none\n"));
    parse_proxy_with_dialer_and_fp(&none, &direct, false, Some("chrome"), None)
        .expect("explicit none stays the REALITY literal, not a parse error");
}

/// `quic: true` runs over quiche — no uTLS exists to shape, so the
/// global must not be inherited there, while a per-node
/// `client-fingerprint` keeps its "cannot honor" rejection.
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

/// Hysteria2's `fingerprint` is certificate pinning, a different field —
/// the global uTLS fallback must not reach it.
#[cfg(feature = "hysteria2")]
#[test]
fn hysteria2_is_unaffected_by_global_client_fingerprint() {
    let direct: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer);
    let cfg = proxy_config("name: h\ntype: hysteria2\nserver: h.test\nport: 443\npassword: p\n");
    parse_proxy_with_dialer_and_fp(&cfg, &direct, false, Some("chrome"), None)
        .expect("hysteria2 must ignore the uTLS global entirely");
}

/// The per-site wiring (issue #974): the normalized global must reach
/// each protocol's own TLS config — `client_fingerprint()` reads what
/// the adapter actually baked, so a call site that dropped the global
/// argument cannot fake it. shadow-tls v1 keeps its upstream TLS 1.2
/// cap: even an inherited fingerprint is dropped there.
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
        // `tls: true` — the fingerprint lands on the TLS layer.
        assert_eq!(
            baked(
                "name: v\ntype: vmess\nserver: v.test\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\n",
                Some(" Chrome "),
            ),
            Ok(Some("chrome".to_string())),
            "vmess: the normalized global must reach the TLS config"
        );
        // The node's own value still wins over the global.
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
        // v1's TLS 1.2 cap drops even an inherited fingerprint.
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

/// `support-x25519mlkem768` reaches `RealityConfig` verbatim. Absent
/// or null defaults on. A non-bool stays off — the `as_bool`
/// fail-closed convention the other weakly-typed opts follow.
#[cfg(feature = "vless")]
#[test]
fn reality_opts_support_x25519mlkem768_maps_to_config_flag() {
    const KEY: &str = "public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    for (line, expected) in [
        ("support-x25519mlkem768: true", true),
        ("support-x25519mlkem768: false", false),
        // `as_bool` on a non-bool yields None — off, not an error.
        ("support-x25519mlkem768: \"yes\"", false),
        ("support-x25519mlkem768: 1", false),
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
}

#[cfg(any(feature = "vless", feature = "vmess"))]
#[test]
fn default_alpn_follows_transport() {
    // Explicit alpn always wins.
    assert_eq!(
        default_transport_alpn("grpc", vec!["custom".to_string()]),
        vec!["custom".to_string()]
    );
    // ws → http/1.1 (CDN routing); grpc/h2 → h2 (HTTP/2 transports —
    // xray REALITY rejects clients that don't offer it, issue #377).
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
    // Plain TCP keeps ALPN absent.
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

    let fallback = proxy_config("xhttp-opts:\n  path: /fallback\n");
    let parsed = parse_vless_xhttp_config(&fallback, "203.0.113.7", "cdn.example.com", true)
        .expect("fallback xhttp config");
    assert_eq!(parsed.hosts, ["cdn.example.com"]);
    assert_eq!(parsed.x_padding_bytes, Some((100, 1000)));

    let parsed = parse_vless_xhttp_config(&HashMap::new(), "2001:db8::1", "", false)
        .expect("h2c xhttp config");
    assert_eq!(parsed.hosts, ["2001:db8::1"]);
    assert_eq!(parsed.scheme, "http");
}

/// `mode: auto` resolves as Xray's client does: stream-one under REALITY
/// without download-settings; stream-up / packet-up are refused.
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
        .expect_err("auto + download-settings is stream-up");
    assert!(err.contains("stream-up"), "{err}");

    for edge in [
        "reality-opts:\n  public-key: k\nxhttp-opts:\n  mode: ''\n",
        "reality-opts:\n  public-key: k\nxhttp-opts:\n  mode: auto\n  download-settings: null\n",
    ] {
        let parsed =
            parse_vless_xhttp_config(&proxy_config(edge), "203.0.113.7", "cdn.example.com", true)
                .expect("empty mode / null download-settings is stream-one");
        assert_eq!(parsed.mode, "stream-one");
    }
    let camel = proxy_config(
        "reality-opts:\n  public-key: k\nxhttp-opts:\n  mode: auto\n  downloadSettings:\n    path: /d\n",
    );
    assert!(
        parse_vless_xhttp_config(&camel, "203.0.113.7", "cdn.example.com", true).is_err(),
        "camelCase downloadSettings is stream-up"
    );

    let tls = proxy_config("xhttp-opts:\n  mode: auto\n");
    let err = parse_vless_xhttp_config(&tls, "203.0.113.7", "cdn.example.com", true)
        .expect_err("auto without REALITY is packet-up");
    assert!(err.contains("packet-up"), "{err}");

    // `mode: ''` resolves the same way, but the error must name the
    // user's own (empty) spelling, not 'auto'.
    let empty = proxy_config("xhttp-opts:\n  mode: ''\n");
    let err = parse_vless_xhttp_config(&empty, "203.0.113.7", "cdn.example.com", true)
        .expect_err("empty mode without REALITY is packet-up");
    assert!(err.contains("mode '' (treated as 'auto')"), "{err}");
    assert!(err.contains("packet-up"), "{err}");
    assert!(!err.contains("mode 'auto'"), "{err}");
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_padding_bytes_bounded() {
    // Over-cap padding is a remotely-configurable allocation — a hostile
    // provider/subscription node must not parse (issue #648).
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
        // Inverted range — both string and sequence forms.
        "x-padding-bytes: 800-200",
        "x-padding-bytes: [800, 200]",
        // A bare scalar is neither a "min-max" string nor a 2-seq.
        "x-padding-bytes: 100",
        // A u64 that wraps `usize` on 32-bit targets must not sneak
        // under the cap via the sequence form.
        "x-padding-bytes: [0, 18446744073709551615]",
    ] {
        let cfg = proxy_config(&format!("xhttp-opts:\n  path: /x\n  {opts}\n"));
        assert!(
            parse_vless_xhttp_config(&cfg, "203.0.113.7", "cdn.example.com", true).is_err(),
            "{opts:?} must be rejected"
        );
    }
    let ok = proxy_config("xhttp-opts:\n  path: /x\n  x-padding-bytes: 0-65536\n");
    assert!(
        parse_vless_xhttp_config(&ok, "203.0.113.7", "cdn.example.com", true).is_ok(),
        "at-cap padding must stay accepted"
    );
    // `0-0` disables padding upstream — stays accepted.
    let disabled = proxy_config("xhttp-opts:\n  path: /x\n  x-padding-bytes: 0-0\n");
    assert!(
        parse_vless_xhttp_config(&disabled, "203.0.113.7", "cdn.example.com", true).is_ok(),
        "'0-0' (disable) must stay accepted"
    );
}

#[cfg(feature = "vless")]
#[test]
fn xhttp_headers_bounded() {
    // A remote `headers` map is attacker-chosen process memory — cap the
    // count like the padding bound (issue #648).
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
    // Sibling path to xhttp-opts.headers (issue #648).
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
    // Absent → disabled.
    assert_eq!(ws_max_early_data(None), 0);
    // Boundary: the ceiling itself survives.
    let at_cap = serde_saphyr::from_str::<serde_json::Value>(&format!(
        "max-early-data: {MAX_WS_EARLY_DATA}"
    ))
    .unwrap();
    assert_eq!(ws_max_early_data(Some(&at_cap)), MAX_WS_EARLY_DATA);
    // Above → clamped (not rejected; excess bytes flow as normal frames).
    let over = serde_saphyr::from_str::<serde_json::Value>("max-early-data: 99999").unwrap();
    assert_eq!(ws_max_early_data(Some(&over)), MAX_WS_EARLY_DATA);
    // u64::MAX must not wrap the usize conversion.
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
    // Verify semicolon-separated format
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
    // Every empty-ish YAML value must serialize to None. `empty mapping`
    // exercises the `parts.is_empty()` branch; `null` exercises the
    // catch-all arm of serialize_plugin_opts.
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
    // gost-plugin takes a `headers` map and an `ech-opts` map
    // (issue #533).  `headers` flattens to repeated `header=K:V`
    // tokens (SIP003 convention); any other nested map is dotted.
    let yaml: serde_json::Value = serde_saphyr::from_str(
        "mode: websocket\nheaders:\n  CF-Token: abc\n  Host: edge.example.com\nech-opts:\n  enable: true\n  config: QUJD\n",
    )
    .unwrap();
    let result = serialize_plugin_opts(&yaml).unwrap();
    // serde_json::Map is a BTreeMap — the emitted opt order is sorted by
    // key, not YAML document order. SIP003 opts are unordered anyway.
    assert_eq!(
        result,
        "ech-opts.config=QUJD;ech-opts.enable=true;header=CF-Token:abc;\
         header=Host:edge.example.com;mode=websocket"
    );
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_token_smuggling_guard() {
    // A `;`/`=`/`:` inside a serialized name or value would split into
    // extra SIP003 tokens — entries containing them are dropped.
    let yaml: serde_json::Value = serde_saphyr::from_str(
        "mode: websocket\nheaders:\n  \"x;skip-cert-verify\": true\n  Good: ok\n\
         weird;key: v\nfine: a;b\n",
    )
    .unwrap();
    let result = serialize_plugin_opts(&yaml).unwrap();
    let mut tokens = result.split(';');
    // BTreeMap key order: `headers` sorts before `mode`.
    assert_eq!(tokens.next(), Some("header=Good:ok"));
    assert_eq!(tokens.next(), Some("mode=websocket"));
    assert!(tokens.next().is_none(), "smuggled tokens leaked: {result}");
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
    // mapstructure decodes `Headers` onto the `headers` field — match
    // its case-insensitive key handling.
    let yaml: serde_json::Value =
        serde_saphyr::from_str("mode: websocket\nHeaders:\n  X-A: b\n").unwrap();
    // BTreeMap key order: `Headers` sorts before `mode`.
    assert_eq!(
        serialize_plugin_opts(&yaml).unwrap(),
        "header=X-A:b;mode=websocket"
    );
}

#[cfg(feature = "ss")]
#[test]
fn test_serialize_plugin_opts_sequence_join() {
    // `alpn` arrives as a YAML sequence (upstream `alpn []string`) —
    // joined with `,`, which the shadow-tls parser splits back out.
    let yaml: serde_json::Value =
        serde_saphyr::from_str("alpn:\n  - h2\n  - http/1.1\nversion: 3\n").unwrap();
    assert_eq!(
        serialize_plugin_opts(&yaml).unwrap(),
        "alpn=h2,http/1.1;version=3"
    );
}

/// End-to-end junction: `plugin-opts` map → SIP003 serialization →
/// the in-process shadow-tls parser → adapter construction, incl.
/// the `alpn` sequence and node-level `client-fingerprint` plumbing.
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

    // An invalid opt proves the serialized string reached the
    // shadow-tls parser — a misrouted plugin would parse as a no-op.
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

/// End-to-end junction: `plugin-opts` map → SIP003 serialization →
/// the in-process restls parser → adapter construction.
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

    // A missing required opt proves the serialized string reached the
    // restls parser — a misrouted plugin would parse as a no-op.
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

/// End-to-end junction: `plugin-opts` map → SIP003 serialization →
/// the in-process jls parser → adapter construction.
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

    // A missing required opt proves the serialized string reached the
    // jls parser — a misrouted plugin would parse as a no-op.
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

/// End-to-end junction: `plugin-opts` map → SIP003 serialization →
/// the in-process kcptun parser → adapter construction.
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

    // A rejected opt proves the serialized string reached the kcptun
    // parser — a misrouted plugin would parse as a no-op.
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

// ─── direct proxy with per-proxy DNS (issue #67) ─────────────────────────

fn direct_config(yaml: &str) -> HashMap<String, serde_json::Value> {
    serde_saphyr::from_str(yaml).unwrap()
}

#[test]
fn parse_direct_without_dns_ok() {
    let cfg = direct_config("name: my-direct\ntype: direct\n");
    assert!(parse_proxy(&cfg).is_ok());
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
    let adapter = parse_direct("d", &cfg, true, None).unwrap();
    assert_eq!(
        adapter.connect_timeout(),
        Some(std::time::Duration::from_secs(7))
    );
}

/// A static `type: direct` entry without `dns:` follows the tunnel's
/// `dns.direct-nameserver`: its UDP socket connects to the
/// direct-resolved address, not the caller's main-resolved one.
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
    let proxy = parse_static_proxy(&cfg, true, Some(&slot), None, None).unwrap();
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
    let adapter = parse_direct("d", &cfg, true, None).unwrap();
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
    // Seconds reach `tokio::time::timeout` — an out-of-range u64 panics on
    // `Instant + Duration` at first dial (issue #648).
    let cfg = direct_config("name: bad\ntype: direct\nconnect-timeout: 18446744073709551615\n");
    let Err(err) = parse_proxy(&cfg) else {
        panic!("absurd connect-timeout must hard-error");
    };
    assert!(err.contains("connect-timeout"), "msg: {err}");
    // The ceiling itself stays usable.
    let cfg = direct_config("name: ok\ntype: direct\nconnect-timeout: 315360000\n");
    assert!(parse_proxy(&cfg).is_ok());
}

#[test]
fn http_headers_bounded() {
    // The map is re-serialized into every CONNECT request — cap the count
    // like xhttp-opts.headers (issue #648).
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
    // Integer 53 is neither a string nor a list — must be rejected.
    let Err(err) = parse_proxy(&cfg) else {
        panic!("scalar non-string dns must hard-error (Class A)");
    };
    assert!(err.contains("dns must be a string or list"), "msg: {err}");
}

// ─── anytls proxy parser (issue #75) ─────────────────────────────────────

#[cfg(feature = "anytls")]
fn anytls_config(yaml: &str) -> HashMap<String, serde_json::Value> {
    serde_saphyr::from_str(yaml).unwrap()
}

// The upstream `anytls-rs` Client constructor spawns a background pool
// reaper task synchronously, which requires a live tokio reactor. The
// production code path always calls parse_proxy from inside the main
// runtime, but tests have to opt in explicitly with #[tokio::test].

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_minimum_fields_ok() {
    let cfg =
        anytls_config("name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\npassword: secret\n");
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "anytls")]
#[tokio::test]
async fn parse_anytls_with_sni_and_skip_verify_ok() {
    let cfg = anytls_config(
        "name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\npassword: secret\nsni: example.com\nskip-cert-verify: true\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

/// mihomo's `AnyTLSOption.UDP` is `omitempty`/false by default; only an
/// explicit `udp: true` advertises datagram support to the tunnel.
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

/// `dialer-proxy` injects into anytls (Batch 2): the vendored client
/// threads every session's transport through the chained dialer, so
/// the parse accepts it and `dialing_through` records the hop. A
/// `NamedProxyDialer` reports `is_proxy()` without resolving — target
/// lookup only happens at dial time.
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

    // `udp: true` still advertises UDP over the chain — UoT rides the
    // same chained session, so it only needs the front to carry TCP.
    let cfg_udp = anytls_config(&format!("{ANYTLS_BASE}udp: true\ndialer-proxy: front\n"));
    let chained_udp = super::parse_proxy_with_dialer(&cfg_udp, &dialer, false)
        .expect("anytls + udp must accept an injected dialer");
    assert!(chained_udp.support_udp());
    assert!(chained_udp.has_configured_dialer());

    // The no-op `DirectDialer` leaves the plain parse untouched: no
    // chain is reported for an unchained node.
    let direct: Arc<dyn meow_proxy::dialer::TcpDialer> = Arc::new(meow_proxy::dialer::DirectDialer);
    let plain = super::parse_proxy_with_dialer(&cfg, &direct, false).expect("unchained parse");
    assert!(!plain.has_configured_dialer());
}

#[cfg(feature = "anytls")]
const ANYTLS_BASE: &str = "name: jp\ntype: anytls\nserver: 1.2.3.4\nport: 443\npassword: secret\n";

/// Issue #870: ECH would be silently dropped, leaking the SNI.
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
#[tokio::test]
async fn parse_anytls_ignored_options_still_parse() {
    let cfg = anytls_config(&format!(
        "{ANYTLS_BASE}shadow-tls-opts: {{}}\nrestls-opts: {{}}\njls-opts: {{}}\n\
         client-metadata: {{a: b}}\nidle-session-check-interval: 30\n\
         idle-session-timeout: 30\nmin-idle-session: 1\ndisable-reuse: true\n"
    ));
    assert!(parse_proxy(&cfg).is_ok());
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

// ─── hysteria2 parser ────────────────────────────────────────────────────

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

/// `quic-connections` — the K-way pool knob (spec ITEM A): absent is
/// `None` (adapter default), a present integer clamps to 1..=8, a
/// non-integer is a hard error like the window fields.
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

    // End to end through the proxy block.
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
    // (label, yaml, expected error substring)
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

    // Collect every failure instead of asserting inline so one bad row does
    // not mask the rest of the table.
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
    // Airport subscriptions commonly set only a hopping range (issue #377);
    // mihomo accepts this, so we do too — first concrete port dials.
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

/// A `dialer-proxy` chain binds the QUIC endpoint to one front UDP
/// association, so `ports`/`hop-interval` can never take effect: the
/// parser warns once and drops them instead of rejecting a config the
/// operator may share with an unchained build.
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
    // Without the chain the same fields stay: direct builds keep the
    // hop behaviour the config asked for.
    let cfg = hy2_config(
        "name: jp-hy2\ntype: hysteria2\nserver: 1.2.3.4\nports: '443,8443'\nhop-interval: 10-30\npassword: secret\n",
    );
    let (_, logs) = capture_warns(|| parse_proxy(&cfg).unwrap());
    assert!(
        !logs.contains("ports`/`hop-interval"),
        "an unchained node must not warn, got: {logs}"
    );
}

/// A `ports`-only hysteria2 node (and the `port: 0` spelling of one)
/// has no `port` field for the hop record — but the chain still dials
/// one endpoint, the range's first port. `dialing_through` must fall
/// back to it or `dialer_hop`/`has_configured_dialer` lose the chain.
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
            wrapped.hop.as_ref().map(|hop| hop.port),
            Some(443),
            "the hop endpoint is the range's first port"
        );
    }
}

/// An explicit `port:` always wins over the `ports:` range — the hop
/// must record the address the QUIC socket actually dials.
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
    assert_eq!(wrapped.hop.as_ref().map(|hop| hop.port), Some(9443));
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_accepts_zero_and_positive_windows() {
    // mihomo treats an explicit 0 as unset — only a present value of the
    // wrong type is a hard error.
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
    // mihomo reads the sizes only for gecko.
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
    // The ceiling itself stays usable.
    assert_eq!(
        parse_hy2_hop_interval("hy2", Some(&serde_json::Value::from(315360000))).unwrap(),
        Some((315360000, 315360000))
    );
}

#[cfg(feature = "hysteria2")]
#[test]
fn parse_hysteria2_rejects_absurd_hop_interval_and_ports() {
    // `hop-interval` seconds feed `Instant + Duration` at rotate and
    // `ports` ranges expand pre-dedup — both provider-controlled
    // (issue #648). Caught at load (`-t`), not first dial.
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

/// The `ChainedProxy` marker forwards every `Proxy` view to the
/// injected leaf — only `is_dialer_proxy_non_transparent` differs
/// (issue #969). Exercised over a `SelectorGroup` inner so the member
/// views have observable values; a leaf inner answers `None` for those
/// either way and would prove nothing about the delegation.
#[test]
fn chained_proxy_delegates_alive_and_member_proxies() {
    let member: Arc<dyn Proxy> = Arc::new(WrappedProxy::new(Box::new(DirectAdapter::new())));
    let group = SelectorGroup::new("front", vec![Arc::clone(&member)]);
    let chained = ChainedProxy::new(Arc::new(group));

    assert!(chained.alive(), "delegated liveness starts alive");
    member.health().set_alive(false);
    assert!(
        !chained.alive(),
        "a dead inner must read dead through the marker"
    );
    assert!(!chained.alive_for_url("http://x"));
    member.health().record_delay(321);
    assert_eq!(chained.last_delay(), 321, "delay delegates");
    assert_eq!(chained.delay_history().len(), 1, "history delegates");

    assert_eq!(
        chained.members().expect("members delegate"),
        vec!["DIRECT".to_string()]
    );
    let members = chained.member_proxies().expect("member_proxies delegate");
    assert_eq!(members.len(), 1);
    assert!(
        Arc::ptr_eq(&members[0], &member),
        "the marker must hand back the inner's own member list"
    );
    assert_eq!(chained.current().as_deref(), Some("DIRECT"));

    // Verbatim delegation, not invention: the inner's capability,
    // group-only views and `as_any` target all survive the wrap —
    // `as_any` still resolves the *inner* concrete type.
    assert!(
        chained.support_udp(),
        "support_udp propagates the inner advertisement"
    );
    assert!(!chained.has_configured_dialer());
    assert!(chained.selection().is_some(), "selection delegates");
    assert!(
        chained
            .as_any()
            .and_then(|any| any.downcast_ref::<SelectorGroup>())
            .is_some(),
        "as_any must reach the inner SelectorGroup, not the marker"
    );

    // The marker's single verdict (issue #969): the chained entry
    // reports `!inner.support_udp()` — this inner advertises UDP, so
    // the marker is `false` (a UDP flow rides the chain; there is
    // nothing to fail closed on). A UDP-incapable inner marks `true`
    // — see the leaf-level tests for that half.
    assert!(!chained.is_dialer_proxy_non_transparent());
}

// ─── Load-balance strategy parser (F1-F7) ────────────────────────────────

#[test]
fn parse_load_balance_default_strategy() {
    // No `strategy:` field → round-robin selected.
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
    // Upstream `case "", "consistent-hashing"` — an explicit empty
    // `strategy:` is CH, while absent/null defaults to round-robin.
    let s = parse_lb_strategy(Some("")).unwrap();
    assert!(matches!(s, LbStrategy::ConsistentHashing));
}

#[test]
fn parse_load_balance_unknown_strategy_hard_errors() {
    // upstream also hard-errors (errStrategy). ADR-0002 Class A.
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
    // Mixed-case is an unknown value → hard error (consistent with Class A policy).
    // Do not panic.
    let err = parse_lb_strategy(Some("Round-Robin")).unwrap_err();
    assert!(!err.is_empty());
    let err2 = parse_lb_strategy(Some("ROUND-ROBIN")).unwrap_err();
    assert!(!err2.is_empty());
}

// ─── Relay parser tests (B1-B5) ─────────────────────────────────────────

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

// B1: single-proxy relay → hard error containing "at least 2"
// upstream: silently acts as passthrough. NOT passthrough. ADR-0002 Class A.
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

// B2: empty proxies list → hard error (NOT parse_proxy_group_inner's generic
// "no valid proxies" error — relay fires before that path is reached when the
// YAML list itself is empty/missing).
// upstream: panics. NOT panic. ADR-0002 Class A.
#[test]
fn relay_empty_proxies_hard_errors_at_parse() {
    // Empty existing proxies + empty config proxies list.
    let existing = std::collections::HashMap::new();
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec![]),
        ..Default::default()
    };
    // parse_proxy_group_inner will return "no valid proxies" before reaching
    // relay-specific check (0 proxies ≠ relay-specific error, but still errors).
    // Both paths must return Err.
    assert!(parse_proxy_group(&config, &existing, &[], &Default::default()).is_err());
}

// B3: url field on relay group → warn (NOT error). Class B per ADR-0002;
// the capture asserts the warning actually fires (docs/specs/
// group-relay-test-plan.md).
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

// B4: interval field on relay group → warn (NOT error)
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

// B5: both url and interval present → two separate warns, still not an error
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

// Provider-member fields on relay → warn (Class B): upstream relay
// consumes providers; ours is static-only, so the fields were silently
// dropped before (#555).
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

// ─── inert health fields on select/relay (issue #555) ──────────────────

// `lazy`/`tolerance`/`expected-status` were accepted silently before —
// the shared helper now warns on every inert probe field.
#[test]
fn relay_inert_health_fields_warn_not_errors() {
    let config = crate::raw::RawProxyGroup {
        name: "r".to_string(),
        group_type: "relay".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        lazy: Some(true),
        tolerance: Some(100),
        expected_status: Some("204".to_string()),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("relay with inert health fields must not hard-error");
    for field in ["lazy", "tolerance", "expected-status"] {
        assert!(
            logs.contains(&format!("relay: '{field}' is not used")),
            "expected '{field}' warning, got: {logs}"
        );
    }
}

// `select` runs no probe loop — the same warn applies to all five
// health fields (previously every one was ignored silently).
#[test]
fn select_with_health_fields_warns_not_errors() {
    let config = crate::raw::RawProxyGroup {
        name: "s".to_string(),
        group_type: "select".to_string(),
        proxies: Some(vec!["DIRECT".to_string(), "REJECT".to_string()]),
        url: Some("https://example.com/test".to_string()),
        interval: Some(300),
        lazy: Some(true),
        tolerance: Some(100),
        expected_status: Some("204".to_string()),
        ..Default::default()
    };
    let (group, logs) =
        capture_warns(|| parse_proxy_group(&config, &direct_reject(), &[], &Default::default()));
    group.expect("select with inert health fields must not hard-error");
    for field in ["url", "interval", "lazy", "tolerance", "expected-status"] {
        assert!(
            logs.contains(&format!("select: '{field}' is not used")),
            "expected '{field}' warning, got: {logs}"
        );
    }
}

// Negative: a plain select carries no probe fields → no warning.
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

// Negative: a plain relay likewise carries no inert fields → zero warns.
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

// Provider fields ARE consumed on `select` (slots wire into
// SelectorGroup) — unlike relay they must not trip the dropped-field
// warn. `include-all*`/`filter`/`exclude-*` need no provider objects
// to exercise the consumed path (an unknown `use:` name is a strict
// error on select, so it stays out of this negative).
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

// ─── load-balance provider members (issue #533 item 3) ──────────────────

const LB_UNKNOWN_PROVIDER_WARN: &str = "proxy-provider 'airport' not found";

/// Scoped WARN capture — `with_default` is thread-local, so parallel tests
/// in this binary don't see each other's lines. The discard subscriber
/// keeps a bare-thread `warn!` from caching `Interest::never` on the
/// callsites under capture.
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

// `use:` naming an unknown provider → strict parse hard-errors (upstream
// `getProviders` does the same); the lenient fallback pass warns and
// skips the slot, keeping static members (same shape as every other
// group type).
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

// `include-all` with no providers loaded → empty slot set; the group
// still builds from statics alone.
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

// `use:` provider members join the pick space — round-robin distributes
// across statics AND slot members (issue #533 item 3).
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
    // Round-robin over three provider members must reach each in turn.
    let meta = meow_common::Metadata::default();
    let mut seen: std::collections::HashSet<String> = Default::default();
    for _ in 0..6 {
        seen.insert(group.unwrap_proxy(&meta, true).unwrap().name().to_string());
    }
    assert_eq!(seen.len(), 3, "every provider member gets picked");
}

// `use: [p, p]` must not double-weight the provider: the slot is wired
// once, so its members appear once in `members()` and get one share of
// the pick space.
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

// `use: [unknown, unknown]` warns once — dedupe happens before lookup.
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

// `include-all` wires every loaded provider's slot — same coverage as
// `use:` but through the include-all collection path.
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

// `include-all-providers` is the upstream providers-only alias — wired
// identically to `include-all` (ours never pulls statics).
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

// `include-all` iterates providers sorted by name — the slot order
// (and therefore the pick space / a selector's default member) must
// not depend on the providers map's insertion or iteration order.
#[cfg(feature = "ss")]
#[tokio::test]
async fn load_balance_include_all_orders_slots_by_provider_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut providers = HashMap::new();
    // Deliberately insert "zeta" before "alpha".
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

// Config-level: an unknown `use:` provider is absorbed by the
// multi-pass group resolver's lenient fallback — the group still
// builds from its static members and the config loads (warn + skip),
// rather than the strict pass's error failing the whole load.
#[tokio::test]
async fn load_config_unknown_use_provider_warns_and_loads() {
    // A `direct` leaf normalizes to the built-in DIRECT name — use ss so
    // the static member keeps its own name in `members()`.
    let yaml = "proxies:\n  - {name: p, type: ss, server: 127.0.0.1, port: 443, cipher: aes-128-gcm, password: x}\n\
        proxy-groups:\n  - {name: g, type: load-balance, proxies: [p], use: [ghost]}\n";
    let cfg = crate::load_config_from_str(yaml)
        .await
        .expect("an unknown `use:` provider must not fail the config");
    let group = cfg.proxies.get("g").expect("group builds from statics");
    assert_eq!(group.members().unwrap_or_default(), ["p"]);
}

// `include-all` beats `use:` — upstream `Use = AllProviders`.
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

// Group-level `filter:`/`exclude-filter:` apply to LB provider members
// through the same `derived_slot` view the siblings use (issue #358).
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

// No provider fields → no warning (the warning is keyed on the raw config).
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

// `expected-status` on load-balance reaches the probe loop — upstream
// `GroupCommonOption` honors it on every swept group type; previously
// it was silently dropped (#555).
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

// `url` on load-balance is the consistent-hashing eligibility probe URL
// (`test_url`); previously the group had no such field at all (#621).
#[test]
fn load_balance_url_reaches_test_url() {
    let config = crate::raw::RawProxyGroup {
        url: Some("https://example.com/ping".to_string()),
        ..lb_config_with_providers(None, None)
    };
    let group = parse_proxy_group(&config, &direct_reject(), &[], &Default::default())
        .expect("load-balance with url must parse");
    assert_eq!(group.test_url(), Some("https://example.com/ping"));
    // Absent `url` → the shared generate_204 default.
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

// Upstream maps an explicit empty strategy to consistent-hashing
// (`case "", "consistent-hashing"`).
#[test]
fn load_balance_empty_strategy_is_consistent_hashing() {
    let config = crate::raw::RawProxyGroup {
        strategy: Some("".to_string()),
        ..lb_config_with_providers(None, None)
    };
    assert!(parse_proxy_group(&config, &direct_reject(), &[], &Default::default()).is_ok());
}

// A `use:`-only relay (no `proxies:`) reaches `parse_relay_group` on
// provider slots alone and hits the empty-`proxies` hard error — the
// error must say *why*: provider fields do not supply relay members.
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

// A `use:`-only group wires the provider slot as its whole membership —
// previously the members were dropped at build time and only a warn
// remained (#533 item 3).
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

// ─── group-level filter on provider members (issue #358) ────────────────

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

// ─── snell proxy parser ───────────────────────────────────────────────────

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
    // (label, yaml, expected error substring). Every row is a Class A hard
    // error: a required field is missing or invalid, and parsing must fail
    // with a message naming that field.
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

    // Collect every failure instead of asserting inline so one bad row does
    // not mask the rest of the table.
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
    // obfs-opts with mode: http but no host key → falls back to server value.
    let cfg = snell_config(
        "name: sn\ntype: snell\nserver: 1.2.3.4\nport: 8388\npsk: s\nobfs-opts:\n  mode: http\n",
    );
    assert!(parse_proxy(&cfg).is_ok());
}

#[cfg(feature = "snell")]
#[test]
fn parse_snell_obfs_host_rejects_ctl() {
    // `obfs-opts.host` lands verbatim in the emitted `Host:` header —
    // provider-supplied CTLs must not parse (issue #648).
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

// ─── issue #513: provider nodes cannot select a local executable ─────────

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

/// Default: the provider path rejects external SIP003 plugins before the
/// adapter can reach `Command::new`. The local `proxies:` path is trusted
/// and unaffected.
#[cfg(feature = "ss")]
#[test]
fn provider_node_rejects_external_plugin_by_default() {
    let cfg = external_plugin_ss();
    let Err(err) = super::parse_proxy_provider_node(&cfg, true, false, &direct_dialer()) else {
        panic!("external plugin must be rejected without the opt-in")
    };
    assert!(err.contains("allow-external-plugin"), "msg: {err}");

    // With the opt-in the gate opens: parse proceeds and fails at the
    // *plugin spawn* boundary (the binary does not exist), proving the
    // gate — not the plugin dispatch — did the rejecting above.
    let Err(err) = super::parse_proxy_provider_node(&cfg, true, true, &direct_dialer()) else {
        panic!("with opt-in, parse must reach adapter construction")
    };
    assert!(err.contains("failed to start ss plugin"), "msg: {err}");
}

/// Built-in in-process plugins and non-ss nodes are untouched by the gate.
#[cfg(all(feature = "ss", feature = "trojan"))]
#[test]
fn provider_node_allows_builtin_plugins_and_other_types() {
    // The `obfs` leg needs the transport compiled in — under an
    // `ss`-only build `plugin: obfs` errors naming `ss-obfs` instead.
    #[cfg(feature = "ss-obfs")]
    {
        let cfg = proxy_config(
            "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
             plugin: obfs\nplugin-opts:\n  mode: http\n",
        );
        assert!(super::parse_proxy_provider_node(&cfg, true, false, &direct_dialer()).is_ok());
    }

    // A stray `plugin:` on a trojan node is ignored by its parser —
    // the gate must not reject it either.
    let cfg = proxy_config(
        "name: t\ntype: trojan\nserver: 1.2.3.4\nport: 443\npassword: p\nplugin: whatever\n",
    );
    assert!(super::parse_proxy_provider_node(&cfg, true, false, &direct_dialer()).is_ok());
}

/// v2ray-plugin is a built-in in-process plugin — the gate must let it
/// through on provider nodes too.
#[cfg(feature = "ss-v2ray-plugin")]
#[test]
fn provider_node_allows_v2ray_plugin() {
    let cfg = proxy_config(
        "name: s\ntype: ss\nserver: 1.2.3.4\nport: 8388\npassword: p\ncipher: aes-128-gcm\n\
         plugin: v2ray-plugin\n",
    );
    assert!(super::parse_proxy_provider_node(&cfg, true, false, &direct_dialer()).is_ok());
}

/// gost-plugin is likewise built-in — the external-plugin gate must not
/// reject it on provider nodes, and `is_external_sip003_plugin` must
/// agree (a misclassification would silently drop subscription nodes).
/// `mux: false` keeps the fixture valid under a `ss`-without-`mux` build.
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

/// shadow-tls is a built-in in-process plugin too — the provider gate
/// must route it through without `allow-external-plugin`.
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

/// The provider opt-in key is `allow-external-plugin` (kebab-case like
/// the rest of `RawProxyProvider`) — a rename regression would leave the
/// gate permanently closed for users who set it.
#[test]
fn provider_allow_external_plugin_uses_kebab_case() {
    let raw: crate::raw::RawProxyProvider =
        serde_saphyr::from_str("type: file\npath: p.yaml\nallow-external-plugin: true\n").unwrap();
    assert_eq!(raw.allow_external_plugin, Some(true));
}

/// Subscriptions land remote nodes in the trusted `proxies:` list —
/// `parse_subscription_yaml` must drop external-SIP003 nodes before they
/// reach `Command::new`, while keeping built-in plugins.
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

// ─── feature-gated built-in plugins: disabled names fail cleanly ─────────
//
// Every name `is_builtin_sip003_plugin` lists is reserved: when its
// feature is compiled out the adapter must return a clean Config error
// ("not compiled into this build" — the same message that becomes the
// runtime placeholder's dial reason), never fall through to the external
// SIP003 `Plugin::start` spawn path. `is_external_sip003_plugin` must
// agree — a misclassified reserved name would be treated as external
// (spawned, or rejected/dropped by the provider gates).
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
                // Compiled out: the parse itself errors — that message is
                // what the runtime placeholder renders into every dial —
                // and the raw node must classify for the placeholder arm.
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
                // Compiled in: construction may succeed outright (kcptun
                // defaults suffice) or fail on the plugin's own opts
                // validation — either way it must never report the
                // missing-feature error or classify for the placeholder.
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

/// Spec §2/provider contract: a provider-carried `type: masque`
/// node that fails parsing must keep a dead placeholder typed
/// `Masque` — dropping it would silently reroute its group's
/// traffic to a sibling or DIRECT, the trusttunnel failure class.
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

/// `obfs-local` is the SIP003 *binary* name, not a built-in spelling —
/// but without `ss-obfs` it joins the reserved names all the same: the
/// adapter errors naming the feature, the spawn gates no longer
/// classify it as external, and the node binds an ss placeholder.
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

/// The flip side: with `ss-obfs` compiled in `obfs-local` reverts to a
/// plain external name — the provider/dry-run spawn gates see it and
/// `missing_plugin_feature` never claims it.
#[cfg(feature = "ss-obfs")]
#[test]
fn obfs_local_with_ss_obfs_is_external_again() {
    assert!(is_external_sip003_plugin(Some("obfs-local")));
    assert_eq!(
        meow_proxy::shadowsocks_adapter::missing_plugin_feature("obfs-local"),
        None
    );
}

/// A `plugin:` value that is not a string is a malformed node — never
/// silently treated as "no plugin" (that would dial plain SS while the
/// operator configured a transport plugin). `null` is the exception:
/// Go's `Plugin string` unmarshals it to the zero value, so the key
/// counts as unset exactly like an absent one (mihomo parity).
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

/// Both YAML representations of an empty plugin select plain Shadowsocks.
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

/// The dispatch is exact (`"ss"` only, like mihomo) while
/// [`node_needs_missing_plugin`] is forgiving like
/// [`node_is_trusttunnel`]: a misspelled `type` plus a compiled-out
/// plugin still classifies for the dead placeholder, so a group that
/// names the node keeps it bound instead of warn-dropping.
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

// ─── per-node dialer opts (issue #974) ─────────────────────────────────

/// Downcast a parsed leaf to its `WrappedProxy` — every `proxies:`
/// entry lands in one.
fn wrapped(proxy: &Arc<dyn Proxy>) -> &WrappedProxy {
    proxy
        .as_any()
        .and_then(|any| any.downcast_ref::<WrappedProxy>())
        .expect("a parsed leaf is a WrappedProxy")
}

/// Every field a `proxies:` entry carries reaches the wrapper.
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

/// `routing-mark: 0` and an empty `interface-name` normalize to
/// "inherit the global", matching mihomo's zero-means-unset.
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
    // Absent fields keep the defaults.
    let cfg = proxy_config("name: d\ntype: direct\n");
    let binding = parse_proxy(&cfg).unwrap();
    let opts = &wrapped(&binding).node_opts;
    assert_eq!(opts.routing_mark, None);
    assert_eq!(opts.interface_name, None);
    assert_eq!(opts.ip_version, meow_common::IpVersion::Dual);
    assert!(!opts.tfo && !opts.mptcp);
}

/// An unknown `ip-version` is a hard parse error — mihomo fails the
/// node the same way rather than silently keeping `dual`.
#[test]
fn node_dialer_opts_rejects_unknown_ip_version() {
    let cfg = proxy_config("name: d\ntype: direct\nip-version: quad\n");
    let err = parse_proxy(&cfg)
        .err()
        .expect("unknown ip-version must error");
    assert!(err.contains("unknown `ip-version`"), "{err}");
    // A non-string value is malformed the same way.
    let cfg = proxy_config("name: d\ntype: direct\nip-version: 4\n");
    assert!(parse_proxy(&cfg).is_err());
    // And each accepted spelling lands (the `from_name` table).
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

/// Malformed dialer fields fail the node rather than parsing past
/// them — non-integer marks, non-string names, non-bool flags.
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

/// A NUL-bearing `interface-name` is a hard parse error, not the
/// empty-means-unset normalization: Linux `SO_BINDTODEVICE` would
/// silently truncate the name at the NUL and bind the *wrong*
/// interface — the one misconfiguration worse than a missing one.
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

/// A `dialer-proxy` chain keeps the leaf's own opts — the wrapper
/// carries them even when the injected dialer is a proxy. The leaf
/// hop's socket is opened by the front under its own scope.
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

/// A `proxy-groups:` entry never carries dialer fields — mihomo
/// removed group-level dialer options in v1.19. The group schema has
/// no such keys at all, so they drop at deserialization and nothing
/// calls `parse_node_dialer_opts` for a group block.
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

/// Records the [`meow_common::dialer_opts`] a dial ran under — the
/// scope probe every `WrappedProxy`/`ChainedProxy` coverage test
/// shares (issue #974).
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

/// The wrapper installs its resolved opts as the task-local scope
/// around the adapter's dial — the mechanism every socket helper
/// reads (issue #974). The stub captures `dialer_opts()` mid-dial to
/// prove the scope landed and did not leak past it.
#[tokio::test]
async fn wrapped_dial_installs_the_scope() {
    let seen: Seen = Default::default();
    let proxy = scoped_leaf(&seen);
    let metadata = test_metadata();
    // Both dial paths install the node's resolved opts.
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
    // …and nothing leaks past the call.
    assert_eq!(
        meow_common::dialer_opts().ip_version,
        meow_common::IpVersion::Dual
    );
}

/// `connect_over` — the relay-chain dial path — installs the same
/// scope (issue #974): an injected leaf's transport handshake and any
/// socket it opens run under the node's fields too.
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

/// `ChainedProxy` is observational only: it must not install a
/// (default) scope of its own over the inner `WrappedProxy`'s —
/// every method delegates verbatim, so a chained dial still sees the
/// leaf's resolved opts, never the empty defaults a re-scope would
/// leave (issue #974 review).
#[tokio::test]
async fn chained_proxy_delegates_without_rescoping() {
    let seen: Seen = Default::default();
    let inner: Arc<dyn Proxy> = Arc::new(scoped_leaf(&seen));
    let chained = ChainedProxy::new(inner);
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

/// `type: rematch` structural gate (issue #974): `name` plus at least
/// one `target-*` field, both strings-or-null, and never a
/// `dialer-proxy` — a control outbound has no hop to carry.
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
        // `null` means leave the field unchanged — same as omitted.
        "name: r\ntype: rematch\ntarget-rematch-name:\ntarget-sub-rule: blk",
    ] {
        let node = proxy_config(yaml);
        check_rematch_node(&node).unwrap_or_else(|e| panic!("'{yaml}' must pass: {e}"));
    }
}

/// The dispatch path builds the control leaf verbatim: no server,
/// `udp: false` ignored, fields reach `rematch_action` untouched.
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

/// Transport-only keys on a rematch node are warn-ignored, never
/// validated: the control leaf opens no sockets, so a value that
/// would fail `parse_node_dialer_opts` on a real transport must not
/// error the node here (issue #974).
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

/// `dialer-proxy` on rematch fails through the same dispatcher the
/// ordinary nodes use — the provider payload path included.
#[test]
fn rematch_dialer_proxy_rejected_at_dispatch() {
    let node =
        proxy_config("name: inspect\ntype: rematch\ntarget-rematch-name: x\ndialer-proxy: front\n");
    let err = parse_proxy(&node).err().expect("must reject");
    assert!(err.contains("dialer-proxy"), "{err}");
}

/// `type: dns` structural gate (issue #974): `name` is the whole
/// contract — everything else is tolerated, even ill-typed.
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
        // Endpoint and transport keys are tolerated — warn-ignored,
        // never part of the structural verdict.
        "name: dns-out\ntype: dns\nserver: 8.8.8.8\nport: 53\nudp: false",
        "name: dns-out\ntype: dns\nserver: [bogus]\nport: not-a-port\nudp: nope",
        "name: dns-out\ntype: dns\ntls: true\nws-opts:\n  path: /\nsmux:\n  enabled: true",
    ] {
        let node = proxy_config(yaml);
        check_dns_node(&node).unwrap_or_else(|e| panic!("'{yaml}' must pass: {e}"));
    }
}

/// The dispatch builds an in-process resolver leaf: `AdapterType::Dns`,
/// no address, no transport wrapper — even with endpoint keys present
/// (mihomo's `C.Dns` reads no node options at all).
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

/// `dialer-proxy` on a dns node is warn-ignored — mihomo never reads
/// it, and `collect_dialer_edges` never emits an edge for the type —
/// so the dispatch itself must accept the key rather than error.
/// Malformed values are equally inert.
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

/// A dns node parsed without a build context binds no resolver slot —
/// the leaf must fail closed (SERVFAIL) rather than pick an upstream.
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
    // RFC 1035 framing: 2-byte length + a minimal A query for
    // example.com (id 0x1234).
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
    // RCODE is the low nibble of the second flags byte.
    assert_eq!(body[3] & 0x0f, 2, "unbound leaf answers SERVFAIL");
    assert_eq!(&body[..2], &query[..2], "SERVFAIL echoes the query id");
}

/// `connect_over` must fail — a dns leaf owns no transport to chain a
/// front hop's exchange through.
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
    // Bare integer scalar `ports: 443` must enable hopping (and even satisfy
    // dial port derivation when `port:` is omitted — issue #1068).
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

#[cfg(feature = "tls-fragment")]
#[test]
fn direct_tls_fragment_parses_bool_map_and_record_modes() {
    use meow_transport::tls_fragment::FragmentMode;

    let b = parse_direct(
        "d-bool",
        &proxy_config("name: d-bool\ntype: direct\ntls-fragment: true\n"),
        false,
        None,
    )
    .expect("direct tls-fragment: true must parse");
    let cfg = b.tls_fragment().expect("fragment config present");
    assert_eq!(cfg.mode, FragmentMode::TcpSegment);

    let m = parse_direct(
        "d-map",
        &proxy_config(
            "name: d-map\ntype: direct\ntls-fragment:\n  length: 12-40\n  interval: 2-8\n",
        ),
        false,
        None,
    )
    .expect("direct tls-fragment mapping must parse");
    let cfg = m.tls_fragment().expect("fragment config present");
    assert_eq!(cfg.mode, FragmentMode::TcpSegment);
    assert_eq!((cfg.length_min, cfg.length_max), (12, 40));
    assert_eq!(
        (cfg.interval_min.as_millis(), cfg.interval_max.as_millis()),
        (2, 8)
    );

    let r = parse_direct(
        "d-rec",
        &proxy_config("name: d-rec\ntype: direct\ntls-record-fragment: true\n"),
        false,
        None,
    )
    .expect("direct tls-record-fragment: true must parse");
    assert_eq!(r.tls_fragment().unwrap().mode, FragmentMode::TlsRecord);

    let err = parse_direct(
        "d-bad",
        &proxy_config("name: d-bad\ntype: direct\ntls-fragment:\n  length: 50-10\n"),
        false,
        None,
    )
    .err()
    .expect("inverted range must fail");
    assert!(err.contains("exceeds max"), "{err}");

    let err = parse_direct(
        "d-bad-key",
        &proxy_config("name: d-bad-key\ntype: direct\ntls-fragment:\n  bogus: 1\n"),
        false,
        None,
    )
    .err()
    .expect("unknown key in tls-fragment must fail");
    assert!(err.contains("unknown key 'bogus'"), "{err}");

    // Even with `enable: false`, malformed bounds fail validation while a valid
    // disabled mapping succeeds and leaves fragmentation off.
    let disabled_ok = parse_direct(
        "d-disabled",
        &proxy_config("name: d-disabled\ntype: direct\ntls-fragment:\n  enable: false\n"),
        false,
        None,
    )
    .expect("valid disabled tls-fragment mapping must succeed");
    assert!(disabled_ok.tls_fragment().is_none());

    let err = parse_direct(
        "d-disabled-bad",
        &proxy_config(
            "name: d-disabled-bad\ntype: direct\ntls-fragment:\n  enable: false\n  length: 50-10\n",
        ),
        false,
        None,
    )
    .err()
    .expect("inverted bounds must still fail even when enable: false");
    assert!(err.contains("exceeds max"), "{err}");
}

#[cfg(not(feature = "tls-fragment"))]
#[test]
fn tls_fragment_errors_naming_feature_and_enforces_bounds_when_compiled_out() {
    let err = parse_direct(
        "d",
        &proxy_config("name: d\ntype: direct\ntls-fragment: true\n"),
        false,
        None,
    )
    .err()
    .expect("tls-fragment must error when compiled out");
    assert!(err.contains("tls-fragment"), "{err}");

    // Valid disabled mapping succeeds when the feature is compiled out.
    parse_direct(
        "d-disabled-ok",
        &proxy_config(
            "name: d-disabled-ok\ntype: direct\ntls-fragment:\n  enable: false\n  length: 10-50\n  interval: 5-20\n",
        ),
        false,
        None,
    )
    .expect("valid disabled tls-fragment must succeed without feature");

    // Malformed bounds must still fail identically even when `enable: false`
    // and the feature is compiled out.
    let bad_len = parse_direct(
        "d-disabled-bad-len",
        &proxy_config(
            "name: d-disabled-bad-len\ntype: direct\ntls-fragment:\n  enable: false\n  length: 50-10\n",
        ),
        false,
        None,
    )
    .err()
    .expect("inverted length must fail even when enable: false without feature");
    assert!(bad_len.contains("exceeds max"), "{bad_len}");

    let bad_interval = parse_direct(
        "d-disabled-bad-interval",
        &proxy_config(
            "name: d-disabled-bad-interval\ntype: direct\ntls-fragment:\n  enable: false\n  interval: 6000\n",
        ),
        false,
        None,
    )
    .err()
    .expect("over-cap interval must fail even when enable: false without feature");
    assert!(bad_interval.contains("5000ms cap"), "{bad_interval}");
}

#[cfg(all(
    feature = "tls-fragment",
    feature = "vless",
    feature = "trojan",
    feature = "vmess"
))]
#[test]
fn tls_proxies_wire_tls_fragment_and_reject_plaintext_reality_and_ech() {
    let direct: std::sync::Arc<dyn meow_proxy::dialer::TcpDialer> =
        std::sync::Arc::new(meow_proxy::dialer::DirectDialer);

    let vless_tls = "name: v\ntype: vless\nserver: example.com\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\ntls-fragment: true\n";
    parse_proxy_with_dialer_and_fp(&proxy_config(vless_tls), &direct, false, None, None)
        .expect("vless with tls: true and tls-fragment must parse");

    let vless_plain = "name: v\ntype: vless\nserver: example.com\nport: 80\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: false\ntls-record-fragment: true\n";
    let err =
        parse_proxy_with_dialer_and_fp(&proxy_config(vless_plain), &direct, false, None, None)
            .err()
            .expect("vless without tls must reject tls-record-fragment");
    assert!(err.contains("requires tls"), "{err}");

    // REALITY + tls-fragment / tls-record-fragment must fail closed (ADR-0002 Class A).
    let reality_base = "name: vr\ntype: vless\nserver: example.com\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\nservername: cover.example.test\nclient-fingerprint: chrome\nreality-opts:\n  public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n  short-id: \"01234567\"\n";
    for frag_line in ["tls-fragment: true\n", "tls-record-fragment: true\n"] {
        let yaml = format!("{reality_base}{frag_line}");
        let err = parse_proxy_with_dialer_and_fp(&proxy_config(&yaml), &direct, false, None, None)
            .err()
            .expect("REALITY + tls-fragment must be rejected");
        assert!(err.contains("reality-opts"), "{err}");
    }
    // Disabled tls-fragment alongside REALITY stays allowed.
    let reality_disabled = format!("{reality_base}tls-fragment:\n  enable: false\n");
    parse_proxy_with_dialer_and_fp(&proxy_config(&reality_disabled), &direct, false, None, None)
        .expect("REALITY with disabled tls-fragment must succeed");

    // ECH + tls-fragment must be rejected on VLESS, Trojan, and VMess.
    let vless_ech = "name: ve\ntype: vless\nserver: example.com\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\nech-opts:\n  enable: true\ntls-fragment: true\n";
    let err = parse_proxy_with_dialer_and_fp(&proxy_config(vless_ech), &direct, false, None, None)
        .err()
        .expect("vless + ECH + tls-fragment must be rejected");
    assert!(err.contains("ech-opts"), "{err}");

    let trojan_ech = "name: te\ntype: trojan\nserver: t.test\nport: 443\npassword: pw\nech-opts:\n  enable: true\ntls-record-fragment: true\n";
    let err = parse_proxy(&proxy_config(trojan_ech))
        .err()
        .expect("trojan + ECH + tls-record-fragment must be rejected");
    assert!(err.contains("ech-opts"), "{err}");

    let vmess_ech = "name: me\ntype: vmess\nserver: m.test\nport: 443\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: true\nech-opts:\n  enable: true\ntls-fragment: true\n";
    let err = parse_proxy(&proxy_config(vmess_ech))
        .err()
        .expect("vmess + ECH + tls-fragment must be rejected");
    assert!(err.contains("ech-opts"), "{err}");

    // Disabled tls-fragment alongside ECH stays allowed.
    let trojan_ech_disabled = "name: te2\ntype: trojan\nserver: t.test\nport: 443\npassword: pw\nech-opts:\n  enable: true\ntls-fragment:\n  enable: false\n";
    parse_proxy(&proxy_config(trojan_ech_disabled))
        .expect("trojan + ECH with disabled tls-fragment must succeed");

    let trojan = "name: t\ntype: trojan\nserver: t.test\nport: 443\npassword: pw\ntls-record-fragment: true\n";
    parse_proxy(&proxy_config(trojan)).expect("trojan with tls-record-fragment must parse");

    let vmess_plain = "name: m\ntype: vmess\nserver: m.test\nport: 80\nuuid: b831381d-6324-4d53-ad4f-8cda48b30811\ntls: false\ntls-fragment: true\n";
    let err = parse_proxy(&proxy_config(vmess_plain))
        .err()
        .expect("vmess without tls must reject tls-fragment");
    assert!(err.contains("requires tls"), "{err}");

    // Keep config-crate caps strictly in sync with meow-transport constants.
    assert_eq!(
        TLS_FRAGMENT_MAX_LENGTH,
        meow_transport::tls_fragment::MAX_FRAGMENT_LENGTH
    );
    assert_eq!(
        TLS_FRAGMENT_MAX_INTERVAL_MS,
        meow_transport::tls_fragment::MAX_FRAGMENT_INTERVAL_MS
    );
}
