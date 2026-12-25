//! TUIC parser contracts (`type: tuic`, TUIC v5 only).
//!
//! Mirrored on the WireGuard two-mode contract: the feature-off leg asserts
//! the named "not compiled into this build" error; everything else is
//! `#[cfg(feature = "tuic")]`-gated.

use std::collections::HashMap;

const UUID: &str = "3c7b0f6e-2f19-4e7a-9f3b-5a1c8d2e6b40";

fn node(extra: &str) -> HashMap<String, serde_json::Value> {
    serde_saphyr::from_str(&format!(
        "name: fixture\ntype: tuic\nserver: tuic.example.test\nport: 443\nuuid: {UUID}\npassword: test-only\n{extra}"
    ))
    .unwrap()
}

fn err_text(config: &HashMap<String, serde_json::Value>) -> String {
    meow_config::proxy_parser::parse_proxy(config, false)
        .err()
        .expect("expected a parse error")
}

#[cfg(not(feature = "tuic"))]
#[test]
fn disabled_protocol_fails_node_parsing() {
    let error = err_text(&node(""));
    assert!(error.contains("tuic"), "{error}");
    assert!(error.contains("not compiled into this build"), "{error}");
    assert!(error.contains("--features tuic"), "{error}");
}

#[cfg(feature = "tuic")]
mod enabled {
    use super::{err_text, node, UUID};
    use meow_common::AdapterType;
    use meow_config::proxy_parser::{parse_proxy, parse_proxy_provider_node};
    use meow_proxy::dialer::{DirectDialer, TcpDialer};
    use std::sync::Arc;

    #[test]
    fn valid_tuic_v5_config_parses() {
        let proxy = parse_proxy(
            &node(
                "sni: tuic.example.test\ndisable-sni: false\nskip-cert-verify: false\n\
                 alpn: [h3]\nudp-relay-mode: quic\ncongestion-controller: bbr\n\
                 heartbeat-interval: 10000\nreduce-rtt: true\n",
            ),
            false,
        )
        .unwrap();
        assert_eq!(proxy.name(), "fixture");
        assert_eq!(proxy.adapter_type(), AdapterType::Tuic);
        assert_eq!(proxy.addr(), "tuic.example.test:443");
        assert!(proxy.support_udp());
    }

    #[test]
    fn static_and_provider_nodes_share_the_same_adapter() {
        let config = node("heartbeat-interval: 10000\n");
        let static_node = parse_proxy(&config, false).unwrap();
        let dialer: Arc<dyn TcpDialer> = Arc::new(DirectDialer);
        let provider_node = parse_proxy_provider_node(&config, false, false, &dialer).unwrap();
        for proxy in [static_node, provider_node] {
            assert_eq!(proxy.name(), "fixture");
            assert_eq!(proxy.adapter_type(), AdapterType::Tuic);
            assert_eq!(proxy.addr(), "tuic.example.test:443");
            assert!(proxy.support_udp());
        }
    }

    #[test]
    fn missing_required_fields_name_the_field() {
        for field in ["server", "port", "uuid", "password"] {
            let mut config = node("");
            config.remove(field);
            let error = err_text(&config);
            assert!(error.contains(field), "{field}: {error}");
        }
    }

    /// TUIC v4 is out of scope; the node hard-errors instead of being skipped.
    #[test]
    fn v4_token_is_rejected_with_explicit_error() {
        let mut config = node("");
        config.remove("uuid");
        config.remove("password");
        config.insert("token".into(), "v4-token".into());
        let error = err_text(&config);
        assert!(error.contains("TUIC v4"), "{error}");
        assert!(error.contains("uuid"), "{error}");
        // A node carrying both still reads as v4 in mihomo, so it is rejected.
        let mut both = node("");
        both.insert("token".into(), "v4-token".into());
        assert!(err_text(&both).contains("TUIC v4"));
    }

    #[test]
    fn heartbeat_interval_is_integer_milliseconds() {
        parse_proxy(&node("heartbeat-interval: 10000\n"), false).unwrap();
        for extra in [
            "heartbeat-interval: \"10s\"\n",
            "heartbeat-interval: \"10000\"\n",
            "heartbeat-interval: 0\n",
            "heartbeat-interval: -1\n",
        ] {
            let error = err_text(&node(extra));
            assert!(error.contains("heartbeat-interval"), "{extra}: {error}");
        }
    }

    #[test]
    fn ip_overrides_dial_address_and_must_be_literal() {
        parse_proxy(&node("ip: 203.0.113.10\n"), false).unwrap();
        parse_proxy(&node("ip: \"[2001:db8::1]\"\n"), false).unwrap();
        let error = err_text(&node("ip: example.com\n"));
        assert!(error.contains("'ip'"), "{error}");
        assert!(error.contains("literal"), "{error}");
    }

    #[test]
    fn udp_relay_mode_string_cannot_enable_uot() {
        let error = err_text(&node(
            "udp-relay-mode: udp-over-stream\nudp-over-stream-version: 2\n",
        ));
        assert!(error.contains("udp-relay-mode"), "{error}");
        assert!(error.contains("udp-over-stream"), "{error}");
    }

    #[test]
    fn null_or_empty_optional_security_options_are_inert() {
        parse_proxy(
            &node(
                "certificate: null\nprivate-key: \"\"\nfingerprint: \"\"\n\
                 name-cert-verify: false\nalpn: []\n",
            ),
            false,
        )
        .unwrap();
    }

    #[test]
    fn name_cert_verify_true_still_hard_errors() {
        let error = err_text(&node("name-cert-verify: true\n"));
        assert!(error.contains("name-cert-verify"), "{error}");
    }

    #[test]
    fn uot_ignores_udp_relay_mode_including_invalid_values() {
        // udp-over-stream wins; the ignored mode is not validated (mihomo parity).
        parse_proxy(
            &node(
                "udp-over-stream: true\nudp-over-stream-version: 2\n\
                 udp-relay-mode: bogus\n",
            ),
            false,
        )
        .unwrap();
    }

    #[test]
    fn udp_false_is_accepted_and_ignored_like_mihomo() {
        let proxy = parse_proxy(&node("udp: false\n"), false).unwrap();
        assert!(proxy.support_udp());
    }

    /// Class A per ADR-0002: mihomo defaults to legacy v1 UoT; we require v2.
    #[test]
    fn udp_over_stream_requires_v2() {
        let missing = err_text(&node("udp-over-stream: true\n"));
        assert!(missing.contains("udp-over-stream-version: 2"), "{missing}");
        for version in [0, 1, 3] {
            let error = err_text(&node(&format!(
                "udp-over-stream: true\nudp-over-stream-version: {version}\n"
            )));
            assert!(error.contains("version: 2"), "{version}: {error}");
        }
        parse_proxy(
            &node("udp-over-stream: true\nudp-over-stream-version: 2\n"),
            false,
        )
        .unwrap();
        // mihomo lets `udp-over-stream` win when both are set.
        parse_proxy(
            &node(
                "udp-over-stream: true\nudp-over-stream-version: 2\n\
                 udp-relay-mode: quic\n",
            ),
            false,
        )
        .unwrap();
    }

    #[test]
    fn mihomo_phase1_ignored_keys_are_accepted() {
        parse_proxy(
            &node(
                "bbr-profile: standard\nrequest-timeout: 8000\n\
                 fast-open: true\nmax-open-streams: 100\ncwnd: 32\n\
                 max-udp-relay-packet-size: 1252\n\
                 recv-window-conn: 1048576\nrecv-window: 1048576\n\
                 disable-mtu-discovery: true\nmax-datagram-frame-size: 1400\n",
            ),
            false,
        )
        .unwrap();
        // `ech-opts` with enable: false is inert and accepted.
        parse_proxy(&node("ech-opts: {enable: false}\n"), false).unwrap();
        parse_proxy(&node("fingerprint: \"\"\nname-cert-verify: \"\"\n"), false).unwrap();
    }

    /// Class A per ADR-0002: silently skipping these would weaken TLS.
    #[test]
    fn security_sensitive_unsupported_options_hard_error() {
        for (extra, key) in [
            ("certificate: cert\n", "certificate"),
            ("private-key: key\n", "private-key"),
            ("cert-fingerprint: abcd\n", "cert-fingerprint"),
            ("ca: /tmp/ca.pem\n", "ca"),
            ("ca-str: \"-----BEGIN CERTIFICATE-----\"\n", "ca-str"),
            ("fingerprint: abcd\n", "fingerprint"),
            ("name-cert-verify: example.com\n", "name-cert-verify"),
            ("ech-opts: {}\n", "ech-opts"),
            ("ech-opts: {enable: true}\n", "ech-opts"),
        ] {
            let error = err_text(&node(extra));
            assert!(error.contains(key), "{extra}: {error}");
            assert!(error.contains("not supported"), "{extra}: {error}");
        }
    }

    /// Class A per ADR-0002: mihomo falls back to defaults on unknown values.
    #[test]
    fn adapter_rejects_unknown_congestion_and_relay_mode() {
        let cc = err_text(&node("congestion-controller: unknown\n"));
        assert!(cc.contains("congestion-controller"), "{cc}");
        let mode = err_text(&node("udp-relay-mode: bogus\n"));
        assert!(mode.contains("udp-relay-mode"), "{mode}");
    }

    #[test]
    fn uuid_must_be_valid() {
        let mut config = node("");
        config.insert("uuid".into(), "not-a-uuid".into());
        let error = err_text(&config);
        assert!(error.contains("uuid"), "{error}");
        assert_eq!(UUID.len(), 36);
    }
}
