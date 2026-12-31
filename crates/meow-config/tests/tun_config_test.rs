//! Config-parser tests for the `tun:` YAML block (issue #326).
//!
//! These exercise [`meow_config::load_config_from_str`] end-to-end and
//! assert on the resulting `Config.tun` (a [`meow_config::TunConfig`]) —
//! the parser itself (`parse_tun_config`) is exercised through it.
//!
//! # Test plan coverage (T-series)
//!
//! | ID  | Description                                                        |
//! |-----|--------------------------------------------------------------------|
//! | T1  | absent `tun:` → default (disabled)                                 |
//! | T2  | minimal `enable: true` → enabled with defaults                     |
//! | T3  | full section → every typed field lands                             |
//! | T4  | `mtu` below 1280 → hard error                                      |
//! | T5  | invalid `inet4-address` CIDR → hard error                          |
//! | T6  | `dns-hijack: [any:53]` → hijack on; absent → on; `[]` → off        |
//! | T7  | `dns-hijack` with only non-53 entries → hijack off (warn-only)     |
//! | T8  | upstream-only fields (`strict-route`, …) → warn, not err           |
//! | T8b | `inet6-address` (#375): honoured only in global route scope,       |
//! |     | string or list form, invalid CIDR → hard error                     |
//! | T11 | `auto-route` unset / `true` → global scope on Linux, macOS and     |
//! |     | Windows; `fake-ip` opts out                                        |
//! | T9  | `udp-timeout: 0` → hard error                                      |
//! | T10 | `enable: false` with other fields set → parsed but disabled        |
//! | T16 | `TunConfig` semantic equality — the PUT reconcile diff boundary    |
//! |     | (issue #543): respellings/ignored fields equal, real params not  |
//! | T17 | `global_route_outbound_interface` (the pre-build binding gate,    |
//! |     | issue #695) agrees with the parsed `TunConfig`                     |
//! | T18 | unset `inet4-address` → the fake-IP range's first /30, like mihomo |
//! | T20 | `stack`: `system`/`mixed` → kernel TCP; everything else → lwip     |

use std::time::Duration;

use meow_config::load_config_from_str;

async fn expect_load_err(yaml: &str) -> String {
    match load_config_from_str(yaml).await {
        Ok(_) => panic!("expected load_config_from_str to fail, but it succeeded"),
        Err(e) => e.to_string(),
    }
}

// ─── T1: defaults — no tun: block ─────────────────────────────────────────

#[tokio::test]
async fn t1_no_tun_block_yields_default_disabled() {
    let cfg = load_config_from_str("port: 7890\n")
        .await
        .expect("config must load");
    assert!(!cfg.tun.enable, "default tun must be disabled");
    assert_eq!(cfg.tun.mtu, 1500);
    // The default fake-IP range's first /30, which the pool never hands
    // out, like mihomo.
    assert_eq!(cfg.tun.inet4_address.to_string(), "198.18.0.1/30");
    assert!(cfg.tun.auto_route, "auto-route defaults on");
    assert!(cfg.tun.dns_hijack, "dns-hijack defaults on");
    assert_eq!(
        cfg.tun.max_connections, 256,
        "TUN inherits the global max-connections default"
    );
}

// ─── T2: minimal enable ───────────────────────────────────────────────────

#[tokio::test]
async fn t2_enable_true_with_defaults() {
    let yaml = r#"
tun:
  enable: true
"#;
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert!(cfg.tun.enable);
    assert_eq!(cfg.tun.device, None, "device defaults to platform choice");
    assert_eq!(cfg.tun.udp_timeout, Duration::from_secs(60));
}

// ─── T3: full section ─────────────────────────────────────────────────────

#[tokio::test]
async fn t3_full_section_parses_every_field() {
    let yaml = r#"
tun:
  enable: true
  device: meow0
  mtu: 9000
  inet4-address: 198.18.0.1/16
  auto-route: false
  dns-hijack:
    - any:53
  udp-timeout: 120
"#;
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert!(cfg.tun.enable);
    assert_eq!(cfg.tun.device.as_deref(), Some("meow0"));
    assert_eq!(cfg.tun.mtu, 9000);
    assert_eq!(cfg.tun.inet4_address.to_string(), "198.18.0.1/16");
    assert!(!cfg.tun.auto_route);
    assert!(cfg.tun.dns_hijack);
    assert_eq!(cfg.tun.udp_timeout, Duration::from_secs(120));
}

// ─── T4: mtu below the userspace-stack minimum ────────────────────────────

#[tokio::test]
async fn t4_mtu_below_1280_errors() {
    let yaml = r#"
tun:
  enable: true
  mtu: 1000
"#;
    let err = expect_load_err(yaml).await;
    assert!(
        err.contains("tun.mtu"),
        "error must name tun.mtu: got {err}"
    );
}

// ─── T5: invalid inet4-address ────────────────────────────────────────────

#[tokio::test]
async fn t5_invalid_inet4_address_errors() {
    let yaml = r#"
tun:
  enable: true
  inet4-address: not-a-cidr
"#;
    let err = expect_load_err(yaml).await;
    assert!(
        err.contains("inet4-address"),
        "error must name inet4-address: got {err}"
    );
}

// ─── T6/T7: dns-hijack entry filtering ────────────────────────────────────

#[tokio::test]
async fn t6_dns_hijack_any_53_enables_hijack() {
    let yaml = r#"
tun:
  enable: true
  dns-hijack:
    - any:53
    - 198.18.0.2:53
"#;
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert!(cfg.tun.dns_hijack);
}

/// Capturing the traffic includes its DNS: no `dns-hijack` key is needed,
/// and an empty list is the way to turn it off.
#[tokio::test]
async fn t6b_dns_hijack_defaults_on_and_empty_list_disables() {
    let hijack = |yaml: &'static str| async move {
        load_config_from_str(yaml)
            .await
            .expect("config must load")
            .tun
            .dns_hijack
    };
    assert!(hijack("tun:\n  enable: true\n").await);
    assert!(hijack("tun:\n  enable: true\n  dns-hijack:\n").await);
    assert!(!hijack("tun:\n  enable: true\n  dns-hijack: []\n").await);
}

#[tokio::test]
async fn t7_dns_hijack_non_53_entries_warn_and_disable() {
    let yaml = r#"
tun:
  enable: true
  dns-hijack:
    - any:5353
"#;
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert!(
        !cfg.tun.dns_hijack,
        "non-:53 entries must not enable hijack"
    );
}

// ─── T8: upstream-only fields accepted with a warning ─────────────────────

#[tokio::test]
async fn t8_upstream_only_fields_warn_but_load() {
    let yaml = r#"
tun:
  enable: true
  strict-route: true
  auto-detect-interface: true
  inet6-address: fdfe:dcba:9876::1/126
  endpoint-independent-nat: false
"#;
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert!(cfg.tun.enable, "unsupported fields are warn-only");
}

// ─── T8b: inet6-address (#375) ────────────────────────────────────────────
// Opt-in IPv6 capture for global route mode: string or mihomo list form,
// honoured only in global route scope, validated everywhere.

#[tokio::test]
async fn t8b_inet6_address_is_honoured_only_in_global_mode() {
    let v6 = |yaml: &str| {
        let yaml = yaml.to_string();
        async move { load_config_from_str(&yaml).await.unwrap().tun.inet6_address }
    };
    let want: ipnet::Ipv6Net = "fdfe:dcba:9876::1/126".parse().unwrap();

    // Unset by default — the device stays IPv4-only, in every mode.
    assert_eq!(v6("tun:\n  enable: true\n").await, None);
    assert_eq!(
        v6("tun:\n  enable: true\n  auto-route: global\n").await,
        None
    );

    // Global mode: scalar and mihomo's list form (first entry wins).
    let global = "tun:\n  enable: true\n  auto-route: global\n";
    assert_eq!(
        v6(&format!("{global}  inet6-address: fdfe:dcba:9876::1/126\n")).await,
        Some(want)
    );
    assert_eq!(
        v6(&format!(
            "{global}  inet6-address: [fdfe:dcba:9876::1/126]\n"
        ))
        .await,
        Some(want)
    );
    assert_eq!(
        v6(&format!(
            "{global}  inet6-address:\n    - fdfe:dcba:9876::1/126\n    - fd00::1/64\n"
        ))
        .await,
        Some(want)
    );
    // Empty forms are "unset".
    assert_eq!(v6(&format!("{global}  inet6-address: ''\n")).await, None);
    assert_eq!(v6(&format!("{global}  inet6-address: []\n")).await, None);

    // Global scope is also what an unset `auto-route` and `true` select.
    if meow_config::TunRouteMode::default() == meow_config::TunRouteMode::Global {
        for mode in ["", "  auto-route: true\n"] {
            let yaml =
                format!("tun:\n  enable: true\n{mode}  inet6-address: fdfe:dcba:9876::1/126\n");
            assert_eq!(v6(&yaml).await, Some(want), "{yaml}");
        }
    }

    // Every other mode has no IPv6 routes to send into the device: the
    // address is ignored (with a warning), and normalised out so it cannot
    // trigger a listener restart on reload.
    for mode in ["  auto-route: fake-ip\n", "  auto-route: false\n"] {
        let yaml = format!("tun:\n  enable: true\n{mode}  inet6-address: fdfe:dcba:9876::1/126\n");
        assert_eq!(v6(&yaml).await, None, "{yaml}");
    }
}

#[tokio::test]
async fn t8b_invalid_inet6_address_errors_in_every_mode() {
    for yaml in [
        "tun:\n  enable: true\n  auto-route: global\n  inet6-address: not-a-cidr\n",
        "tun:\n  enable: true\n  auto-route: global\n  inet6-address: 172.19.0.1/30\n",
        "tun:\n  enable: true\n  auto-route: global\n  inet6-address: [fdfe::1]\n",
        "tun:\n  enable: true\n  auto-route: global\n  inet6-address: 7\n",
        "tun:\n  enable: true\n  inet6-address: not-a-cidr\n",
    ] {
        let err = expect_load_err(yaml).await;
        assert!(err.contains("inet6-address"), "{yaml}: got {err}");
    }
}

// ─── T9: udp-timeout: 0 ───────────────────────────────────────────────────

#[tokio::test]
async fn t9_udp_timeout_zero_errors() {
    let yaml = r#"
tun:
  enable: true
  udp-timeout: 0
"#;
    let err = expect_load_err(yaml).await;
    assert!(
        err.contains("udp-timeout"),
        "error must name udp-timeout: got {err}"
    );
}

// ─── T10: disabled section still validates ────────────────────────────────

#[tokio::test]
async fn t10_disabled_section_parses_fields() {
    let yaml = r#"
tun:
  enable: false
  device: meow0
"#;
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert!(!cfg.tun.enable);
    assert_eq!(cfg.tun.device.as_deref(), Some("meow0"));
}

// ─── T11–T14: auto-route modes (#375) ─────────────────────────────────────

#[tokio::test]
async fn t11_auto_route_bool_maps_to_the_default_scope() {
    use meow_config::TunRouteMode;

    // mihomo's boolean forms: true = capture everything that can be, false
    // = off.
    let on = load_config_from_str("tun:\n  enable: true\n  auto-route: true\n")
        .await
        .expect("config must load");
    assert!(on.tun.auto_route);
    assert_eq!(on.tun.route_mode, TunRouteMode::default());

    let off = load_config_from_str("tun:\n  enable: true\n  auto-route: false\n")
        .await
        .expect("config must load");
    assert!(!off.tun.auto_route);

    // Absent → on, in the same scope as `true`.
    let default = load_config_from_str("tun:\n  enable: true\n")
        .await
        .expect("config must load");
    assert!(default.tun.auto_route);
    assert_eq!(default.tun.route_mode, TunRouteMode::default());
}

/// `auto-route: true` captures all traffic wherever outbound sockets can be
/// bound to the physical interface.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
fn t11b_default_scope_is_global_where_supported() {
    assert_eq!(
        meow_config::TunRouteMode::default(),
        meow_config::TunRouteMode::Global
    );
}

#[tokio::test]
async fn t12_auto_route_mode_strings() {
    use meow_config::TunRouteMode;

    let fake = load_config_from_str("tun:\n  enable: true\n  auto-route: fake-ip\n")
        .await
        .expect("config must load");
    assert!(fake.tun.auto_route);
    assert_eq!(fake.tun.route_mode, TunRouteMode::FakeIp);

    let global = load_config_from_str("tun:\n  enable: true\n  auto-route: global\n")
        .await
        .expect("config must load");
    assert!(global.tun.auto_route);
    assert_eq!(global.tun.route_mode, TunRouteMode::Global);
}

#[tokio::test]
async fn t13_auto_route_unknown_mode_is_a_hard_error() {
    let err = expect_load_err("tun:\n  enable: true\n  auto-route: everything\n").await;
    assert!(
        err.contains("auto-route") && err.contains("everything"),
        "error must name the field and the bad value: got {err}"
    );
}

#[tokio::test]
async fn t14_outbound_interface_lands_and_empty_is_none() {
    let yaml = "tun:\n  enable: true\n  auto-route: global\n  outbound-interface: eth0\n";
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert_eq!(cfg.tun.outbound_interface.as_deref(), Some("eth0"));

    // Empty string is treated as unset (auto-detect), and setting the field
    // in fake-ip mode is warn-only, not an error.
    let yaml = "tun:\n  enable: true\n  outbound-interface: ''\n";
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert_eq!(cfg.tun.outbound_interface, None);
}

// ─── T15: global max-connections applies to TUN ───────────────────────────

#[tokio::test]
async fn t15_global_max_connections_applies_to_tun() {
    let yaml = r#"
max-connections: 32
tun:
  enable: true
"#;
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert_eq!(cfg.tun.max_connections, 32);
}

#[tokio::test]
async fn t15b_max_connections_zero_is_unlimited() {
    let yaml = r#"
max-connections: 0
tun:
  enable: true
"#;
    let cfg = load_config_from_str(yaml).await.expect("config must load");
    assert_eq!(cfg.tun.max_connections, 0);
}

// ─── T16: semantic equality — the PUT reconcile diff boundary (issue #543) ──
// `PUT /configs` restarts a running TUN listener when the parsed
// `TunConfig` changes, so respellings/ignored fields must compare equal
// and real parameters must not.

#[tokio::test]
async fn t16_tun_config_semantic_equality_boundary() {
    async fn tun(yaml: &str) -> meow_config::TunConfig {
        load_config_from_str(yaml)
            .await
            .expect("config must load")
            .tun
    }

    use meow_config::TunRouteMode;

    let explicit_bool = tun("tun:\n  enable: true\n  auto-route: true\n").await;
    let fake_ip_mode = tun("tun:\n  enable: true\n  auto-route: fake-ip\n").await;
    let global_mode = tun("tun:\n  enable: true\n  auto-route: global\n").await;
    let omitted = tun("tun:\n  enable: true\n").await;
    let (default_mode, other_mode) = match TunRouteMode::default() {
        TunRouteMode::Global => (&global_mode, "fake-ip"),
        TunRouteMode::FakeIp => (&fake_ip_mode, "global"),
    };
    assert_eq!(&explicit_bool, default_mode, "`true` ≡ the default scope");
    assert_eq!(explicit_bool, omitted, "omitted ≡ `true`");

    let ignored_fields = tun("tun:\n  enable: true\n  stack: gvisor\n  strict-route: true\n").await;
    assert_eq!(
        explicit_bool, ignored_fields,
        "warn-only upstream fields must not change the diff"
    );

    let explicit_mtu = tun("tun:\n  enable: true\n  mtu: 1500\n").await;
    assert_eq!(explicit_mtu, omitted, "explicit default ≡ omitted");

    assert_ne!(
        omitted,
        tun("tun:\n  enable: true\n  mtu: 9000\n").await,
        "a real mtu change must differ"
    );
    assert_eq!(
        omitted,
        tun("tun:\n  enable: true\n  dns-hijack:\n    - any:53\n").await,
        "dns-hijack: [any:53] ≡ omitted"
    );
    assert_ne!(
        omitted,
        tun("tun:\n  enable: true\n  dns-hijack: []\n").await,
        "a real dns-hijack change must differ"
    );
    assert_ne!(
        omitted,
        tun("max-connections: 512\ntun:\n  enable: true\n").await,
        "inherited max-connections must differ"
    );

    // `outbound-interface` is ignored outside global scope — a value that
    // does nothing must not reach the diff, or a PUT touching only it
    // would bounce a healthy fake-ip listener (issue #543 review).
    let ignored_iface =
        tun("tun:\n  enable: true\n  auto-route: fake-ip\n  outbound-interface: eth9\n").await;
    assert_eq!(
        fake_ip_mode, ignored_iface,
        "outbound-interface under fake-ip scope must not change the diff"
    );
    assert_ne!(
        ignored_iface,
        tun("tun:\n  enable: true\n  auto-route: global\n  outbound-interface: eth9\n").await,
        "the same field under `global` is real and must differ"
    );

    // Remaining listener inputs are covered by the derived PartialEq —
    // pin a representative from each family so the diff can't silently
    // stop noticing a field (issue #543 review).
    let other_mode = format!("tun:\n  enable: true\n  auto-route: {other_mode}\n");
    for (yaml, what) in [
        ("tun:\n  enable: true\n  device: tun7\n", "device"),
        (
            "tun:\n  enable: true\n  inet4-address: 10.9.0.1/24\n",
            "inet4-address",
        ),
        ("tun:\n  enable: true\n  udp-timeout: 30\n", "udp-timeout"),
        (other_mode.as_str(), "route_mode"),
    ] {
        assert_ne!(omitted, tun(yaml).await, "a real {what} change must differ");
    }
}

// ─── T17: the pre-build global-route gate agrees with the parser (#695) ───
// The binary installs the outbound-interface binding from the *raw*
// document before `build_config` dials anything. That gate must select
// exactly the configs the parser turns into an enabled global-scope TUN,
// with the same interface — never a fake-IP / disabled one (zero change
// there), never miss a global one (its early sockets would loop).

#[tokio::test]
async fn t17_global_route_gate_matches_parsed_config() {
    use meow_config::{global_route_outbound_interface, parse_raw_yaml, TunRouteMode};

    for yaml in [
        "port: 7890\n",
        "tun:\n  enable: true\n",
        "tun:\n  enable: false\n  auto-route: global\n  outbound-interface: eth0\n",
        "tun:\n  enable: true\n  auto-route: true\n  outbound-interface: eth0\n",
        "tun:\n  enable: true\n  auto-route: false\n",
        "tun:\n  enable: true\n  auto-route: fake-ip\n  outbound-interface: eth0\n",
        "tun:\n  enable: true\n  auto-route: global\n",
        "tun:\n  enable: true\n  auto-route: global\n  outbound-interface: eth0\n",
        "tun:\n  enable: true\n  auto-route: global\n  outbound-interface: ''\n",
        "tun:\n  enable: true\n  auto-route: everything\n",
    ] {
        let raw = parse_raw_yaml(yaml).expect("raw YAML must parse");
        let gate = global_route_outbound_interface(raw.tun.as_ref());
        let expected = match load_config_from_str(yaml).await {
            Ok(cfg)
                if cfg.tun.enable
                    && cfg.tun.auto_route
                    && cfg.tun.route_mode == TunRouteMode::Global =>
            {
                Some(cfg.tun.outbound_interface)
            }
            // Not global scope, or rejected by the parser: no early binding.
            _ => None,
        };
        assert_eq!(gate, expected, "{yaml}");
    }

    // Spot-check the global cases explicitly so a regression to "always
    // None" can't pass by matching a parser that also stopped selecting
    // global scope.
    let gate =
        |yaml: &str| global_route_outbound_interface(parse_raw_yaml(yaml).unwrap().tun.as_ref());
    assert_eq!(
        gate("tun:\n  enable: true\n  auto-route: global\n  outbound-interface: eth0\n"),
        Some(Some("eth0".to_owned()))
    );
    assert_eq!(
        gate("tun:\n  enable: true\n  auto-route: global\n"),
        Some(None),
        "no outbound-interface → auto-detect"
    );
    if TunRouteMode::default() == TunRouteMode::Global {
        assert_eq!(
            gate("tun:\n  enable: true\n  auto-route: true\n  outbound-interface: eth0\n"),
            Some(Some("eth0".to_owned()))
        );
        assert_eq!(gate("tun:\n  enable: true\n"), Some(None));
    }
}

// ─── T18: the default address follows the fake-IP range ──────────────────
// A fixed private subnet (the old `172.19.0.1/30`) takes the gateway and
// first containers of a Docker network on that subnet. The fake-IP range's
// reserved first /30 is outside every LAN and container network.

#[tokio::test]
async fn t18_inet4_address_defaults_to_the_fake_ip_ranges_first_slash_30() {
    let load = |dns: &'static str, tun: &'static str| async move {
        let yaml = format!("dns:\n  enable: true\n{dns}tun:\n  enable: true\n{tun}");
        load_config_from_str(&yaml)
            .await
            .expect("config must load")
            .tun
            .inet4_address
            .to_string()
    };

    assert_eq!(
        load("  enhanced-mode: fake-ip\n", "").await,
        "198.18.0.1/30"
    );
    assert_eq!(
        load(
            "  enhanced-mode: fake-ip\n  fake-ip-range: 28.0.0.1/8\n",
            ""
        )
        .await,
        "28.0.0.1/30"
    );
    // The host is the pool's gateway however the range is written.
    assert_eq!(
        load(
            "  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.0/15\n",
            ""
        )
        .await,
        "198.18.0.1/30"
    );
    // Like mihomo, the range sets it in every DNS mode.
    assert_eq!(
        load("  fake-ip-range: 28.0.0.1/8\n", "").await,
        "28.0.0.1/30"
    );
    // An explicit address wins.
    assert_eq!(
        load(
            "  enhanced-mode: fake-ip\n  fake-ip-range: 28.0.0.1/8\n",
            "  inet4-address: 172.19.0.1/30\n"
        )
        .await,
        "172.19.0.1/30"
    );
}

#[test]
fn t18b_unusable_fake_ip_ranges_fall_back_to_the_default_range() {
    use meow_config::default_tun_inet4_address as default_for;

    assert_eq!(default_for(None).to_string(), "198.18.0.1/30");
    assert_eq!(default_for(Some("10.0.0.0/29")).to_string(), "10.0.0.1/30");
    // Too small to hold the pool's reserved block and a fake IP, not
    // IPv4, or not a CIDR.
    for range in ["10.0.0.0/30", "fdfe:dcba:9876::/64", "not-a-cidr"] {
        assert_eq!(
            default_for(Some(range)).to_string(),
            "198.18.0.1/30",
            "{range}"
        );
    }
}

// ─── T19: inet4-address list form (mihomo `[]netip.Prefix`) ──────────────

#[tokio::test]
async fn t19_inet4_address_list_form_uses_the_first_entry() {
    let load = |v: &'static str| async move {
        let yaml = format!("tun:\n  enable: true\n  inet4-address: {v}\n");
        load_config_from_str(&yaml)
            .await
            .map(|c| c.tun.inet4_address.to_string())
    };
    assert_eq!(load("[10.9.0.1/30]").await.unwrap(), "10.9.0.1/30");
    assert_eq!(
        load("[10.9.0.1/30, 10.8.0.1/30]").await.unwrap(),
        "10.9.0.1/30",
        "first entry wins"
    );
    assert_eq!(load("[]").await.unwrap(), "198.18.0.1/30", "[] is unset");
    assert_eq!(load("''").await.unwrap(), "198.18.0.1/30", "'' is unset");
    for bad in ["[7]", "[not-a-cidr]", "{a: 1}"] {
        let err = load(bad).await.expect_err(bad).to_string();
        assert!(err.contains("inet4-address"), "{bad}: {err}");
    }
}

/// Non-finite YAML floats deserialize through `serde_json::Value` as
/// `Null` — not a string — so they were silently "unset" under the
/// `Value` field. With the old `Option<String>` the spelling reached the
/// CIDR parse as text and was a hard error; keep it one.
#[tokio::test]
async fn t19b_inet4_address_non_finite_float_errors() {
    let load = |v: &'static str| async move {
        let yaml = format!("tun:\n  enable: true\n  inet4-address: {v}\n");
        load_config_from_str(&yaml)
            .await
            .map(|c| c.tun.inet4_address.to_string())
    };
    for bad in [".nan", ".inf", "-.inf", "1e999"] {
        let err = load(bad).await.expect_err(bad).to_string();
        assert!(err.contains("inet4-address"), "{bad}: {err}");
    }
    // The same hole through the list spelling.
    let err = load("[.nan]").await.expect_err("[.nan]").to_string();
    assert!(err.contains("inet4-address"), "[.nan]: {err}");
}

// ─── T20: `tun.stack` ───────────────────────────────────────────────────

/// `tun.stack`: `system`/`mixed` select the kernel TCP stack, everything
/// else the userspace one.
#[tokio::test]
async fn t20_stack_system_and_mixed_select_the_kernel_tcp_stack() {
    for (value, want) in [
        ("system", meow_config::TunStack::System),
        ("Mixed", meow_config::TunStack::System),
        ("gvisor", meow_config::TunStack::Lwip),
        ("mips", meow_config::TunStack::Lwip),
        ("lwip", meow_config::TunStack::Lwip),
    ] {
        let cfg = load_config_from_str(&format!("tun:\n  enable: true\n  stack: {value}\n"))
            .await
            .expect("parses");
        assert_eq!(cfg.tun.stack, want, "stack: {value}");
    }
    let cfg = load_config_from_str("tun:\n  enable: true\n")
        .await
        .unwrap();
    assert_eq!(cfg.tun.stack, meow_config::TunStack::Lwip);
}

#[tokio::test]
async fn route_exclusions_are_validated_and_normalized() {
    let cfg = load_config_from_str(
        "tun: {auto-route: fake-ip, route-exclude-address: [192.0.2.1/25, 192.0.2.128/25]}",
    )
    .await
    .unwrap();
    assert_eq!(
        cfg.tun.route_exclude_address,
        vec!["192.0.2.0/24".parse::<ipnet::IpNet>().unwrap()]
    );
    for yaml in [
        "tun: {auto-route: false, route-exclude-address: [192.0.2.0/24]}",
        "tun: {auto-route: fake-ip, route-exclude-address: [invalid]}",
        "tun: {auto-route: fake-ip, inet4-address: 192.0.2.1/30, route-exclude-address: [192.0.2.2/32]}",
        "listeners: [{name: test, type: tun, auto-route: false, route-exclude-address: [192.0.2.0/24]}]",
    ] {
        assert!(expect_load_err(yaml).await.contains("route-exclude-address"), "{yaml}");
    }
    let global =
        load_config_from_str("tun: {auto-route: true, route-exclude-address: [192.0.2.0/24]}")
            .await;
    let supported = cfg!(any(target_os = "linux", target_os = "macos"));
    assert_eq!(global.is_ok(), supported);
    let named = load_config_from_str(
        "listeners: [{name: test, type: tun, auto-route: global, route-exclude-address: ['2001:db8::/32']}]",
    ).await;
    assert_eq!(named.is_ok(), supported);
}

#[tokio::test]
async fn route_exclusions_must_leave_fake_ip_pools_intact() {
    // Pick a device outside the pools so the connected-subnet check alone
    // would let both the DNS redirect address and allocated addresses escape.
    for (ranges, excluded, key) in [
        ("", "198.18.0.2/32", "fake-ip-range"),
        ("", "198.18.1.0/24", "fake-ip-range"),
        ("fake-ip-range: 28.1.0.1/16", "28.0.0.0/8", "fake-ip-range"),
        ("fake-ip-range: 28.1.0.1/16", "28.1.0.0/16", "fake-ip-range"),
        (
            "fake-ip-range: fdfe:1::1/64",
            "fdfe:1::2/128",
            "fake-ip-range",
        ),
        (
            "fake-ip-range6: fdfe:2::1/64",
            "fdfe:2::a/128",
            "fake-ip-range6",
        ),
    ] {
        let dns = format!("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  {ranges}");
        let fields = format!(
            "auto-route: fake-ip, inet4-address: 172.19.0.1/30, route-exclude-address: ['{excluded}']"
        );
        for (owner, section) in [
            ("tun", format!("tun: {{enable: true, {fields}}}")),
            (
                "listeners[edge]",
                format!("listeners: [{{name: edge, type: tun, {fields}}}]"),
            ),
        ] {
            let error = expect_load_err(&format!("{dns}\n{section}")).await;
            assert!(
                error.contains(&format!("{owner}.route-exclude-address")),
                "{error}"
            );
            assert!(error.contains(&format!("dns.{key}")), "{error}");
        }
    }
    // An adjacent prefix and a range unused by the active DNS mode are safe.
    for (mode, excluded) in [
        ("fake-ip", "198.19.0.0/16"),
        ("redir-host", "198.18.1.0/24"),
    ] {
        let yaml = format!(
            "dns: {{enable: true, enhanced-mode: {mode}}}\n\
             tun: {{enable: true, auto-route: fake-ip, route-exclude-address: [{excluded}]}}"
        );
        load_config_from_str(&yaml).await.unwrap();
    }
}

#[tokio::test]
async fn route_exclusions_use_only_the_effective_pool_per_family() {
    for named in [false, true] {
        let config = |primary: &str, excluded: &str| {
            let fields = format!("auto-route: fake-ip, inet4-address: 172.19.0.1/30, route-exclude-address: ['{excluded}']");
            let section = if named {
                format!("listeners: [{{name: edge, type: tun, {fields}}}]")
            } else {
                format!("tun: {{enable: true, {fields}}}")
            };
            format!("dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range6: fdfe:2::/64\n  {primary}\n{section}")
        };
        // The second v6 range replaces the first, and an explicit v6
        // primary does not create an implicit IPv4 pool.
        let primary = "fake-ip-range: fdfe:1::/64";
        for excluded in ["fdfe:1::/64", "198.18.1.0/24"] {
            let cfg = load_config_from_str(&config(primary, excluded))
                .await
                .unwrap();
            assert_eq!(cfg.dns.resolver.fake_ip_v4_net(), None);
            assert_eq!(
                cfg.dns.resolver.fake_ip_v6_net(),
                Some("fdfe:2::/64".parse().unwrap())
            );
        }
        for (primary, excluded, field) in [
            (primary, "fdfe:2::1/128", "fake-ip-range6"),
            ("", "198.18.1.0/24", "fake-ip-range"),
            ("fake-ip-range: 28.1.0.1/16", "28.1.0.0/16", "fake-ip-range"),
        ] {
            let error = expect_load_err(&config(primary, excluded)).await;
            assert!(error.contains(&format!("overlaps dns.{field} ")), "{error}");
        }
    }
}

#[tokio::test]
async fn route_exclusions_check_both_pools_of_a_retained_resolver() {
    let prior = load_config_from_str(
        "dns: {enable: true, enhanced-mode: fake-ip, fake-ip-range6: 'fdfe:2::/64'}",
    )
    .await
    .unwrap();
    for (excluded, pool) in [
        ("198.18.1.0/24", prior.dns.resolver.fake_ip_v4_net()),
        ("fdfe:2::a/128", prior.dns.resolver.fake_ip_v6_net()),
        ("fdfe:1::/64", None),
    ] {
        let candidate = load_config_from_str(&format!(
            "tun: {{auto-route: fake-ip, inet4-address: 172.19.0.1/30, route-exclude-address: ['{excluded}']}}",
        )).await.unwrap();
        let result = candidate.tun.check_resolver_exclusions(&prior.dns.resolver);
        if let Some(pool) = pool {
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("tun.route-exclude-address")
                    && error.contains(excluded)
                    && error.contains(&pool.to_string()),
                "{error}"
            );
        } else {
            result.unwrap();
        }
    }
}
