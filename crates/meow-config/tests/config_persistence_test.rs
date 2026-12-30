use meow_config::raw::{RawConfig, RawProxyGroup, RawSubscription, RawTun};
use meow_config::{rebuild_from_raw, save_raw_config};
use std::collections::HashMap;

/// Serialize with the same options `save_raw_config` uses (saphyr's default
/// would re-wrap >80-char scalars into `>`-folded blocks).
fn to_yaml<T: serde::Serialize>(value: &T) -> String {
    serde_saphyr::to_string_with_options(
        value,
        serde_saphyr::ser_options! { folded_wrap_chars: usize::MAX },
    )
    .unwrap()
}

fn minimal_raw_config() -> RawConfig {
    RawConfig {
        mixed_port: Some(7890),
        mode: Some("rule".into()),
        rules: Some(vec![
            "DOMAIN,example.com,DIRECT".into(),
            "MATCH,REJECT".into(),
        ]),
        ..Default::default()
    }
}

// ── save_raw_config tests ────────────────────────────────────────

#[test]
fn save_creates_valid_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let raw = minimal_raw_config();
    save_raw_config(path_str, &raw).unwrap();

    let content = std::fs::read_to_string(&path).unwrap();
    // Should be valid YAML that deserializes back
    let loaded: RawConfig = serde_saphyr::from_str(&content).unwrap();
    assert_eq!(loaded.mixed_port, Some(7890));
    assert_eq!(loaded.mode, Some("rule".into()));
    assert_eq!(loaded.rules.as_ref().unwrap().len(), 2);
}

#[test]
fn save_creates_backup_of_existing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let bak_path = dir.path().join("config.yaml.bak");
    let path_str = path.to_str().unwrap();

    // Write original
    std::fs::write(&path, "original-content").unwrap();

    let raw = minimal_raw_config();
    save_raw_config(path_str, &raw).unwrap();

    // Backup should have original content
    assert!(bak_path.exists());
    assert_eq!(
        std::fs::read_to_string(&bak_path).unwrap(),
        "original-content"
    );

    // Main file should have new content
    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("mixed-port"));
}

#[test]
fn save_no_backup_when_file_missing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let bak_path = dir.path().join("config.yaml.bak");
    let path_str = path.to_str().unwrap();

    let raw = minimal_raw_config();
    save_raw_config(path_str, &raw).unwrap();

    assert!(path.exists());
    assert!(!bak_path.exists());
}

#[test]
fn save_roundtrip_with_subscriptions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let mut raw = minimal_raw_config();
    raw.subscriptions = Some(vec![RawSubscription {
        name: "provider1".into(),
        url: "https://example.com/sub.yaml".into(),
        interval: Some(3600),
        last_updated: Some(1700000000),
        proxy: None,
        prepend_rules: None,
        applied_proxies: Vec::new(),
        applied_groups: Vec::new(),
        applied_rules: Vec::new(),
        extra: Default::default(),
    }]);

    save_raw_config(path_str, &raw).unwrap();

    let content = std::fs::read_to_string(&path).unwrap();
    let loaded: RawConfig = serde_saphyr::from_str(&content).unwrap();
    let subs = loaded.subscriptions.unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].name, "provider1");
    assert_eq!(subs[0].url, "https://example.com/sub.yaml");
    assert_eq!(subs[0].interval, Some(3600));
    assert_eq!(subs[0].last_updated, Some(1700000000));
}

#[test]
fn save_roundtrip_with_proxy_groups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let mut raw = minimal_raw_config();
    raw.proxy_groups = Some(vec![RawProxyGroup {
        name: "auto".into(),
        group_type: "url-test".into(),
        proxies: Some(vec!["DIRECT".into(), "REJECT".into()]),
        url: Some("http://www.gstatic.com/generate_204".into()),
        interval: Some(300),
        tolerance: Some(150),
        ..Default::default()
    }]);

    save_raw_config(path_str, &raw).unwrap();

    let content = std::fs::read_to_string(&path).unwrap();
    let loaded: RawConfig = serde_saphyr::from_str(&content).unwrap();
    let groups = loaded.proxy_groups.unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].name, "auto");
    assert_eq!(groups[0].group_type, "url-test");
    assert_eq!(groups[0].tolerance, Some(150));
}

/// Issue #974: `global-client-fingerprint` / `global-ua` are typed
/// top-level fields — a committed save keeps them under their mihomo
/// kebab-case names instead of dropping into the `extra` unknown-key
/// bucket, and the reload restores both verbatim.
#[test]
fn save_roundtrips_global_client_fingerprint_and_global_ua() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let mut raw = minimal_raw_config();
    raw.global_client_fingerprint = Some("chrome".into());
    raw.global_ua = Some("mihomo/v1.18.0".into());
    save_raw_config(path_str, &raw).unwrap();

    let content = std::fs::read_to_string(&path).unwrap();
    assert!(
        content.contains("global-client-fingerprint: chrome"),
        "{content}"
    );
    assert!(content.contains("global-ua: mihomo/v1.18.0"), "{content}");
    let loaded: RawConfig = serde_saphyr::from_str(&content).unwrap();
    assert_eq!(loaded.global_client_fingerprint.as_deref(), Some("chrome"));
    assert_eq!(loaded.global_ua.as_deref(), Some("mihomo/v1.18.0"));
    assert!(!loaded.extra.contains_key("global-client-fingerprint"));
    assert!(!loaded.extra.contains_key("global-ua"));
}

#[test]
fn save_roundtrips_health_check_lazy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let mut raw = minimal_raw_config();
    raw.health_check_lazy = Some(false);
    save_raw_config(path_str, &raw).unwrap();

    let content = std::fs::read_to_string(&path).unwrap();
    assert!(content.contains("health-check-lazy: false"), "{content}");
    let loaded: RawConfig = serde_saphyr::from_str(&content).unwrap();
    assert_eq!(loaded.health_check_lazy, Some(false));
    assert!(!loaded.extra.contains_key("health-check-lazy"));
}

/// Issue #974: the flat `geo-*` aliases and the nested `geodata:` block
/// are typed fields — a committed save keeps both spellings under their
/// mihomo kebab-case names and the reload restores them, including an
/// explicit `auto-update: false` (an `Option<bool>` now, so absence and
/// `false` differ in the merge).
#[test]
fn save_roundtrips_geo_flat_aliases_and_nested() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let mut raw = minimal_raw_config();
    raw.geo_auto_update = Some(true);
    raw.geo_update_interval = Some(12);
    raw.geodata_mode = Some(false);
    raw.geodata_loader = Some("memconservative".into());
    raw.geosite_matcher = Some("succinct".into());
    raw.geodata = Some(serde_saphyr::from_str("auto-update: false").unwrap());
    save_raw_config(path_str, &raw).unwrap();

    let content = std::fs::read_to_string(&path).unwrap();
    for want in [
        "geo-auto-update: true",
        "geo-update-interval: 12",
        "geodata-mode: false",
        "geodata-loader: memconservative",
        "geosite-matcher: succinct",
        "auto-update: false",
    ] {
        assert!(content.contains(want), "missing '{want}' in: {content}");
    }
    let loaded: RawConfig = serde_saphyr::from_str(&content).unwrap();
    assert_eq!(loaded.geo_auto_update, Some(true));
    assert_eq!(loaded.geo_update_interval, Some(12));
    assert_eq!(loaded.geodata_mode, Some(false));
    assert_eq!(loaded.geodata_loader.as_deref(), Some("memconservative"));
    assert_eq!(loaded.geosite_matcher.as_deref(), Some("succinct"));
    assert_eq!(loaded.geodata.unwrap().auto_update, Some(false));
    for key in [
        "geo-auto-update",
        "geo-update-interval",
        "geodata-mode",
        "geodata-loader",
        "geosite-matcher",
    ] {
        assert!(
            !loaded.extra.contains_key(key),
            "{key} is typed — it must not land in the unknown-key bucket"
        );
    }
}

#[test]
fn save_overwrites_previous_backup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let bak_path = dir.path().join("config.yaml.bak");
    let path_str = path.to_str().unwrap();

    // First write
    std::fs::write(&path, "v1").unwrap();
    save_raw_config(path_str, &minimal_raw_config()).unwrap();
    assert_eq!(std::fs::read_to_string(&bak_path).unwrap(), "v1");

    // Second write — backup should now be the YAML from first save
    let first_save = std::fs::read_to_string(&path).unwrap();
    save_raw_config(path_str, &minimal_raw_config()).unwrap();
    assert_eq!(std::fs::read_to_string(&bak_path).unwrap(), first_save);
}

/// `RawTun::inet4_address` is `Option<serde_json::Value>` (mihomo's list
/// form, #885): a committed list must save back as a list and reload —
/// the save path writes the committed spelling verbatim, so a reload
/// lands on the same list arm it came in on.
#[test]
fn save_roundtrips_tun_inet4_address_list_form() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let mut raw = minimal_raw_config();
    raw.tun = Some(
        serde_saphyr::from_str::<RawTun>(
            "enable: false\ninet4-address: [10.9.0.1/30, 10.8.0.1/30]",
        )
        .unwrap(),
    );
    save_raw_config(path_str, &raw).unwrap();

    let content = std::fs::read_to_string(&path).unwrap();
    let loaded: RawConfig = serde_saphyr::from_str(&content).unwrap();
    assert_eq!(
        loaded.tun.unwrap().inet4_address,
        Some(serde_json::json!(["10.9.0.1/30", "10.8.0.1/30"])),
        "the saved file must keep the list spelling reloadably"
    );
}

// ── rebuild_from_raw tests ───────────────────────────────────────

#[test]
fn rebuild_from_raw_includes_builtins() {
    let raw = minimal_raw_config();
    let proxies = rebuild_from_raw(&raw).unwrap().proxies;
    assert!(proxies.contains_key("DIRECT"));
    assert!(proxies.contains_key("REJECT"));
    assert!(proxies.contains_key("REJECT-DROP"));
}

#[test]
fn rebuild_from_raw_parses_rules() {
    let raw = minimal_raw_config();
    let rules = rebuild_from_raw(&raw).unwrap().rules;
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].payload(), "example.com");
    assert_eq!(rules[0].adapter(), "DIRECT");
}

#[test]
fn rebuild_from_raw_empty_config() {
    let raw = RawConfig::default();
    let res = rebuild_from_raw(&raw).unwrap();
    let (proxies, rules) = (res.proxies, res.rules);
    // 6 built-in adapters (DIRECT/REJECT/REJECT-DROP/COMPATIBLE/PASS/
    // PASS-RULE) + auto-created GLOBAL.
    assert_eq!(proxies.len(), 7);
    assert!(proxies.contains_key("GLOBAL"));
    assert!(rules.is_empty());
}

#[test]
fn rebuild_from_raw_with_groups() {
    let mut raw = minimal_raw_config();
    raw.proxy_groups = Some(vec![
        RawProxyGroup {
            name: "Select".into(),
            group_type: "select".into(),
            proxies: Some(vec!["DIRECT".into(), "REJECT".into()]),
            ..Default::default()
        },
        RawProxyGroup {
            name: "Auto".into(),
            group_type: "url-test".into(),
            proxies: Some(vec!["DIRECT".into()]),
            url: Some("http://test.com".into()),
            interval: Some(300),
            tolerance: Some(100),
            ..Default::default()
        },
    ]);
    let proxies = rebuild_from_raw(&raw).unwrap().proxies;
    assert!(proxies.contains_key("Select"));
    assert!(proxies.contains_key("Auto"));
    assert!(proxies.contains_key("GLOBAL"));
    // 6 built-ins + 2 groups + 1 auto-created GLOBAL
    assert_eq!(proxies.len(), 9);
}

#[test]
fn auto_global_defaults_to_final_match_group() {
    let raw: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "137.15 G | 500.00 G", type: socks5, server: 127.0.0.1, port: 1}
  - {name: "HK 01", type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: AutoSelect, type: url-test, proxies: ["HK 01"]}
  - {name: Proxies, type: select, proxies: [AutoSelect, "HK 01"]}
rules:
  - DOMAIN,example.com,DIRECT
  - MATCH,Proxies
"#,
    )
    .unwrap();

    let proxies = rebuild_from_raw(&raw).unwrap().proxies;
    let global = proxies.get("GLOBAL").expect("auto-created GLOBAL");

    assert_eq!(global.current().as_deref(), Some("Proxies"));
    let members = global.members().expect("GLOBAL selector members");
    assert_eq!(
        members,
        vec![
            "DIRECT",
            "REJECT",
            "137.15 G | 500.00 G",
            "HK 01",
            "AutoSelect",
            "Proxies",
        ]
    );
}

/// Issue #1277: auto-created GLOBAL preserves YAML declaration order for both
/// `proxies:` and `proxy-groups:` (matching mihomo's `proxyList`), even when
/// the final `MATCH` target is not the first declared group, while keeping
/// `MATCH` as the initial outbound and honoring persisted selections.
#[test]
fn auto_global_preserves_yaml_declaration_order_with_non_first_match_target() {
    let raw: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "Node Z", type: socks5, server: 127.0.0.1, port: 1}
  - {name: "Node A", type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: Zebra, type: select, proxies: [DIRECT, REJECT]}
  - {name: Alpha, type: select, proxies: [DIRECT, REJECT]}
  - {name: Middle, type: select, proxies: [DIRECT, REJECT]}
rules:
  - MATCH,Middle
"#,
    )
    .unwrap();

    let proxies = rebuild_from_raw(&raw).unwrap().proxies;
    let global = proxies.get("GLOBAL").expect("auto-created GLOBAL");
    assert_eq!(global.current().as_deref(), Some("Middle"));
    assert_eq!(
        global.members().expect("GLOBAL members"),
        vec!["DIRECT", "REJECT", "Node Z", "Node A", "Zebra", "Alpha", "Middle"]
    );
}

/// Issue #533: the match-loop signal adapters register as real built-ins,
/// and the auto-created GLOBAL member list mirrors upstream `config.go` —
/// its provider is seeded from `proxyList` (DIRECT, REJECT, user leaves and
/// groups), so COMPATIBLE/REJECT-DROP never appear as members (COMPATIBLE
/// is only the default selection upstream) and the Pass/PassRule type tags
/// are filtered as match-loop signals.
#[test]
fn auto_global_excludes_signal_builtins() {
    let raw: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "HK 01", type: socks5, server: 127.0.0.1, port: 2}
rules:
  - MATCH,HK 01
"#,
    )
    .unwrap();
    let proxies = rebuild_from_raw(&raw).unwrap().proxies;

    use meow_common::AdapterType;
    assert_eq!(proxies["PASS"].adapter_type(), AdapterType::Pass);
    assert_eq!(proxies["PASS-RULE"].adapter_type(), AdapterType::PassRule);
    assert_eq!(
        proxies["COMPATIBLE"].adapter_type(),
        AdapterType::Compatible
    );

    let members = proxies["GLOBAL"].members().expect("GLOBAL members");
    for excluded in ["PASS", "PASS-RULE", "COMPATIBLE", "REJECT-DROP"] {
        assert!(
            !members.iter().any(|m| m == excluded),
            "{excluded} must not be a GLOBAL member"
        );
    }
    for selectable in ["DIRECT", "REJECT", "HK 01"] {
        assert!(
            members.iter().any(|m| m == selectable),
            "{selectable} stays selectable"
        );
    }
}

/// A rematch leaf cannot become auto-GLOBAL's default pick even when no
/// transport node exists; the default falls back to a dialable outbound
/// (`DIRECT`) while the rematch leaf stays selectable in declaration order
/// like upstream `proxyList` members (issue #974 review, issue #1277).
#[test]
fn auto_global_default_never_lands_on_a_rematch_leaf() {
    let raw: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "AAA-rm", type: rematch, target-rematch-name: stage1}
rules:
  - DOMAIN,example.com,DIRECT
"#,
    )
    .unwrap();
    let proxies = rebuild_from_raw(&raw).unwrap().proxies;
    let global = proxies.get("GLOBAL").expect("auto-created GLOBAL");

    assert_eq!(global.current().as_deref(), Some("DIRECT"));
    let members = global.members().expect("GLOBAL selector members");
    assert_eq!(members.first().map(String::as_str), Some("DIRECT"));
    assert!(
        members.iter().any(|m| m == "AAA-rm"),
        "the rematch leaf stays a member"
    );
}

/// Issue #533: a `proxies:` leaf named after a built-in must not shadow
/// it — a shadowed `PASS` would silently invert "skip this rule" into
/// "proxy it". The built-in survives; the shadowing leaf is dropped with
/// a warning (upstream hard-errors on the duplicate).
#[test]
fn builtin_names_cannot_be_shadowed_by_leaf() {
    // All six built-ins are shadow-proof: a leaf named like one is dropped
    // (warn) — each name must still resolve to the built-in adapter type.
    let raw: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "PASS", type: socks5, server: 127.0.0.1, port: 9}
  - {name: "PASS-RULE", type: socks5, server: 127.0.0.1, port: 9}
  - {name: "COMPATIBLE", type: socks5, server: 127.0.0.1, port: 9}
  - {name: "DIRECT", type: socks5, server: 127.0.0.1, port: 9}
  - {name: "REJECT", type: socks5, server: 127.0.0.1, port: 9}
  - {name: "REJECT-DROP", type: socks5, server: 127.0.0.1, port: 9}
  - {name: "HK 01", type: socks5, server: 127.0.0.1, port: 2}
rules:
  - MATCH,HK 01
"#,
    )
    .unwrap();
    let proxies = rebuild_from_raw(&raw).unwrap().proxies;
    for (name, want) in [
        ("PASS", meow_common::AdapterType::Pass),
        ("PASS-RULE", meow_common::AdapterType::PassRule),
        ("COMPATIBLE", meow_common::AdapterType::Compatible),
        ("DIRECT", meow_common::AdapterType::Direct),
        ("REJECT", meow_common::AdapterType::Reject),
        ("REJECT-DROP", meow_common::AdapterType::RejectDrop),
    ] {
        assert_eq!(
            proxies[name].adapter_type(),
            want,
            "shadowing leaf must not replace the {name} built-in"
        );
    }
}

/// Issue #561: a `proxy-groups:` entry named after a built-in is a hard
/// error, matching mihomo's `proxy group %s: the duplicate name` check —
/// a warn-drop is not enough because parents may already have captured
/// the built-in before the shadowing group is dropped.
#[test]
fn builtin_names_cannot_be_shadowed_by_group() {
    let raw: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "HK 01", type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: "REJECT", type: select, proxies: ["HK 01"]}
rules:
  - MATCH,HK 01
"#,
    )
    .unwrap();
    match rebuild_from_raw(&raw) {
        Err(err) => assert!(
            err.to_string().contains("duplicate name"),
            "unexpected error: {err}"
        ),
        Ok(_) => panic!("a group named REJECT must be rejected"),
    }
}

#[test]
fn auto_global_falls_back_to_first_declared_outbound() {
    let group_first: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "HK 01", type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: Proxies, type: select, proxies: ["HK 01"]}
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let proxies = rebuild_from_raw(&group_first).unwrap().proxies;
    assert_eq!(
        proxies
            .get("GLOBAL")
            .and_then(|global| global.current())
            .as_deref(),
        Some("Proxies")
    );

    let proxy_only: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "HK 01", type: socks5, server: 127.0.0.1, port: 2}
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let proxies = rebuild_from_raw(&proxy_only).unwrap().proxies;
    assert_eq!(
        proxies
            .get("GLOBAL")
            .and_then(|global| global.current())
            .as_deref(),
        Some("HK 01")
    );
}

#[test]
fn user_declared_global_keeps_its_own_default() {
    let raw: RawConfig = serde_saphyr::from_str(
        r#"
proxies:
  - {name: "HK 01", type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: Proxies, type: select, proxies: ["HK 01"]}
  - {name: GLOBAL, type: select, proxies: [DIRECT, Proxies]}
rules:
  - MATCH,Proxies
"#,
    )
    .unwrap();
    let proxies = rebuild_from_raw(&raw).unwrap().proxies;
    let global = proxies.get("GLOBAL").expect("user GLOBAL");
    assert_eq!(global.current().as_deref(), Some("DIRECT"));
    assert_eq!(
        global.members().expect("GLOBAL members"),
        vec!["DIRECT".to_string(), "Proxies".to_string()]
    );
}

#[test]
fn rebuild_from_raw_binds_invalid_proxy_dead() {
    let mut raw = minimal_raw_config();
    let mut bad_proxy = HashMap::new();
    bad_proxy.insert("name".to_string(), serde_json::Value::String("bad".into()));
    bad_proxy.insert(
        "type".to_string(),
        serde_json::Value::String("unknown_protocol".into()),
    );
    raw.proxies = Some(vec![bad_proxy]);
    let proxies = rebuild_from_raw(&raw).unwrap().proxies;
    let bad = proxies
        .get("bad")
        .expect("the failed static leaf must stay bound");
    assert_eq!(bad.adapter_type(), meow_common::AdapterType::Unavailable);
    assert!(!bad.alive());
    assert!(bad.support_udp());
}

// ── RawConfig serialization tests ────────────────────────────────

#[test]
fn raw_config_serialize_deserialize_roundtrip() {
    let raw = minimal_raw_config();
    let yaml = to_yaml(&raw);
    let loaded: RawConfig = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(loaded.mixed_port, raw.mixed_port);
    assert_eq!(loaded.mode, raw.mode);
    assert_eq!(loaded.rules, raw.rules);
}

/// The `#[serde(flatten)]` `extra` maps serialize back: unknown keys the
/// loader warned on must survive a save round-trip verbatim — and in
/// sorted order (`BTreeMap`, no diff noise across saves).
#[test]
fn raw_config_extra_keys_roundtrip_sorted() {
    let raw: RawConfig = serde_saphyr::from_str(
        "mixed-port: 7890\nzebra-key: 1\nalpha-key: {nested: true}\ndns:\n  bogus-dns: x\n",
    )
    .unwrap();
    assert!(raw.extra.contains_key("zebra-key"));

    let yaml = to_yaml(&raw);
    assert!(yaml.contains("alpha-key"), "{yaml}");
    assert!(yaml.contains("zebra-key"), "{yaml}");
    assert!(yaml.contains("bogus-dns"), "{yaml}");
    assert!(
        yaml.find("alpha-key") < yaml.find("zebra-key"),
        "extra keys must save in sorted order: {yaml}"
    );

    let loaded: RawConfig = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(loaded.extra, raw.extra);
    assert_eq!(
        loaded.dns.as_ref().unwrap().extra,
        raw.dns.as_ref().unwrap().extra
    );
}

/// Non-string scalar keys inside an unknown-key subtree must not fail the
/// parse — serde's flatten buffer hands typed keys to the extra map, which
/// `serde_json::Value`'s own visitor rejects (review F1). They stringify
/// (`123` → `"123"`) and write back as ordinary string keys.
#[test]
fn raw_config_extra_nested_scalar_keys_roundtrip() {
    let raw: RawConfig = serde_saphyr::from_str("x-tpl: {123: 1.1.1.1, true: x}\n").unwrap();
    assert_eq!(
        raw.extra["x-tpl"].0,
        serde_json::json!({"123": "1.1.1.1", "true": "x"})
    );

    let yaml = to_yaml(&raw);
    let loaded: RawConfig = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(loaded.extra, raw.extra);
}

#[test]
fn raw_subscription_serde() {
    let sub = RawSubscription {
        name: "test".into(),
        url: "https://example.com".into(),
        interval: Some(7200),
        last_updated: Some(1700000000),
        proxy: None,
        prepend_rules: None,
        applied_proxies: Vec::new(),
        applied_groups: Vec::new(),
        applied_rules: Vec::new(),
        extra: Default::default(),
    };
    let yaml = to_yaml(&sub);
    assert!(
        !yaml.contains("proxy"),
        "absent proxy must be omitted: {yaml}"
    );
    assert!(
        !yaml.contains("applied-"),
        "empty applied-* sets must be omitted: {yaml}"
    );
    let loaded: RawSubscription = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(loaded.name, "test");
    assert_eq!(loaded.url, "https://example.com");
    assert_eq!(loaded.interval, Some(7200));
    assert_eq!(loaded.last_updated, Some(1700000000));
    assert_eq!(loaded.proxy, None);
    assert!(loaded.applied_proxies.is_empty());
}

/// The contribution-tracking fields must round-trip with kebab-case key
/// names — a serialization regression would silently orphan tracking
/// across restart (issue #640).
#[test]
fn raw_subscription_serde_applied_fields() {
    let sub = RawSubscription {
        name: "test".into(),
        url: "https://example.com".into(),
        interval: None,
        last_updated: None,
        proxy: None,
        prepend_rules: None,
        applied_proxies: vec!["node-1".into(), "node-2".into()],
        applied_groups: vec!["g".into()],
        applied_rules: vec!["MATCH,DIRECT".into()],
        extra: Default::default(),
    };
    let yaml = to_yaml(&sub);
    assert!(yaml.contains("applied-proxies:"), "{yaml}");
    assert!(yaml.contains("applied-groups:"), "{yaml}");
    assert!(yaml.contains("applied-rules:"), "{yaml}");
    let loaded: RawSubscription = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(loaded.applied_proxies, vec!["node-1", "node-2"]);
    assert_eq!(loaded.applied_groups, vec!["g"]);
    assert_eq!(loaded.applied_rules, vec!["MATCH,DIRECT"]);

    // A file written before tracking existed loads with empty sets.
    let legacy: RawSubscription =
        serde_saphyr::from_str("name: t\nurl: https://example.com\n").unwrap();
    assert!(legacy.applied_proxies.is_empty());
    assert!(legacy.applied_groups.is_empty());
    assert!(legacy.applied_rules.is_empty());
}

#[test]
fn raw_subscription_serde_proxy() {
    let sub = RawSubscription {
        name: "test".into(),
        url: "https://example.com".into(),
        interval: Some(7200),
        last_updated: Some(1700000000),
        proxy: Some("front".into()),
        prepend_rules: None,
        applied_proxies: Vec::new(),
        applied_groups: Vec::new(),
        applied_rules: Vec::new(),
        extra: Default::default(),
    };
    let yaml = to_yaml(&sub);
    assert!(yaml.contains("proxy: front"), "{yaml}");
    let loaded: RawSubscription = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(loaded.proxy.as_deref(), Some("front"));
}

#[test]
fn raw_config_clone() {
    let mut raw = minimal_raw_config();
    raw.subscriptions = Some(vec![RawSubscription {
        name: "s".into(),
        url: "u".into(),
        interval: None,
        last_updated: None,
        proxy: None,
        prepend_rules: None,
        applied_proxies: Vec::new(),
        applied_groups: Vec::new(),
        applied_rules: Vec::new(),
        extra: Default::default(),
    }]);
    let cloned = raw.clone();
    assert_eq!(cloned.mixed_port, raw.mixed_port);
    assert_eq!(
        cloned.subscriptions.as_ref().unwrap()[0].name,
        raw.subscriptions.as_ref().unwrap()[0].name
    );
}

#[test]
fn save_omits_unset_null_fields_on_config_and_listeners() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let source = "\
external-controller: 127.0.0.1:9090
secret: ''
mode: rule
listeners:
  - name: tproxy-lan
    type: tproxy
    listen: 0.0.0.0
    port: 7893
    udp: false
    firewall: false
    max-connections: 4096
  - name: ss
    type: shadowsocks
    port: 11080
    listen: '::'
    password: test
rules:
  - MATCH,DIRECT
";
    let raw = meow_config::parse_raw_yaml(source).unwrap();
    save_raw_config(path_str, &raw).unwrap();

    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(!saved.contains("null"), "{saved}");
    let reloaded = meow_config::parse_raw_yaml(&saved).unwrap();
    assert_eq!(reloaded, raw);
}

#[tokio::test]
async fn persist_preserves_out_of_band_disk_listeners_across_consecutive_saves() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let initial = "\
external-controller: 127.0.0.1:9090
mode: rule
listeners:
  - name: tproxy-lan
    type: tproxy
    listen: 0.0.0.0
    port: 7893
    udp: false
    firewall: false
rules:
  - MATCH,DIRECT
";
    std::fs::write(&path, initial).unwrap();
    let (mut live, hash) = meow_config::load_raw_config_with_hash(path_str)
        .await
        .unwrap();
    let baseline = meow_config::DiskConfigBaseline::from_loaded(live.clone(), hash);

    let with_extra_listener = "\
external-controller: 127.0.0.1:9090
mode: rule
listeners:
  - name: tproxy-lan
    type: tproxy
    listen: 0.0.0.0
    port: 7893
    udp: false
    firewall: false
  - name: ss
    type: shadowsocks
    port: 11080
    listen: '::'
    password: test
rules:
  - MATCH,DIRECT
";
    std::fs::write(&path, with_extra_listener).unwrap();

    live.mode = Some("global".into());
    meow_config::persist_raw_config_async(path_str, &live, &baseline)
        .await
        .unwrap();

    live.log_level = Some("debug".into());
    meow_config::persist_raw_config_async(path_str, &live, &baseline)
        .await
        .unwrap();

    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(!saved.contains("null"), "{saved}");
    let reloaded = meow_config::parse_raw_yaml(&saved).unwrap();
    assert_eq!(reloaded.mode.as_deref(), Some("global"));
    assert_eq!(reloaded.log_level.as_deref(), Some("debug"));
    let listeners = reloaded.listeners.unwrap();
    assert_eq!(listeners.len(), 2);
    assert_eq!(listeners[0].name, "tproxy-lan");
    assert_eq!(listeners[1].name, "ss");
    assert_eq!(listeners[1].listener_type, "shadowsocks");
    assert_eq!(listeners[1].port, Some(11080));
    assert_eq!(listeners[1].listen.as_deref(), Some("::"));
    assert_eq!(listeners[1].password.as_deref(), Some("test"));
}

#[tokio::test]
async fn persist_preserves_disk_order_on_hosts_and_nameserver_policy_and_merges_extra_per_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    let initial = "\
hosts:
  a.example.com: 192.0.2.1
  b.example.com: 192.0.2.2
dns:
  enable: true
  nameserver-policy:
    '+.a.example.com': 192.0.2.53
    '+.b.example.com': 192.0.2.54
x-kept: from-boot
x-mutated: old
";
    std::fs::write(&path, initial).unwrap();
    let (mut live, hash) = meow_config::load_raw_config_with_hash(path_str)
        .await
        .unwrap();
    let baseline = meow_config::DiskConfigBaseline::from_loaded(live.clone(), hash);

    let disk_reordered = "\
hosts:
  b.example.com: 192.0.2.2
  a.example.com: 192.0.2.1
dns:
  enable: true
  nameserver-policy:
    '+.b.example.com': 192.0.2.54
    '+.a.example.com': 192.0.2.53
x-kept: from-boot
x-mutated: old
x-disk-only: added-on-disk
";
    std::fs::write(&path, disk_reordered).unwrap();

    live.extra.insert(
        "x-mutated".into(),
        meow_config::raw::UnknownYamlValue(serde_json::json!("new")),
    );
    meow_config::persist_raw_config_async(path_str, &live, &baseline)
        .await
        .unwrap();

    let reloaded = meow_config::load_raw_config(path_str).await.unwrap();
    let host_keys: Vec<_> = reloaded.hosts.unwrap().keys().cloned().collect();
    assert_eq!(host_keys, vec!["b.example.com", "a.example.com"]);
    let nsp_keys: Vec<_> = reloaded
        .dns
        .unwrap()
        .nameserver_policy
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(nsp_keys, vec!["+.b.example.com", "+.a.example.com"]);
    assert_eq!(
        reloaded.extra.get("x-disk-only").map(|v| &v.0),
        Some(&serde_json::json!("added-on-disk"))
    );
    assert_eq!(
        reloaded.extra.get("x-mutated").map(|v| &v.0),
        Some(&serde_json::json!("new"))
    );
}

#[tokio::test]
async fn persist_fails_closed_on_malformed_external_yaml_without_clobbering_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let path_str = path.to_str().unwrap();

    std::fs::write(&path, "mode: rule\n").unwrap();
    let (mut live, hash) = meow_config::load_raw_config_with_hash(path_str)
        .await
        .unwrap();
    let baseline = meow_config::DiskConfigBaseline::from_loaded(live.clone(), hash);

    std::fs::write(&path, "listeners: [\n").unwrap();
    live.mode = Some("global".into());

    let err = meow_config::persist_raw_config_async(path_str, &live, &baseline).await;
    assert!(err.is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "listeners: [\n");
}
