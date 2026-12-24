use meow_config::{load_config_from_str, ListenerSpec};

fn install_capture_fallback() {
    use tracing::span::{Attributes, Id, Record};
    use tracing::subscriber::Interest;
    use tracing::{Event, Metadata, Subscriber};

    struct Fallback;

    impl Subscriber for Fallback {
        fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
            Interest::sometimes()
        }
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            false
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &Event<'_>) {}
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = tracing::subscriber::set_global_default(Fallback);
    });
}

fn assert_dead_placeholder(
    config: &meow_config::Config,
    name: &str,
    adapter_type: meow_common::AdapterType,
) {
    let proxy = config
        .proxies
        .get(name)
        .unwrap_or_else(|| panic!("{name} must stay bound as a placeholder"));
    assert_eq!(proxy.adapter_type(), adapter_type, "{name}");
    assert!(!proxy.alive(), "{name}");
    assert!(proxy.support_udp(), "{name}");
}

#[cfg(feature = "trojan")]
#[tokio::test]
async fn quoted_trojan_ports_survive_config_and_file_provider_ingest() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(
        dir.path().join("nodes.yaml"),
        r#"proxies:
  - {name: Provider-T, type: trojan, server: 127.0.0.1, port: "443", password: fixture}
"#,
    )
    .unwrap();
    std::fs::write(
        &path,
        r#"strict: true
proxies:
  - {name: Static-T, type: trojan, server: 127.0.0.1, port: "443", password: fixture}
proxy-providers:
  fixture:
    type: file
    path: nodes.yaml
proxy-groups:
  - {name: Group, type: select, proxies: [Static-T], use: [fixture]}
rules: ["MATCH,Group"]
"#,
    )
    .unwrap();

    let config = meow_config::load_config(path.to_str().unwrap())
        .await
        .unwrap();
    assert!(config.proxies.contains_key("Static-T"));
    let members = config.proxies["Group"].members().unwrap();
    assert_eq!(members.as_slice(), ["Static-T", "Provider-T"]);
}

// Some tests use #[tokio::test] because ShadowsocksAdapter plugin startup
// internally requires a tokio runtime (tokio::process::Command).

#[tokio::test]
async fn test_minimal_config() {
    let yaml = r#"
mixed-port: 7890
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.listeners.mixed_port, Some(7890));
    assert!(config.listeners.socks_port.is_none());
    assert!(config.listeners.http_port.is_none());
    // Default mode is Rule
    assert_eq!(config.general.mode.to_string(), "rule");
    // Built-in proxies: DIRECT, REJECT, REJECT-DROP, COMPATIBLE, PASS, PASS-RULE
    assert!(config.proxies.contains_key("DIRECT"));
    assert!(config.proxies.contains_key("REJECT"));
    assert!(config.proxies.contains_key("REJECT-DROP"));
    assert!(!config.general.connection_notes);
    assert!(config.general.logbook, "the logbook is on by default");
}

#[tokio::test]
async fn test_connection_notes_flag() {
    let config = load_config_from_str("connection-notes: true\n")
        .await
        .unwrap();
    assert!(config.general.connection_notes);
}

#[tokio::test]
async fn test_logbook_switch() {
    for (yaml, enabled) in [
        ("logbook:\n  enable: false\n", false),
        ("logbook:\n  enable: true\n", true),
        ("logbook: {}\n", true),
    ] {
        let config = load_config_from_str(yaml).await.unwrap();
        assert_eq!(config.general.logbook, enabled, "{yaml}");
    }
}

#[tokio::test]
async fn test_proxy_group_forward_reference_preserves_nested_group() {
    let yaml = r#"
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 10001
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: 10002

proxy-groups:
  - name: upper-selector
    type: select
    proxies:
      - failover
      # Preserve the existing lenient behavior in the referencing group too.
      - missing-upper-member
  - name: failover
    type: fallback
    url: https://www.gstatic.com/generate_204
    interval: 300
    proxies:
      - node-a
      - node-b
      # This missing member prevented the referenced group from resolving in
      # the strict pass and triggered the forward-reference regression.
      - missing-fallback-member
"#;

    let config = load_config_from_str(yaml).await.unwrap();
    let selector = config
        .proxies
        .get("upper-selector")
        .expect("forward-referencing selector must be built");
    let fallback = config
        .proxies
        .get("failover")
        .expect("referenced fallback group must be built");

    assert_eq!(selector.members().unwrap(), ["failover"]);
    assert_eq!(selector.current().as_deref(), Some("failover"));
    assert_eq!(fallback.members().unwrap(), ["node-a", "node-b"]);
    assert_eq!(fallback.current().as_deref(), Some("node-a"));
}

/// Issue #561: a group may not reuse the name of an existing registry
/// entry. Before the duplicate-name check, this config built: `parent`
/// captured the leaf `child`, then the group `child` replaced the
/// registry entry — parent and registry disagreed about the name.
/// Mirroring mihomo (`proxy group %s: the duplicate name`), the load now
/// fails instead.
#[tokio::test]
async fn test_group_name_colliding_with_leaf_proxy_is_rejected() {
    let yaml = r#"
proxies:
  - name: child
    type: socks5
    server: 127.0.0.1
    port: 10001
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 10002

proxy-groups:
  - name: parent
    type: select
    proxies:
      - child
  - name: child
    type: select
    proxies:
      - node-a
"#;

    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a group named after a leaf proxy must be rejected");
    assert!(
        err.to_string().contains("duplicate name"),
        "unexpected error: {err}"
    );
}

/// Issue #561's minimal config: two `child` declarations, the later one
/// unresolvable. Previously `parent` captured the first `child` while the
/// lenient second pass replaced the registry entry with the last-built
/// one — two different objects under one name.
#[tokio::test]
async fn test_duplicate_group_names_are_rejected() {
    let yaml = r#"
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 10001
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: 10002

proxy-groups:
  - name: parent
    type: select
    proxies:
      - child
  - name: child
    type: select
    proxies:
      - node-a
  - name: child
    type: select
    proxies:
      - missing-group
      - node-b
"#;

    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("duplicate group names must be rejected");
    assert!(
        err.to_string().contains("duplicate name"),
        "unexpected error: {err}"
    );
}

/// The duplicate check is declaration-level: a later same-named block
/// that could never build (unknown type) is still a duplicate, not a
/// benign extra declaration.
#[tokio::test]
async fn test_duplicate_group_name_rejected_even_when_last_block_is_invalid() {
    let yaml = r#"
proxy-groups:
  - name: child
    type: select
    proxies: [DIRECT]
  - name: child
    type: not-a-real-type
"#;

    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a duplicate that cannot build must still be rejected");
    assert!(
        err.to_string().contains("duplicate name"),
        "unexpected error: {err}"
    );
}

/// The mirror ordering fails too: an unbuildable *first* declaration does
/// not hide the duplicate — the check scans declarations, not
/// successfully-built groups.
#[tokio::test]
async fn test_duplicate_group_name_rejected_even_when_first_block_is_invalid() {
    let yaml = r#"
proxy-groups:
  - name: child
    type: not-a-real-type
  - name: child
    type: select
    proxies: [DIRECT]
"#;

    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a duplicate whose first block cannot build is still a duplicate");
    assert!(
        err.to_string().contains("duplicate name"),
        "unexpected error: {err}"
    );
}

/// `proxies:` leaf duplicates keep the documented last-wins behavior —
/// every leaf settles before any group captures members, so a same-named
/// leaf cannot split the registry the way group duplicates did. This is a
/// deliberate divergence from upstream, which hard-errors on leaf
/// duplicates (`proxy %s is the duplicate name`).
#[tokio::test]
async fn test_duplicate_leaf_proxy_names_still_last_wins() {
    let yaml = r#"
proxies:
  - name: node
    type: socks5
    server: 127.0.0.1
    port: 10001
  - name: node
    type: direct
proxy-groups:
  - name: g
    type: select
    proxies: [node]
rules:
  - MATCH,g
"#;

    let config = load_config_from_str(yaml)
        .await
        .expect("duplicate proxies: entries stay last-wins");
    assert_eq!(
        config.proxies["node"].adapter_type(),
        meow_common::AdapterType::Direct,
        "the last-declared block wins the registry slot"
    );
}

/// A group may not shadow a built-in either — every built-in is a
/// registry entry, so a same-named group would split parents that
/// captured the built-in from rules resolving the name.
#[tokio::test]
async fn test_group_name_colliding_with_builtin_is_rejected() {
    for name in [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "COMPATIBLE",
        "PASS",
        "PASS-RULE",
    ] {
        let yaml = format!(
            r#"
proxy-groups:
  - name: {name}
    type: select
    proxies: [REJECT]
"#
        );

        let err = load_config_from_str(&yaml)
            .await
            .err()
            .unwrap_or_else(|| panic!("a group named {name} must be rejected"));
        assert!(
            err.to_string().contains("duplicate name"),
            "{name}: unexpected error: {err}"
        );
    }

    // Registry keys are case-sensitive (byte-exact, like upstream's
    // map[string]): a lowercase `direct` group is a distinct name.
    let yaml = r#"
proxy-groups:
  - name: direct
    type: select
    proxies: [DIRECT]
"#;
    load_config_from_str(yaml)
        .await
        .expect("names are matched byte-exactly — 'direct' is not 'DIRECT'");
}

/// Issue #562: a declared group cycle must be rejected with its path —
/// previously the lenient pass silently truncated the unresolvable edge
/// and the result depended on declaration order.
#[tokio::test]
async fn test_group_cycle_is_rejected_both_declaration_orders() {
    // The reported path starts at the first-declared cycle member.
    for (groups, want) in [
        (
            "  - {name: A, type: select, proxies: [B, DIRECT]}\n  - {name: B, type: select, proxies: [A]}",
            "A -> B -> A",
        ),
        (
            "  - {name: B, type: select, proxies: [A]}\n  - {name: A, type: select, proxies: [B, DIRECT]}",
            "B -> A -> B",
        ),
    ] {
        let yaml = format!("proxy-groups:\n{groups}\n");
        let err = load_config_from_str(&yaml)
            .await
            .err()
            .unwrap_or_else(|| panic!("a declared group cycle must be rejected: {groups}"));
        assert!(
            err.to_string()
                .contains(&format!("proxy-group cycle detected: {want}")),
            "unexpected error for {groups}: {err}"
        );
    }
}

/// Self-reference is a degenerate cycle.
#[tokio::test]
async fn test_group_self_reference_is_rejected() {
    let yaml = r#"
proxy-groups:
  - {name: A, type: select, proxies: [A, DIRECT]}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a self-referencing group must be rejected");
    assert!(
        err.to_string()
            .contains("proxy-group cycle detected: A -> A"),
        "unexpected error: {err}"
    );
}

/// A cycle with no usable leaf members is still a declared cycle — the
/// rejection is declaration-level, not "we happened to have a fallback".
#[tokio::test]
async fn test_group_cycle_without_leaf_members_is_rejected() {
    let yaml = r#"
proxy-groups:
  - {name: A, type: select, proxies: [B]}
  - {name: B, type: select, proxies: [A]}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a leafless group cycle must be rejected");
    assert!(
        err.to_string().contains("proxy-group cycle detected"),
        "unexpected error: {err}"
    );
}

/// A diamond (A→B, A→C, B→D, C→D) is NOT a cycle — `Done` marks must not
/// be misread as back-edges. And a tail feeding a cycle reports the
/// cycle path, not the tail.
#[tokio::test]
async fn test_group_diamond_builds_and_tail_cycle_reports_cycle_only() {
    let yaml = r#"
proxies:
  - {name: node-a, type: socks5, server: 127.0.0.1, port: 10001}

proxy-groups:
  - {name: A, type: select, proxies: [B, C]}
  - {name: B, type: select, proxies: [D]}
  - {name: C, type: select, proxies: [D]}
  - {name: D, type: select, proxies: [node-a]}
"#;
    load_config_from_str(yaml)
        .await
        .expect("a diamond is acyclic and must build");

    let yaml = r#"
proxy-groups:
  - {name: tail, type: select, proxies: [A]}
  - {name: A, type: select, proxies: [B, DIRECT]}
  - {name: B, type: select, proxies: [A]}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a tail feeding a cycle must be rejected");
    // The reported path is the cycle, excluding the `tail` prefix.
    assert!(
        err.to_string().contains("A -> B -> A"),
        "unexpected error: {err}"
    );
    assert!(
        !err.to_string().contains("tail"),
        "tail must not appear in the cycle path: {err}"
    );
}

/// Edges only come from `proxies:` members naming a declared group —
/// a member that names no declared group (missing leaf, leaf proxy,
/// provider slot) never participates, so an acyclic forward reference
/// with a missing leaf keeps the lenient #536 behavior.
#[tokio::test]
async fn test_acyclic_group_chain_with_missing_leaf_still_builds() {
    let yaml = r#"
proxies:
  - {name: node-a, type: socks5, server: 127.0.0.1, port: 10001}

proxy-groups:
  - {name: outer, type: select, proxies: [inner, ghost-leaf]}
  - {name: inner, type: select, proxies: [node-a]}
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("forward reference with a missing leaf must still build");
    let outer = config.proxies.get("outer").expect("outer must be built");
    assert_eq!(outer.members().unwrap(), ["inner"]);
}

/// A deeper cycle (A→B→C→A) reports the full path through every hop.
#[tokio::test]
async fn test_group_three_node_cycle_reports_full_path() {
    let yaml = r#"
proxy-groups:
  - {name: A, type: select, proxies: [B]}
  - {name: B, type: select, proxies: [C]}
  - {name: C, type: select, proxies: [A]}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a three-node group cycle must be rejected");
    assert!(
        err.to_string()
            .contains("proxy-group cycle detected: A -> B -> C -> A"),
        "unexpected error: {err}"
    );
}

/// A declared `GLOBAL` group is legal (it suppresses the auto-created
/// one), but a `GLOBAL -> GLOBAL` member edge is still a declared cycle.
#[tokio::test]
async fn test_global_group_self_reference_is_rejected() {
    let yaml = r#"
proxy-groups:
  - {name: GLOBAL, type: select, proxies: [GLOBAL, DIRECT]}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a self-referencing GLOBAL group must be rejected");
    assert!(
        err.to_string()
            .contains("proxy-group cycle detected: GLOBAL -> GLOBAL"),
        "unexpected error: {err}"
    );
}

/// `strict: true` must not false-positive on legal `hosts:` keys: a
/// trailing-dot spelling (`x.com.`, `x.com..`, `+.z.com.`) normalizes
/// onto the same live trie slot as `x.com` — only genuinely dead keys
/// (empty labels, refused bodies) are flagged.
#[tokio::test]
async fn test_strict_hosts_accepts_trailing_dot_keys() {
    let yaml = r#"
strict: true
hosts:
  "x.com.": "1.2.3.4"
  "y.com..": "1.2.3.5"
  "+.z.com.": "1.2.3.6"
"#;
    load_config_from_str(yaml)
        .await
        .expect("trailing-dot hosts keys are live keys — strict must not flag them");
}

/// The same strict run must still catch a key that is actually dead: an
/// empty-label `hosts:` key builds a trie node no query can reach.
#[tokio::test]
async fn test_strict_hosts_rejects_empty_label_key() {
    let yaml = r#"
strict: true
hosts:
  "a..b": "1.2.3.4"
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("strict mode must reject a dead hosts key");
    assert!(
        err.to_string().contains("empty label"),
        "unexpected error: {err}"
    );
}

/// The check is unconditional — `strict: true` rejects the same cycle
/// (the registry split it prevents is structural, not a parse defect).
#[tokio::test]
async fn test_group_cycle_is_rejected_under_strict() {
    let yaml = r#"
strict: true
proxy-groups:
  - {name: A, type: select, proxies: [B, DIRECT]}
  - {name: B, type: select, proxies: [A]}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("strict mode must reject a declared group cycle too");
    assert!(
        err.to_string().contains("proxy-group cycle detected"),
        "unexpected error: {err}"
    );
}

/// The check is type-agnostic — a relay↔relay cycle is a declared cycle
/// too (members still come from `proxies:`).
#[tokio::test]
async fn test_group_cycle_through_relay_type_is_rejected() {
    let yaml = r#"
proxy-groups:
  - {name: A, type: relay, proxies: [B, DIRECT]}
  - {name: B, type: relay, proxies: [A]}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a relay group cycle must be rejected");
    assert!(
        err.to_string().contains("proxy-group cycle detected"),
        "unexpected error: {err}"
    );
}

/// A `use:` member naming a declared group is NOT a membership edge —
/// provider slots resolve leaf nodes only. If `use:` created edges this
/// would read as A -> B -> A.
#[tokio::test]
async fn test_group_use_member_does_not_close_a_cycle() {
    let yaml = r#"
proxies:
  - {name: node-a, type: socks5, server: 127.0.0.1, port: 10001}
proxy-groups:
  - {name: A, type: select, proxies: [node-a], use: [B]}
  - {name: B, type: select, proxies: [node-a], use: [A]}
rules:
  - MATCH,A
"#;
    load_config_from_str(yaml)
        .await
        .expect("use: resolves providers only — no group edge, no cycle");
}

/// A declared self-reference is rejected even when `exclude-filter`
/// would have matched it — filters never apply to static `proxies:`
/// members (upstream's DAG check reads the raw member names too).
#[tokio::test]
async fn test_group_self_reference_with_exclude_filter_is_rejected() {
    let yaml = r#"
proxy-groups:
  - {name: A, type: select, proxies: [A, DIRECT], exclude-filter: "^A$"}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a filtered-out self-reference is still a declared cycle");
    assert!(
        err.to_string()
            .contains("proxy-group cycle detected: A -> A"),
        "unexpected error: {err}"
    );
}

/// A missing member mixed into a cycle changes nothing — `ghost` names
/// no declared group, so it is not an edge; the A↔B cycle is still
/// reported.
#[tokio::test]
async fn test_group_cycle_with_missing_mixed_member_is_rejected() {
    let yaml = r#"
proxy-groups:
  - {name: A, type: select, proxies: [B, ghost]}
  - {name: B, type: select, proxies: [A]}
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("a cycle with a missing member is still a declared cycle");
    assert!(
        err.to_string()
            .contains("proxy-group cycle detected: A -> B -> A"),
        "unexpected error: {err}"
    );
}

/// An acyclic edge INTO a declared GLOBAL is fine — GLOBAL is a normal
/// declared group when the user declares it; only cycles are rejected.
#[tokio::test]
async fn test_acyclic_edge_into_declared_global_builds() {
    let yaml = r#"
proxies:
  - {name: node-a, type: socks5, server: 127.0.0.1, port: 10001}
proxy-groups:
  - {name: A, type: select, proxies: [GLOBAL]}
  - {name: GLOBAL, type: select, proxies: [node-a]}
rules:
  - MATCH,A
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("A -> GLOBAL is acyclic when GLOBAL is declared");
    assert!(
        config.proxies["A"]
            .members()
            .is_some_and(|m| m.iter().any(|n| n == "GLOBAL")),
        "A must keep its declared GLOBAL member"
    );
}

#[tokio::test]
async fn test_missing_member_does_not_expand_include_all_to_proxy_groups() {
    let yaml = r#"
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 10001

proxy-groups:
  - name: aggregate
    type: select
    include-all-proxies: true
    proxies:
      - missing-node
  - name: later
    type: select
    proxies:
      - node-a
"#;

    let config = load_config_from_str(yaml).await.unwrap();
    let aggregate = config
        .proxies
        .get("aggregate")
        .expect("aggregate must be built leniently");

    assert!(
        !aggregate
            .members()
            .expect("aggregate must expose its members")
            .iter()
            .any(|name| name == "later"),
        "mihomo include-all-proxies must not include a later proxy group"
    );
}

#[tokio::test]
async fn test_include_all_proxies_excludes_proxy_groups() {
    let yaml = r#"
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 10001

proxy-groups:
  - name: earlier
    type: select
    proxies:
      - node-a
  - name: aggregate
    type: select
    include-all-proxies: true
"#;

    let config = load_config_from_str(yaml).await.unwrap();
    let aggregate = config
        .proxies
        .get("aggregate")
        .expect("aggregate must be built");
    let members = aggregate
        .members()
        .expect("aggregate must expose its members");

    assert!(members.iter().any(|name| name == "node-a"));
    assert!(
        !members.iter().any(|name| name == "earlier"),
        "mihomo include-all-proxies must not include proxy groups"
    );
}

/// mihomo's `hidden:` / `icon:` group keys reach every group type the
/// parser builds; a group that sets neither is shown with no icon, and so
/// is the auto-created `GLOBAL`.
#[tokio::test]
async fn test_proxy_group_hidden_and_icon() {
    let yaml = r#"
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 10001
  - name: node-b
    type: socks5
    server: 127.0.0.1
    port: 10002

proxy-groups:
  - name: pick
    type: select
    proxies: [node-a]
    hidden: true
    icon: https://example.com/icons/pick.png
  - name: fastest
    type: url-test
    proxies: [node-a, node-b]
    icon: "<svg xmlns='http://www.w3.org/2000/svg'/>"
  - name: first-alive
    type: fallback
    proxies: [node-a, node-b]
    hidden: true
  - name: spread
    type: load-balance
    proxies: [node-a, node-b]
    hidden: false
    icon: /icons/spread.png
  - name: chain
    type: relay
    proxies: [node-a, node-b]
    hidden: true
    icon: chain.png
  - name: plain
    type: select
    proxies: [node-b]
"#;

    let config = load_config_from_str(yaml).await.unwrap();
    let display = |name: &str| {
        config
            .proxies
            .get(name)
            .unwrap_or_else(|| panic!("group {name} must be built"))
            .group_display()
            .cloned()
            .unwrap_or_else(|| panic!("group {name} must report its display keys"))
    };
    for (name, hidden, icon) in [
        ("pick", true, "https://example.com/icons/pick.png"),
        (
            "fastest",
            false,
            "<svg xmlns='http://www.w3.org/2000/svg'/>",
        ),
        ("first-alive", true, ""),
        ("spread", false, "/icons/spread.png"),
        ("chain", true, "chain.png"),
        ("plain", false, ""),
        ("GLOBAL", false, ""),
    ] {
        let display = display(name);
        assert_eq!(display.hidden, hidden, "{name}: hidden");
        assert_eq!(&*display.icon, icon, "{name}: icon");
    }
    assert!(
        config.proxies["node-a"].group_display().is_none(),
        "a leaf proxy carries no group display keys"
    );

    let raw: meow_config::raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
    let groups = raw.proxy_groups.unwrap();
    assert_eq!(groups[0].hidden, Some(true));
    assert_eq!(
        groups[0].icon.as_deref(),
        Some("https://example.com/icons/pick.png")
    );
    let plain = groups.iter().find(|group| group.name == "plain").unwrap();
    assert_eq!((plain.hidden, plain.icon.as_deref()), (None, None));
    let saved = serde_saphyr::to_string_with_options(
        plain,
        serde_saphyr::ser_options! { folded_wrap_chars: usize::MAX },
    )
    .unwrap();
    assert!(
        !saved.contains("hidden") && !saved.contains("icon"),
        "unset keys stay out of a saved config: {saved}"
    );
}

#[tokio::test]
async fn test_deferred_sibling_does_not_change_include_all_proxy_membership() {
    let yaml = r#"
proxies:
  - {name: leaf-d, type: socks5, server: 127.0.0.1, port: 10001}
  - {name: leaf-g, type: socks5, server: 127.0.0.1, port: 10002}
proxy-groups:
  - {name: D, type: select, proxies: [G, leaf-d]}
  - {name: X, type: select, include-all-proxies: true, proxies: [missing-x]}
  - {name: G, type: select, proxies: [leaf-g, missing-g]}
"#;

    let config = load_config_from_str(yaml).await.unwrap();
    let d_members = config
        .proxies
        .get("D")
        .expect("D must be built")
        .members()
        .expect("D must expose its members");
    assert!(d_members.iter().any(|name| name == "G"));
    assert!(d_members.iter().any(|name| name == "leaf-d"));

    let x_members = config
        .proxies
        .get("X")
        .expect("X must be built")
        .members()
        .expect("X must expose its members");
    assert_eq!(x_members, ["leaf-d", "leaf-g"]);
}

#[tokio::test]
async fn test_general_config_table() {
    struct Case {
        label: &'static str,
        yaml: &'static str,
        mode: &'static str,
        log_level: &'static str,
        ipv6: bool,
        allow_lan: bool,
        bind_address: &'static str,
    }

    let cases = [
        Case {
            label: "defaults (empty config)",
            yaml: "",
            mode: "rule",
            log_level: "info",
            // Default matches mihomo/Clash: IPv6 resolution is opt-in
            // (`meow_config::effective_ipv6`).
            ipv6: false,
            allow_lan: false,
            bind_address: "127.0.0.1",
        },
        Case {
            label: "custom general section",
            yaml: r#"
mode: global
log-level: debug
ipv6: true
allow-lan: true
bind-address: "0.0.0.0"
"#,
            mode: "global",
            log_level: "debug",
            ipv6: true,
            allow_lan: true,
            bind_address: "0.0.0.0",
        },
        Case {
            label: "explicit ipv6 disable",
            yaml: "ipv6: false",
            mode: "rule",
            log_level: "info",
            ipv6: false,
            allow_lan: false,
            bind_address: "127.0.0.1",
        },
    ];

    // Collect every mismatch instead of panicking on the first one, so both
    // the defaults path and the override path always run and a failure names
    // the case and the field.
    let mut failures: Vec<String> = Vec::new();
    for case in &cases {
        let config = load_config_from_str(case.yaml).await.unwrap();
        let general = &config.general;

        let mode = general.mode.to_string();
        if mode != case.mode {
            failures.push(format!(
                "[{}] mode: expected {:?}, got {:?}",
                case.label, case.mode, mode
            ));
        }
        if general.log_level != case.log_level {
            failures.push(format!(
                "[{}] log_level: expected {:?}, got {:?}",
                case.label, case.log_level, general.log_level
            ));
        }
        if general.ipv6 != case.ipv6 {
            failures.push(format!(
                "[{}] ipv6: expected {}, got {}",
                case.label, case.ipv6, general.ipv6
            ));
        }
        if general.allow_lan != case.allow_lan {
            failures.push(format!(
                "[{}] allow_lan: expected {}, got {}",
                case.label, case.allow_lan, general.allow_lan
            ));
        }
        if general.bind_address != case.bind_address {
            failures.push(format!(
                "[{}] bind_address: expected {:?}, got {:?}",
                case.label, case.bind_address, general.bind_address
            ));
        }
    }

    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[tokio::test]
async fn test_direct_mode_config() {
    let yaml = r#"
mode: direct
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.general.mode.to_string(), "direct");
}

#[tokio::test]
async fn test_invalid_mode_defaults_to_rule() {
    let yaml = r#"
mode: bogus
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.general.mode.to_string(), "rule");
}

#[tokio::test]
async fn test_listener_ports() {
    let yaml = r#"
port: 7891
socks-port: 7892
mixed-port: 7890
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.listeners.http_port, Some(7891));
    assert_eq!(config.listeners.socks_port, Some(7892));
    assert_eq!(config.listeners.mixed_port, Some(7890));
}

#[tokio::test]
async fn test_listener_bind_address_allow_lan() {
    let yaml = r#"
allow-lan: true
bind-address: "0.0.0.0"
mixed-port: 7890
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.listeners.bind_address, "0.0.0.0");
}

#[tokio::test]
async fn test_listener_bind_address_no_lan() {
    let yaml = r#"
allow-lan: false
bind-address: "0.0.0.0"
mixed-port: 7890
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    // When allow-lan is false, bind_address is forced to 127.0.0.1
    assert_eq!(config.listeners.bind_address, "127.0.0.1");
}

#[tokio::test]
async fn test_api_config() {
    let yaml = r#"
external-controller: "127.0.0.1:9090"
secret: "my-secret"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(
        config.api.external_controller.unwrap().to_string(),
        "127.0.0.1:9090"
    );
    assert_eq!(config.api.secret.as_deref(), Some("my-secret"));
}

#[tokio::test]
async fn test_api_config_none() {
    let yaml = "";
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.api.external_controller.is_none());
    assert!(config.api.secret.is_none());
}

#[tokio::test]
async fn test_dns_disabled_by_default() {
    let yaml = "";
    let config = load_config_from_str(yaml).await.unwrap();
    // DNS listen addr should be None when DNS is not configured
    assert!(config.dns.listen_addr.is_none());
}

#[tokio::test]
async fn test_dns_config_enabled() {
    let yaml = r#"
dns:
  enable: true
  listen: "0.0.0.0:5353"
  nameserver:
    - "8.8.8.8"
    - "8.8.4.4:53"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.dns.listen_addr.unwrap().to_string(), "0.0.0.0:5353");
}

#[tokio::test]
async fn test_dns_listen_ephemeral_port() {
    let yaml = r#"
dns:
  enable: true
  listen: 127.0.0.1:0
  nameserver:
    - 1.1.1.1
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.dns.listen_addr.unwrap().to_string(), "127.0.0.1:0");
}

#[tokio::test]
async fn test_named_listener_listen_host_port_ephemeral() {
    let yaml = r#"
listeners:
  - name: mixed
    type: mixed
    listen: 127.0.0.1:0
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.listeners.named.len(), 1);
    let nl = &config.listeners.named[0];
    assert_eq!(nl.name, "mixed");
    assert_eq!(nl.listen, "127.0.0.1");
    assert_eq!(nl.port, 0);
}

#[tokio::test]
async fn test_named_listener_listen_host_port_explicit() {
    let yaml = r#"
listeners:
  - name: socks
    type: socks5
    listen: 0.0.0.0:7891
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let nl = &config.listeners.named[0];
    assert_eq!(nl.name, "socks");
    assert_eq!(nl.listen, "0.0.0.0");
    assert_eq!(nl.port, 7891);
}

#[tokio::test]
async fn test_named_listener_listen_port_conflict() {
    let yaml = r#"
listeners:
  - name: socks
    type: socks5
    listen: 127.0.0.1:7891
    port: 7892
"#;
    let Err(err) = load_config_from_str(yaml).await else {
        panic!("conflicting listen/port must hard-error");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("conflicts"), "msg: {msg}");
}

#[tokio::test]
async fn test_two_ephemeral_listeners_do_not_conflict() {
    let yaml = r#"
listeners:
  - name: a
    type: mixed
    listen: 127.0.0.1:0
  - name: b
    type: socks5
    listen: 127.0.0.1:0
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.listeners.named.len(), 2);
    assert!(config.listeners.named.iter().all(|nl| nl.port == 0));
}

#[tokio::test]
async fn test_dns_config_fakeip_enabled() {
    // `enhanced-mode: fake-ip` must be accepted, with the pool synthesising
    // IPs from the configured CIDR.
    let yaml = r#"
dns:
  enable: true
  listen: "0.0.0.0:5353"
  enhanced-mode: fake-ip
  fake-ip-range: "198.18.0.1/16"
  fake-ip-filter:
    - "+.local"
    - "example.com"
  nameserver:
    - "8.8.8.8"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.dns.resolver.mode().to_string(), "fake-ip");
    // Skipper bypasses filtered domains: lookup returns no fake IP for them.
    let r = &config.dns.resolver;
    let v4 = r.lookup_ipv4("foo.test").await.unwrap();
    let foo_octets = match v4 {
        std::net::IpAddr::V4(v) => v.octets(),
        _ => panic!("expected v4"),
    };
    assert_eq!(
        &foo_octets[..2],
        &[198, 18],
        "non-filtered host must get a fake IP from 198.18.0.0/16, got {v4}"
    );
    assert!(r.is_fake_ip(v4));
    let again = r.lookup_ipv4("foo.test").await.unwrap();
    assert_eq!(again, v4, "fake-IP must be stable per host");
    // Reverse lookup recovers the hostname.
    assert_eq!(r.reverse_lookup(v4).as_deref(), Some("foo.test"));
    // Flush wipes the pool.
    r.flush_fake_ip().unwrap();
    assert!(r.reverse_lookup(v4).is_none());
}

#[tokio::test]
async fn test_dns_config_fakeip_default_range() {
    // Omitting fake-ip-range should pick the upstream default 198.18.0.1/16.
    let yaml = r#"
dns:
  enable: true
  listen: "0.0.0.0:5353"
  enhanced-mode: fake-ip
  nameserver:
    - "8.8.8.8"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.dns.resolver.mode().to_string(), "fake-ip");
    let ip = config
        .dns
        .resolver
        .lookup_ipv4("anything.test")
        .await
        .unwrap();
    let std::net::IpAddr::V4(v4) = ip else {
        panic!("expected v4");
    };
    assert_eq!(&v4.octets()[..2], &[198, 18]);
}

#[tokio::test]
async fn test_dns_config_fakeip_invalid_range_errors() {
    let yaml = r#"
dns:
  enable: true
  listen: "0.0.0.0:5353"
  enhanced-mode: fake-ip
  fake-ip-range: "not-a-cidr"
  nameserver:
    - "8.8.8.8"
"#;
    let Err(err) = load_config_from_str(yaml).await else {
        panic!("expected error for invalid CIDR");
    };
    assert!(
        err.to_string().contains("fake-ip-range"),
        "expected fake-ip-range parse error, got: {err}"
    );
}

/// `dns.prefer-h3` and `?h3=` need a QUIC-capable build. Without the feature
/// the config is refused (ADR-0002 Class A) instead of silently serving plain
/// HTTP/1.1 DoH; with it, `https://` entries carry the policy into the
/// resolver's labels.
#[cfg(feature = "dns-encrypted")]
#[tokio::test]
async fn test_dns_prefer_h3_requires_the_feature_and_applies() {
    let yaml = r#"
dns:
  enable: true
  prefer-h3: true
  nameserver:
    - https://1.1.1.1/dns-query
    - https://dns.google/dns-query?h3=false
  default-nameserver:
    - 223.5.5.5
"#;
    if cfg!(feature = "dns-quic") {
        let config = load_config_from_str(yaml).await.unwrap();
        let labels: Vec<String> = config
            .dns
            .resolver
            .main_nameservers()
            .iter()
            .map(|client| client.upstream_label())
            .collect();
        assert!(
            labels.iter().any(|label| label.contains("h3=prefer")),
            "prefer-h3 must mark the https entry: {labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|label| label.contains("dns.google") && !label.contains("h3=")),
            "an explicit ?h3=false must win over prefer-h3: {labels:?}"
        );
    } else {
        match load_config_from_str(yaml).await {
            Ok(_) => panic!("prefer-h3 must be refused without the dns-quic feature"),
            Err(err) => {
                let err = err.to_string();
                assert!(
                    err.contains("dns-quic"),
                    "the error must name the missing feature: {err}"
                );
            }
        }
    }
}

/// A bare `?h3=true` entry is the same verdict as `prefer-h3`: no silent
/// downgrade to HTTP/1.1 on a build without the feature.
#[cfg(feature = "dns-encrypted")]
#[tokio::test]
async fn test_dns_per_entry_h3_requires_the_feature() {
    let yaml = r#"
dns:
  enable: true
  nameserver:
    - https://1.1.1.1/dns-query?h3=true
"#;
    match load_config_from_str(yaml).await {
        Ok(_) if cfg!(feature = "dns-quic") => {}
        Ok(_) => panic!("this entry must be refused without the dns-quic feature"),
        Err(err) if cfg!(feature = "dns-quic") => panic!("{err}"),
        Err(err) => {
            let err = err.to_string();
            assert!(err.contains("dns-quic"), "{err}");
        }
    }
}

/// The capability gate must read the *post-rewrite* policy map: with
/// `prefer-h3` and DoH upstreams only under `nameserver-policy`, inspecting
/// the raw strings misses the rewrite and a panic reaches client
/// construction on a build without `dns-quic`.
#[cfg(feature = "dns-encrypted")]
#[tokio::test]
async fn test_dns_prefer_h3_policy_only_is_gated() {
    let yaml = r#"
dns:
  enable: true
  prefer-h3: true
  default-nameserver: [223.5.5.5]
  nameserver: [8.8.8.8]
  nameserver-policy:
    "geosite:cn":
      - https://1.1.1.1/dns-query
"#;
    match load_config_from_str(yaml).await {
        Ok(_) if cfg!(feature = "dns-quic") => {}
        Ok(_) => panic!("a policy-only prefer-h3 config must be refused without the feature"),
        Err(err) if cfg!(feature = "dns-quic") => panic!("{err}"),
        Err(err) => {
            let err = err.to_string();
            assert!(
                err.contains("dns-quic"),
                "the error must name the missing feature: {err}"
            );
        }
    }
}

/// A `?proxy=`-tagged QUIC upstream whose server is a hostname cannot work —
/// QUIC must know the peer before the handshake, and a proxied hostname is
/// resolved by the adapter. Refused at load rather than hanging.
#[tokio::test]
#[cfg(feature = "dns-quic")]
async fn test_dns_proxied_quic_hostname_is_refused() {
    let yaml = r#"
dns:
  enable: true
  default-nameserver: [223.5.5.5]
  nameserver:
    - quic://dns.adguard.com?proxy=DIRECT
"#;
    match load_config_from_str(yaml).await {
        Ok(_) => panic!("proxied QUIC hostname must be refused"),
        Err(err) => {
            let err = err.to_string();
            assert!(err.contains("IP-literal"), "unexpected error: {err}");
        }
    }
}

/// `quic://` nameservers parse only on a QUIC-capable build; the error names
/// the feature rather than dropping the entry.
#[tokio::test]
async fn test_dns_quic_scheme_requires_the_feature() {
    let yaml = r#"
dns:
  enable: true
  nameserver:
    - quic://dns.adguard.com
"#;
    match load_config_from_str(yaml).await {
        Ok(_) if cfg!(feature = "dns-quic") => {}
        Ok(_) => panic!("this entry must be refused without the dns-quic feature"),
        Err(err) if cfg!(feature = "dns-quic") => panic!("{err}"),
        Err(err) => {
            let err = err.to_string();
            assert!(err.contains("quic-dns"), "{err}");
        }
    }
}

#[tokio::test]
async fn test_dns_config_disabled() {
    let yaml = r#"
dns:
  enable: false
  listen: "0.0.0.0:5353"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    // When DNS is disabled, listen_addr should be None
    assert!(config.dns.listen_addr.is_none());
}

#[tokio::test]
async fn test_proxy_parsing_ss() {
    let yaml = r#"
proxies:
  - name: "ss-server"
    type: ss
    server: "1.2.3.4"
    port: 8388
    cipher: "aes-256-gcm"
    password: "password123"
    udp: true
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("ss-server"));
}

#[tokio::test]
async fn test_proxy_parsing_trojan() {
    let yaml = r#"
proxies:
  - name: "trojan-server"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    sni: "example.com"
    skip-cert-verify: true
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("trojan-server"));
}

#[cfg(feature = "mux")]
#[tokio::test]
async fn test_proxy_parsing_trojan_legacy_mux_enabled() {
    let yaml = r#"
proxies:
  - name: "trojan-mux"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    mux:
      enabled: true
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("trojan-mux"));
}

#[cfg(feature = "mux")]
#[tokio::test]
async fn test_proxy_parsing_trojan_smux_enabled() {
    let yaml = r#"
proxies:
  - name: "trojan-smux"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    smux:
      enabled: true
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("trojan-smux"));
}

#[tokio::test]
async fn test_proxy_parsing_prefers_smux_when_both_keys_present() {
    let yaml = r#"
proxies:
  - name: "trojan-double-mux"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    smux:
      enabled: true
    mux:
      enabled: false
"#;
    // The canonical smux: key wins (warn) and the node stays usable.
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("trojan-double-mux"));
}

#[tokio::test]
async fn test_proxy_parsing_rejects_non_boolean_mux_enabled() {
    let yaml = r#"
proxies:
  - name: "trojan-bad-mux"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    smux:
      enabled: "true"
"#;
    // A string "true" must not be silently treated as disabled.
    let config = load_config_from_str(yaml).await.unwrap();
    assert_dead_placeholder(&config, "trojan-bad-mux", meow_common::AdapterType::Trojan);
}

#[tokio::test]
async fn test_proxy_parsing_rejects_scalar_mux_block() {
    let yaml = r#"
proxies:
  - name: "trojan-scalar-mux"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    smux: true
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_dead_placeholder(
        &config,
        "trojan-scalar-mux",
        meow_common::AdapterType::Trojan,
    );
}

/// `strict: true` promotes the bad-`smux:` node defect to a document
/// error — `check_mux_shape` gates it before the ECH pre-resolution
/// opens sockets, so the load fails on the shape check itself.
#[tokio::test]
async fn test_proxy_parsing_strict_rejects_bad_mux_block() {
    for yaml in [
        r#"
strict: true
proxies:
  - name: "trojan-bad-mux"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    smux:
      enabled: "true"
"#,
        r#"
strict: true
proxies:
  - name: "trojan-scalar-mux"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    smux: true
"#,
    ] {
        let err = load_config_from_str(yaml)
            .await
            .err()
            .expect("strict mode must reject a malformed smux block");
        assert!(
            err.to_string().contains("mux"),
            "the error must name the mux defect, got: {err}"
        );
    }
}

#[cfg(feature = "mux")]
#[tokio::test]
async fn test_proxy_parsing_trojan_mux_h2mux_accepted() {
    let yaml = r#"
proxies:
  - name: "trojan-mux-h2"
    type: trojan
    server: "example.com"
    port: 443
    password: "password123"
    mux:
      enabled: true
      protocol: h2mux
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("trojan-mux-h2"));
}

#[tokio::test]
async fn test_unsupported_proxy_type_skipped() {
    let yaml = r#"
proxies:
  - name: "tuic-server"
    type: tuic
    server: "1.2.3.4"
    port: 443
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_dead_placeholder(
        &config,
        "tuic-server",
        meow_common::AdapterType::Unavailable,
    );
}

#[tokio::test]
async fn test_vmess_minimal_config() {
    let yaml = r#"
proxies:
  - name: "vmess-test"
    type: vmess
    server: "1.2.3.4"
    port: 443
    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811"
    cipher: auto
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("vmess-test"));
}

#[tokio::test]
async fn test_vmess_cipher_zero_hard_errors() {
    let yaml = r#"
proxies:
  - name: "vmess-zero"
    type: vmess
    server: "1.2.3.4"
    port: 443
    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811"
    cipher: zero
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_dead_placeholder(&config, "vmess-zero", meow_common::AdapterType::Vmess);
}

#[tokio::test]
async fn test_vmess_with_ws_transport() {
    let yaml = r#"
proxies:
  - name: "vmess-ws"
    type: vmess
    server: "example.com"
    port: 443
    uuid: "b831381d-6324-4d53-ad4f-8cda48b30811"
    cipher: aes-128-gcm
    tls: true
    network: ws
    ws-opts:
      path: /vmess
      headers:
        Host: example.com
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("vmess-ws"));
}

#[tokio::test]
async fn test_rule_parsing() {
    let yaml = r#"
rules:
  - "DOMAIN-SUFFIX,google.com,DIRECT"
  - "DOMAIN-KEYWORD,facebook,REJECT"
  - "MATCH,DIRECT"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.rules.len(), 3);
}

#[tokio::test]
async fn test_rule_parsing_with_comments() {
    let yaml = r#"
rules:
  - "DOMAIN,example.com,DIRECT"
  - "MATCH,DIRECT"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.rules.len(), 2);
}

#[tokio::test]
async fn test_empty_rules() {
    let yaml = "";
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.rules.is_empty());
}

#[tokio::test]
async fn test_memleak_regression_config_is_direct_only() {
    let config = load_config_from_str(include_str!("fixtures/memleak_regression_direct.yaml"))
        .await
        .unwrap();

    assert_eq!(config.listeners.mixed_port, Some(17890));
    assert!(config.proxies.contains_key("DIRECT"));
    assert!(config.raw.proxies.as_ref().is_none_or(Vec::is_empty));
    assert!(config.rules.iter().all(|rule| rule.adapter() == "DIRECT"));
}

#[tokio::test]
async fn test_proxy_group_select() {
    let yaml = r#"
proxies:
  - name: "ss1"
    type: ss
    server: "1.2.3.4"
    port: 8388
    cipher: "aes-256-gcm"
    password: "pass"

proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - ss1
      - DIRECT
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("Proxy"));
}

#[tokio::test]
async fn test_relay_dials_through_group_at_later_hop() {
    use meow_common::Metadata;
    use tokio::net::TcpListener;

    let yaml = r#"
proxy-groups:
  - name: exit
    type: select
    proxies:
      - DIRECT
  - name: chain
    type: relay
    proxies:
      - DIRECT
      - exit

rules:
  - MATCH,chain
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let chain = config.proxies.get("chain").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();

    let conn = chain
        .dial_tcp(&Metadata {
            host: target.ip().to_string().into(),
            dst_port: target.port(),
            ..Default::default()
        })
        .await
        .expect("relay should resolve the group hop and dial the final target");

    let (_accepted, peer) = listener.accept().await.unwrap();
    assert!(peer.ip().is_loopback());
    drop(conn);
}

#[tokio::test]
async fn test_proxy_group_missing_proxy_warn_not_fail() {
    let yaml = r#"
proxies:
  - name: "ss1"
    type: ss
    server: "1.2.3.4"
    port: 8388
    cipher: "aes-256-gcm"
    password: "pass"

proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - ss1
      - nonexistent-proxy
"#;
    // Should succeed even with missing proxy reference
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("Proxy"));
}

#[tokio::test]
async fn test_full_config() {
    let yaml = r#"
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
external-controller: "127.0.0.1:9090"

dns:
  enable: true
  listen: "0.0.0.0:5353"
  nameserver:
    - "8.8.8.8"
    - "8.8.4.4"

proxies:
  - name: "ss-test"
    type: ss
    server: "1.2.3.4"
    port: 8388
    cipher: "aes-256-gcm"
    password: "test-password"
    udp: true

proxy-groups:
  - name: "auto"
    type: url-test
    proxies:
      - ss-test
    url: "http://www.gstatic.com/generate_204"
    interval: 300

rules:
  - "DOMAIN-SUFFIX,google.com,auto"
  - "MATCH,DIRECT"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.listeners.mixed_port, Some(7890));
    assert_eq!(config.general.mode.to_string(), "rule");
    assert!(config.proxies.contains_key("ss-test"));
    assert!(config.proxies.contains_key("auto"));
    assert!(config.proxies.contains_key("DIRECT"));
    assert_eq!(config.rules.len(), 2);
    assert!(config.dns.listen_addr.is_some());
    assert!(config.api.external_controller.is_some());
}

#[tokio::test]
async fn test_proxy_parsing_ss_with_plugin_missing_binary() {
    // A non-existent plugin binary causes proxy construction to fail.
    // Lenient loading binds the node dead instead of rejecting the document.
    let yaml = r#"
proxies:
  - name: "ss-missing-plugin"
    type: ss
    server: "1.2.3.4"
    port: 8388
    cipher: "aes-256-gcm"
    password: "password123"
    plugin: nonexistent-plugin-binary-xyz
    plugin-opts:
      mode: http
      host: example.com
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    // The placeholder is dead because the plugin binary doesn't exist.
    assert_dead_placeholder(
        &config,
        "ss-missing-plugin",
        meow_common::AdapterType::Shadowsocks,
    );
}

#[tokio::test]
async fn test_proxy_parsing_ss_with_plugin_opts_string() {
    // Plugin opts can be passed as a pre-formatted string.
    // Uses a non-existent plugin to verify config parsing succeeds.
    let yaml = r#"
proxies:
  - name: "ss-plugin-str"
    type: ss
    server: "1.2.3.4"
    port: 8388
    cipher: "aes-256-gcm"
    password: "password123"
    plugin: nonexistent-plugin-binary-xyz
    plugin-opts: "obfs=http;obfs-host=example.com"
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    // The node stays bound dead because the plugin binary doesn't exist,
    // but config parsing succeeds.
    assert_dead_placeholder(
        &config,
        "ss-plugin-str",
        meow_common::AdapterType::Shadowsocks,
    );
}

#[cfg(feature = "ss-obfs")]
#[tokio::test]
async fn test_proxy_parsing_ss_with_builtin_obfs_table() {
    // Built-in simple-obfs (`plugin: obfs` / `plugin: simple-obfs`) needs no
    // external binary, so a well-formed node must register live; a node whose
    // obfs config cannot be resolved to a valid mode must stay bound dead
    // (never silently falling back to the "external plugin" path).
    //
    // Each case supplies the `plugin:`/`plugin-opts:` tail (and, where it
    // matters, the `server:` value) plus the expected liveness outcome.
    struct Case {
        label: &'static str,
        name: &'static str,
        server: &'static str,
        plugin_block: &'static str,
        expect_live: bool,
    }

    let cases = [
        Case {
            label: "yaml map, mode=http",
            name: "ss-obfs-http",
            server: "1.2.3.4",
            plugin_block: "    plugin: obfs\n    plugin-opts:\n      mode: http\n      host: bing.com\n",
            expect_live: true,
        },
        Case {
            label: "yaml map, mode=tls",
            name: "ss-obfs-tls",
            server: "1.2.3.4",
            plugin_block: "    plugin: obfs\n    plugin-opts:\n      mode: tls\n      host: gateway.icloud.com\n",
            expect_live: true,
        },
        Case {
            label: "SIP003 string form `obfs=tls;obfs-host=...`",
            name: "ss-obfs-str",
            server: "1.2.3.4",
            plugin_block: "    plugin: obfs\n    plugin-opts: \"obfs=tls;obfs-host=cloudflare.com\"\n",
            expect_live: true,
        },
        Case {
            label: "legacy `plugin: simple-obfs` alias",
            name: "ss-simple-obfs",
            server: "1.2.3.4",
            plugin_block: "    plugin: simple-obfs\n    plugin-opts:\n      mode: http\n      host: bing.com\n",
            expect_live: true,
        },
        Case {
            label: "yaml map with SIP003-native keys `obfs`/`obfs-host`",
            name: "ss-obfs-sip003-map",
            server: "1.2.3.4",
            plugin_block: "    plugin: obfs\n    plugin-opts:\n      obfs: tls\n      obfs-host: gateway.icloud.com\n",
            expect_live: true,
        },
        Case {
            label: "mode parsed case-insensitively (TLS)",
            name: "ss-obfs-upper",
            server: "1.2.3.4",
            plugin_block: "    plugin: obfs\n    plugin-opts:\n      mode: TLS\n      host: cloudflare.com\n",
            expect_live: true,
        },
        Case {
            label: "host omitted falls back to the ss server name",
            name: "ss-obfs-default-host",
            server: "ss.example.org",
            plugin_block: "    plugin: obfs\n    plugin-opts:\n      mode: http\n",
            expect_live: true,
        },
        Case {
            label: "missing `mode` is invalid -> dead",
            name: "ss-obfs-bad",
            server: "1.2.3.4",
            plugin_block: "    plugin: obfs\n    plugin-opts:\n      host: example.com\n",
            expect_live: false,
        },
        Case {
            label: "no plugin-opts at all -> dead, no external fallback",
            name: "ss-obfs-no-opts",
            server: "1.2.3.4",
            plugin_block: "    plugin: obfs\n",
            expect_live: false,
        },
        Case {
            label: "unknown mode `quic` -> dead",
            name: "ss-obfs-bad-mode",
            server: "1.2.3.4",
            plugin_block: "    plugin: obfs\n    plugin-opts:\n      mode: quic\n      host: foo\n",
            expect_live: false,
        },
    ];

    let mut failures = Vec::new();
    for case in &cases {
        let yaml = format!(
            "proxies:\n  - name: \"{}\"\n    type: ss\n    server: \"{}\"\n    port: 8388\n    cipher: \"aes-256-gcm\"\n    password: \"password123\"\n{}",
            case.name, case.server, case.plugin_block
        );
        let config = load_config_from_str(&yaml).await.unwrap();
        let state = match config.proxies.get(case.name) {
            None => "missing",
            Some(proxy) if proxy.alive() => "live",
            Some(_) => "dead",
        };
        let expected = if case.expect_live { "live" } else { "dead" };
        if state != expected {
            failures.push(format!(
                "[{}] proxy `{}`: expected {}, got {}",
                case.label, case.name, expected, state
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "built-in obfs parsing mismatches:\n{}",
        failures.join("\n")
    );
}

#[cfg(feature = "gost-plugin")]
#[tokio::test]
async fn test_proxy_parsing_ss_with_gost_plugin() {
    // `gost-plugin` is an in-process built-in (issue #533): a ws transport
    // with upstream defaults host=bing.com / mux=true.  Well-formed nodes
    // register live; a node whose `plugin-opts` is missing the required
    // `mode: websocket` stays bound dead (never falls back to the external
    // SIP003 path).  Nested `headers`/`ech-opts` maps must survive
    // `plugin-opts` serialization.
    struct Case {
        label: &'static str,
        name: &'static str,
        plugin_block: &'static str,
        expect_live: bool,
    }

    let cases = [
        // `mux: false` keeps every fixture valid under a `ss`-without-`mux`
        // build, where the upstream `mux` default (`true`) is a parse error.
        Case {
            label: "yaml map, mode=websocket",
            name: "ss-gost-basic",
            plugin_block: "    plugin: gost-plugin\n    plugin-opts:\n      mode: websocket\n      host: cdn.example.com\n      path: /ws\n      tls: true\n      mux: false\n",
            expect_live: true,
        },
        Case {
            label: "nested headers map",
            name: "ss-gost-headers",
            plugin_block: "    plugin: gost-plugin\n    plugin-opts:\n      mode: websocket\n      mux: false\n      headers:\n        CF-Token: abc\n        Host: edge.example.com\n",
            expect_live: true,
        },
        Case {
            label: "nested ech-opts map",
            name: "ss-gost-ech",
            plugin_block: "    plugin: gost-plugin\n    plugin-opts:\n      mode: websocket\n      mux: false\n      tls: true\n      ech-opts:\n        enable: true\n        config: \"AEH+DQA9AQAgACAREREREREREREREREREREREREREREREREREREREREREQAEAAEAASAOcHVibGljLmV4YW1wbGUAAA==\"\n",
            expect_live: true,
        },
        Case {
            label: "SIP003 string form",
            name: "ss-gost-str",
            plugin_block: "    plugin: gost-plugin\n    plugin-opts: \"mode=websocket;tls;host=cdn.example.com;mux=false\"\n",
            expect_live: true,
        },
        Case {
            label: "missing mode -> dead",
            name: "ss-gost-no-mode",
            plugin_block: "    plugin: gost-plugin\n    plugin-opts:\n      host: example.com\n      mux: false\n",
            expect_live: false,
        },
        Case {
            label: "unsupported mode -> dead",
            name: "ss-gost-bad-mode",
            plugin_block: "    plugin: gost-plugin\n    plugin-opts:\n      mode: quic\n      mux: false\n",
            expect_live: false,
        },
        Case {
            label: "lone certificate -> dead",
            name: "ss-gost-bad-cert",
            plugin_block: "    plugin: gost-plugin\n    plugin-opts:\n      mode: websocket\n      mux: false\n      certificate: PEM\n",
            expect_live: false,
        },
    ];

    let mut failures = Vec::new();
    for case in &cases {
        let yaml = format!(
            "proxies:\n  - name: \"{}\"\n    type: ss\n    server: \"1.2.3.4\"\n    port: 8388\n    cipher: \"aes-256-gcm\"\n    password: \"password123\"\n{}",
            case.name, case.plugin_block
        );
        let config = load_config_from_str(&yaml).await.unwrap();
        let state = match config.proxies.get(case.name) {
            None => "missing",
            Some(proxy) if proxy.alive() => "live",
            Some(_) => "dead",
        };
        let expected = if case.expect_live { "live" } else { "dead" };
        if state != expected {
            failures.push(format!(
                "[{}] proxy `{}`: expected {}, got {}",
                case.label, case.name, expected, state
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "gost-plugin parsing mismatches:\n{}",
        failures.join("\n")
    );
}

#[tokio::test]
async fn test_invalid_yaml() {
    let yaml = "{{invalid yaml}}";
    assert!(load_config_from_str(yaml).await.is_err());
}

#[tokio::test]
async fn test_file_rule_provider_end_to_end() {
    // File rule-providers need a containment root for their `path:` (issue
    // #429), so this goes through `load_config` with a real config file whose
    // directory doubles as the provider root — the normal on-disk setup.
    let dir = tempfile::tempdir().unwrap();
    let list_path = dir.path().join("ads.yaml");
    std::fs::write(
        &list_path,
        "payload:\n  - '+.ads.example'\n  - banner.test\n",
    )
    .unwrap();

    let yaml = r#"
mixed-port: 7890
rule-providers:
  ads:
    type: file
    behavior: domain
    format: yaml
    path: ads.yaml
rules:
  - RULE-SET,ads,REJECT
  - MATCH,DIRECT
"#;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(&config_path, yaml).unwrap();

    let config = meow_config::load_config(config_path.to_str().unwrap())
        .await
        .unwrap();
    // RULE-SET rule + MATCH
    assert_eq!(config.rules.len(), 2);
    assert_eq!(config.rules[0].rule_type().to_string(), "RULE-SET");
    assert_eq!(config.rules[0].adapter(), "REJECT");
    assert_eq!(config.rules[0].payload(), "ads");

    // Verify the RULE-SET rule actually matches via its backing set.
    use meow_common::{Metadata, RuleMatchHelper};
    let helper = RuleMatchHelper;
    let meta = Metadata {
        host: "tracker.ads.example".into(),
        dst_port: 443,
        ..Default::default()
    };
    assert!(config.rules[0].match_metadata(&meta, &helper));

    let meta_miss = Metadata {
        host: "example.com".into(),
        dst_port: 443,
        ..Default::default()
    };
    assert!(!config.rules[0].match_metadata(&meta_miss, &helper));
}

#[tokio::test]
async fn test_missing_rule_provider_is_skipped() {
    // Historical leniency remains available, but only when the operator
    // explicitly opts out of strict rule admission (issue #1062).
    let yaml = r#"
mixed-port: 7890
strict: false
rules:
  - RULE-SET,nonexistent,REJECT
  - MATCH,DIRECT
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    // Only the MATCH rule survives.
    assert_eq!(config.rules.len(), 1);
    assert_eq!(config.rules[0].rule_type().to_string(), "MATCH");
}

#[tokio::test]
async fn test_missing_rule_provider_rejected_when_strict_is_omitted() {
    let yaml = r#"
mixed-port: 7890
rules:
  - RULE-SET,nonexistent,REJECT
  - MATCH,DIRECT
"#;
    let Err(err) = load_config_from_str(yaml).await else {
        panic!("an omitted strict key must reject an unknown rule-provider");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("rules item 1"), "unexpected: {msg}");
    assert!(
        msg.contains("RULE-SET,nonexistent,REJECT"),
        "unexpected: {msg}"
    );
    assert!(msg.contains("nonexistent"), "unexpected: {msg}");
}

// ─── SUB-RULE (M1.D-7) ─────────────────────────────────────────────

/// C1 — undefined block → hard parse error (Class A per ADR-0002).
/// upstream: upstream errors at runtime; we reject at parse.
#[tokio::test]
async fn sub_rule_undefined_block_hard_errors() {
    let yaml = r#"
mixed-port: 7890
rules:
  - SUB-RULE,MISSING
  - MATCH,DIRECT
"#;
    let Err(err) = load_config_from_str(yaml).await else {
        panic!("expected error");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("MISSING"), "unexpected: {msg}");
}

/// D1 — cycle (A → B → A) → hard parse error.
#[tokio::test]
async fn sub_rule_cycle_hard_errors() {
    let yaml = r#"
mixed-port: 7890
sub-rules:
  A:
    - SUB-RULE,B
  B:
    - SUB-RULE,A
rules:
  - SUB-RULE,A
  - MATCH,DIRECT
"#;
    let Err(err) = load_config_from_str(yaml).await else {
        panic!("expected error");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("cycle"), "unexpected: {msg}");
}

/// D2 — self-reference is a degenerate cycle.
#[tokio::test]
async fn sub_rule_self_reference_hard_errors() {
    let yaml = r#"
mixed-port: 7890
sub-rules:
  A:
    - SUB-RULE,A
rules:
  - SUB-RULE,A
  - MATCH,DIRECT
"#;
    let Err(err) = load_config_from_str(yaml).await else {
        panic!("expected error");
    };
    let msg = format!("{err:#}");
    assert!(msg.contains("cycle"), "unexpected: {msg}");
}

/// D5 — diamond (A → B, A → C, B → D, C → D) is NOT a cycle. Parse succeeds.
#[tokio::test]
async fn sub_rule_diamond_not_a_cycle() {
    let yaml = r#"
mixed-port: 7890
sub-rules:
  A:
    - SUB-RULE,B
    - SUB-RULE,C
  B:
    - SUB-RULE,D
  C:
    - SUB-RULE,D
  D:
    - DOMAIN,example.com,DIRECT
rules:
  - SUB-RULE,A
  - MATCH,DIRECT
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.rules.len(), 2);
    assert_eq!(config.rules[0].rule_type().to_string(), "SUB-RULE");
    assert_eq!(config.rules[1].rule_type().to_string(), "MATCH");
}

/// A1/L — block match returns inner rule's target.
#[tokio::test]
async fn sub_rule_block_match_returns_inner_target() {
    use meow_common::{Metadata, RuleMatchHelper};
    let yaml = r#"
mixed-port: 7890
sub-rules:
  STREAMING:
    - DOMAIN-SUFFIX,netflix.com,Stream
rules:
  - SUB-RULE,STREAMING
  - MATCH,DIRECT
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let helper = RuleMatchHelper;
    let m = Metadata {
        host: "www.netflix.com".into(),
        dst_port: 443,
        ..Default::default()
    };
    let target = config.rules[0].match_and_resolve(&m, &helper, &|_: &str| true);
    assert_eq!(target, Some("Stream"));
}

/// A2/L — block exhaustion returns None so outer loop continues.
#[tokio::test]
async fn sub_rule_block_exhaustion_falls_through() {
    use meow_common::{Metadata, RuleMatchHelper};
    let yaml = r#"
mixed-port: 7890
sub-rules:
  STREAMING:
    - DOMAIN-SUFFIX,netflix.com,Stream
rules:
  - SUB-RULE,STREAMING
  - MATCH,DIRECT
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let helper = RuleMatchHelper;
    let m = Metadata {
        host: "example.com".into(),
        dst_port: 443,
        ..Default::default()
    };
    // SUB-RULE with non-matching inner returns None.
    assert!(config.rules[0]
        .match_and_resolve(&m, &helper, &|_: &str| true)
        .is_none());
    // MATCH still wins.
    assert_eq!(
        config.rules[1].match_and_resolve(&m, &helper, &|_: &str| true),
        Some("DIRECT")
    );
}

/// F3 — forward reference from `rules:` to `sub-rules:` resolves.
#[tokio::test]
async fn sub_rules_section_parsed_before_rules_section() {
    let yaml = r#"
mixed-port: 7890
rules:
  - SUB-RULE,LATER
  - MATCH,DIRECT
sub-rules:
  LATER:
    - DOMAIN,example.com,DIRECT
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.rules.len(), 2);
    assert_eq!(config.rules[0].rule_type().to_string(), "SUB-RULE");
}

/// E1 — empty block is accepted (warn-only per spec Class B).
#[tokio::test]
async fn sub_rule_empty_block_accepted() {
    let yaml = r#"
mixed-port: 7890
sub-rules:
  EMPTY: []
rules:
  - SUB-RULE,EMPTY
  - MATCH,DIRECT
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.rules.len(), 2);
}

#[tokio::test]
async fn test_expected_status_integer_accepted_end_to_end() {
    // issue #390: `expected-status: 204` (unquoted integer, as documented)
    // used to abort config load with "invalid type: integer `204`, expected
    // a string" — in both proxy-groups and proxy-provider health-checks.
    let yaml = r#"
proxies:
  - name: p1
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: test
proxy-groups:
  - name: auto
    type: url-test
    proxies: [p1]
    url: http://www.gstatic.com/generate_204
    interval: 300
    expected-status: 204
proxy-providers:
  prov:
    type: file
    path: /nonexistent/meow-issue-390-provider.yaml
    health-check:
      enable: true
      interval: 300
      expected-status: 204
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.proxies.contains_key("auto"));
}

#[tokio::test]
async fn test_shorthand_port_zero_means_disabled() {
    // mihomo compat: `mixed-port: 0` (and the other shorthand port fields)
    // means the inbound is disabled, not "bind an ephemeral port". Ephemeral
    // ports are an explicit `listeners:`-entry opt-in.
    let yaml = r#"
mixed-port: 0
socks-port: 0
port: 0
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert!(config.listeners.named.is_empty());
}

// ── ListenerSpec sni value tests ───────────────────────────────
//
// Verify that the per-listener `tproxy-sni` override and the global
// `tproxy-sni` default are correctly folded into the `TProxy { sni }`
// variant at config-build time.

#[tokio::test]
async fn test_tproxy_shorthand_uses_global_sni_default() {
    let yaml = r#"
tproxy-port: 7893
tproxy-sni: true
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| matches!(nl.spec, ListenerSpec::TProxy { .. }))
        .expect("tproxy shorthand listener must exist");
    assert_eq!(
        tproxy.spec,
        ListenerSpec::TProxy {
            sni: true,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        },
        "shorthand tproxy-port should inherit the global tproxy-sni default"
    );
    // TProxy always hard-binds 127.0.0.1
    assert_eq!(tproxy.listen, "127.0.0.1");
}

#[tokio::test]
async fn test_tproxy_shorthand_global_sni_false() {
    let yaml = r#"
tproxy-port: 7893
tproxy-sni: false
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| matches!(nl.spec, ListenerSpec::TProxy { .. }))
        .expect("tproxy shorthand listener must exist");
    assert_eq!(
        tproxy.spec,
        ListenerSpec::TProxy {
            sni: false,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        },
        "shorthand tproxy-port with global tproxy-sni: false"
    );
}

#[tokio::test]
async fn test_tproxy_named_listener_per_listener_sni_override() {
    let yaml = r#"
tproxy-sni: false
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 127.0.0.1:7894
    tproxy-sni: true
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "my-tproxy")
        .expect("named tproxy listener must exist");
    assert_eq!(
        tproxy.spec,
        ListenerSpec::TProxy {
            sni: true,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        },
        "per-listener tproxy-sni: true must override the global false default"
    );
}

// ── Issue #563: per-listener `firewall` on tproxy ────────────────
//
// `firewall: false` delegates nftables/pf rule management to an external
// system. The shorthand `tproxy-port` always keeps the managed default;
// only an explicit `listeners:` entry can opt out.

#[tokio::test]
async fn test_tproxy_firewall_defaults_true() {
    let yaml = r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 0.0.0.0:5332
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "my-tproxy")
        .expect("named tproxy listener must exist");
    assert_eq!(
        tproxy.spec,
        ListenerSpec::TProxy {
            sni: true,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        },
        "omitted firewall must default to managed"
    );
}

#[tokio::test]
async fn test_tproxy_firewall_explicit_false() {
    for value in ["false", "true"] {
        let yaml = format!(
            r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 0.0.0.0:5332
    firewall: {value}
"#
        );
        let config = load_config_from_str(&yaml).await.unwrap();
        let tproxy = config
            .listeners
            .named
            .iter()
            .find(|nl| nl.name == "my-tproxy")
            .expect("named tproxy listener must exist");
        let expected = value == "true";
        assert_eq!(
            tproxy.spec,
            ListenerSpec::TProxy {
                sni: true,
                firewall: expected,
                udp: false,
                udp_timeout: 60,
                transparent: false,
            },
            "firewall: {value} must round-trip"
        );
    }
}

/// `tproxy-port` shorthand cannot opt out — external management is an
/// explicit `listeners:`-only feature.
#[tokio::test]
async fn test_tproxy_shorthand_keeps_managed_firewall() {
    let yaml = "tproxy-port: 7893\n";
    let config = load_config_from_str(yaml).await.unwrap();
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| matches!(nl.spec, ListenerSpec::TProxy { .. }))
        .expect("tproxy shorthand listener must exist");
    assert_eq!(
        tproxy.spec,
        ListenerSpec::TProxy {
            sni: true,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        },
        "shorthand tproxy-port must keep the managed-firewall default"
    );
}

/// A persisted spec written before the `firewall` field existed must
/// deserialize with the managed default, not `false`.
#[test]
fn test_tproxy_spec_deserialization_defaults_firewall_true() {
    let spec: ListenerSpec = serde_saphyr::from_str("!tproxy\nsni: true\n").unwrap();
    assert_eq!(
        spec,
        ListenerSpec::TProxy {
            sni: true,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        },
        "legacy spec without `firewall` must default to managed"
    );
}

/// A spec carrying the new `udp`/`udp_timeout` fields round-trips through
/// serde with the values intact — the kebab-case config key (`udp-timeout`)
/// and the snake_case spec field (`udp_timeout`) are different documents.
#[test]
fn test_tproxy_spec_deserialization_round_trips_udp() {
    let spec: ListenerSpec = serde_saphyr::from_str(
        "!tproxy\nsni: false\nfirewall: false\nudp: true\nudp_timeout: 30\n",
    )
    .unwrap();
    assert_eq!(
        spec,
        ListenerSpec::TProxy {
            sni: false,
            firewall: false,
            udp: true,
            udp_timeout: 30,
            transparent: false,
        },
        "spec with `udp`/`udp_timeout` must deserialize"
    );
}

/// `firewall:` on a non-tproxy listener is inert — parsed with a warning
/// rather than silently changing that listener's behaviour. The warning is
/// captured via a scoped subscriber; the config build is driven on a
/// current-thread runtime inside `with_default` so the thread-local
/// dispatch is in effect when the warn fires.
#[test]
fn test_firewall_on_non_tproxy_listener_warns() {
    let yaml = r#"
listeners:
  - name: my-mixed
    type: mixed
    listen: 127.0.0.1:7890
    firewall: false
"#;
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
    let sink = Sink(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    install_capture_fallback();
    let config = tracing::subscriber::with_default(subscriber, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(load_config_from_str(yaml))
            .unwrap()
    });
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
    assert!(
        logs.contains("only meaningful on `type: tproxy`"),
        "expected a misuse warning, got: {logs}"
    );

    let mixed = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "my-mixed")
        .expect("named mixed listener must exist");
    assert_eq!(mixed.spec, ListenerSpec::Mixed);
}

/// Issue #563: `firewall:` is a `listeners:`-entry key — there is no top-level
/// equivalent. A stray top-level `firewall: false` must warn rather than
/// silently keep the managed firewall, and it must not disable the
/// `tproxy-port` shorthand's managed mode.
#[test]
fn test_top_level_firewall_warns_and_is_ignored() {
    let yaml = r#"
firewall: false
tproxy-port: 7893
"#;
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
    let sink = Sink(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    install_capture_fallback();
    let config = tracing::subscriber::with_default(subscriber, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(load_config_from_str(yaml))
            .unwrap()
    });
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
    assert!(
        logs.contains("top-level key is ignored"),
        "expected a top-level `firewall:` warning, got: {logs}"
    );

    // The shorthand listener stays managed (firewall: true).
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "tproxy")
        .expect("tproxy shorthand listener must exist");
    match &tproxy.spec {
        ListenerSpec::TProxy { firewall, .. } => {
            assert!(
                *firewall,
                "top-level `firewall:` must not reach the shorthand"
            );
        }
        other => panic!("expected a tproxy listener, got {other:?}"),
    }
}

/// Issue #564 review: misplaced UDP/tproxy-sni keys warn rather than being
/// silently ignored — top-level `udp:`/`udp-timeout:`, `udp:` on a
/// non-tproxy/non-ss listener, `udp-timeout:` on ss, and `tproxy-sni:` on a
/// non-tproxy entry.
#[test]
fn test_misplaced_udp_and_sni_keys_warn() {
    let yaml = r#"
udp: true
udp-timeout: 30
listeners:
  - name: my-http
    type: http
    listen: 127.0.0.1:7890
    udp: true
    tproxy-sni: true
  - name: my-ss
    type: shadowsocks
    listen: 127.0.0.1:8388
    cipher: aes-128-gcm
    password: pw
    udp-timeout: 30
"#;
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
    let sink = Sink(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    install_capture_fallback();
    tracing::subscriber::with_default(subscriber, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(load_config_from_str(yaml))
            .unwrap()
    });
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
    for needle in [
        "udp: only meaningful under a `listeners:` entry",
        "udp-timeout: only meaningful under a `listeners:`/`tun:` entry",
        "my-http].udp: only meaningful on `type: tproxy`/`shadowsocks`/`wireguard`",
        "my-ss].udp-timeout: only meaningful on `type: tproxy`/`wireguard`",
        "my-http].tproxy-sni: only meaningful on `type: tproxy`",
    ] {
        assert!(logs.contains(needle), "missing warning '{needle}': {logs}");
    }
}

// ── Issue #564: opt-in `udp`/`udp-timeout` on tproxy ─────────────
//
// `udp: true` adds the Linux UDP TPROXY path on the same port. It requires
// `firewall: false` (meow's managed rules are host TCP REDIRECT only and
// cannot promise LAN UDP TPROXY policy routing), is IPv4-only in this
// release, and defaults off — an omitted `udp` creates no socket, needs no
// extra privileges, and changes nothing about the TCP path.

#[tokio::test]
async fn test_tproxy_udp_opt_in() {
    let yaml = r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 0.0.0.0:5332
    firewall: false
    udp: true
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "my-tproxy")
        .expect("named tproxy listener must exist");
    assert_eq!(
        tproxy.spec,
        ListenerSpec::TProxy {
            sni: true,
            firewall: false,
            udp: true,
            udp_timeout: 60,
            transparent: false,
        },
        "udp: true + firewall: false must produce the UDP-enabled spec with the default timeout"
    );
}

#[tokio::test]
async fn test_tproxy_udp_timeout_round_trips() {
    let yaml = r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 0.0.0.0:5332
    firewall: false
    udp: true
    udp-timeout: 120
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let ListenerSpec::TProxy { udp_timeout, .. } = config.listeners.named[0].spec else {
        panic!("expected tproxy spec");
    };
    assert_eq!(udp_timeout, 120);
}

/// `udp: true` without `firewall: false` is a hard error — the managed
/// firewall only installs host TCP REDIRECT rules and cannot express UDP
/// TPROXY policy routing, so silently degrading to TCP-only is not an
/// option.
#[tokio::test]
async fn test_tproxy_udp_requires_external_firewall() {
    for firewall_line in ["", "    firewall: true\n"] {
        let yaml = format!(
            r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 0.0.0.0:5332
{firewall_line}    udp: true
"#
        );
        let err = load_config_from_str(&yaml)
            .await
            .err()
            .expect("udp: true with managed firewall must fail");
        assert!(
            err.to_string().contains("firewall: false"),
            "error must name the required setting, got: {err}"
        );
    }
}

#[tokio::test]
async fn test_tproxy_udp_timeout_zero_rejected() {
    let yaml = r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 0.0.0.0:5332
    firewall: false
    udp: true
    udp-timeout: 0
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("udp-timeout: 0 must fail");
    assert!(err.to_string().contains("udp-timeout"), "got: {err}");
}

/// `udp-timeout: 0` is rejected on a TCP-only tproxy listener too — the
/// field parse validates positivity before the `udp`/`type` checks, so an
/// invalid value can never silently ride along inert.
#[tokio::test]
async fn test_tproxy_udp_timeout_zero_rejected_without_udp() {
    let yaml = r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 0.0.0.0:5332
    udp-timeout: 0
"#;
    let err = load_config_from_str(yaml)
        .await
        .err()
        .expect("udp-timeout: 0 must fail even without udp: true");
    assert!(err.to_string().contains("udp-timeout"), "got: {err}");
}

/// UDP TPROXY follows the family expressed by `listen`: a specific
/// unscoped IPv6 address binds IPv6-only, while `::` asks the listener
/// for the dual-stack pair. The parser keeps the normalized address as
/// before — socket fan-out is a listener data-plane concern.
#[tokio::test]
async fn test_tproxy_udp_accepts_unscoped_ipv6_listen() {
    for (listen, port_line, want_listen) in [
        ("[::1]:5332", "", "::1"),
        ("[::]:5332", "", "::"),
        ("[2001:db8::1]:5332", "", "2001:db8::1"),
        ("::", "    port: 5332\n", "::"),
        ("2001:db8::1", "    port: 5332\n", "2001:db8::1"),
    ] {
        let yaml = format!(
            r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: "{listen}"
{port_line}    firewall: false
    udp: true
"#
        );
        let config = load_config_from_str(&yaml)
            .await
            .unwrap_or_else(|e| panic!("{listen} must be accepted: {e}"));
        let named = &config.listeners.named[0];
        assert_eq!(named.listen, want_listen, "listen={listen}");
        assert_eq!(named.port, 5332, "listen={listen}");
        assert!(
            matches!(named.spec, ListenerSpec::TProxy { udp: true, .. }),
            "listen={listen}"
        );
    }
}

/// The v1 UDP data plane carries no scope zone and uses one socket per
/// real family: IPv4-mapped, scoped, and link-local listen spellings are
/// explicit configuration errors rather than silent partial support.
#[tokio::test]
async fn test_tproxy_udp_rejects_unsupported_ipv6_listen_shapes() {
    for (listen, needle) in [
        ("[::ffff:1.2.3.4]:5332", "IPv4-mapped"),
        ("::ffff:1.2.3.4", "IPv4-mapped"),
        ("[fe80::1%1]:5332", "scoped"),
        ("[2001:db8::1%0]:5332", "scoped"),
        ("[2001:db8::1%2]:5332", "scoped"),
        ("[fe80::1]:5332", "link-local"),
        ("fe80::1", "link-local"),
    ] {
        let yaml = format!(
            r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: "{listen}"
    firewall: false
    udp: true
"#
        );
        let err = load_config_from_str(&yaml)
            .await
            .err()
            .unwrap_or_else(|| panic!("{listen} must be rejected"));
        assert!(
            err.to_string().contains(needle),
            "{listen}: error must contain {needle:?}, got: {err}"
        );
    }
}

/// Without `udp: true`, an IPv6 bind is ordinary TCP listener input —
/// the UDP-only shape rejections must not leak into the TCP contract.
#[tokio::test]
async fn test_tproxy_ipv6_listen_without_udp_is_legal() {
    for listen in ["[::1]:5332", "[::1%0]:5332"] {
        let yaml = format!(
            r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: "{listen}"
    firewall: false
"#
        );
        let config = load_config_from_str(&yaml).await.unwrap();
        assert!(matches!(
            config.listeners.named[0].spec,
            ListenerSpec::TProxy { udp: false, .. }
        ));
    }
}

/// `firewall: false` alone (no `udp`) stays legal — it is the #563
/// external-management contract, orthogonal to the UDP opt-in.
#[tokio::test]
async fn test_tproxy_external_firewall_without_udp_is_legal() {
    let yaml = r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 0.0.0.0:5332
    firewall: false
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let ListenerSpec::TProxy { firewall, udp, .. } = config.listeners.named[0].spec else {
        panic!("expected tproxy spec");
    };
    assert!(!firewall && !udp);
}

/// `udp-timeout` on a tproxy listener without `udp: true` is inert —
/// parsed with a warning rather than silently stored.
#[test]
fn test_tproxy_udp_timeout_without_udp_warns() {
    let yaml = r#"
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 127.0.0.1:5332
    udp-timeout: 30
"#;
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
    let sink = Sink(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    install_capture_fallback();
    let config = tracing::subscriber::with_default(subscriber, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(load_config_from_str(yaml))
            .unwrap()
    });
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
    assert!(
        logs.contains("has no effect unless `udp: true`"),
        "expected the inert udp-timeout warning, got: {logs}"
    );

    let ListenerSpec::TProxy {
        udp, udp_timeout, ..
    } = config.listeners.named[0].spec
    else {
        panic!("expected tproxy spec");
    };
    assert!(!udp && udp_timeout == 30);
}

/// `udp:` on a non-tproxy/non-shadowsocks listener is inert — parsed with
/// a warning, never silently changing that listener's behaviour.
#[test]
fn test_udp_on_mixed_listener_warns() {
    let yaml = r#"
listeners:
  - name: my-mixed
    type: mixed
    listen: 127.0.0.1:7890
    udp: true
    udp-timeout: 30
"#;
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
    let sink = Sink(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    install_capture_fallback();
    let config = tracing::subscriber::with_default(subscriber, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(load_config_from_str(yaml))
            .unwrap()
    });
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
    assert!(
        logs.contains("only meaningful on `type: tproxy`/`shadowsocks`/`wireguard`")
            && logs.contains("only meaningful on `type: tproxy`/`wireguard`, ignored"),
        "expected both misuse warnings, got: {logs}"
    );

    let mixed = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "my-mixed")
        .expect("named mixed listener must exist");
    assert_eq!(mixed.spec, ListenerSpec::Mixed);
}

/// The shadowsocks listener keeps its own `udp` semantics (default true)
/// untouched by the tproxy reuse of the same raw key.
#[tokio::test]
async fn test_shadowsocks_udp_semantics_unchanged() {
    for (udp_line, expected) in [("", true), ("    udp: false\n", false)] {
        let yaml = format!(
            r#"
listeners:
  - name: my-ss
    type: shadowsocks
    listen: 127.0.0.1:8388
    cipher: aes-256-gcm
    password: secret
{udp_line}"#
        );
        let config = load_config_from_str(&yaml).await.unwrap();
        let ListenerSpec::Shadowsocks(ss) = &config.listeners.named[0].spec else {
            panic!("expected shadowsocks spec");
        };
        assert_eq!(ss.udp, expected, "udp_line={udp_line:?}");
    }
}

#[tokio::test]
async fn test_tproxy_named_listener_falls_back_to_global_sni() {
    let yaml = r#"
tproxy-sni: true
listeners:
  - name: my-tproxy
    type: tproxy
    listen: 127.0.0.1:7894
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "my-tproxy")
        .expect("named tproxy listener must exist");
    assert_eq!(
        tproxy.spec,
        ListenerSpec::TProxy {
            sni: true,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        },
        "named tproxy without per-listener tproxy-sni should fall back to global true"
    );
}

#[tokio::test]
async fn test_tproxy_named_listener_default_listen_is_loopback() {
    // Without an explicit `listen:`, a tproxy named listener should default
    // to 127.0.0.1 (matching the shorthand behaviour), not the global bind.
    let yaml = r#"
bind-address: 0.0.0.0
listeners:
  - name: my-tproxy
    type: tproxy
    port: 7895
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let tproxy = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "my-tproxy")
        .expect("named tproxy listener must exist");
    assert_eq!(
        tproxy.listen, "127.0.0.1",
        "tproxy named listener without explicit listen should default to 127.0.0.1"
    );
}

#[tokio::test]
async fn test_non_tproxy_listener_spec_values() {
    let yaml = r#"
listeners:
  - name: m
    type: mixed
    listen: 127.0.0.1:0
  - name: h
    type: http
    listen: 127.0.0.1:0
  - name: s
    type: socks5
    listen: 127.0.0.1:0
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let m = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "m")
        .unwrap();
    assert_eq!(m.spec, ListenerSpec::Mixed);
    let h = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "h")
        .unwrap();
    assert_eq!(h.spec, ListenerSpec::Http);
    let s = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "s")
        .unwrap();
    assert_eq!(s.spec, ListenerSpec::Socks5);
}

/// mihomo spells the named SOCKS inbound `type: socks`; meow-rs accepts
/// both spellings (any case) and resolves them to the same `Socks5` spec —
/// `socks5` stays the canonical runtime name.
#[tokio::test]
async fn test_socks_listener_spelling_alias() {
    for spelling in ["socks", "socks5", "SOCKS", "Socks5", "SoCkS"] {
        let yaml = format!(
            r#"
listeners:
  - name: s
    type: {spelling}
    listen: 0.0.0.0:7891
    max-connections: 42
"#
        );
        let config = load_config_from_str(&yaml)
            .await
            .unwrap_or_else(|e| panic!("type {spelling:?} must resolve: {e}"));
        let nl = &config.listeners.named[0];
        assert_eq!(
            nl.spec,
            ListenerSpec::Socks5,
            "type {spelling:?} must resolve to the canonical Socks5 spec"
        );
        assert_eq!(nl.spec.type_name(), "socks5");
        assert_eq!(nl.name, "s");
        assert_eq!(nl.listen, "0.0.0.0");
        assert_eq!(nl.port, 7891);
        assert_eq!(nl.max_connections, 42);
    }

    // Same aliasing on the `port:`-field path, explicit ephemeral `0`.
    for spelling in ["socks", "socks5"] {
        let yaml = format!(
            r#"
listeners:
  - name: s
    type: {spelling}
    port: 0
"#
        );
        let config = load_config_from_str(&yaml).await.unwrap();
        let nl = &config.listeners.named[0];
        assert_eq!(nl.spec, ListenerSpec::Socks5);
        assert_eq!(nl.port, 0);
    }
}

/// The `socks` spelling occupies the same port space as the `socks-port`
/// shorthand — a collision still trips the duplicate-port check.
#[tokio::test]
async fn test_socks_alias_collides_with_socks_port() {
    let yaml = r#"
socks-port: 7892
listeners:
  - name: s
    type: socks
    listen: 127.0.0.1:7892
"#;
    let Err(err) = load_config_from_str(yaml).await else {
        panic!("named `socks` listener on the socks-port must hard-error");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("7892") && msg.contains("already used"),
        "expected the duplicate-port diagnostic, got: {msg}"
    );
}

#[tokio::test]
async fn test_listener_type_name() {
    // type_name() is the canonical string used by the API (`GET /listeners`)
    // and startup logs. Verify it matches the upstream mihomo `type:` value.
    assert_eq!(ListenerSpec::Mixed.type_name(), "mixed");
    assert_eq!(ListenerSpec::Http.type_name(), "http");
    assert_eq!(ListenerSpec::Socks5.type_name(), "socks5");
    assert_eq!(
        ListenerSpec::TProxy {
            sni: true,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        }
        .type_name(),
        "tproxy"
    );
    assert_eq!(
        ListenerSpec::TProxy {
            sni: false,
            firewall: true,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        }
        .type_name(),
        "tproxy"
    );
}

#[tokio::test]
async fn test_unknown_listener_type_errors() {
    let yaml = r#"
listeners:
  - name: bad
    type: socks4
    listen: 127.0.0.1:0
"#;
    let Err(err) = load_config_from_str(yaml).await else {
        panic!("unknown listener type must hard-error");
    };
    let msg = format!("{err:#}");
    assert!(
        msg.contains("unknown listener type") && msg.contains("socks4"),
        "error should name the bad type: {msg}"
    );
}

// ── shadowsocks listener config parsing ────────────────────────────────────

use meow_config::{ObfsMode, SsListenerConfig};

fn ss_listener_yaml(body: &str) -> String {
    format!(
        r#"mode: direct
proxies:
  - name: d
    type: direct
rules:
  - MATCH,d
listeners:
  - name: ss-in
    type: shadowsocks
    listen: 127.0.0.1:18388
{body}
"#
    )
}

#[tokio::test]
async fn test_ss_listener_valid_defaults() {
    // cipher + password required; udp defaults to true (upstream parity).
    let yaml = ss_listener_yaml("    cipher: aes-256-gcm\n    password: secret\n");
    let config = load_config_from_str(&yaml).await.unwrap();
    let nl = &config.listeners.named[0];
    let ListenerSpec::Shadowsocks(ss) = &nl.spec else {
        panic!("expected Shadowsocks spec, got {:?}", nl.spec);
    };
    assert_eq!(ss.cipher, "aes-256-gcm");
    assert_eq!(ss.password, "secret");
    assert!(ss.udp, "udp should default to true");
    assert!(ss.simple_obfs.is_none());
    // Debug must redact plaintext password.
    let dbg = format!("{ss:?}");
    assert!(
        !dbg.contains("secret"),
        "SsListenerConfig Debug leaked password: {dbg}"
    );
    assert!(dbg.contains("[REDACTED]"), "expected [REDACTED] in {dbg}");
}

#[tokio::test]
async fn test_ss_listener_ss_alias() {
    // `type: ss` is the short alias for `shadowsocks`.
    let yaml = ss_listener_yaml("    cipher: aes-256-gcm\n    password: secret\n")
        .replace("shadowsocks", "ss");
    let config = load_config_from_str(&yaml).await.unwrap();
    assert!(matches!(
        config.listeners.named[0].spec,
        ListenerSpec::Shadowsocks(_)
    ));
}

#[tokio::test]
async fn test_ss_listener_missing_cipher_errors() {
    let yaml = ss_listener_yaml("    password: secret\n");
    let Err(err) = load_config_from_str(&yaml).await else {
        panic!("missing cipher must hard-error");
    };
    assert!(
        format!("{err:#}").contains("cipher"),
        "msg should mention cipher"
    );
}

#[tokio::test]
async fn test_ss_listener_missing_password_errors() {
    let yaml = ss_listener_yaml("    cipher: aes-256-gcm\n");
    let Err(err) = load_config_from_str(&yaml).await else {
        panic!("missing password must hard-error");
    };
    assert!(format!("{err:#}").contains("password"));
}

#[tokio::test]
async fn test_ss_listener_invalid_obfs_mode_errors() {
    let yaml = ss_listener_yaml(
        "    cipher: aes-256-gcm\n    password: secret\n    simple-obfs:\n      enable: true\n      mode: quic\n",
    );
    let Err(err) = load_config_from_str(&yaml).await else {
        panic!("invalid obfs mode must hard-error");
    };
    assert!(format!("{err:#}").contains("quic"));
}

#[tokio::test]
async fn test_ss_listener_obfs_http_tls_parsed() {
    for mode in ["http", "tls"] {
        let yaml = ss_listener_yaml(&format!(
            "    cipher: aes-256-gcm\n    password: secret\n    simple-obfs:\n      enable: true\n      mode: {mode}\n"
        ));
        let config = load_config_from_str(&yaml).await.unwrap();
        let ListenerSpec::Shadowsocks(SsListenerConfig {
            simple_obfs: Some(o),
            ..
        }) = &config.listeners.named[0].spec
        else {
            panic!("expected obfs");
        };
        let expected = if mode == "http" {
            ObfsMode::Http
        } else {
            ObfsMode::Tls
        };
        assert_eq!(o.mode, expected, "mode {mode}");
    }
}

#[tokio::test]
async fn test_ss_listener_obfs_disabled_when_enable_false() {
    let yaml = ss_listener_yaml(
        "    cipher: aes-256-gcm\n    password: secret\n    simple-obfs:\n      enable: false\n      mode: http\n",
    );
    let config = load_config_from_str(&yaml).await.unwrap();
    let ListenerSpec::Shadowsocks(ss) = &config.listeners.named[0].spec else {
        panic!("expected ss");
    };
    assert!(ss.simple_obfs.is_none(), "enable:false must not set obfs");
}

#[tokio::test]
async fn test_ss_listener_unsupported_suboption_warns_not_errors() {
    // ADR-0002: unsupported upstream sub-options (shadow-tls, res-tls, …)
    // must warn and be ignored, not hard-error, so mihomo configs still boot.
    let yaml = ss_listener_yaml(
        "    cipher: aes-256-gcm\n    password: secret\n    shadow-tls:\n      version: v3\n",
    );
    let config = load_config_from_str(&yaml).await.unwrap();
    let ListenerSpec::Shadowsocks(ss) = &config.listeners.named[0].spec else {
        panic!("expected ss");
    };
    assert_eq!(ss.cipher, "aes-256-gcm");
}

#[tokio::test]
async fn test_ss_listener_udp_explicit_false() {
    let yaml = ss_listener_yaml("    cipher: aes-256-gcm\n    password: secret\n    udp: false\n");
    let config = load_config_from_str(&yaml).await.unwrap();
    let ListenerSpec::Shadowsocks(ss) = &config.listeners.named[0].spec else {
        panic!("expected ss");
    };
    assert!(!ss.udp);
}

/// `geox-url:` is mihomo's top-level flat alias for `geodata.url.*` — serde
/// must accept the kebab-case key and merge it per key under any explicit
/// `geodata.url.*` value.
#[tokio::test]
async fn test_geox_url_top_level_alias() {
    let yaml = r#"
geox-url:
  mmdb: https://cdn.test/Country.mmdb
  asn: https://cdn.test/GeoLite2-ASN.mmdb
  geosite: https://cdn.test/geosite.dat
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.geodata.mmdb_url, "https://cdn.test/Country.mmdb");
    assert_eq!(config.geodata.asn_url, "https://cdn.test/GeoLite2-ASN.mmdb");
    assert_eq!(config.geodata.geosite_url, "https://cdn.test/geosite.dat");
}

/// Per-key precedence: an explicit `geodata.url.mmdb` beats `geox-url.mmdb`
/// while unset keys still fall through to the alias.
#[tokio::test]
async fn test_geox_url_loses_to_geodata_url_per_key() {
    let yaml = r#"
geodata:
  url:
    mmdb: https://explicit.test/Country.mmdb
geox-url:
  mmdb: https://alias.test/Country.mmdb
  geosite: https://alias.test/geosite.dat
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(
        config.geodata.mmdb_url,
        "https://explicit.test/Country.mmdb"
    );
    assert_eq!(config.geodata.geosite_url, "https://alias.test/geosite.dat");
}

/// mihomo's flat `geo-auto-update` / `geo-update-interval` alias onto the
/// resolved geodata schedule — the same `parse_geodata` boundary the
/// startup spawn gate consumes.
#[tokio::test]
async fn test_geo_flat_keys_alias_schedule() {
    // Flat-only: no `geodata:` block required.
    let config = load_config_from_str("geo-auto-update: true\ngeo-update-interval: 6\n")
        .await
        .unwrap();
    assert!(config.geodata.auto_update);
    assert_eq!(config.geodata.auto_update_interval, 6);

    // An explicit nested value beats the flat alias per field — including
    // an explicit `false`.
    let config = load_config_from_str(
        "geo-auto-update: true\ngeo-update-interval: 1\n\
         geodata:\n  auto-update: false\n",
    )
    .await
    .unwrap();
    assert!(!config.geodata.auto_update);
    assert_eq!(
        config.geodata.auto_update_interval, 1,
        "nested block without an interval must not shadow the flat one"
    );

    // The flat interval validates even when auto-update is off.
    let err = load_config_from_str("geo-update-interval: 0\n")
        .await
        .err()
        .expect("geo-update-interval: 0 must be rejected");
    assert!(
        err.to_string().contains("geo-update-interval"),
        "unexpected error: {err}"
    );
}

/// The unsupported selectors are compatibility inputs, not errors —
/// including under `strict: true`, where they stay warn-only.
#[tokio::test]
async fn test_geo_selectors_warn_only_even_under_strict() {
    for strict in ["", "strict: true\n"] {
        let yaml =
            format!("{strict}geodata-mode: true\ngeodata-loader: standard\ngeosite-matcher: mph\n");
        load_config_from_str(&yaml).await.unwrap_or_else(|e| {
            panic!("geo selectors must stay warn-only (strict={strict:?}): {e}")
        });
    }
}

// ─── find-process-mode (issue #974) ────────────────────────────────────

/// Omitted resolves to upstream's `strict` default; every spelling —
/// case-insensitive — parses to its mode, and serialization is the
/// canonical lowercase.
#[tokio::test]
async fn test_find_process_mode_parses_and_defaults() {
    use meow_common::ProcessLookupMode;

    let config = load_config_from_str("mixed-port: 7890\n").await.unwrap();
    assert_eq!(config.general.find_process_mode, ProcessLookupMode::Strict);
    assert_eq!(config.raw.find_process_mode, None);

    for (spelling, mode) in [
        ("always", ProcessLookupMode::Always),
        ("Strict", ProcessLookupMode::Strict),
        ("OFF", ProcessLookupMode::Off),
    ] {
        let yaml = format!("find-process-mode: {spelling}\n");
        let config = load_config_from_str(&yaml).await.unwrap();
        assert_eq!(
            config.general.find_process_mode, mode,
            "spelling {spelling:?}"
        );
        assert_eq!(config.raw.find_process_mode, Some(mode));
        // The raw document serializes the canonical lowercase.
        let v = serde_json::to_value(&config.raw).unwrap();
        assert_eq!(
            v["find-process-mode"].as_str().unwrap(),
            mode.as_str(),
            "spelling {spelling:?} must serialize lowercase"
        );
    }
}

/// An unknown spelling fails at the raw boundary — even in lenient mode
/// there is no warn-and-continue path for this key (upstream's
/// `ParseFindProcessMode` error propagates the same way).
#[tokio::test]
async fn test_find_process_mode_rejects_unknown_spelling() {
    let err = load_config_from_str("find-process-mode: sometimes\n")
        .await
        .err()
        .expect("an unknown find-process-mode must fail");
    assert!(
        err.to_string().contains("find-process-mode"),
        "unexpected error: {err}"
    );
}

// ─── tcp-keepalive* / tcp-idle-timeout (zombie-connection bound) ───────────

/// Keys absent: the defaults resolve — keepalive on at 300 s/30 s/5 probes,
/// relay idle bound disabled (None; pre-894 behaviour preserved).
#[tokio::test]
async fn test_tcp_keepalive_defaults() {
    let config = load_config_from_str("mixed-port: 7890\n").await.unwrap();
    let ka = config.listeners.tcp_keepalive;
    assert!(ka.enabled);
    assert_eq!(ka.idle, std::time::Duration::from_secs(300));
    assert_eq!(ka.interval, std::time::Duration::from_secs(30));
    assert_eq!(ka.probes, 5);
    assert_eq!(config.general.tcp_idle_timeout, None);
}

/// Explicit values round-trip into the resolved structs.
#[tokio::test]
async fn test_tcp_keepalive_explicit_values() {
    let yaml = r#"
tcp-keepalive: true
tcp-keepalive-idle: 120
tcp-keepalive-interval: 15
tcp-keepalive-probes: 9
tcp-idle-timeout: 1800
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let ka = config.listeners.tcp_keepalive;
    assert!(ka.enabled);
    assert_eq!(ka.idle, std::time::Duration::from_secs(120));
    assert_eq!(ka.interval, std::time::Duration::from_secs(15));
    assert_eq!(ka.probes, 9);
    assert_eq!(
        config.general.tcp_idle_timeout,
        Some(std::time::Duration::from_secs(1800))
    );
}

/// `tcp-idle-timeout: 0` is the documented off-switch: resolves to `None`.
#[tokio::test]
async fn test_tcp_idle_timeout_zero_disables() {
    let config = load_config_from_str("tcp-idle-timeout: 0\n").await.unwrap();
    assert_eq!(config.general.tcp_idle_timeout, None);
}

/// `tcp-keepalive: false` resolves `enabled: false` (the config-level kill
/// switch); parameter keys set alongside it take the warn path but still
/// resolve to the configured values.
#[tokio::test]
async fn test_tcp_keepalive_false_resolves_disabled() {
    let yaml = r#"
tcp-keepalive: false
tcp-keepalive-idle: 120
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let ka = config.listeners.tcp_keepalive;
    assert!(!ka.enabled);
    assert_eq!(ka.idle, std::time::Duration::from_secs(120));
}

/// Validation matrix: zero/overflow seconds and out-of-range probe counts
/// are hard config errors.
#[tokio::test]
async fn test_tcp_keepalive_validation_rejects_bad_values() {
    for (yaml, needle) in [
        ("tcp-keepalive-idle: 0\n", "tcp-keepalive-idle"),
        ("tcp-keepalive-interval: 0\n", "tcp-keepalive-interval"),
        ("tcp-keepalive-probes: 0\n", "tcp-keepalive-probes"),
        ("tcp-keepalive-probes: 128\n", "tcp-keepalive-probes"),
        (
            "tcp-keepalive-idle: 18446744073709551615\n",
            "tcp-keepalive-idle",
        ),
        (
            "tcp-keepalive-interval: 18446744073709551615\n",
            "tcp-keepalive-interval",
        ),
        // One past the setsockopt (EINVAL) ceiling must be a config
        // error, not a silent runtime fallback to OS-default timing.
        ("tcp-keepalive-idle: 32768\n", "tcp-keepalive-idle"),
        ("tcp-keepalive-interval: 32768\n", "tcp-keepalive-interval"),
        (
            "tcp-idle-timeout: 18446744073709551615\n",
            "tcp-idle-timeout",
        ),
    ] {
        let err = load_config_from_str(yaml)
            .await
            .err()
            .unwrap_or_else(|| panic!("{yaml} must be rejected"));
        assert!(
            err.to_string().contains(needle),
            "{yaml} — unexpected error: {err}"
        );
    }
}

/// Boundary accepts: the inclusive ends of each range and the exact
/// `Instant + Duration` ceiling all resolve.
#[tokio::test]
async fn test_tcp_keepalive_boundaries_accept() {
    let yaml = r#"
tcp-keepalive-probes: 1
tcp-idle-timeout: 1
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    assert_eq!(config.listeners.tcp_keepalive.probes, 1);
    assert_eq!(
        config.general.tcp_idle_timeout,
        Some(std::time::Duration::from_secs(1))
    );

    let yaml = format!(
        "tcp-keepalive-probes: 127\ntcp-idle-timeout: {}\n",
        meow_common::MAX_DURATION_SECS
    );
    let config = load_config_from_str(&yaml).await.unwrap();
    assert_eq!(config.listeners.tcp_keepalive.probes, 127);
    assert_eq!(
        config.general.tcp_idle_timeout,
        Some(std::time::Duration::from_secs(
            meow_common::MAX_DURATION_SECS
        ))
    );

    // `tcp-keepalive-idle`/`-interval` top out at the setsockopt
    // (EINVAL) ceiling, not the timer ceiling — Linux rejects
    // TCP_KEEPIDLE/TCP_KEEPINTVL above 32767.
    let yaml = format!(
        "tcp-keepalive-idle: {0}\ntcp-keepalive-interval: {0}\n",
        meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS
    );
    let config = load_config_from_str(&yaml).await.unwrap();
    assert_eq!(
        config.listeners.tcp_keepalive.idle,
        std::time::Duration::from_secs(meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS)
    );
    assert_eq!(
        config.listeners.tcp_keepalive.interval,
        std::time::Duration::from_secs(meow_common::tcp_opts::MAX_TCP_KEEPALIVE_SECS)
    );
}

/// `tcp-keepalive: false` silences *valid* parameter keys with a warn —
/// but an invalid value is still a hard error even while disabled (dead
/// config is tolerated, defective config is not).
#[tokio::test]
async fn test_tcp_keepalive_disabled_still_rejects_invalid() {
    for line in [
        "tcp-keepalive-probes: 0\n",
        "tcp-keepalive-probes: 128\n",
        "tcp-keepalive-idle: 0\n",
        "tcp-keepalive-interval: 0\n",
        "tcp-keepalive-idle: 32768\n",
    ] {
        let yaml = format!("tcp-keepalive: false\n{line}");
        let err = load_config_from_str(&yaml)
            .await
            .err()
            .unwrap_or_else(|| panic!("{line} under tcp-keepalive: false must still be rejected"));
        assert!(
            err.to_string().contains("tcp-keepalive"),
            "{line} — unexpected error: {err}"
        );
    }
}

/// Upstream mihomo's `keep-alive-*` keys tune the OUTBOUND side here
/// (`tcp-keepalive*` keeps the inbound side) — typed fields resolving
/// into the `OutboundTcpKeepalive` snapshot, never silently dropped.
#[tokio::test]
async fn test_upstream_keepalive_keys_resolve_outbound() {
    let yaml = r#"
keep-alive-idle: 15
keep-alive-interval: 30
disable-keep-alive: false
mixed-port: 7890
"#;
    // The keys must be captured as typed fields — a misnamed serde field
    // would leave `keep-alive-idle` silently ignored while the load
    // assertions below still pass.
    let raw = meow_config::parse_raw_yaml(yaml).unwrap();
    assert_eq!(raw.keep_alive_idle, Some(15));
    assert_eq!(raw.keep_alive_interval, Some(30));
    assert_eq!(raw.disable_keep_alive, Some(false));

    let outbound = meow_config::resolve_outbound_tcp_keepalive(&raw).unwrap();
    assert!(outbound.enabled);
    assert_eq!(outbound.idle, std::time::Duration::from_secs(15));
    assert_eq!(outbound.interval, std::time::Duration::from_secs(30));
    assert_eq!(outbound.probes, 9);

    let config = load_config_from_str(yaml).await.unwrap();
    // The independent inbound posture is untouched by outbound knobs.
    let ka = config.listeners.tcp_keepalive;
    assert!(ka.enabled);
    assert_eq!(ka.idle, std::time::Duration::from_secs(300));
    assert_eq!(ka.interval, std::time::Duration::from_secs(30));
    assert_eq!(ka.probes, 5);
}

/// Omitted and explicit-0 keepalive timings resolve to the 15 s upstream
/// default; `disable-keep-alive` defaults to enabled policy.
#[test]
fn test_outbound_keepalive_defaults() {
    let raw = meow_config::parse_raw_yaml("mixed-port: 7890\n").unwrap();
    let ka = meow_config::resolve_outbound_tcp_keepalive(&raw).unwrap();
    assert_eq!(ka, meow_common::OutboundTcpKeepalive::default());

    let raw = meow_config::parse_raw_yaml("keep-alive-idle: 0\nkeep-alive-interval: 0\n").unwrap();
    let ka = meow_config::resolve_outbound_tcp_keepalive(&raw).unwrap();
    assert_eq!(ka, meow_common::OutboundTcpKeepalive::default());
}

/// Timing bounds hold at 0–32767 s even while disabled; a negative value
/// fails the typed field's serde before resolution.
#[test]
fn test_outbound_keepalive_bounds() {
    let err = meow_config::parse_raw_yaml("keep-alive-idle: 32768\n")
        .ok()
        .and_then(|raw| meow_config::resolve_outbound_tcp_keepalive(&raw).err())
        .expect("32768 must fail the 32767 s ceiling");
    assert!(err.to_string().contains("keep-alive-idle"), "{err}");

    assert!(
        meow_config::parse_raw_yaml("keep-alive-interval: -5\n").is_err(),
        "a negative interval must fail the typed field's serde"
    );

    // Disabled keeps the timing bounds — a disabled-but-invalid knob is
    // still rejected rather than committed.
    let err = meow_config::parse_raw_yaml("disable-keep-alive: true\nkeep-alive-idle: 40000\n")
        .ok()
        .and_then(|raw| meow_config::resolve_outbound_tcp_keepalive(&raw).err())
        .expect("an out-of-range idle must fail even when disabled");
    assert!(err.to_string().contains("keep-alive-idle"), "{err}");

    let raw = meow_config::parse_raw_yaml("disable-keep-alive: true\n").unwrap();
    let ka = meow_config::resolve_outbound_tcp_keepalive(&raw).unwrap();
    assert!(!ka.enabled);
}

/// `redir-port` is mihomo's REDIRECT inbound — meow's tproxy
/// TCP path, no managed rules, bound per allow-lan / bind-address.
#[tokio::test]
async fn test_redir_port_is_mihomo_redirect() {
    let yaml = "redir-port: 7892\nallow-lan: true\nbind-address: '*'\n";
    let config = load_config_from_str(yaml).await.unwrap();
    let redir = config
        .listeners
        .named
        .iter()
        .find(|nl| nl.name == "redir")
        .expect("redir shorthand listener must exist");
    assert_eq!(
        redir.spec,
        ListenerSpec::TProxy {
            sni: true,
            firewall: false,
            udp: false,
            udp_timeout: 60,
            transparent: false,
        }
    );
    assert_eq!(redir.listen, "0.0.0.0");
    assert_eq!(redir.port, 7892);
}

/// mihomo's `type: tproxy` is real TPROXY: `listeners:` takes
/// `transparent`, which needs `firewall: false`.
#[tokio::test]
async fn test_listener_transparent_tproxy() {
    let yaml = "listeners:\n  - name: tp\n    type: tproxy\n    port: 7893\n    listen: 0.0.0.0\n    firewall: false\n    udp: true\n    transparent: true\n";
    let result = load_config_from_str(yaml).await;
    if cfg!(target_os = "linux") {
        let config = result.unwrap();
        let tp = &config.listeners.named[0];
        assert!(matches!(
            tp.spec,
            ListenerSpec::TProxy {
                transparent: true,
                firewall: false,
                udp: true,
                ..
            }
        ));
    } else {
        assert!(result.is_err(), "transparent is Linux-only");
    }
    let managed =
        "listeners:\n  - name: tp\n    type: tproxy\n    port: 7893\n    transparent: true\n";
    let err = load_config_from_str(managed)
        .await
        .err()
        .expect("transparent with the managed firewall is rejected")
        .to_string();
    assert!(err.contains("firewall: false"), "{err}");
}

#[tokio::test]
async fn classical_provider_preserves_regex_quantifiers() {
    let config = load_config_from_str(
        r#"
strict: true
rule-providers:
  nodes:
    type: inline
    behavior: classical
    payload:
      - 'DOMAIN-REGEX,^api[0-9]{1,3}\.example$'
rules:
  - RULE-SET,nodes,REJECT
  - MATCH,DIRECT
"#,
    )
    .await
    .unwrap();
    let metadata = |host: &str| meow_common::Metadata {
        host: host.into(),
        ..Default::default()
    };
    let rule = &config.rules[0];
    assert!(rule.match_metadata(&metadata("api123.example"), &meow_common::RuleMatchHelper));
    assert!(!rule.match_metadata(&metadata("api1234.example"), &meow_common::RuleMatchHelper));
}

// ── Unknown-key warnings (issue #974) ───────────────────────────────────
//
// Class B per ADR-0002: keys no schema models warn by name — never an
// error, so a verbatim mihomo config keeps loading. `TU-4` (top-level
// `firewall`) is covered by `test_top_level_firewall_warns_and_is_ignored`
// above: that key is typed on `RawConfig` and keeps its bespoke warn.
mod unknown_key_warns {
    use meow_config::{load_config_from_str, parse_raw_yaml, rebuild_from_raw};
    use std::sync::{Arc, Mutex};

    /// WARN-sink + scoped-subscriber harness: the config build runs inside
    /// `with_default` on a current-thread runtime so the thread-local
    /// dispatch is in effect when warns fire (same pattern as the listener
    /// misuse tests above).
    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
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

    fn capture_warns<T>(f: impl FnOnce() -> T) -> (T, String) {
        super::install_capture_fallback();
        let sink = Sink(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let out = tracing::subscriber::with_default(subscriber, f);
        let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        (out, logs)
    }

    fn load_and_capture_warns(yaml: &str) -> (meow_config::Config, String) {
        capture_warns(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(load_config_from_str(yaml))
                .unwrap()
        })
    }

    /// TU-1/TU-2/TU-3: unsupported keys name the feature and cite the
    /// tracking issue where one exists; a bare typo aggregates under
    /// "unknown keys".
    #[test]
    fn unknown_top_level_keys_warn() {
        let (_config, logs) = load_and_capture_warns(
            r#"
brutal-delay: 1
tcp-idl-timeout: 5
"#,
        );
        assert!(
            logs.contains("unsupported key in top-level config: brutal-delay"),
            "got: {logs}"
        );
        assert!(
            logs.contains("unknown keys in top-level config: tcp-idl-timeout"),
            "got: {logs}"
        );
    }

    /// Issue #974: both new top-level keys are typed now — they must
    /// produce no unknown/unsupported warning at all.
    #[test]
    fn global_client_fingerprint_and_global_ua_do_not_warn_as_unknown() {
        let (_config, logs) = load_and_capture_warns(
            r#"
global-client-fingerprint: chrome
global-ua: my-client/1.0
"#,
        );
        assert!(
            !logs.contains("global-client-fingerprint") && !logs.contains("global-ua"),
            "neither supported key may warn: {logs}"
        );
    }

    /// An unsupported `global-client-fingerprint` name warns once per
    /// rebuild pass (Class B) and still loads — nodes inheriting it would
    /// otherwise send a silently unshaped hello. `rebuild_from_raw` runs
    /// exactly one pass (startup's two-pass DNS build legitimately warns
    /// twice).
    #[test]
    fn unsupported_global_client_fingerprint_warns_once() {
        let raw = meow_config::parse_raw_yaml("global-client-fingerprint: bogus-fp\n").unwrap();
        let (_result, logs) = capture_warns(|| rebuild_from_raw(&raw).unwrap());
        let hits = logs
            .matches("global-client-fingerprint=\"bogus-fp\" is not a supported uTLS profile")
            .count();
        assert_eq!(hits, 1, "one warn per rebuild pass, got: {logs}");
    }

    /// `global-ua` with header-injection bytes is a Class A rejection —
    /// the build fails rather than emit a second request line. NUL and
    /// other control bytes cannot be spelled inside a YAML scalar, so
    /// they drive the rebuild's validation gate directly. Edge-position
    /// bytes (`"evil\r\n"`) are the smuggling case: trimming first would
    /// strip them before the check, so the validator must inspect the
    /// untrimmed string.
    #[test]
    fn global_ua_rejects_crlf_and_control_bytes() {
        for bad in [
            "a\nb",
            "a\rb",
            "a\u{0}b",
            "a\u{1f}b",
            "a\u{7f}b",
            "a\u{0b}b",
            "\r\n",
            "evil\r\n",
            "\r\nevil",
            "evil\u{0b}",
        ] {
            let raw = meow_config::raw::RawConfig {
                global_ua: Some(bad.to_string()),
                ..Default::default()
            };
            let err = rebuild_from_raw(&raw)
                .err()
                .unwrap_or_else(|| panic!("global-ua {bad:?} must fail the rebuild"));
            assert!(
                err.to_string().contains("global-ua"),
                "the error must name the key, got: {err}"
            );
        }
        // The same gate fires through the YAML/document path.
        let raw = meow_config::parse_raw_yaml("global-ua: \"a\\x0ab\"\n").unwrap();
        assert!(
            rebuild_from_raw(&raw).is_err(),
            "a CRLF-injected global-ua must fail at admission"
        );
    }

    /// Misplaced keys name the surface that honors them — `firewall` under
    /// `dns:` is not a typed field there, so the extra-capture classify
    /// fires (the top-level `firewall` key is typed and warned by its own
    /// bespoke check instead).
    #[test]
    fn misplaced_keys_name_their_surface() {
        let (_config, logs) = load_and_capture_warns(
            r#"
dns:
  firewall: true
proxy-groups:
  - name: g
    type: select
    proxies: [DIRECT]
    tfo: true
"#,
        );
        assert!(
            logs.contains("misplaced key in dns: firewall (belongs on a listeners:"),
            "got: {logs}"
        );
        assert!(
            logs.contains("misplaced key in proxy-group 'g': tfo"),
            "got: {logs}"
        );
        assert!(logs.contains("proxies: entry"), "got: {logs}");
    }

    /// TP-1/TP-2: per-node keys outside the ss inventory warn — registered
    /// unsupported keys with their reason, open-ended `brutal-*` too.
    #[test]
    fn unknown_ss_node_keys_warn() {
        let (_config, logs) = load_and_capture_warns(
            r#"
proxies:
  - name: s
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
    udp-over-tcp-version: 3
    brutal-opts: {}
"#,
        );
        assert!(
            logs.contains("unsupported key in proxy 's': udp-over-tcp-version"),
            "got: {logs}"
        );
        assert!(
            logs.contains("unsupported key in proxy 's': brutal-opts"),
            "got: {logs}"
        );
    }

    /// TP-3: a misspelling of a real key gets the spelling hint.
    #[test]
    fn trojan_near_miss_hint() {
        let (_config, logs) = load_and_capture_warns(
            r#"
proxies:
  - name: t
    type: trojan
    server: example.com
    port: 443
    password: pw
    skip-cert-verfiy: true
"#,
        );
        assert!(
            logs.contains(
                "unknown keys in proxy 't': skip-cert-verfiy (not recognized; mihomo uses 'skip-cert-verify')"
            ),
            "got: {logs}"
        );
    }

    /// TP-4: `smux`/`mux` are both accepted — neither warns.
    #[test]
    fn mux_smux_aliases_do_not_warn() {
        let (_config, logs) = load_and_capture_warns(
            r#"
proxies:
  - name: a
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
    smux:
      enabled: true
  - name: b
    type: trojan
    server: example.com
    port: 443
    password: pw
    mux:
      enabled: true
"#,
        );
        assert!(
            !logs.contains("unknown keys in proxy 'a': smux"),
            "smux alias must not warn: {logs}"
        );
        assert!(
            !logs.contains("unknown keys in proxy 'b': mux"),
            "mux alias must not warn: {logs}"
        );
        assert!(!logs.contains("unknown keys"), "got: {logs}");
    }

    /// TPG-1/TPG-2: group-level keys outside the group schema — a near-miss
    /// spelling plus a plain unknown.
    #[test]
    fn proxy_group_unknown_keys_warn() {
        let (_config, logs) = load_and_capture_warns(
            r#"
proxy-groups:
  - name: auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    proxies: [DIRECT]
    test-timeout: 5
  - name: relay-g
    type: select
    proxies: [DIRECT]
    max-alive: 3
"#,
        );
        assert!(
            logs.contains(
                "unknown keys in proxy-group 'auto': test-timeout (not recognized; mihomo uses 'timeout' (not modeled here))"
            ),
            "got: {logs}"
        );
        assert!(
            logs.contains("unknown keys in proxy-group 'relay-g': max-alive"),
            "got: {logs}"
        );
    }

    /// TL-1: a key no listener schema models warns on `type: mixed`.
    #[test]
    fn listener_unknown_key_warns() {
        let (_config, logs) = load_and_capture_warns(
            r#"
listeners:
  - name: mixed-l
    type: mixed
    listen: 127.0.0.1:0
    unknown-listener-opt: 1
"#,
        );
        assert!(
            logs.contains("unknown keys in listener 'mixed-l': unknown-listener-opt"),
            "got: {logs}"
        );
    }

    /// TL-2: WG peer extras keep their bespoke per-peer warn.
    #[test]
    fn wg_peer_unknown_key_warns() {
        let (_config, logs) = load_and_capture_warns(
            r#"
listeners:
  - name: wg-in
    type: wireguard
    listen: 127.0.0.1:0
    private-key: "eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU="
    peers:
      - public-key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
        allowed-ips: [10.0.0.2/32]
        persistant-keepalive: 25
"#,
        );
        assert!(
            logs.contains("persistant-keepalive")
                && logs.contains("not a known wireguard peer field"),
            "got: {logs}"
        );
    }

    /// TD-1/TT-1/TS-1/TG-1/TGX-1: one unknown key per section.
    #[test]
    fn section_unknown_keys_warn() {
        let (_config, logs) = load_and_capture_warns(
            r#"
dns:
  bogus-dns-key: 1
tun:
  bogus-tun-key: 1
sniffer:
  bogus-sniffer-key: 1
geodata:
  bogus-geodata-key: 1
geox-url:
  bogus-geox-key: 1
"#,
        );
        for want in [
            "unknown keys in dns: bogus-dns-key",
            "unknown keys in tun: bogus-tun-key",
            "unknown keys in sniffer: bogus-sniffer-key",
            "unknown keys in geodata: bogus-geodata-key",
            "unknown keys in geox-url: bogus-geox-key",
        ] {
            assert!(logs.contains(want), "missing '{want}' in: {logs}");
        }
    }

    /// The flat `geo-*` selectors are typed compat inputs: they warn on
    /// their effective value with the winning key's path — never under
    /// the generic unknown-key line.
    #[test]
    fn flat_geo_selectors_warn_by_effective_path() {
        let (_config, logs) = load_and_capture_warns(
            r#"
geodata-mode: true
geodata-loader: standard
geosite-matcher: mph
"#,
        );
        for want in [
            "geodata-mode: `true` selects mihomo's geoip.dat backend",
            "geodata-loader: value \"standard\" selects a DAT loader",
            "geosite-matcher: value \"mph\" selects a geosite matcher",
        ] {
            assert!(logs.contains(want), "missing '{want}' in: {logs}");
        }
        for key in [
            "geo-auto-update",
            "geo-update-interval",
            "geodata-mode",
            "geodata-loader",
            "geosite-matcher",
        ] {
            assert!(
                !logs.contains(&format!("unknown keys in top-level config: {key}"))
                    && !logs.contains(&format!("unsupported key in top-level config: {key}")),
                "{key} is a recognized typed field — it must not warn as unknown: {logs}"
            );
        }
    }

    /// An explicit nested selector wins the merge, so the nested path is
    /// the one the warning names — and `geodata-mode: false` (the
    /// MMDB-compatible value) does not warn at all.
    #[test]
    fn geo_selector_warns_follow_the_winning_spelling() {
        let (_config, logs) = load_and_capture_warns(
            r#"
geodata-mode: false
geodata-loader: standard
geosite-matcher: hybrid
geodata:
  geodata-mode: true
  geosite-matcher: succinct
"#,
        );
        // Nested true wins over flat false → the nested path warns.
        assert!(
            logs.contains("geodata.geodata-mode: `true` selects mihomo's geoip.dat backend"),
            "got: {logs}"
        );
        assert!(
            !logs.contains("geodata-mode: `false`"),
            "flat false never warns: {logs}"
        );
        // Flat loader has no nested rival → the flat path warns.
        assert!(
            logs.contains("geodata-loader: value \"standard\" selects a DAT loader"),
            "got: {logs}"
        );
        // Nested matcher wins over flat.
        assert!(
            logs.contains("geodata.geosite-matcher: value \"succinct\" selects a geosite matcher"),
            "got: {logs}"
        );
        assert!(
            !logs.contains("geosite-matcher: value \"hybrid\""),
            "the shadowed flat value must not warn: {logs}"
        );
    }

    /// A legacy non-boolean nested `geodata-mode` and the nested-only
    /// `geoip-matcher` warn without failing — the selectors never become
    /// errors even under `strict: true`.
    #[test]
    fn geo_legacy_selector_values_warn_not_fail() {
        let (config, logs) = load_and_capture_warns(
            r#"
strict: true
geodata:
  geodata-mode: memconservative
  geoip-matcher: mph
"#,
        );
        assert!(
            logs.contains("geodata.geodata-mode: unsupported value"),
            "got: {logs}"
        );
        assert!(
            logs.contains("geodata.geoip-matcher: field is not supported"),
            "got: {logs}"
        );
        drop(config);
    }

    /// `nameserver-policy` keys are domain patterns, not config keys —
    /// they must never warn.
    #[test]
    fn nameserver_policy_patterns_do_not_warn() {
        let (_config, logs) = load_and_capture_warns(
            r#"
dns:
  enable: true
  nameserver-policy:
    "+.example.com": 1.1.1.1
    "geosite:cn": [8.8.8.8]
"#,
        );
        assert!(
            !logs.contains("unknown keys in dns"),
            "policy patterns warned: {logs}"
        );
    }

    /// TR-1: provider-definition keys outside the schema warn with the
    /// provider named; the provider need not load for the def-level warn.
    #[test]
    fn proxy_provider_unknown_key_warns() {
        let (_config, logs) = load_and_capture_warns(
            r#"
proxy-providers:
  p:
    type: file
    path: /nonexistent/nodes.yaml
    bogus-provider-key: 1
"#,
        );
        assert!(
            logs.contains("unknown keys in proxy-provider 'p': bogus-provider-key"),
            "got: {logs}"
        );
    }

    /// TR-2 + TV-3: a loaded `file:` provider — override keys other than
    /// `dialer-proxy` warn (pre-existing bespoke warn), and provider
    /// payload nodes warn with provider context. `path:` providers resolve
    /// inside the provider cache dir, so this goes through `build_config`
    /// with a tempdir rather than the `None`-cache `load_config_from_str`.
    #[test]
    fn provider_override_and_node_unknown_keys_warn() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nodes.yaml"),
            "proxies:\n  - name: n\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: pw\n    bogus-node-key: 1\n",
        )
        .unwrap();
        let yaml = "proxy-providers:\n  p:\n    type: file\n    path: nodes.yaml\n    override:\n      dialer-proxy: DIRECT\n      bogus-override-key: 1\n";
        let (_config, logs) = capture_warns(|| {
            let raw = parse_raw_yaml(yaml).unwrap();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(meow_config::build_config(raw, Some(dir.path())))
                .unwrap()
        });
        assert!(
            logs.contains("proxy-provider override key 'bogus-override-key' is not supported"),
            "got: {logs}"
        );
        assert!(
            !logs.contains("'dialer-proxy' is not supported"),
            "dialer-proxy must stay honored: {logs}"
        );
        assert!(
            logs.contains("unknown keys in proxy 'n' (from provider 'p'): bogus-node-key"),
            "got: {logs}"
        );
    }

    /// #1034: `network`/`ws-opts` are known Trojan keys; unknown ws-opts
    /// subkeys stay warn-only and name their exact field path.
    #[cfg(feature = "trojan")]
    #[test]
    fn trojan_ws_keys_and_unknown_subkey_warns() {
        let (_config, logs) = load_and_capture_warns(
            r#"
proxies:
  - name: t
    type: trojan
    server: example.org
    port: 443
    password: pw
    network: ws
    ws-opts:
      path: /ws
      bogus-ws-key: 1
rules:
  - MATCH,t
"#,
        );
        assert!(
            logs.contains("ws-opts.bogus-ws-key"),
            "unknown subkey warning must carry the field path: {logs}"
        );
        assert!(
            !logs.contains("unknown keys in proxy 't': network"),
            "network is a known Trojan key: {logs}"
        );
        assert!(
            !logs.contains("unknown keys in proxy 't': ws-opts"),
            "ws-opts is a known Trojan key: {logs}"
        );
    }

    /// TV-2: a rebuild (the `PUT`/`PATCH /configs` path) re-emits — warns
    /// are not one-shot startup noise.
    #[test]
    fn unknown_keys_reemit_on_rebuild() {
        let raw = parse_raw_yaml("rebuild-bogus-key: 1\n").unwrap();
        let (_out, logs) = capture_warns(|| {
            rebuild_from_raw(&raw).unwrap();
            rebuild_from_raw(&raw).unwrap();
        });
        assert_eq!(
            logs.matches("unknown keys in top-level config: rebuild-bogus-key")
                .count(),
            2,
            "each rebuild pass must re-emit: {logs}"
        );
    }

    /// TC-1: unrecognized keys aggregate sorted into one line per context.
    #[test]
    fn unknown_keys_aggregate_sorted_into_one_line() {
        let (_config, logs) = load_and_capture_warns(
            r#"
zebra-key: 1
alpha-key: 2
mid-key: 3
beta-key: 4
kappa: 5
"#,
        );
        assert!(
            logs.contains(
                "unknown keys in top-level config: alpha-key, beta-key, kappa, mid-key, zebra-key"
            ),
            "got: {logs}"
        );
    }

    /// TC-2: the same unknown key on three nodes warns three times, each
    /// carrying its node's name.
    #[test]
    fn same_unknown_key_warns_per_proxy() {
        let (_config, logs) = load_and_capture_warns(
            r#"
proxies:
  - name: a
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
    bogus-key: 1
  - name: b
    type: ss
    server: 1.2.3.5
    port: 8388
    cipher: aes-256-gcm
    password: pw
    bogus-key: 1
  - name: c
    type: trojan
    server: example.com
    port: 443
    password: pw
    bogus-key: 1
"#,
        );
        for name in ["a", "b", "c"] {
            assert!(
                logs.contains(&format!("unknown keys in proxy '{name}': bogus-key")),
                "missing proxy '{name}' warn in: {logs}"
            );
        }
    }

    /// `strict: true` promotes *defects* to errors — unknown keys are not
    /// defects; the warns stay warns and the config still loads.
    #[test]
    fn strict_mode_keeps_unknown_keys_warn_only() {
        let (config, logs) = load_and_capture_warns(
            r#"
strict: true
strict-bogus-key: 1
"#,
        );
        assert!(
            logs.contains("unknown keys in top-level config: strict-bogus-key"),
            "got: {logs}"
        );
        drop(config);
    }

    /// TI-1: serialized `RawConfig::default()` exposes exactly the typed
    /// fields (the `extra` flatten contributes nothing when empty). The
    /// exact list, not a count — a `skip_serializing_if`-gated addition
    /// would evade a bare `len()` check, as would one name for another.
    /// (Still not airtight: a field that never serializes leaves no mark.)
    #[test]
    fn raw_config_field_inventory_is_pinned() {
        let empty = serde_json::to_value(meow_config::raw::RawConfig::default()).unwrap();
        assert!(
            empty.as_object().unwrap().is_empty(),
            "RawConfig::default() must omit every unset Option field on save: {empty}"
        );

        let populated = meow_config::raw::RawConfig {
            port: Some(0),
            socks_port: Some(0),
            mixed_port: Some(0),
            allow_lan: Some(false),
            allow_inbound_loopback: Some(false),
            disallow_inbound_private: Some(false),
            bind_address: Some(String::new()),
            mode: Some(String::new()),
            log_level: Some(String::new()),
            ipv6: Some(false),
            external_controller: Some(String::new()),
            external_controller_tls: Some(String::new()),
            external_controller_unix: Some(String::new()),
            external_controller_pipe: Some(String::new()),
            external_controller_cors: Some(Default::default()),
            tls: Some(Default::default()),
            external_ui: Some(String::new()),
            external_ui_name: Some(String::new()),
            external_ui_url: Some(String::new()),
            secret: Some(String::new()),
            dns: Some(serde_saphyr::from_str("{}").unwrap()),
            proxies: Some(Vec::new()),
            proxy_groups: Some(Vec::new()),
            proxy_providers: Some(Default::default()),
            rules: Some(Vec::new()),
            rule_providers: Some(Default::default()),
            sub_rules: Some(Default::default()),
            subscriptions: Some(Vec::new()),
            strict: Some(false),
            tproxy_port: Some(0),
            redir_port: Some(0),
            tproxy_sni: Some(false),
            routing_mark: Some(0),
            interface_name: Some(String::new()),
            unified_delay: Some(false),
            global_client_fingerprint: Some(String::new()),
            global_ua: Some(String::new()),
            tcp_connect_timeout: Some(0),
            tcp_concurrent: Some(true),
            find_process_mode: Some(Default::default()),
            connection_notes: Some(false),
            logbook: Some(Default::default()),
            traffic_ledger: Some(Default::default()),
            hosts: Some(Default::default()),
            sniffer: Some(Default::default()),
            listeners: Some(Vec::new()),
            authentication: Some(Vec::new()),
            skip_auth_prefixes: Some(Vec::new()),
            lan_allowed_ips: Some(Vec::new()),
            lan_disallowed_ips: Some(Vec::new()),
            geodata: Some(Default::default()),
            geox_url: Some(Default::default()),
            geo_auto_update: Some(false),
            geo_update_interval: Some(1),
            geodata_mode: Some(false),
            geodata_loader: Some(String::new()),
            geosite_matcher: Some(String::new()),
            tun: Some(Default::default()),
            max_connections: Some(0),
            tcp_keepalive: Some(true),
            tcp_keepalive_idle: Some(1),
            tcp_keepalive_interval: Some(1),
            tcp_keepalive_probes: Some(1),
            tcp_idle_timeout: Some(0),
            firewall: Some(serde_json::Value::Bool(false)),
            udp: Some(serde_json::Value::Bool(false)),
            udp_timeout: Some(serde_json::Value::from(0)),
            keep_alive_idle: Some(0),
            keep_alive_interval: Some(0),
            disable_keep_alive: Some(false),
            profile: Some(Default::default()),
            ntp: Some(Default::default()),
            extra: Default::default(),
        };
        let v = serde_json::to_value(populated).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        let expected = [
            "allow-inbound-loopback",
            "allow-lan",
            "authentication",
            "bind-address",
            "connection-notes",
            "disable-keep-alive",
            "disallow-inbound-private",
            "dns",
            "external-controller",
            "external-controller-cors",
            "external-controller-pipe",
            "external-controller-tls",
            "external-controller-unix",
            "external-ui",
            "external-ui-name",
            "external-ui-url",
            "find-process-mode",
            "firewall",
            "geo-auto-update",
            "geo-update-interval",
            "geodata",
            "geodata-loader",
            "geodata-mode",
            "geosite-matcher",
            "geox-url",
            "global-client-fingerprint",
            "global-ua",
            "hosts",
            "interface-name",
            "ipv6",
            "keep-alive-idle",
            "keep-alive-interval",
            "lan-allowed-ips",
            "lan-disallowed-ips",
            "listeners",
            "log-level",
            "logbook",
            "max-connections",
            "mixed-port",
            "mode",
            "ntp",
            "port",
            "profile",
            "proxies",
            "proxy-groups",
            "proxy-providers",
            "redir-port",
            "routing-mark",
            "rule-providers",
            "rules",
            "secret",
            "skip-auth-prefixes",
            "sniffer",
            "socks-port",
            "strict",
            "sub-rules",
            "subscriptions",
            "tcp-concurrent",
            "tcp-connect-timeout",
            "tcp-idle-timeout",
            "tcp-keepalive",
            "tcp-keepalive-idle",
            "tcp-keepalive-interval",
            "tcp-keepalive-probes",
            "tls",
            "tproxy-port",
            "tproxy-sni",
            "traffic-ledger",
            "tun",
            "udp",
            "udp-timeout",
            "unified-delay",
        ];
        assert_eq!(
            keys, expected,
            "RawConfig serialized fields changed — confirm a new typed field \
             is deliberate; unknown keys must keep flowing into `extra`"
        );
    }

    /// Unknown keys never block a load — a config carrying several of them
    /// still builds its proxies.
    #[test]
    fn config_with_unknown_keys_still_loads() {
        let (config, _logs) = load_and_capture_warns(
            r#"
bogus-key: 1
proxies:
  - name: s
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-256-gcm
    password: pw
    another-bogus: 2
"#,
        );
        assert!(
            config.proxies.contains_key("s"),
            "node must load despite the unknown key"
        );
    }

    /// Review F1 regression: an unknown key whose *value* nests a map with
    /// non-string scalar keys must still load — serde's flatten buffer
    /// hands typed keys (`123` as `u64`) to the extra map, which used to
    /// fail the whole parse. The nested keys stringify for the
    /// warn + save round-trip; the outer key warns as before.
    #[test]
    fn unknown_key_with_nonstring_nested_keys_loads() {
        let (config, logs) = load_and_capture_warns(
            "mode: rule\nx-tpl: &h {123: 1.1.1.1, true: x, 1.5: y}\nrules: ['MATCH,DIRECT']\n",
        );
        assert!(
            logs.contains("unknown keys in top-level config: x-tpl"),
            "got: {logs}"
        );
        assert_eq!(
            config.raw.extra["x-tpl"].0,
            serde_json::json!({"123": "1.1.1.1", "1.5": "y", "true": "x"}),
            "nested scalar keys must stringify, not fail the parse"
        );
    }

    /// Same F1 regression through the production ingest path —
    /// `parse_raw_yaml`'s `yaml_tree` deserializer types nested keys the
    /// same way, so the boundary must hold there too. A null key keeps
    /// erroring (the `String` map key rejected it before).
    #[test]
    fn parse_raw_yaml_unknown_key_nonstring_nested_keys() {
        let raw = meow_config::parse_raw_yaml("mode: rule\nx-tpl: &h {123: 1.1.1.1, true: x}\n")
            .expect("non-string scalar keys inside an unknown key must load");
        assert_eq!(
            raw.extra["x-tpl"].0,
            serde_json::json!({"123": "1.1.1.1", "true": "x"})
        );

        let err = meow_config::parse_raw_yaml("x-tpl: {~: v}\n")
            .expect_err("a null mapping key must still fail");
        assert!(err.to_string().contains("null"), "got: {err}");
    }
}

/// `resolve_profile` — `profile.store-fake-ip` outranks
/// `dns.store-fake-ip`, which outranks the `false` default; plus
/// upstream's `store-selected: true` default and the typed-shape
/// contract (`profile:` must be a mapping, flags booleans when
/// non-null) — issue #974.
#[test]
fn test_resolve_profile_matrix() {
    // Omitted everything → upstream defaults.
    let raw = meow_config::parse_raw_yaml("mode: rule\n").unwrap();
    let p = meow_config::resolve_profile(&raw);
    assert!(p.store_selected);
    assert!(!p.store_fake_ip);

    // Explicit profile values win over dns and defaults.
    let raw = meow_config::parse_raw_yaml(
        "profile:\n  store-selected: false\n  store-fake-ip: true\ndns:\n  store-fake-ip: false\n",
    )
    .unwrap();
    let p = meow_config::resolve_profile(&raw);
    assert!(!p.store_selected);
    assert!(p.store_fake_ip, "profile.store-fake-ip outranks dns'");

    // The alias carries over when profile omits the key — including an
    // explicit `store-fake-ip: false` in dns (false is a value, not a
    // fallthrough).
    let raw = meow_config::parse_raw_yaml(
        "profile:\n  store-selected: true\ndns:\n  store-fake-ip: true\n",
    )
    .unwrap();
    assert!(meow_config::resolve_profile(&raw).store_fake_ip);
    let raw = meow_config::parse_raw_yaml("dns:\n  store-fake-ip: false\n").unwrap();
    assert!(!meow_config::resolve_profile(&raw).store_fake_ip);

    // `null` falls through to the next source; a `null` profile section
    // resolves like an absent one.
    let raw =
        meow_config::parse_raw_yaml("profile:\n  store-fake-ip: ~\ndns:\n  store-fake-ip: true\n")
            .unwrap();
    assert!(
        meow_config::resolve_profile(&raw).store_fake_ip,
        "null falls through to the dns spelling"
    );
    let raw = meow_config::parse_raw_yaml("profile: ~\n").unwrap();
    let p = meow_config::resolve_profile(&raw);
    assert!(p.store_selected && !p.store_fake_ip);

    // Typed shape: non-bool flags and a non-mapping section are hard
    // failures, not warn-and-ignore.
    for doc in [
        "profile: {store-selected: 5}\n",
        "profile: {store-fake-ip: yes-but-no}\n",
        "profile: 3\n",
    ] {
        assert!(
            meow_config::parse_raw_yaml(doc).is_err(),
            "must fail raw parse: {doc:?}"
        );
    }

    // Unmodeled children survive into `extra` for the scoped warning —
    // `selected`/`tracing` must NOT be silently accepted as config.
    let raw = meow_config::parse_raw_yaml(
        "profile:\n  store-selected: false\n  selected: {G: X}\n  tracing: true\n",
    )
    .unwrap();
    let profile = raw.profile.as_ref().unwrap();
    assert!(profile.extra.contains_key("selected"));
    assert!(profile.extra.contains_key("tracing"));
}

/// `resolve_ntp` — upstream defaults, the disabled-section range
/// checks, server-shape rules, and `write-to-system` compatibility
/// (issue #974).
mod ntp_resolution {

    fn resolve(yaml: &str) -> Result<meow_config::NtpConfig, anyhow::Error> {
        let raw = meow_config::parse_raw_yaml(yaml).unwrap();
        meow_config::resolve_ntp(&raw)
    }

    #[test]
    fn defaults_apply_when_absent_or_partial() {
        let c = resolve("{}").unwrap();
        assert!(!c.enable);
        assert_eq!(c.server, "time.apple.com");
        assert_eq!(c.port, 123);
        assert_eq!(c.interval_minutes, 30);
        assert_eq!(c.dialer_proxy, None);

        let c = resolve("ntp:\n  enable: true\n").unwrap();
        assert!(c.enable);
        assert_eq!(c.server, "time.apple.com");
        assert_eq!(c.port, 123);
        assert_eq!(c.interval_minutes, 30);
    }

    #[test]
    fn explicit_values_and_direct_spelling() {
        let c = resolve(
            "ntp:\n  enable: true\n  server: pool.ntp.org\n  port: 1123\n  interval: 60\n  dialer-proxy: DIRECT\n",
        )
        .unwrap();
        assert_eq!(c.server, "pool.ntp.org");
        assert_eq!(c.port, 1123);
        assert_eq!(c.interval_minutes, 60);
        // `dialer-proxy: DIRECT` normalizes to the absent spelling — both
        // resolve to the direct dial path, so the two spellings must
        // compare equal or reconcile would restart an unchanged worker.
        assert_eq!(c.dialer_proxy, None);
        assert_eq!(
            c,
            resolve("ntp:\n  enable: true\n  server: pool.ntp.org\n  port: 1123\n  interval: 60\n")
                .unwrap()
        );
    }

    #[test]
    fn dialer_proxy_matches_names_verbatim() {
        // No trimming: `' DIRECT '` is not the DIRECT built-in — enabled,
        // it must fail the named-target gate like any undeclared name.
        let raw = meow_config::parse_raw_yaml("ntp:\n  enable: true\n  dialer-proxy: ' DIRECT '\n")
            .unwrap();
        let c = meow_config::resolve_ntp(&raw).unwrap();
        assert_eq!(c.dialer_proxy.as_deref(), Some(" DIRECT "));
        let e = meow_config::rebuild_from_raw(&raw)
            .err()
            .expect("a whitespace-padded name must not resolve to DIRECT");
        assert!(
            e.to_string().contains("no such top-level proxy or group"),
            "unexpected error: {e}"
        );
    }

    #[test]
    fn server_shape_accepts_hosts_and_literals_rejects_compound() {
        for good in ["1.2.3.4", "time.apple.com", "[2001:db8::1]", "2001:db8::1"] {
            let y = format!("ntp:\n  server: '{good}'\n");
            let c = resolve(&y).unwrap_or_else(|e| panic!("{good}: {e}"));
            assert_eq!(c.server, good.trim_matches(|x| x == '[' || x == ']'));
        }
        for bad in [
            "",
            "bad host",
            "host:123",
            "udp://host",
            "host/path",
            "user@host",
            "ntp://pool.ntp.org:123",
            "ho\tst",
        ] {
            let y = format!("ntp:\n  server: '{bad}'\n");
            assert!(resolve(&y).is_err(), "{bad} must fail");
        }
    }

    #[test]
    fn ranges_checked_even_when_disabled() {
        assert!(resolve("ntp:\n  enable: false\n  port: 0\n").is_err());
        assert!(resolve("ntp:\n  enable: false\n  interval: 0\n").is_err());
        assert!(resolve("ntp:\n  enable: false\n  interval: 525601\n").is_err());
        assert!(resolve("ntp:\n  enable: false\n  interval: 525600\n").is_ok());
        assert!(resolve("ntp:\n  interval: 1\n").is_ok());
    }

    #[test]
    fn write_to_system_resolves_but_stays_out_of_the_config() {
        // The raw field parses; the resolved config has no such knob.
        let c = resolve("ntp:\n  enable: true\n  write-to-system: true\n").unwrap();
        assert!(c.enable);
    }

    /// An enabled `dialer-proxy` must name a transport: the
    /// REJECT/REJECT-DROP/PASS/PASS-RULE built-ins sit in the proxy map
    /// but are match-engine signals, so admission denies them by name.
    /// DIRECT/COMPATIBLE dial direct and GLOBAL is a group — all valid.
    #[test]
    fn dialer_proxy_rejects_non_transport_builtins() {
        for name in ["REJECT", "REJECT-DROP", "PASS", "PASS-RULE"] {
            let raw = meow_config::parse_raw_yaml(&format!(
                "ntp:\n  enable: true\n  dialer-proxy: {name}\n"
            ))
            .unwrap();
            let e = meow_config::rebuild_from_raw(&raw)
                .err()
                .unwrap_or_else(|| panic!("{name} must fail admission"));
            assert!(
                e.to_string().contains("non-transport built-in"),
                "{name}: unexpected error: {e}"
            );
        }
        for name in ["DIRECT", "COMPATIBLE", "GLOBAL"] {
            let raw = meow_config::parse_raw_yaml(&format!(
                "ntp:\n  enable: true\n  dialer-proxy: {name}\n"
            ))
            .unwrap();
            meow_config::rebuild_from_raw(&raw)
                .unwrap_or_else(|e| panic!("{name} must pass admission: {e}"));
        }
        // A disabled section's dialer-proxy never reaches the gate.
        let raw =
            meow_config::parse_raw_yaml("ntp:\n  enable: false\n  dialer-proxy: REJECT\n").unwrap();
        meow_config::rebuild_from_raw(&raw)
            .expect("a disabled ntp section must not gate its dialer name");
        // An undeclared name still fails the map check.
        let raw =
            meow_config::parse_raw_yaml("ntp:\n  enable: true\n  dialer-proxy: ghost\n").unwrap();
        let e = meow_config::rebuild_from_raw(&raw)
            .err()
            .expect("ghost must fail");
        assert!(
            e.to_string().contains("no such top-level proxy or group"),
            "unexpected error: {e}"
        );
    }

    /// `check_ntp_dialer_target_declared` — the forced verbatim-commit
    /// fallback must prove the name can enter the built map: a declared
    /// node/group whose `type:` the build dispatch cannot construct is
    /// dropped by the lenient build, so name-only presence is not enough
    /// (Codex review: same-name unbuildable node bypass).
    #[test]
    fn declared_dialer_target_requires_a_buildable_type() {
        let check = |yaml: &str| {
            let raw = meow_config::parse_raw_yaml(yaml).unwrap();
            let ntp = meow_config::resolve_ntp(&raw).unwrap();
            meow_config::check_ntp_dialer_target_declared(&ntp, &raw, None)
        };
        // A declared node with a known `type:` passes.
        assert!(
            check("ntp:\n  enable: true\n  dialer-proxy: front\nproxies:\n  - name: front\n    type: socks5\n    server: s\n    port: 1\n").is_ok()
        );
        // A declared group with a known `type:` passes.
        assert!(
            check("ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    proxies: [DIRECT]\n").is_ok()
        );
        // A same-name node with an unknown `type:` would be dropped by
        // the lenient build — the raw declaration must not count.
        let e = check(
            "ntp:\n  enable: true\n  dialer-proxy: front\nproxies:\n  - name: front\n    type: not-a-protocol\n    server: s\n    port: 1\n",
        )
        .expect_err("an unbuildable same-name node must fail");
        assert!(
            e.to_string().contains("no such top-level proxy or group"),
            "unexpected error: {e}"
        );
        // A node with no `type:` at all is dropped for the same reason.
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: front\nproxies:\n  - name: front\n    server: s\n    port: 1\n"
        )
        .is_err());
        // A known `type:` with missing required fields fails the real
        // parse the check runs — the lenient build drops the node
        // (socks5 is not placeholder-eligible), so the name never lands.
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: front\nproxies:\n  - name: front\n    type: socks5\n"
        )
        .is_err());
        // Same hole on the group lane: an unknown group `type:` fails.
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: not-a-group\n    proxies: [DIRECT]\n"
        )
        .is_err());
        // A group whose only member is undeliverable drops too.
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    proxies: [ghost]\n"
        )
        .is_err());
        // A relay below its two-member floor drops.
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: relay\n    proxies: [DIRECT]\n"
        )
        .is_err());
        // A group whose only member source is an UNBUILDABLE provider
        // drops too — `materialize_proxy_providers` warn-drops a def the
        // constructor refuses, so declared `use:` membership cannot count
        // it (Codex review: provider-only target floor).
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    use: [p]\nproxy-providers:\n  p:\n    type: http\n"
        )
        .is_err());
        // Same for a `file` provider when no cache dir exists to contain
        // its path — the constructor refuses it in that posture.
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    use: [p]\nproxy-providers:\n  p:\n    type: file\n    path: subs.yaml\n"
        )
        .is_err());
        // And for an unknown provider `type:`.
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    use: [p]\nproxy-providers:\n  p:\n    type: carrier-pigeon\n"
        )
        .is_err());

        // A buildable provider DOES land its `use:` slot — the same gate
        // the build applies, run against a real cache dir.
        let cache_dir = tempfile::tempdir().unwrap();
        let check_dir = |yaml: &str| {
            let raw = meow_config::parse_raw_yaml(yaml).unwrap();
            let ntp = meow_config::resolve_ntp(&raw).unwrap();
            meow_config::check_ntp_dialer_target_declared(&ntp, &raw, Some(cache_dir.path()))
        };
        assert!(
            check_dir(
                "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    use: [p]\nproxy-providers:\n  p:\n    type: file\n    path: subs.yaml\n"
            )
            .is_ok(),
            "a contained file provider must satisfy the provider-only target"
        );
        // The same def with an escaping path is dropped by containment —
        // the group no longer lands even though `use:` still names it.
        assert!(check_dir(
            "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    use: [p]\nproxy-providers:\n  p:\n    type: file\n    path: ../outside.yaml\n"
        )
        .is_err());
        // `include-all-providers` wires the same buildable set.
        assert!(
            check_dir(
                "ntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    include-all-providers: true\nproxy-providers:\n  p:\n    type: file\n    path: subs.yaml\n"
            )
            .is_ok()
        );
        // A member that names a later group resolves once that group
        // lands — the fixpoint mirrors the build's multi-pass settle.
        assert!(check(
            "ntp:\n  enable: true\n  dialer-proxy: g1\nproxy-groups:\n  - name: g1\n    type: select\n    proxies: [g2]\n  - name: g2\n    type: select\n    proxies: [DIRECT]\n"
        )
        .is_ok());
        // But a group that only lands *late in the build's final pass*
        // must not rescue an EARLIER group's dependency on it: the real
        // settle never revisits, so `a` drops while `b` still lands
        // (Codex review: the plain fixpoint revisited `a` and admitted
        // it, letting a forced PUT commit a `dialer-proxy` the next boot
        // fails to find). `c` is unbuildable, so `b`'s [DIRECT, c] keeps
        // only DIRECT.
        let e = check(
            "ntp:\n  enable: true\n  dialer-proxy: a\nproxy-groups:\n  - name: a\n    type: select\n    proxies: [b]\n  - name: b\n    type: select\n    proxies: [DIRECT, c]\n  - name: c\n    type: not-a-group\n    proxies: [DIRECT]\n",
        )
        .expect_err("a depends on a group that only lands after it in the final pass");
        assert!(
            e.to_string().contains("no such top-level proxy or group"),
            "unexpected error: {e}"
        );
        // The built map agrees: `b` lands, `a` and `c` do not.
        let raw = meow_config::parse_raw_yaml(
            "proxy-groups:\n  - name: a\n    type: select\n    proxies: [b]\n  - name: b\n    type: select\n    proxies: [DIRECT, c]\n  - name: c\n    type: not-a-group\n    proxies: [DIRECT]\n",
        )
        .unwrap();
        let rebuilt = meow_config::rebuild_from_raw(&raw).unwrap();
        assert!(rebuilt.proxies.contains_key("b"), "b must land");
        assert!(!rebuilt.proxies.contains_key("a"), "a must drop");
        assert!(!rebuilt.proxies.contains_key("c"), "c must drop");
        // A compiled-out spelling keeps an unavailable placeholder in
        // the built map, but the placeholder carries no transport — it
        // cannot serve as the NTP dialer target.
        let tt = check(
            "ntp:\n  enable: true\n  dialer-proxy: front\nproxies:\n  - name: front\n    type: trusttunnel\n    server: s\n    port: 1\n    username: u\n    password: p\n",
        );
        assert_eq!(tt.is_ok(), cfg!(feature = "trusttunnel"));
        // DIRECT remains the always-valid spelling.
        assert!(check("ntp:\n  enable: true\n  dialer-proxy: DIRECT\n").is_ok());
    }

    /// `GLOBAL` is normally the auto-created selector, but a static leaf
    /// can occupy that name first. The declared-side mirror must judge the
    /// leaf binding before falling back to the auto-group rule: a dead
    /// placeholder is not a dialer, while a live leaf binding is.
    #[test]
    fn ntp_declared_global_static_leaf_binding_decides() {
        let check = |yaml: &str| {
            let raw = meow_config::parse_raw_yaml(yaml).unwrap();
            let ntp = meow_config::resolve_ntp(&raw).unwrap();
            meow_config::check_ntp_dialer_target_declared(&ntp, &raw, None)
        };
        let prefix = "ntp:\n  enable: true\n  dialer-proxy: GLOBAL\nproxies:\n  - name: GLOBAL\n";
        assert!(
            check(&format!(
                "{prefix}    type: not-a-real-transport\n    server: s\n    port: 1\n"
            ))
            .is_err(),
            "a placeholder occupying GLOBAL must fail the mirror"
        );
        assert!(
            check(&format!("{prefix}    type: direct\n")).is_ok(),
            "a live static GLOBAL binding must satisfy the mirror"
        );
        assert!(
            check("ntp:\n  enable: true\n  dialer-proxy: GLOBAL\n").is_ok(),
            "an unoccupied GLOBAL still means the auto-created group"
        );
        assert!(
            check("ntp:\n  enable: true\n  dialer-proxy: GLOBAL\nproxy-groups:\n  - name: GLOBAL\n    type: select\n    proxies: [DIRECT]\n").is_ok(),
            "a user GLOBAL group keeps the existing verdict"
        );
    }

    /// The built-map side of the same gate: `proxies.contains_key` alone
    /// cannot tell an `UnavailableAdapter` placeholder — bound by the
    /// lenient build for a node it cannot construct — from a live leaf,
    /// yet every dial on it fails (Codex review). A group naming the
    /// placeholder beside a usable member stays valid: groups route
    /// around dead members the same way they route around down nodes.
    #[test]
    fn ntp_dialer_target_rejects_placeholder_leaves_not_groups() {
        let node = "proxies:\n  - name: front\n    type: trusttunnel\n    server: s\n    port: 1\n    username: u\n    password: p\n";

        // `front` parses to a dead placeholder when trusttunnel is
        // compiled out of this build; with the feature it is a live leaf.
        let raw = meow_config::parse_raw_yaml(&format!(
            "ntp:\n  enable: true\n  dialer-proxy: front\n{node}"
        ))
        .unwrap();
        let result = meow_config::rebuild_from_raw(&raw);
        if cfg!(feature = "trusttunnel") {
            result.expect("a live leaf target must pass the gate");
        } else {
            let e = result.err().expect("a placeholder leaf must fail the gate");
            assert!(
                e.to_string().contains("no such top-level"),
                "unexpected error: {e}"
            );
        }

        // The same placeholder as a group MEMBER never disqualifies the
        // group — `placeholder_names` holds leaf bindings only, and the
        // group dials its live sibling.
        let raw = meow_config::parse_raw_yaml(&format!(
            "ntp:\n  enable: true\n  dialer-proxy: g\n{node}\nproxy-groups:\n  - name: g\n    type: select\n    proxies: [DIRECT, front]\n"
        ))
        .unwrap();
        meow_config::rebuild_from_raw(&raw)
            .expect("a group with a usable member must pass the gate");
    }

    /// `use:` names are inert when `include-all`/`include-all-providers`
    /// supplies the provider slots — the real parser never iterates them
    /// in that posture, so an unknown name cannot fail even `strict`
    /// (Codex review: the fallback validator rejected them). The forced
    /// declared-side check must mirror that precedence.
    #[test]
    fn declared_group_use_ignored_when_include_all_supplies_slots() {
        let cache_dir = tempfile::tempdir().unwrap();
        let check = |yaml: &str| {
            let raw = meow_config::parse_raw_yaml(yaml).unwrap();
            let ntp = meow_config::resolve_ntp(&raw).unwrap();
            meow_config::check_ntp_dialer_target_declared(&ntp, &raw, Some(cache_dir.path()))
        };
        let providers = "proxy-providers:\n  p:\n    type: file\n    path: subs.yaml\n";

        for flag in ["include-all", "include-all-providers"] {
            assert!(
                check(&format!(
                    "strict: true\nntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    {flag}: true\n    use: [ghost]\n{providers}"
                ))
                .is_ok(),
                "{flag} must make the unknown `use:` name inert under strict"
            );
        }
        // Without include-all the same unknown name still fails strict.
        assert!(check(&format!(
            "strict: true\nntp:\n  enable: true\n  dialer-proxy: g\nproxy-groups:\n  - name: g\n    type: select\n    use: [ghost]\n{providers}"
        ))
        .is_err());
    }

    /// The forced declared-side check runs each named block's real
    /// constructor for a verdict only — an `ss` node's external SIP003
    /// plugin must never spawn a local subprocess for it (Codex review).
    /// A plugin binary that does not exist makes the spawn observable:
    /// reaching `Plugin::start` fails the parse and warn-drops the node,
    /// where suppressing it yields the constructor's verdict modulo
    /// process existence — the same answer `-t` gives.
    #[cfg(feature = "ss")]
    #[test]
    fn declared_dialer_target_never_spawns_external_plugins() {
        let raw = meow_config::parse_raw_yaml(
            "ntp:\n  enable: true\n  dialer-proxy: front\nproxies:\n  - name: front\n    type: ss\n    server: s\n    port: 1\n    cipher: aes-128-gcm\n    password: p\n    plugin: meow-no-such-sip003-plugin\n",
        )
        .unwrap();
        let ntp = meow_config::resolve_ntp(&raw).unwrap();
        meow_config::check_ntp_dialer_target_declared(&ntp, &raw, None)
            .expect("the verdict-only parse must not spawn the plugin binary");
    }

    /// Local shape/range gates precede the first candidate network work
    /// (issue #974): `ech-opts.enable` with no `config:` and no query
    /// source is a deterministic strict defect that never dials, yet an
    /// out-of-range `ntp.interval` must still be the reported failure —
    /// ECH pre-resolution may not open a socket before it.
    #[tokio::test]
    async fn build_config_local_gates_precede_ech_preresolve() {
        let raw = meow_config::parse_raw_yaml(
            "strict: true\nntp:\n  interval: 0\nproxies:\n  - name: p\n    type: direct\n    ech-opts:\n      enable: true\n",
        )
        .unwrap();
        let e = meow_config::build_config(raw, None)
            .await
            .err()
            .expect("interval 0 must fail");
        assert!(
            e.to_string().contains("ntp.interval"),
            "the ntp range defect must surface before the strict ECH defect: {e}"
        );
    }
}

// ─── issue #974: extended external-controller surface ──────────────────

mod api_listener_config {
    use super::*;

    #[tokio::test]
    async fn extended_controller_keys_parse_and_stay_strings() {
        let yaml = r#"
external-controller: "127.0.0.1:9090"
external-controller-tls: "127.0.0.1:9443"
external-controller-unix: "meow.sock"
external-controller-pipe: '\\.\pipe\meow'
"#;
        let config = load_config_from_str(yaml).await.unwrap();
        assert_eq!(
            config.api.external_controller_tls.as_deref(),
            Some("127.0.0.1:9443")
        );
        assert_eq!(
            config.api.external_controller_unix.as_deref(),
            Some("meow.sock")
        );
        assert_eq!(
            config.api.external_controller_pipe.as_deref(),
            Some("\\\\.\\pipe\\meow")
        );
        assert!(config.api.external_controller.is_some());
    }

    #[tokio::test]
    async fn extended_controller_keys_weak_decode_scalars() {
        // mihomo's Go decoder coerces scalars into string fields — `5`
        // becomes `"5"` and never errors at parse (it fails at bind).
        for key in [
            "external-controller-tls",
            "external-controller-unix",
            "external-controller-pipe",
        ] {
            let yaml = format!("{key}: 5\n");
            let config = load_config_from_str(&yaml)
                .await
                .unwrap_or_else(|e| panic!("{key}: 5 must parse: {e}"));
            let got = match key {
                "external-controller-tls" => &config.api.external_controller_tls,
                "external-controller-unix" => &config.api.external_controller_unix,
                _ => &config.api.external_controller_pipe,
            };
            assert_eq!(got.as_deref(), Some("5"), "{key}");
        }
        // YAML 1.2's core schema resolves only `true`/`false` as booleans:
        // a legacy `yes` spelling reaches the weak decoder as a plain
        // string and passes through verbatim — unquoted or quoted makes
        // no difference (issue #974).
        for spelling in [
            "external-controller-tls: yes\n",
            "external-controller-tls: 'yes'\n",
        ] {
            let config = load_config_from_str(spelling).await.unwrap();
            assert_eq!(
                config.api.external_controller_tls.as_deref(),
                Some("yes"),
                "{spelling}"
            );
        }
    }

    #[tokio::test]
    async fn extended_controller_keys_reject_containers() {
        for key in [
            "external-controller-tls",
            "external-controller-unix",
            "external-controller-pipe",
        ] {
            assert!(
                load_config_from_str(&format!("{key}: [a, b]\n"))
                    .await
                    .is_err(),
                "{key} sequence must be a hard error"
            );
            assert!(
                load_config_from_str(&format!("{key}:\n  nested: true\n"))
                    .await
                    .is_err(),
                "{key} mapping must be a hard error"
            );
        }
    }

    #[tokio::test]
    async fn tls_one_sided_pair_is_shape_only_at_build() {
        // Upstream `-t` accepts a one-sided pair — every identity
        // failure defers to endpoint bind, so the values are kept and
        // bind_tls fails just that endpoint at startup (issue #974).
        for yaml in [
            "external-controller-tls: '127.0.0.1:9443'\ntls:\n  certificate: x\n",
            "external-controller-tls: '127.0.0.1:9443'\ntls:\n  private-key: x\n",
        ] {
            let config = load_config_from_str(yaml)
                .await
                .expect("one-sided tls pair must build (shape only)");
            assert!(config.api.external_controller_tls.is_some());
        }
        let cert_only = load_config_from_str(
            "external-controller-tls: '127.0.0.1:9443'\ntls:\n  certificate: x\n",
        )
        .await
        .unwrap();
        assert_eq!(cert_only.api.tls_certificate.as_deref(), Some("x"));
        assert_eq!(cert_only.api.tls_private_key, None);
    }

    #[tokio::test]
    async fn extended_endpoints_alone_count_as_servable() {
        // Startup must not treat `external-controller` as the only real
        // endpoint — TLS-only (every platform) and unix-only (unix
        // platforms) configs keep the API up (issue #974).
        let config = load_config_from_str("external-controller-tls: '127.0.0.1:9443'\n")
            .await
            .unwrap();
        assert!(config.api.has_servable_endpoint());
        #[cfg(unix)]
        {
            let config = load_config_from_str("external-controller-unix: 'meow.sock'\n")
                .await
                .unwrap();
            assert!(config.api.has_servable_endpoint());
        }
        // The pipe endpoint serves nowhere but Windows — on Darwin/Linux
        // a pipe-only config is not servable, on Windows it is.
        let config = load_config_from_str("external-controller-pipe: '\\\\.\\pipe\\meow'\n")
            .await
            .unwrap();
        assert_eq!(config.api.has_servable_endpoint(), cfg!(windows));
        // And nothing at all → nothing servable.
        let config = load_config_from_str("").await.unwrap();
        assert!(!config.api.has_servable_endpoint());
    }

    #[tokio::test]
    async fn tls_pem_file_paths_do_not_read_at_build() {
        // `-t` parity at build: file-path PEMs resolve at endpoint bind —
        // a nonexistent path must not be read here.
        let yaml = "external-controller-tls: '127.0.0.1:9443'\ntls:\n  certificate: /nonexistent/cert.pem\n  private-key: /nonexistent/key.pem\n";
        let config = load_config_from_str(yaml)
            .await
            .expect("file-path pair must not be read at build");
        assert_eq!(
            config.api.tls_certificate.as_deref(),
            Some("/nonexistent/cert.pem")
        );
    }

    #[tokio::test]
    async fn tls_keys_without_listener_warn_but_parse() {
        // `tls:` cert/key without `external-controller-tls` are inert:
        // parse keeps them and startup just never binds TLS.
        let yaml = "tls:\n  certificate: x\n  private-key: y\n";
        let config = load_config_from_str(yaml).await.unwrap();
        assert_eq!(config.api.tls_certificate.as_deref(), Some("x"));
        assert!(config.api.external_controller_tls.is_none());
    }

    #[tokio::test]
    async fn tls_ignored_members_parse() {
        let yaml = "tls:\n  ech-key: abc\n  client-auth-type: require-and-verify\n  client-auth-certificates: x\n  custom-certifactes: y\n";
        let raw = meow_config::parse_raw_yaml(yaml).unwrap();
        let tls = raw.tls.unwrap();
        assert!(tls.ech_key.is_some());
        assert!(tls.client_auth_type.is_some());
        assert!(tls.client_auth_certificates.is_some());
        assert!(tls.custom_certifactes.is_some());
    }

    #[tokio::test]
    async fn tls_non_map_is_hard_error() {
        for yaml in ["tls: []\n", "tls: 5\n"] {
            assert!(
                meow_config::parse_raw_yaml(yaml).is_err(),
                "{yaml} must fail: tls is map-only"
            );
        }
    }

    #[tokio::test]
    async fn top_level_certificate_private_key_are_not_tls() {
        // Never TLS aliases — they parse as unknown/misplaced top-level
        // keys and must not feed the TLS identity.
        let yaml = "external-controller-tls: '127.0.0.1:9443'\ncertificate: x\nprivate-key: y\n";
        let config = load_config_from_str(yaml).await.unwrap();
        assert!(config.api.tls_certificate.is_none());
        assert!(config.api.tls_private_key.is_none());
    }

    #[tokio::test]
    async fn cors_absent_and_present_resolve_identically() {
        // Under a configured secret the map's presence does not select
        // middleware — absent, `{}` and `null`-only maps all resolve to
        // the configured path's `["*"]`/`true` defaults; upstream's
        // permissive AllowAll fires only on `secret: ""` (issue #974).
        for yaml in [
            "mode: rule\n",
            "external-controller-cors: {}\n",
            "external-controller-cors:\n  allow-origins: null\n",
        ] {
            let config = load_config_from_str(yaml).await.unwrap();
            assert_eq!(config.api.cors.allow_origins, vec!["*"], "{yaml}");
            assert!(config.api.cors.allow_private_network, "{yaml}");
        }

        // Partial maps merge by key.
        let config = load_config_from_str(
            "external-controller-cors:\n  allow-origins: ['https://a.example']\n  allow-private-network: false\n",
        )
        .await
        .unwrap();
        assert_eq!(config.api.cors.allow_origins, vec!["https://a.example"]);
        assert!(!config.api.cors.allow_private_network);

        // Explicit empty list stays empty — the allow-all edge upstream.
        let config = load_config_from_str("external-controller-cors:\n  allow-origins: []\n")
            .await
            .unwrap();
        assert!(config.api.cors.allow_origins.is_empty());
    }

    #[tokio::test]
    async fn cors_scalar_items_weak_decode() {
        let config = load_config_from_str(
            "external-controller-cors:\n  allow-origins: [5, true, 'https://a.example']\n",
        )
        .await
        .unwrap();
        assert_eq!(
            config.api.cors.allow_origins,
            vec!["5", "true", "https://a.example"]
        );
    }

    #[tokio::test]
    async fn cors_legacy_bool_spellings() {
        let config =
            load_config_from_str("external-controller-cors:\n  allow-private-network: yes\n")
                .await
                .unwrap();
        assert!(config.api.cors.allow_private_network);
        let config =
            load_config_from_str("external-controller-cors:\n  allow-private-network: no\n")
                .await
                .unwrap();
        assert!(!config.api.cors.allow_private_network);
    }

    #[tokio::test]
    async fn cors_shape_errors_are_hard() {
        for yaml in [
            "external-controller-cors: []\n",
            "external-controller-cors: 5\n",
            "external-controller-cors:\n  allow-origins: '*'\n",
            "external-controller-cors:\n  allow-private-network: 1\n",
            "external-controller-cors:\n  allow-private-network: 'true'\n",
        ] {
            assert!(
                meow_config::parse_raw_yaml(yaml).is_err(),
                "{yaml} must be a hard parse error"
            );
        }
    }

    #[tokio::test]
    async fn tls_bad_inline_pem_is_shape_only_at_build() {
        // Inline PEM material is *content*, not shape — upstream accepts
        // a bogus pair at `-t` and fails the endpoint at bind (issue
        // #974), so build keeps the values untouched and never parses
        // the PEM.
        let yaml = "external-controller-tls: '127.0.0.1:9443'\ntls:\n  certificate: '-----BEGIN CERTIFICATE-----\\nbogus\\n-----END CERTIFICATE-----'\n  private-key: '-----BEGIN PRIVATE KEY-----\\nbogus\\n-----END PRIVATE KEY-----'\n";
        let config = load_config_from_str(yaml)
            .await
            .expect("bogus inline PEM must build (shape only)");
        assert_eq!(
            config.api.tls_certificate.as_deref(),
            Some("-----BEGIN CERTIFICATE-----\\nbogus\\n-----END CERTIFICATE-----")
        );
    }
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn invalid_static_ss_stays_bound_dead_instead_of_vanishing() {
    let yaml = r#"
proxies:
  - name: ssout
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: definitely-not-a-cipher
    password: test-secret
rules:
  - MATCH,ssout
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("a bad static leaf must not reject a lenient config");
    let proxy = config
        .proxies
        .get("ssout")
        .expect("the failed static leaf must stay bound");
    assert_eq!(proxy.adapter_type(), meow_common::AdapterType::Shadowsocks);
    assert!(!proxy.alive());
    assert!(
        proxy.support_udp(),
        "the UDP guard must keep the rule from sliding past the node"
    );
    for err in [
        proxy
            .dial_tcp(&meow_common::Metadata::default())
            .await
            .err()
            .expect("TCP through the dead node must fail")
            .to_string(),
        proxy
            .dial_udp(&meow_common::Metadata::default())
            .await
            .err()
            .expect("UDP through the dead node must fail")
            .to_string(),
    ] {
        assert!(err.contains("ssout"), "{err}");
        assert!(err.contains("cipher"), "{err}");
        assert!(!err.contains("test-secret"), "{err}");
    }
}

#[cfg(feature = "ss")]
#[tokio::test]
async fn select_keeps_failed_static_leaf_ahead_of_direct() {
    let yaml = r#"
proxies:
  - name: bad
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: definitely-not-a-cipher
    password: test-secret
proxy-groups:
  - name: G
    type: select
    proxies: [bad, DIRECT]
rules:
  - MATCH,G
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    let group = config.proxies.get("G").expect("the group must build");
    assert_eq!(group.current().as_deref(), Some("bad"));
    let err = group
        .dial_tcp(&meow_common::Metadata::default())
        .await
        .err()
        .expect("the selected dead leaf must fail the dial");
    assert!(err.to_string().contains("bad"), "{err}");
}

#[tokio::test]
async fn failed_static_leaf_neutral_types_are_not_transparent() {
    let yaml = r#"
proxies:
  - name: unknown-type
    type: not-a-real-transport
    server: 127.0.0.1
    port: 1
  - name: missing-type
    server: 127.0.0.1
    port: 1
  - name: bad-direct
    type: direct
    connect-timeout: fast
"#;
    let config = load_config_from_str(yaml).await.unwrap();
    for name in ["unknown-type", "missing-type", "bad-direct"] {
        assert_dead_placeholder(&config, name, meow_common::AdapterType::Unavailable);
    }
}

#[tokio::test]
async fn invalid_static_leaf_names_skip_leniently_and_fail_strictly() {
    for name_line in ["    name: \"\"\n", "    name: \"   \"\n", "    name: 7\n"] {
        let yaml = format!(
            "proxies:\n  - type: socks5\n{name_line}    server: 127.0.0.1\n    port: 1080\n"
        );
        assert!(
            load_config_from_str(&yaml).await.is_ok(),
            "lenient load must skip an unusable name: {yaml}"
        );
        let strict = format!("strict: true\n{yaml}");
        let err = load_config_from_str(&strict)
            .await
            .err()
            .expect("strict load must reject an unusable name");
        assert!(err.to_string().contains("proxies[0].name"), "{err}");
    }
}

#[tokio::test]
async fn failed_duplicate_never_overwrites_live_and_live_replaces_placeholder() {
    let bad = "  - name: dup\n    type: not-a-real-transport\n    server: 127.0.0.1\n    port: 1\n";
    let good = "  - name: dup\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n";
    for (blocks, live) in [
        (format!("{bad}{good}"), true),
        (format!("{good}{bad}"), true),
        (format!("{bad}{bad}"), false),
    ] {
        let yaml = format!("proxies:\n{blocks}");
        let config = load_config_from_str(&yaml).await.unwrap();
        let proxy = config.proxies.get("dup").expect("dup must bind");
        assert_eq!(proxy.alive(), live, "{yaml}");
    }
}

/// A name that can never bind (empty or all-whitespace) is skipped before
/// parsing — so it must not contribute a `dialer-proxy` edge either. If the
/// edge collector judged bindability differently, the dangling target of an
/// edge owned by a node that never exists would reject the whole lenient
/// build (codex r1: edge collection / leaf insertion disagreement).
#[tokio::test]
async fn unbindable_leaf_name_contributes_no_dialer_edge() {
    let yaml = r#"
proxies:
  - name: "   "
    type: direct
    dialer-proxy: ghost
  - name: ok
    type: direct
rules:
  - MATCH,ok
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("an unbindable entry must be skipped whole — edge included");
    assert!(config.proxies.contains_key("ok"));
    assert!(!config.proxies.contains_key("   "));
}

/// The mirror half of the same determination: the only static leaf has a
/// whitespace-only name, so the real build skips it, `include-all-proxies`
/// expands empty and the group never lands — the next startup's built-map
/// NTP gate fails. The declared-side mirror used by the forced verbatim
/// commit must agree, or it commits a document startup rejects (codex r1:
/// NTP prediction counted the unbindable leaf into the group).
#[test]
fn ntp_declared_check_ignores_unbindable_leaf_names() {
    let yaml = "ntp:\n  enable: true\n  dialer-proxy: G\nproxies:\n  - name: \"  \"\n    type: direct\nproxy-groups:\n  - name: G\n    type: select\n    include-all-proxies: true\n";
    let raw = meow_config::parse_raw_yaml(yaml).unwrap();
    let ntp = meow_config::resolve_ntp(&raw).unwrap();
    meow_config::check_ntp_dialer_target_declared(&ntp, &raw, None)
        .expect_err("the mirror must not count a leaf the build never binds");
    // The real build agrees: the leaf never binds, the group never lands,
    // and the built-map NTP gate then rejects the whole document — exactly
    // the startup failure the forced verbatim commit must not persist.
    assert!(
        meow_config::rebuild_from_raw(&raw).is_err(),
        "the built-map NTP gate must reject the same document"
    );
    // Control: the same document with a bindable leaf name passes the mirror.
    let yaml = yaml.replace("name: \"  \"", "name: leaf");
    let raw = meow_config::parse_raw_yaml(&yaml).unwrap();
    let ntp = meow_config::resolve_ntp(&raw).unwrap();
    meow_config::check_ntp_dialer_target_declared(&ntp, &raw, None)
        .expect("a bindable leaf feeding include-all-proxies must land the group");
}

/// Credential material must never reach the placeholder's dial-error text —
/// it is repeated in dial logs on every failed connection. Covers the codex
/// r1 matrix: SS AEAD-2022 key material (whose base64 decode error carries
/// byte/offset details — a single-byte leak), iPSK lists, credential-bearing
/// mappings misfiled under `smux`, and UUIDs. The scan hunts full values,
/// 4-byte fragments of them, and the base64 artifact words (`symbol` /
/// `offset`) through which single bytes leak in decimal form.
#[cfg(feature = "ss")]
mod placeholder_credential_hygiene {
    /// Every secret the fixtures carry. Deliberately realistic-looking so a
    /// leak reads as a credential in a log pipeline.
    const SS_KEY: &str = "q8uVZ3kcmE9xT2pwNzR1Qa!!";
    // iPSK carries an invalid base64 byte (`!`); uPSK is a valid 16-byte key
    // so decoding reaches the iPSK half of the EIH list.
    const IPSK: &str = "c2VjcmV0LWlwc2t!";
    const UPSK: &str = "MTIzNDU2Nzg5MDEyMzQ1Ng==";
    // No english words or field names inside the secrets: the 4-byte fragment
    // scan must never coincide with legitimate error text.
    const SMUX_PASSWORD: &str = "pwX7q9Zm2vK4wQ";
    const SMUX_KEY: &str = "kR3t8Bw5yN1pLz";
    const VLESS_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const BAD_UUID: &str = "zz31381d-6324-4d53-ad4f-8cda48b30811";
    const TROJAN_PASSWORD: &str = "trJ9x4Qw7vZ2mP";

    const SECRETS: &[&str] = &[
        SS_KEY,
        IPSK,
        UPSK,
        SMUX_PASSWORD,
        SMUX_KEY,
        VLESS_UUID,
        BAD_UUID,
        TROJAN_PASSWORD,
    ];

    fn assert_no_credential_leak(text: &str) {
        for secret in SECRETS {
            assert!(
                !text.contains(secret),
                "the error leaks the full secret {secret:?}: {text}"
            );
            // Partial echoes leak too: hunt every 4-byte fragment — a
            // base64 key spilling in chunks is as recoverable as the whole.
            if secret.len() > 4 {
                for window in secret.as_bytes().windows(4) {
                    let fragment = std::str::from_utf8(window).unwrap();
                    assert!(
                        !text.contains(fragment),
                        "the error leaks fragment {fragment:?} of {secret:?}: {text}"
                    );
                }
            }
        }
        // The base64 decode error renders a single key byte in decimal plus
        // its offset ("Invalid symbol 33, offset 22.") — no alphabetic
        // fragment scan can see it, but those artifact words never appear in
        // a sanitized message.
        for artifact in ["symbol", "offset", "Invalid input length"] {
            assert!(
                !text.contains(artifact),
                "the error carries a base64 byte/offset artifact ({artifact}): {text}"
            );
        }
    }

    fn yaml() -> String {
        format!(
            "proxies:\n\
            \x20 - name: ss-key\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n\
            \x20   cipher: 2022-blake3-aes-128-gcm\n    password: \"{SS_KEY}\"\n\
            \x20 - name: ss-ipsk\n    type: ss\n    server: 127.0.0.1\n    port: 8389\n\
            \x20   cipher: 2022-blake3-aes-128-gcm\n    password: \"{IPSK}:{UPSK}\"\n\
            \x20 - name: badmux\n    type: vless\n    server: vless.test\n    port: 443\n\
            \x20   uuid: {VLESS_UUID}\n\
            \x20   smux:\n      enabled:\n        password: {SMUX_PASSWORD}\n        private-key: {SMUX_KEY}\n\
            \x20 - name: baduuid\n    type: vless\n    server: vless.test\n    port: 443\n\
            \x20   uuid: \"{BAD_UUID}\"\n\
            \x20 - name: badtrojan\n    type: trojan\n    server: trojan.test\n    port: 443\n\
            \x20   password: {TROJAN_PASSWORD}\n    smux: \"{TROJAN_PASSWORD}\"\n\
            rules:\n  - MATCH,DIRECT\n"
        )
    }

    #[tokio::test]
    async fn dial_errors_never_carry_credentials() {
        let config = crate::load_config_from_str(&yaml())
            .await
            .expect("lenient load binds the failed leaves dead");
        for name in ["ss-key", "ss-ipsk", "badmux", "baduuid", "badtrojan"] {
            let proxy = config
                .proxies
                .get(name)
                .unwrap_or_else(|| panic!("{name} must stay bound as a placeholder"));
            assert!(!proxy.alive(), "{name}");
            for err in [
                proxy
                    .dial_tcp(&meow_common::Metadata::default())
                    .await
                    .err()
                    .unwrap_or_else(|| panic!("{name} TCP must fail"))
                    .to_string(),
                proxy
                    .dial_udp(&meow_common::Metadata::default())
                    .await
                    .err()
                    .unwrap_or_else(|| panic!("{name} UDP must fail"))
                    .to_string(),
            ] {
                assert!(err.contains(name), "the error must name the node: {err}");
                assert_no_credential_leak(&err);
            }
        }
    }

    /// The strict-mode and `-t` surfaces consume the same diagnostic — the
    /// config error must be just as clean there.
    #[tokio::test]
    async fn strict_errors_never_carry_credentials() {
        let strict = format!("strict: true\n{}", yaml());
        let err = crate::load_config_from_str(&strict)
            .await
            .err()
            .expect("strict load must reject the defective document")
            .to_string();
        assert_no_credential_leak(&err);
    }
}

/// SIP003 string-form `plugin-opts` carries key material as one opaque
/// scalar. The loader must never reinterpret a missing PEM marker as a
/// displayable filesystem path, and redaction must understand the string's
/// `private-key=` token as well (codex r2).
#[cfg(feature = "gost-plugin")]
mod sip003_plugin_credential_hygiene {
    const PRIVATE_KEY: &str = "pk7A9f2Qm8Zx4Lw1Vc6N3y";
    const PATH_TOKEN: &str = "q7X9vB2mK8pR4tZ6nL3w";

    fn assert_no_secret_leak(text: &str, secret: &str) {
        assert!(
            !text.contains(secret),
            "the diagnostic leaks the full SIP003 secret: {text}"
        );
        for window in secret.as_bytes().windows(4) {
            let fragment = std::str::from_utf8(window).unwrap();
            assert!(
                !text.contains(fragment),
                "the diagnostic leaks fragment {fragment:?} of the SIP003 secret: {text}"
            );
        }
    }

    fn assert_no_key_leak(text: &str) {
        assert_no_secret_leak(text, PRIVATE_KEY);
    }

    fn path_yaml() -> String {
        format!(
            "connection-notes: true\nproxies:\n  - name: gost-path\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: ordinary-password\n    plugin: gost-plugin\n    plugin-opts: \"mode=websocket;path=/ws?token={PATH_TOKEN}&label=bad value\"\nrules:\n  - MATCH,gost-path\n"
        )
    }

    fn yaml(strict: bool) -> String {
        format!(
            "strict: {strict}\nproxies:\n  - name: gost-mtls\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: ordinary-password\n    plugin: gost-plugin\n    plugin-opts: \"mode=websocket;tls=true;private-key={PRIVATE_KEY};certificate=missing-cert\"\nrules:\n  - MATCH,gost-mtls\n"
        )
    }

    fn capture_warns<T>(f: impl FnOnce() -> T) -> (T, String) {
        use std::sync::{Arc, Mutex};
        #[derive(Clone)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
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
        super::install_capture_fallback();
        let sink = Sink(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let out = tracing::subscriber::with_default(subscriber, f);
        let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        (out, logs)
    }

    #[test]
    fn lenient_warning_and_dial_errors_never_carry_string_private_key() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (config, logs) = capture_warns(|| {
            runtime
                .block_on(crate::load_config_from_str(&yaml(false)))
                .expect("lenient load binds the failed plugin leaf dead")
        });
        assert!(
            logs.contains("gost-mtls"),
            "the lenient warning must identify the node: {logs}"
        );
        assert_no_key_leak(&logs);

        let proxy = config
            .proxies
            .get("gost-mtls")
            .expect("the failed leaf must stay bound as a placeholder");
        for err in [
            runtime
                .block_on(proxy.dial_tcp(&meow_common::Metadata::default()))
                .err()
                .expect("TCP dial must fail")
                .to_string(),
            runtime
                .block_on(proxy.dial_udp(&meow_common::Metadata::default()))
                .err()
                .expect("UDP dial must fail")
                .to_string(),
        ] {
            assert!(err.contains("gost-mtls"), "{err}");
            assert_no_key_leak(&err);
        }
    }

    /// The invalid-path parse failure is the static placeholder's reason:
    /// the lenient build warning must keep the field name and failure, but
    /// never the query string that made the WebSocket path credential-bearing.
    #[test]
    fn lenient_warning_never_carries_path_query_credential() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (config, logs) = capture_warns(|| {
            runtime
                .block_on(crate::load_config_from_str(&path_yaml()))
                .expect("lenient load binds the failed plugin leaf dead")
        });
        let proxy = config
            .proxies
            .get("gost-path")
            .expect("the failed leaf must stay bound as a placeholder");
        assert!(!proxy.alive());
        assert!(logs.contains("gost-path"), "{logs}");
        assert!(
            logs.contains("'path' contains an invalid character"),
            "{logs}"
        );
        assert_no_secret_leak(&logs, PATH_TOKEN);
    }

    #[test]
    fn strict_error_never_carries_string_private_key() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = runtime
            .block_on(crate::load_config_from_str(&yaml(true)))
            .err()
            .expect("strict load must reject the defective plugin leaf")
            .to_string();
        assert!(err.contains("private-key"), "{err}");
        assert_no_key_leak(&err);
    }
}

/// A string-form `header=` opt missing the `Key:Value` separator — e.g. a
/// Bearer credential pasted where a header pair belongs — is warn-dropped
/// by the v2ray-plugin parser while the node still constructs, so the
/// post-failure redaction never runs: the warning itself is the only
/// surface and must log the shape, never the value (codex r3 — the GOST
/// branch already does).
#[cfg(feature = "ss-v2ray-plugin")]
mod sip003_v2ray_header_hygiene {
    const CREDENTIAL: &str = "Bearer pk7A9f2Qm8Zx4Lw1Vc6N3y";

    fn capture_warns<T>(f: impl FnOnce() -> T) -> (T, String) {
        use std::sync::{Arc, Mutex};
        #[derive(Clone)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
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
        super::install_capture_fallback();
        let sink = Sink(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let out = tracing::subscriber::with_default(subscriber, f);
        let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();
        (out, logs)
    }

    #[test]
    fn malformed_header_warns_shape_without_credential() {
        let yaml = format!(
            "proxies:\n  - name: v2ray-ws\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: aes-128-gcm\n    password: ordinary-password\n    plugin: v2ray-plugin\n    plugin-opts: \"mode=websocket;header={CREDENTIAL}\"\nrules:\n  - MATCH,v2ray-ws\n"
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (config, logs) = capture_warns(|| {
            runtime
                .block_on(crate::load_config_from_str(&yaml))
                .expect("the malformed header is warn-dropped, not a parse failure")
        });
        assert!(
            config.proxies.get("v2ray-ws").is_some_and(|p| p.alive()),
            "the node constructs — only the malformed header is dropped"
        );
        assert!(
            logs.contains("malformed header entry"),
            "the dropped header must surface a warning: {logs}"
        );
        assert!(
            !logs.contains(CREDENTIAL),
            "the warning leaks the credential: {logs}"
        );
        for window in CREDENTIAL.as_bytes().windows(4) {
            let fragment = std::str::from_utf8(window).unwrap();
            assert!(
                !logs.contains(fragment),
                "the warning leaks fragment {fragment:?} of the credential: {logs}"
            );
        }
    }
}

/// The failure class must come from the stage that actually rejects the
/// node: shared dialer fields parse before the type dispatch, so a
/// compiled-out protocol carrying an invalid `routing-mark` is an invalid
/// configuration, not a build-capability gap.
#[cfg(not(feature = "trusttunnel"))]
#[tokio::test]
async fn shared_field_failure_outranks_compiled_out_type_in_placeholder_class() {
    let yaml = "proxies:\n  - name: tt\n    type: trusttunnel\n    server: tt.example\n    port: 443\n    routing-mark: nope\nrules: ['MATCH,tt']\n";
    let config = load_config_from_str(yaml).await.unwrap();
    let proxy = config.proxies.get("tt").expect("tt must stay bound dead");
    let err = proxy
        .dial_tcp(&meow_common::Metadata::default())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("routing-mark"), "{err}");
    assert!(err.contains("invalid configuration"), "{err}");
    assert!(!err.contains("unavailable in this build"), "{err}");
}

/// Redaction is a credential backstop, not a plaintext rewrite of ordinary
/// parser vocabulary: a low-value password that happens to spell `cipher`
/// must not destroy the `unknown cipher` diagnostic.
#[cfg(feature = "ss")]
#[tokio::test]
async fn redaction_preserves_cipher_diagnostic_vocabulary() {
    let yaml = "strict: true\nproxies:\n  - name: ss\n    type: ss\n    server: 127.0.0.1\n    port: 8388\n    cipher: definitely-not-a-cipher\n    password: cipher\n";
    let err = match load_config_from_str(yaml).await {
        Ok(_) => panic!("strict validation must reject the bad cipher"),
        Err(err) => err.to_string(),
    };
    assert!(err.contains("unknown cipher"), "{err}");
    assert!(!err.contains("unknown <redacted>"), "{err}");
}

/// With `SKIP_SAFE_PATH_CHECK=1` the path-containment exemption downgrades to
/// a loud warning — and for TLS-material callers that warning is the one
/// surface ahead of every sanitized read error: a `private-key` missing its
/// PEM marker, misread as an out-of-root path, must not be echoed through it
/// (codex r3). The variable is process-global, so the scenario runs in a
/// child process; the parent scans the child's real stderr for the leak.
/// This exercises the VLESS material-check entry
/// (`validate_vless_security_identity` — the same resolution `PUT /configs`
/// runs); the AnyTLS listener entry is covered end-to-end in meow-app's
/// offline tests.
#[test]
fn skip_safe_path_warning_never_echoes_tls_material() {
    const CHILD: &str = "MEOW_TLS_MATERIAL_SKIP_CHILD";
    const KEY: &str = "ak7A9f2Qm8Zx4Lw1Vc6N3y";
    if std::env::var_os(CHILD).is_some() {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .init();
        let security = meow_config::VlessSecurity::StandardTls {
            certificate: "missing-cert.pem".to_string(),
            // The traversal prefix carries the credential-shaped input
            // outside every safe root on any platform, so the exemption
            // warning is the only way it can surface.
            private_key: format!("../../../../../../{KEY}"),
            alpn: vec![],
        };
        let err = meow_config::validate_vless_security_identity(&security)
            .expect_err("unreadable PEM files must fail the material check");
        assert!(
            !err.to_string().contains(KEY),
            "the error itself leaks the key: {err}"
        );
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("skip_safe_path_warning_never_echoes_tls_material")
        .arg("--nocapture")
        .env(CHILD, "1")
        .env("SKIP_SAFE_PATH_CHECK", "1")
        .output()
        .unwrap();
    let logs = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "the child material check must fail cleanly, not panic: {logs}"
    );
    assert!(
        logs.contains("SKIP_SAFE_PATH_CHECK"),
        "the exemption warning must still fire: {logs}"
    );
    assert!(!logs.contains(KEY), "the warning leaks the key: {logs}");
    for window in KEY.as_bytes().windows(4) {
        let fragment = std::str::from_utf8(window).unwrap();
        assert!(
            !logs.contains(fragment),
            "the warning leaks fragment {fragment:?} of the key: {logs}"
        );
    }
}

// ── Trojan WebSocket transport config contract (issue #1034) ─────────────
#[cfg(feature = "trojan")]
mod trojan_ws_config {
    use super::assert_dead_placeholder;
    use meow_config::load_config_from_str;

    const PASSWORD: &str = "tr0jan-ws-secret-9f27";
    const HEADER_SECRET: &str = "header-secret-4d2c";
    const PATH_SECRET: &str = "path-secret-81aa";

    fn document(network_line: &str, ws_opts: &str) -> String {
        format!(
            "proxies:\n  - name: trojan-ws\n    type: trojan\n    server: edge.example.org\n    port: 443\n    password: {PASSWORD}\n    sni: sni.example.org\n{network_line}{ws_opts}rules:\n  - MATCH,trojan-ws\n"
        )
    }

    fn ws_document(ws_opts_body: &str) -> String {
        let ws_opts = if ws_opts_body.is_empty() {
            String::new()
        } else {
            format!("    ws-opts:\n{ws_opts_body}")
        };
        document("    network: ws\n", &ws_opts)
    }

    fn assert_live(config: &meow_config::Config, name: &str) {
        let proxy = config
            .proxies
            .get(name)
            .unwrap_or_else(|| panic!("{name} must bind"));
        assert!(proxy.alive(), "{name} must be a live Trojan adapter");
        assert_eq!(proxy.adapter_type(), meow_common::AdapterType::Trojan);
    }

    async fn assert_invalid(yaml: &str, needles: &[&str]) {
        let config = load_config_from_str(yaml)
            .await
            .expect("lenient load must bind a failed Trojan node as a placeholder");
        assert_dead_placeholder(&config, "trojan-ws", meow_common::AdapterType::Trojan);
        let proxy = config.proxies.get("trojan-ws").unwrap();
        let dial_error = proxy
            .dial_tcp(&meow_common::Metadata::default())
            .await
            .err()
            .expect("the placeholder must fail closed")
            .to_string();
        assert!(
            dial_error.contains("invalid configuration"),
            "placeholder class must be InvalidConfiguration: {dial_error}"
        );
        for needle in needles {
            assert!(
                dial_error.contains(needle),
                "placeholder error misses {needle:?}: {dial_error}"
            );
        }

        let strict = format!("strict: true\n{yaml}");
        let strict_error = load_config_from_str(&strict)
            .await
            .err()
            .expect("strict load must reject the invalid Trojan WS node")
            .to_string();
        for needle in needles {
            assert!(
                strict_error.contains(needle),
                "strict error misses {needle:?}: {strict_error}"
            );
        }
        for forbidden in [PASSWORD, HEADER_SECRET, PATH_SECRET] {
            assert!(
                !dial_error.contains(forbidden) && !strict_error.contains(forbidden),
                "diagnostics leak credential-bearing input {forbidden:?}: \
                 dial={dial_error} strict={strict_error}"
            );
        }
    }

    #[tokio::test]
    async fn valid_network_spellings_and_empty_tcp_ws_opts_load() {
        for (network_line, ws_opts) in [
            ("", ""),
            ("    network: tcp\n", ""),
            ("    network: ''\n", ""),
            ("    network: tcp\n", "    ws-opts: {}\n"),
        ] {
            let yaml = document(network_line, ws_opts);
            let config = load_config_from_str(&yaml)
                .await
                .unwrap_or_else(|e| panic!("valid network spelling must load: {e}"));
            assert_live(&config, "trojan-ws");
        }
    }

    #[tokio::test]
    async fn valid_ws_options_load_leniently_and_strictly() {
        let yaml = ws_document(
            "      path: /ws?x=1&x=%65%64&foo=%65%64\n      headers:\n        Host: cdn.example.org:8443\n        X-Custom: present\n      max-early-data: 2048\n      early-data-header-name: X-Early-Data\n      v2ray-http-upgrade: false\n      v2ray-http-upgrade-fast-open: false\n",
        );
        let config = load_config_from_str(&yaml)
            .await
            .expect("valid Trojan WS config must load");
        assert_live(&config, "trojan-ws");
        let strict = format!("strict: true\n{yaml}");
        let strict_config = load_config_from_str(&strict)
            .await
            .expect("strict load must accept valid Trojan WS options");
        assert_live(&strict_config, "trojan-ws");
    }

    #[tokio::test]
    async fn valid_ws_edge_forms_load() {
        for body in [
            // `ed` in a query VALUE is not the deferred v2ray URL shorthand.
            "      path: /ws?foo=%65%64\n",
            // Explicit authorities, including a port and bracketed IPv6.
            "      headers:\n        Host: cdn.example.org:443\n",
            "      headers:\n        Host: '[2001:db8::10]:8443'\n",
            // Above-ceiling early data keeps the VMess warn-and-clamp contract.
            "      max-early-data: 4096\n",
            // The default early-data header is also legal when explicit.
            "      max-early-data: 16\n      early-data-header-name: Sec-WebSocket-Protocol\n",
            // A custom early-data header is legal when it does not collide.
            "      max-early-data: 16\n      early-data-header-name: X-Early-Data\n",
            // Both deferred HTTP-upgrade modes are accepted only as explicit false.
            "      v2ray-http-upgrade: false\n      v2ray-http-upgrade-fast-open: false\n",
        ] {
            let yaml = ws_document(body);
            let config = load_config_from_str(&yaml)
                .await
                .unwrap_or_else(|e| panic!("valid ws-opts must load: {body}: {e}"));
            assert_live(&config, "trojan-ws");
        }
    }

    async fn load_file_provider_group(provider_body: &str) -> meow_config::Config {
        let directory = tempfile::tempdir().expect("provider tempdir");
        std::fs::write(directory.path().join("nodes.yaml"), provider_body)
            .expect("write provider payload");
        let raw = meow_config::parse_raw_yaml(
            "proxy-providers:
  p:
    type: file
    path: nodes.yaml
proxy-groups:
  - name: g
    type: select
    use: [p]
rules:
  - MATCH,g
",
        )
        .expect("provider config yaml");
        // Keep the tempdir alive for the synchronous load: file providers are
        // ingested during build_config, before the returned Config is used.
        meow_config::build_config(raw, Some(directory.path()))
            .await
            .expect("provider config must build")
    }

    fn assert_group_leaf_is_live_trojan(config: &meow_config::Config) {
        let group = config.proxies.get("g").expect("provider group binds");
        let leaf = group
            .unwrap_proxy(&meow_common::Metadata::default(), false)
            .expect("provider group must unwrap to a leaf");
        assert_eq!(leaf.adapter_type(), meow_common::AdapterType::Trojan);
        assert!(leaf.alive(), "provider Trojan WS leaf must be live");
    }

    #[tokio::test]
    async fn valid_yaml_provider_trojan_ws_node_loads() {
        let config = load_file_provider_group(
            "proxies:
  - name: provider-ws
    type: trojan
    server: edge.example.org
    port: 443
    password: provider-secret
    sni: sni.example.org
    network: ws
    ws-opts:
      path: /provider-ws
      headers:
        Host: cdn.example.org
",
        )
        .await;
        assert_group_leaf_is_live_trojan(&config);
    }

    #[tokio::test]
    async fn valid_trojan_share_link_ws_import_loads() {
        let config = load_file_provider_group(
            "trojan://provider-secret@edge.example.org:443?type=ws&path=%2Flinked-ws%3Fx%3D1&host=cdn.example.org&sni=sni.example.org#linked-ws
",
        )
        .await;
        assert_group_leaf_is_live_trojan(&config);
    }

    #[tokio::test]
    async fn invalid_network_values_are_invalid_configuration() {
        for network_line in [
            "    network: wss\n",
            "    network: WS\n",
            "    network: null\n",
            "    network: 1\n",
        ] {
            let yaml = document(network_line, "");
            assert_invalid(&yaml, &["trojan-ws", "network"]).await;
        }
    }

    #[tokio::test]
    async fn ws_opts_shape_and_tcp_misuse_are_invalid_configuration() {
        for (network_line, ws_opts, needle) in [
            ("    network: ws\n", "    ws-opts: null\n", "ws-opts"),
            ("    network: ws\n", "    ws-opts: []\n", "ws-opts"),
            ("    network: ws\n", "    ws-opts: true\n", "ws-opts"),
            (
                "    network: tcp\n",
                "    ws-opts:\n      path: /ws\n",
                "network",
            ),
            (
                "    network: ''\n",
                "    ws-opts:\n      path: /ws\n",
                "network",
            ),
        ] {
            let yaml = document(network_line, ws_opts);
            assert_invalid(&yaml, &["trojan-ws", needle]).await;
        }
    }

    #[tokio::test]
    async fn invalid_ws_paths_are_invalid_configuration() {
        for (path_line, needle) in [
            ("      path: ''\n", "ws-opts.path"),
            ("      path: relative\n", "ws-opts.path"),
            ("      path: 'http://cdn.example.org/ws'\n", "ws-opts.path"),
            ("      path: //cdn.example.org/ws\n", "ws-opts.path"),
            ("      path: /ws#fragment\n", "ws-opts.path"),
            ("      path: '/ws with space'\n", "ws-opts.path"),
            ("      path: \"/ws\\ny\"\n", "ws-opts.path"),
            ("      path: /ws%zz\n", "ws-opts.path"),
            ("      path: /ws%2\n", "ws-opts.path"),
            ("      path: '/ws\\\\x'\n", "ws-opts.path"),
            ("      path: '/ws\"quoted\"'\n", "ws-opts.path"),
            ("      path: /ws?ed=32\n", "max-early-data"),
            ("      path: /ws?%65%64=32\n", "max-early-data"),
        ] {
            let yaml = ws_document(path_line);
            assert_invalid(&yaml, &["trojan-ws", "ws-opts.path", needle]).await;
        }
    }

    #[tokio::test]
    async fn invalid_ws_header_shapes_and_duplicates_are_invalid_configuration() {
        for body in [
            "      headers:\n        X-Test: 1\n",
            "      headers:\n        X-Test: true\n",
            "      headers:\n        X-Test: null\n",
            "      headers:\n        X-Test: []\n",
            "      headers:\n        X-Test: {}\n",
            "      headers: []\n",
            "      headers: null\n",
            "      headers:\n        'Bad Header': x\n",
            "      headers:\n        X-Test: \"a\\r\\nb\"\n",
            "      headers:\n        Host: cdn.example.org\n        host: cdn.example.org\n",
            "      headers:\n        X-Dupe: one\n        x-dupe: two\n",
        ] {
            let yaml = ws_document(body);
            assert_invalid(&yaml, &["trojan-ws", "ws-opts.headers"]).await;
        }
    }

    #[tokio::test]
    async fn reserved_ws_headers_are_rejected() {
        for header in [
            "Connection",
            "Upgrade",
            "Sec-WebSocket-Key",
            "Sec-WebSocket-Version",
            "Sec-WebSocket-Extensions",
            "Sec-WebSocket-Protocol",
            "Content-Length",
            "Transfer-Encoding",
        ] {
            let body = format!("      headers:\n        {header}: forbidden\n");
            let yaml = ws_document(&body);
            assert_invalid(&yaml, &["trojan-ws", "ws-opts.headers"]).await;
        }
    }

    #[tokio::test]
    async fn invalid_ws_host_authorities_are_invalid_configuration() {
        for host in [
            "",
            "user@cdn.example.org",
            "cdn.example.org/path",
            "cdn.example.org?query",
            "cdn.example.org#fragment",
            "cdn example.org",
            "cdn.example.org:abc",
            "cdn.example.org:",
            "2001:db8::1",
        ] {
            let body = format!("      headers:\n        Host: '{host}'\n");
            let yaml = ws_document(&body);
            assert_invalid(&yaml, &["trojan-ws", "ws-opts.headers.Host"]).await;
        }
    }

    /// The default WS Host is derived from `sni` (or `server` when no SNI is
    /// set) and interpolated into the upgrade URI as the authority. A value
    /// carrying a path, query, fragment, userinfo, or whitespace would
    /// rewrite the request target (`sni: front.example/path` produces
    /// `GET /path/ws` with `Host: front.example/path`), so the derived value
    /// must pass the same authority validation as an explicit `headers.Host`.
    #[tokio::test]
    async fn invalid_derived_ws_host_authorities_are_invalid_configuration() {
        fn derived_document(server: &str, sni_line: &str) -> String {
            format!(
                "proxies:\n  - name: trojan-ws\n    type: trojan\n    server: {server}\n    port: 443\n    password: {PASSWORD}\n{sni_line}    network: ws\n    ws-opts:\n      path: /ws\nrules:\n  - MATCH,trojan-ws\n"
            )
        }

        for (server, sni, needle) in [
            // Path/query/fragment/userinfo/whitespace in the SNI-derived Host.
            ("edge.example.org", "front.example/path", "sni"),
            ("edge.example.org", "front.example?x=1", "sni"),
            ("edge.example.org", "front.example#frag", "sni"),
            ("edge.example.org", "user@front.example", "sni"),
            ("edge.example.org", "front example.org", "sni"),
            ("edge.example.org", "front.example:abc", "sni"),
            // No SNI: the hostile value arrives through `server` instead.
            ("edge.example/path", "", "server"),
            ("edge.example?x=1", "", "server"),
        ] {
            let sni_line = if sni.is_empty() {
                String::new()
            } else {
                format!("    sni: '{sni}'\n")
            };
            let yaml = derived_document(server, &sni_line);
            assert_invalid(&yaml, &["trojan-ws", needle]).await;
        }
    }

    /// Positive controls for the derived Host: a bracketed IPv6 `server`
    /// and a plain SNI hostname must keep loading as live Trojan nodes.
    #[tokio::test]
    async fn valid_derived_ws_host_authorities_load() {
        for (server, sni_line) in [
            ("edge.example.org", ""),
            ("edge.example.org", "    sni: sni.example.org\n"),
            ("edge.example.org", "    sni: 'cdn.example.org:8443'\n"),
            ("2001:db8::10", ""),
            ("'[2001:db8::10]'", ""),
        ] {
            let yaml = format!(
                "proxies:\n  - name: trojan-ws\n    type: trojan\n    server: {server}\n    port: 443\n    password: {PASSWORD}\n{sni_line}    network: ws\n    ws-opts:\n      path: /ws\nrules:\n  - MATCH,trojan-ws\n"
            );
            let config = load_config_from_str(&yaml)
                .await
                .unwrap_or_else(|e| panic!("valid derived Host must load: {server}: {e}"));
            assert_live(&config, "trojan-ws");
        }
    }

    #[tokio::test]
    async fn invalid_max_early_data_types_are_invalid_configuration() {
        for line in [
            "      max-early-data: -1\n",
            "      max-early-data: 1.5\n",
            "      max-early-data: '128'\n",
            "      max-early-data: null\n",
            "      max-early-data: true\n",
        ] {
            let yaml = ws_document(line);
            assert_invalid(&yaml, &["trojan-ws", "ws-opts.max-early-data"]).await;
        }
    }

    #[tokio::test]
    async fn invalid_early_data_header_names_are_invalid_configuration() {
        for name in [
            "",
            "Bad Header",
            "Host",
            "Connection",
            "Upgrade",
            "Sec-WebSocket-Key",
            "Sec-WebSocket-Version",
            "Sec-WebSocket-Extensions",
            "Content-Length",
            "Transfer-Encoding",
        ] {
            let body = format!("      early-data-header-name: '{name}'\n");
            let yaml = ws_document(&body);
            assert_invalid(&yaml, &["trojan-ws", "ws-opts.early-data-header-name"]).await;
        }

        let conflict = ws_document(
            "      early-data-header-name: X-Early-Data\n      headers:\n        x-early-data: present\n",
        );
        assert_invalid(&conflict, &["trojan-ws", "ws-opts.early-data-header-name"]).await;

        for line in [
            "      early-data-header-name: null\n",
            "      early-data-header-name: 7\n",
        ] {
            let yaml = ws_document(line);
            assert_invalid(&yaml, &["trojan-ws", "ws-opts.early-data-header-name"]).await;
        }
    }

    #[tokio::test]
    async fn deferred_http_upgrade_flags_are_invalid_when_enabled_or_nonboolean() {
        for key in ["v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"] {
            for value in ["true", "'yes'", "1", "null"] {
                let yaml = ws_document(&format!("      {key}: {value}\n"));
                let needle = format!("ws-opts.{key}");
                assert_invalid(&yaml, &["trojan-ws", needle.as_str()]).await;
            }
        }
    }

    #[tokio::test]
    async fn diagnostics_do_not_leak_headers_url_or_password_material() {
        let yaml = ws_document(&format!(
            "      path: '/ws?token={PATH_SECRET}'\n      headers:\n        X-Test: \"a\\r\\n{HEADER_SECRET}\"\n"
        ));
        // The CRLF header value is invalid before the otherwise-valid path is
        // consumed; both inputs must stay out of every diagnostic regardless.
        assert_invalid(&yaml, &["trojan-ws", "ws-opts.headers"]).await;
    }

    #[tokio::test]
    async fn invalid_ws_node_with_dialer_proxy_stays_fail_closed() {
        let yaml = format!(
            "proxies:\n  - name: front\n    type: direct\n  - name: trojan-ws\n    type: trojan\n    server: edge.example.org\n    port: 443\n    password: {PASSWORD}\n    dialer-proxy: front\n    network: ws\n    ws-opts:\n      path: relative\nrules:\n  - MATCH,trojan-ws\n"
        );
        assert_invalid(&yaml, &["trojan-ws", "ws-opts.path"]).await;
    }
}

#[tokio::test]
async fn external_ui_name_rejects_absolute_and_traversal() {
    for bad in ["/etc", "../etc", "ui/../../etc", ".", "./x", "ui\0bad"] {
        assert!(
            meow_config::validate_external_ui_name(Some(bad)).is_err(),
            "expected external-ui-name {bad:?} to be rejected"
        );
        let yaml = format!("external-ui: /tmp/ui\nexternal-ui-name: {bad:?}\n");
        assert!(
            meow_config::load_config_from_str(&yaml).await.is_err(),
            "load_config_from_str must reject external-ui-name {bad:?}"
        );
    }
    for good in [None, Some(""), Some("xd"), Some("sub/xd"), Some("xd/")] {
        meow_config::validate_external_ui_name(good)
            .unwrap_or_else(|e| panic!("expected external-ui-name {good:?} to pass: {e}"));
    }
}

#[tokio::test]
async fn external_ui_resolves_against_cache_dir_without_fusing_name() {
    let dir = tempfile::tempdir().unwrap();
    let raw: meow_config::raw::RawConfig = serde_saphyr::from_str(
        "external-ui: ui\nexternal-ui-name: metacubexd/\nexternal-ui-url: https://example.com/ui.zip\n",
    )
    .unwrap();
    let cfg = meow_config::build_config(raw, Some(dir.path()))
        .await
        .unwrap();
    assert_eq!(cfg.api.external_ui, Some(dir.path().join("ui")));
    assert_eq!(cfg.api.external_ui_name.as_deref(), Some("metacubexd"));
    assert_eq!(
        cfg.api.external_ui_url.as_deref(),
        Some("https://example.com/ui.zip")
    );

    // Absolute `external-ui` is preserved verbatim.
    let abs = dir.path().join("custom-ui");
    let raw_abs: meow_config::raw::RawConfig = serde_saphyr::from_str(&format!(
        "external-ui: {}\nexternal-ui-name: yacd\n",
        abs.display()
    ))
    .unwrap();
    let cfg_abs = meow_config::build_config(raw_abs, Some(dir.path()))
        .await
        .unwrap();
    assert_eq!(cfg_abs.api.external_ui, Some(abs));
    assert_eq!(cfg_abs.api.external_ui_name.as_deref(), Some("yacd"));
}

#[tokio::test]
async fn openwrt_default_config_validates_and_binds_loopback_controller() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../openwrt/meow/files/config.yaml");
    let content = std::fs::read_to_string(&path).expect("read openwrt/meow/files/config.yaml");
    let raw: meow_config::raw::RawConfig =
        serde_saphyr::from_str(&content).expect("parse openwrt config.yaml");
    assert_eq!(raw.external_controller.as_deref(), Some("127.0.0.1:9090"));
    let dns = raw.dns.as_ref().expect("openwrt config must declare dns");
    let filter = dns
        .fake_ip_filter
        .as_ref()
        .expect("openwrt config must ship default fake-ip-filter");
    for expected in [
        "localhost",
        "+.localhost",
        "+.local",
        "+.lan",
        "+.home.arpa",
    ] {
        assert!(
            filter.iter().any(|entry| entry == expected),
            "missing {expected} in openwrt fake-ip-filter: {filter:?}"
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let cfg = meow_config::build_config(raw, Some(dir.path()))
        .await
        .expect("openwrt default config must pass offline config build");
    assert_eq!(
        cfg.api.external_controller,
        Some("127.0.0.1:9090".parse().unwrap())
    );
}

#[tokio::test]
async fn listener_client_acl_rejected_on_tun_and_accepted_on_tproxy_and_socket() {
    for acl_key in ["client-allowed-ips", "client-disallowed-ips"] {
        let yaml = format!(
            "listeners:\n  - name: l1\n    type: tun\n    {acl_key}:\n      - 192.168.1.0/24\n"
        );
        let err = match meow_config::load_config_from_str(&yaml).await {
            Ok(_) => panic!("expected tun with {acl_key} to fail config validation"),
            Err(e) => e.to_string(),
        };
        assert!(
            err.contains("supported only on socket listeners"),
            "unexpected error for tun {acl_key}: {err}"
        );
    }

    let ok_yaml = r#"
listeners:
  - name: m1
    type: mixed
    port: 17890
    disallow-private: true
    client-allowed-ips:
      - 127.0.0.0/8
    client-disallowed-ips:
      - 127.0.0.2/32
  - name: tp1
    type: tproxy
    port: 17893
    firewall: false
    client-allowed-ips:
      - 192.168.1.0/24
  - name: rd1
    type: redir
    port: 17894
    client-disallowed-ips:
      - 192.168.1.99/32
"#;
    let cfg = meow_config::load_config_from_str(ok_yaml)
        .await
        .expect("socket and tproxy/redir listeners with client ACL and disallow-private must load");
    assert_eq!(cfg.listeners.named.len(), 3);
    let nl = &cfg.listeners.named[0];
    assert!(nl
        .route_override
        .as_ref()
        .is_some_and(|ov| ov.disallow_private));
    let acl = nl.client_acl.as_ref().expect("mixed client_acl resolved");
    assert!(acl.allows("127.0.0.1".parse().unwrap()));
    assert!(!acl.allows("127.0.0.2".parse().unwrap()));
    assert!(!acl.allows("192.168.1.10".parse().unwrap()));

    let tp_acl = cfg.listeners.named[1]
        .client_acl
        .as_ref()
        .expect("tproxy client_acl resolved");
    assert!(tp_acl.allows("192.168.1.10".parse().unwrap()));
    assert!(!tp_acl.allows("10.0.0.1".parse().unwrap()));

    let rd_acl = cfg.listeners.named[2]
        .client_acl
        .as_ref()
        .expect("redir client_acl resolved");
    assert!(rd_acl.allows("192.168.1.10".parse().unwrap()));
    assert!(!rd_acl.allows("192.168.1.99".parse().unwrap()));
}

#[tokio::test]
async fn omitted_and_disabled_dns_use_system_resolver_and_keep_dns_outbound_servfail() {
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use meow_common::Metadata;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::str::FromStr;

    let omitted_yaml = r#"
ipv6: false
hosts:
  pinned.test: 192.0.2.88
  alias.test: pinned.test
proxies:
  - name: dns-out
    type: dns
rules:
  - MATCH,DIRECT
"#;
    let disabled_yaml = r#"
ipv6: false
hosts:
  pinned.test: 192.0.2.88
  alias.test: pinned.test
dns:
  enable: false
  use-hosts: true
proxies:
  - name: dns-out
    type: dns
rules:
  - MATCH,DIRECT
"#;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    for yaml in [omitted_yaml, disabled_yaml] {
        let cfg = meow_config::load_config_from_str(yaml)
            .await
            .expect("config without enabled dns must load");
        assert!(!cfg.dns.enabled);
        assert!(!cfg.dns.resolver_slot.read().enabled);
        assert_eq!(
            cfg.dns.resolver.resolve_ips("pinned.test").await.unwrap(),
            Some(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))])
        );
        assert_eq!(
            cfg.dns.resolver.resolve_ips("alias.test").await.unwrap(),
            Some(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))])
        );
        assert_eq!(
            cfg.dns.resolver.resolve_ips("localhost").await.unwrap(),
            Some(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        );

        let direct = cfg.proxies.get("DIRECT").expect("built-in DIRECT");
        let dial_meta = Metadata {
            host: "localhost".into(),
            dst_port: port,
            ..Default::default()
        };
        let (dial_res, accept_res) = tokio::join!(direct.dial_tcp(&dial_meta), listener.accept());
        let _stream = dial_res.expect("built-in DIRECT must dial localhost via OS DNS");
        let _accepted = accept_res.expect("loopback listener must accept");

        // `type: dns` outbound must continue returning SERVFAIL when `dns.enable` is false.
        let dns_out = cfg.proxies.get("dns-out").expect("dns-out proxy");
        let pkt = dns_out
            .dial_udp(&Metadata {
                host: "198.51.100.53".into(),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))),
                dst_port: 53,
                network: meow_common::Network::Udp,
                ..Default::default()
            })
            .await
            .expect("dns-out UDP session");
        let mut req = Message::new(0x1234, MessageType::Query, OpCode::Query);
        req.add_query(Query::query(
            Name::from_str("example.com.").unwrap(),
            RecordType::A,
        ));
        let wire = req.to_vec().unwrap();
        let dst: SocketAddr = "198.51.100.53:53".parse().unwrap();
        pkt.write_packet(&wire, &dst).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = pkt.read_packet(&mut buf).await.unwrap();
        let resp = Message::from_vec(&buf[..n]).unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::ServFail);
    }
}
