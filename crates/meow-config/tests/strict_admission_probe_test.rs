//! Issue #1062 review probes expressed against the public API only, so the
//! same file demonstrates the red state on the pre-fix implementation:
//!
//! * F1 — `validate_rule_admission_candidate` must not register a stand-in
//!   http provider whose `proxy:` cannot resolve against the candidate's
//!   own proxies/groups; the real loader drops it leniently and boot then
//!   fails the referencing `RULE-SET` as an unknown provider.
//! * F3 — subscription leniency must never transfer onto an ambiguous
//!   operator/feed duplicate string.

use meow_config::raw::RawConfig;

fn raw(yaml: &str) -> RawConfig {
    serde_saphyr::from_str(yaml).unwrap()
}

#[test]
fn f1_unresolvable_download_proxy_must_not_register_provider() {
    let document = raw(
        "rule-providers:\n  remote:\n    type: http\n    behavior: classical\n    url: http://127.0.0.1/feed.txt\n    proxy: no-such-proxy\nrules:\n  - RULE-SET,remote,DIRECT\n",
    );
    let err = match meow_config::validate_rule_admission_candidate(&document, None) {
        Ok(()) => panic!("an unresolvable download-proxy name must not register the provider"),
        Err(err) => err,
    };
    assert!(
        format!("{err:#}").contains("unknown rule-provider 'remote'"),
        "unexpected: {err:#}"
    );

    // A declared leaf target keeps the provider resolvable.
    let document = raw(
        "proxies:\n  - {name: leaf, type: direct}\nrule-providers:\n  remote:\n    type: http\n    behavior: classical\n    url: http://127.0.0.1/feed.txt\n    proxy: leaf\nrules:\n  - RULE-SET,remote,DIRECT\n",
    );
    assert!(
        meow_config::validate_rule_admission_candidate(&document, None).is_ok(),
        "a declared download-proxy target resolves"
    );
}

#[test]
fn f3_subscription_leniency_never_covers_operator_duplicates() {
    let mut document = raw(
        "subscriptions:\n  - name: feed\n    url: https://example.com/feed.yaml\n    applied-rules:\n      - NOSUCHRULE,remote,DIRECT\nrules:\n  - NOSUCHRULE,remote,DIRECT\n  - MATCH,DIRECT\n",
    );
    assert!(
        meow_config::rebuild_from_raw(&document).is_ok(),
        "claim-covered feed copy stays lenient"
    );

    // The operator duplicates the feed rule verbatim: one claim, two
    // physical copies — attribution is ambiguous and leniency must be
    // withheld rather than laundered onto an operator copy.
    document
        .rules
        .as_mut()
        .unwrap()
        .insert(0, "NOSUCHRULE,remote,DIRECT".into());
    assert!(
        meow_config::rebuild_from_raw(&document).is_err(),
        "an ambiguously-owned copy must strict-check"
    );
}
