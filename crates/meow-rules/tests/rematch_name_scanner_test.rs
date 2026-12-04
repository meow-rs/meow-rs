//! Issue #1062 review regression tests: the `REMATCH-NAME` type-position
//! scanner must treat comma-protected regex payloads as opaque expression
//! text, and parser reason strings must bound the input they echo.

use meow_rules::{line_mentions_rematch_name, parse_rule, ParserContext};

/// The probe-confirmed false positive: `(` after a comma deep inside a
/// comma-protected pattern is expression text, never a predicate boundary
/// — otherwise an ordinary invalid-regex skip escalates into the
/// structural always-fatal rematch class.
#[test]
fn scanner_skips_regex_payload_regions() {
    for line in [
        "DOMAIN-REGEX,x,(REMATCH-NAME),(,DIRECT",
        "DOMAIN-REGEX,x,(REMATCH-NAME),(y),DIRECT",
        "PROCESS-NAME-REGEX,a,(REMATCH-NAME),b,DIRECT",
        "PROCESS-PATH-REGEX,(REMATCH-NAME),(,DIRECT",
        // The same opacity inside a logic-group leg.
        "AND,((DOMAIN-REGEX,x,(REMATCH-NAME),y),(DOMAIN,z)),DIRECT",
        // A regex SUB-RULE condition leaf is opaque the same way.
        "SUB-RULE,(DOMAIN-REGEX,x,(REMATCH-NAME),y),blk",
    ] {
        assert!(!line_mentions_rematch_name(line), "'{line}'");
    }
}

/// Genuine rematch predicates must still report — next to regex payload
/// text, inside infix conditions, and in malformed structure the scan
/// fails open toward detection.
#[test]
fn scanner_still_detects_real_rematch_positions() {
    for line in [
        "REMATCH-NAME,stage1,REJECT",
        "AND,((REMATCH-NAME,a),(DOMAIN,x)),REJECT",
        "AND,((DOMAIN-REGEX,x,y),(REMATCH-NAME,z)),DIRECT",
        "AND,((DOMAIN-REGEX,x,(y),z),(REMATCH-NAME,z)),DIRECT",
        "SUB-RULE,(REMATCH-NAME,a),blk",
        "SUB-RULE,(AND,(REMATCH-NAME,a),(DOMAIN,x)),blk",
        "SUB-RULE,((DOMAIN-REGEX,x,y)&(REMATCH-NAME,z)),blk",
        // Malformed structure still fails open toward detection.
        "AND,((REMATCH-NAME,a",
        "AND,((DOMAIN,x),(REMATCH-NAME,a",
    ] {
        assert!(line_mentions_rematch_name(line), "'{line}'");
    }
}

/// Parser reason strings are operator/API diagnostics: a pathological
/// scalar must not echo whole kilobytes into them, and a bare `MATCH`
/// reports the grammar's arity instead of the unspecific "invalid rule".
#[test]
fn parse_errors_bound_input_excerpts() {
    let ctx = ParserContext::empty();

    // An unclosed regex group at the end of a 4KiB pattern: the compile
    // error reason must not carry the whole pattern back.
    let long_err = format!("DOMAIN-REGEX,{}(,DIRECT", "a".repeat(4096));
    let err = parse_rule(&long_err, &ctx)
        .err()
        .expect("input must fail to parse");
    assert!(err.len() < 512, "error echo is bounded: {}", err.len());

    // The arity reasons carry the excerpted line, truncated and marked.
    let long_single = "x".repeat(4096);
    let err = parse_rule(&long_single, &ctx)
        .err()
        .expect("input must fail to parse");
    assert!(err.len() < 512, "single-token echo bounded: {}", err.len());
    assert!(err.contains('…'), "truncation is marked: {err}");

    let err = parse_rule("MATCH", &ctx)
        .err()
        .expect("input must fail to parse");
    assert!(err.contains("target"), "arity form expected: {err}");
    assert!(err.contains("MATCH"), "names the type: {err}");

    let err = parse_rule("DOMAIN,x", &ctx)
        .err()
        .expect("input must fail to parse");
    assert!(
        err.contains("rule needs at least 3 parts"),
        "keeps the arity shape: {err}"
    );
    assert!(
        err.contains("DOMAIN,x"),
        "short input is not truncated: {err}"
    );
}
