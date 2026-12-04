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

/// Issue #1062 cycle-2 probes: a bare `REMATCH-NAME` head — no trailing
/// comma, no payload — is still a type-position reference. A conditional
/// predicate abbreviated to just the type token is malformed rematch
/// grammar, never data, so the always-fatal gate must see it.
#[test]
fn scanner_detects_bare_rematch_heads() {
    for line in [
        // The cond atom is the bare type token — malformed (a real leaf
        // needs `,payload`), but still a rematch predicate position.
        "SUB-RULE,(REMATCH-NAME),blk",
        "SUB-RULE,((DOMAIN,x)&(REMATCH-NAME)),blk",
        // A logic leg abbreviated to the bare token, well-formed or
        // unbalanced, is the same malformed predicate.
        "AND,((REMATCH-NAME),(DOMAIN,x)),REJECT",
        "AND,((REMATCH-NAME",
    ] {
        assert!(line_mentions_rematch_name(line), "'{line}'");
    }
    // The parenthesised *plain block name* form is not a condition — a
    // block literally named `REMATCH-NAME` is a legal reference, not a
    // malformed predicate.
    assert!(!line_mentions_rematch_name("SUB-RULE,(REMATCH-NAME)"));
}

/// Issue #1062 cycle-2 probes: malformed logic payload text must itself
/// be rescanned as a type position, not just mined for nested balanced
/// groups — a single-parenthesised `AND` payload is malformed grammar,
/// and the rematch leg inside it must still reach the fatal gate.
#[test]
fn scanner_rescans_malformed_payload_text() {
    for line in [
        // Single-parenthesised payload: the legs are not `((r),(r))`
        // groups, so the structure extraction fails — the bare text
        // still opens with the rematch type token.
        "AND,(REMATCH-NAME,a),DIRECT",
        "AND,(REMATCH-NAME,a",
        "OR,(REMATCH-NAME,x,y),REJECT",
        // The same shape under a SUB-RULE condition head.
        "SUB-RULE,(AND,(REMATCH-NAME,a)),blk",
    ] {
        assert!(line_mentions_rematch_name(line), "'{line}'");
    }
}

/// The rescan must not turn payload text into structure: a malformed
/// fragment whose head is a non-rematch token — regex types included —
/// keeps the whole region opaque, and a `REMATCH-NAME` after a comma is
/// data as everywhere else.
#[test]
fn scanner_rescan_keeps_non_rematch_heads_opaque() {
    for line in [
        // Malformed regex-legged fragments: the regex head makes the
        // rest expression text even when the structure is broken.
        "AND,(DOMAIN-REGEX,x,(REMATCH-NAME),y",
        "AND,(DOMAIN-REGEX,REMATCH-NAME",
        // A garbage head is not a type — text after its comma is data.
        "AND,(x,REMATCH-NAME),DIRECT",
    ] {
        assert!(!line_mentions_rematch_name(line), "'{line}'");
    }
}

/// Issue #1062 final-review: the scanner's depth budget must count one
/// level per nested rule exactly like the parser's 64-cap — spending two
/// per logic wrapper let a 33-deep wrapped `REMATCH-NAME` escape the
/// always-fatal gate while the parser still accepts the line. The probe
/// must be detected at every depth the parser accepts, and deeply nested
/// legitimate logic carrying `REMATCH-NAME` as payload *data* near the
/// parser limit must not false-positive.
#[test]
fn scanner_depth_budget_matches_parser_nesting() {
    // Wrap `inner` in `depth` nested `AND,((…)),DIRECT` logic layers.
    let wrap = |inner: &str, depth: usize| {
        let mut line = inner.to_string();
        for _ in 0..depth {
            line = format!("AND,(({line}),(DOMAIN,x)),DIRECT");
        }
        line
    };

    // The parser accepts a leaf inside 64 nested logic wrappers (the
    // innermost AND node sits at depth 63 — the deepest a logic node may
    // occupy — and its leaf legs at 64); the scanner must detect the
    // rematch leg at every depth up to there — 33 was the escaping probe,
    // so sweep a band around and above it.
    for depth in [1, 32, 33, 40, 62, 64] {
        let line = wrap("REMATCH-NAME,stage1", depth);
        assert!(
            line_mentions_rematch_name(&line),
            "rematch leg inside {depth} wrappers must be detected"
        );
    }

    // Past the parser's own limit the line can never build, so detection
    // is moot — but the scan must terminate rather than overflow.
    let deep = wrap("REMATCH-NAME,stage1", 300);
    let _ = line_mentions_rematch_name(&deep);

    // Deeply nested legitimate logic with REMATCH-NAME as payload *data*
    // (after a comma — a DOMAIN-KEYWORD needle, not a type position) near
    // the parser limit must not report.
    for depth in [33, 62] {
        let line = wrap("DOMAIN-KEYWORD,REMATCH-NAME", depth);
        assert!(
            !line_mentions_rematch_name(&line),
            "payload data inside {depth} wrappers is never a type position"
        );
    }

    // And legitimate deep logic without any rematch token still scans
    // clean — the fix must not turn depth alone into a positive.
    let legit = wrap("DOMAIN,x", 62);
    assert!(!line_mentions_rematch_name(&legit));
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
