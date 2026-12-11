use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use meow_common::{Rule, RuleType};
use meow_rules::{parse_rule_flags, ParserContext, RuleSet, RuleSetRule};
use tracing::warn;

use crate::sub_rules_parser::{build_sub_rule_rule, parse_sub_rule_reference, SubRuleBlocks};

pub(crate) fn quote_config_item(item: &str) -> String {
    const MAX_ITEM_BYTES: usize = 160;
    if item.len() <= MAX_ITEM_BYTES {
        return format!("{item:?}");
    }
    let mut end = MAX_ITEM_BYTES;
    while !item.is_char_boundary(end) {
        end -= 1;
    }
    format!("{:?}", format!("{}…", &item[..end]))
}

pub(crate) fn input_excerpt(text: &str) -> String {
    truncate_excerpt(text, 120)
}

pub(crate) fn diagnostic_source_component(text: &str) -> String {
    truncate_excerpt(text, 240)
}

fn truncate_excerpt(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

pub(crate) fn rule_item_error(source: &str, index: usize, item: &str, reason: &str) -> String {
    const MAX_REASON_BYTES: usize = 2048;
    const MAX_SOURCE_BYTES: usize = 640;
    let bounded_source = truncate_excerpt(source, MAX_SOURCE_BYTES);
    let bounded_reason = truncate_excerpt(reason, MAX_REASON_BYTES);
    format!(
        "{bounded_source} item {}: {}: {bounded_reason}",
        index + 1,
        quote_config_item(item)
    )
}

pub fn parse_rules(
    raw_rules: &[String],
    ctx: &ParserContext,
    strict: bool,
) -> Result<Vec<Box<dyn Rule>>, anyhow::Error> {
    parse_rules_with_providers(raw_rules, &HashMap::new(), ctx, strict)
}

pub fn parse_rules_with_providers(
    raw_rules: &[String],
    providers: &HashMap<String, Arc<dyn RuleSet>>,
    ctx: &ParserContext,
    strict: bool,
) -> Result<Vec<Box<dyn Rule>>, anyhow::Error> {
    parse_rules_full(raw_rules, providers, ctx, &HashMap::new(), strict)
}

pub fn parse_rules_full(
    raw_rules: &[String],
    providers: &HashMap<String, Arc<dyn RuleSet>>,
    ctx: &ParserContext,
    sub_rules: &SubRuleBlocks,
    strict: bool,
) -> Result<Vec<Box<dyn Rule>>, anyhow::Error> {
    parse_rules_full_with_lenient_items(raw_rules, providers, ctx, sub_rules, strict, strict, None)
}

#[allow(
    clippy::too_many_arguments,
    reason = "the parser needs every routing namespace"
)]
pub(crate) fn parse_rules_full_with_lenient_items(
    raw_rules: &[String],
    providers: &HashMap<String, Arc<dyn RuleSet>>,
    ctx: &ParserContext,
    sub_rules: &SubRuleBlocks,
    strict: bool,
    dead_strict: bool,
    lenient_items: Option<&HashSet<usize>>,
) -> Result<Vec<Box<dyn Rule>>, anyhow::Error> {
    let mut rules: Vec<Box<dyn Rule>> = Vec::new();
    for (index, raw_line) in raw_rules.iter().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let is_lenient_item = lenient_items.is_some_and(|items| items.contains(&index));
        let item_strict = strict && !is_lenient_item;
        let item_dead_strict = dead_strict && !is_lenient_item;
        match parse_one_rule_or_subrule(line, providers, ctx, sub_rules) {
            Ok(rule) => {
                if let Some(defect) =
                    domain_payload_defect_for_policy(rule.as_ref(), item_strict, item_dead_strict)
                {
                    let message = rule_item_error("rules", index, line, defect.reason());
                    if defect.should_reject(item_strict, item_dead_strict) {
                        return Err(anyhow::anyhow!("{message}"));
                    }
                    warn!("{message}");
                }
                rules.push(rule);
            }
            Err(e) => {
                // Malformed REMATCH-NAME always fails closed so a broken rematch gate never routes through a fallback rule.
                if meow_rules::line_mentions_rematch_name(line) {
                    return Err(anyhow::anyhow!(
                        "{}",
                        rule_item_error(
                            "rules",
                            index,
                            line,
                            &format!("malformed REMATCH-NAME predicate: {e}"),
                        )
                    ));
                }
                if item_strict {
                    return Err(anyhow::anyhow!(
                        "{}",
                        rule_item_error("rules", index, line, e.as_str())
                    ));
                }
                warn!("Failed to parse rule '{}': {}", line, e);
            }
        }
    }
    Ok(rules)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DomainPayloadDefect {
    EmptyPayload(&'static str),
    Dead(&'static str),
}

impl DomainPayloadDefect {
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::EmptyPayload(reason) | Self::Dead(reason) => reason,
        }
    }

    pub(crate) const fn should_reject(self, rule_strict: bool, dead_strict: bool) -> bool {
        match self {
            Self::EmptyPayload(_) => rule_strict,
            Self::Dead(_) => dead_strict,
        }
    }
}

#[cfg(test)]
pub(crate) fn domain_payload_defect(rule: &dyn Rule) -> Option<DomainPayloadDefect> {
    domain_payload_defect_inner(rule, false)
}

pub(crate) fn domain_payload_defect_for_policy(
    rule: &dyn Rule,
    rule_strict: bool,
    dead_strict: bool,
) -> Option<DomainPayloadDefect> {
    // Under omitted `strict`, surface an `EmptyPayload` leg ahead of an earlier warn-only `Dead` leg.
    domain_payload_defect_inner(rule, rule_strict && !dead_strict)
}

fn first_leg_defect(legs: &[Box<dyn Rule>], prioritize_empty: bool) -> Option<DomainPayloadDefect> {
    let mut first_dead = None;
    for leg in legs {
        match domain_payload_defect_inner(leg.as_ref(), prioritize_empty) {
            Some(defect @ DomainPayloadDefect::EmptyPayload(_)) => return Some(defect),
            Some(defect @ DomainPayloadDefect::Dead(_)) => {
                if prioritize_empty {
                    if first_dead.is_none() {
                        first_dead = Some(defect);
                    }
                } else {
                    return Some(defect);
                }
            }
            None => {}
        }
    }
    first_dead
}

fn domain_payload_defect_inner(
    rule: &dyn Rule,
    prioritize_empty: bool,
) -> Option<DomainPayloadDefect> {
    use meow_rules::logic::{AndRule, NotRule, OrRule};
    if let Some(any) = rule.as_any() {
        if let Some(and) = any.downcast_ref::<AndRule>() {
            return first_leg_defect(and.sub_rules(), prioritize_empty);
        }
        if let Some(or) = any.downcast_ref::<OrRule>() {
            return first_leg_defect(or.sub_rules(), prioritize_empty);
        }
        if let Some(not) = any.downcast_ref::<NotRule>() {
            return domain_payload_defect_inner(not.inner(), prioritize_empty);
        }
        if let Some(sub) = any.downcast_ref::<meow_rules::sub_rule::SubRuleRule>() {
            return sub
                .cond()
                .and_then(|cond| domain_payload_defect_inner(cond, prioritize_empty));
        }
    }
    let rule_type = rule.rule_type();
    if rule.payload().is_empty() {
        match rule_type {
            RuleType::Domain | RuleType::DomainSuffix => {
                return Some(DomainPayloadDefect::EmptyPayload(
                    "an empty payload — `rule_host()` is empty on host-less flows, so the rule \
                     silently matches every IP-literal destination; use 'IP-CIDR' or 'MATCH' \
                     to catch those",
                ));
            }
            RuleType::DomainKeyword => {
                return Some(DomainPayloadDefect::EmptyPayload(
                    "an empty DOMAIN-KEYWORD payload — `contains(\"\")` is always true, so the \
                     rule silently matches every flow; use 'MATCH' to catch all",
                ));
            }
            RuleType::DomainRegex => {
                return Some(DomainPayloadDefect::EmptyPayload(
                    "an empty DOMAIN-REGEX payload — the zero-width pattern matches every flow; \
                     use 'MATCH' to catch all",
                ));
            }
            RuleType::DomainWildcard => {
                return Some(DomainPayloadDefect::EmptyPayload(
                    "a dead domain payload — it can never match a normalized host",
                ));
            }
            _ => {}
        }
    }
    let dead = match rule_type {
        RuleType::Domain => meow_rules::domain_exact_payload_is_dead(rule.payload()),
        RuleType::DomainSuffix => meow_rules::domain_rule_payload_is_dead(rule.payload()),
        RuleType::DomainWildcard => meow_rules::domain_wildcard_payload_is_dead(rule.payload()),
        RuleType::DomainKeyword => meow_rules::domain_keyword_payload_is_dead(rule.payload()),
        _ => false,
    };
    dead.then_some(DomainPayloadDefect::Dead(
        "a dead domain payload — it can never match a normalized host",
    ))
}

pub fn parse_one_rule_or_subrule(
    line: &str,
    providers: &HashMap<String, Arc<dyn RuleSet>>,
    ctx: &ParserContext,
    sub_rules: &SubRuleBlocks,
) -> Result<Box<dyn Rule>, String> {
    if let Some(result) = try_parse_rule_set(line, providers) {
        return result;
    }
    match parse_sub_rule_reference(line) {
        Err(e) => return Err(e),
        Ok(Some(reference)) => return build_sub_rule_rule(&reference, providers, ctx, sub_rules),
        Ok(None) => {}
    }
    meow_rules::parse_rule_with_rule_sets(line, ctx, providers)
}

fn try_parse_rule_set(
    line: &str,
    providers: &HashMap<String, Arc<dyn RuleSet>>,
) -> Option<Result<Box<dyn Rule>, String>> {
    let parts: Vec<&str> = line.splitn(4, ',').map(str::trim).collect();
    if parts.first().copied() != Some("RULE-SET") {
        return None;
    }
    if parts.len() < 3 {
        return Some(Err("RULE-SET needs <name>,<adapter>".into()));
    }
    let name = parts[1];
    let adapter = parts[2];
    let flags = parse_rule_flags(parts.get(3).copied());

    let Some(set) = providers.get(name) else {
        return Some(Err(format!(
            "unknown rule-provider '{}'",
            input_excerpt(name)
        )));
    };

    Some(Ok(Box::new(RuleSetRule::new(
        name,
        Arc::clone(set),
        adapter,
        flags,
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::Metadata;
    use meow_rules::{build_rule_set, RuleSetBehavior};

    fn providers() -> HashMap<String, Arc<dyn RuleSet>> {
        let mut map = HashMap::new();
        let ips: Arc<dyn RuleSet> = Arc::from(build_rule_set(
            RuleSetBehavior::IpCidr,
            &["192.0.2.0/24".to_string()],
            &ParserContext::default(),
        ));
        map.insert("ips".to_string(), ips);
        let doms: Arc<dyn RuleSet> = Arc::from(build_rule_set(
            RuleSetBehavior::Domain,
            &["example.com".to_string()],
            &ParserContext::default(),
        ));
        map.insert("doms".to_string(), doms);
        map
    }

    #[test]
    fn rule_set_unknown_provider_echoes_bounded() {
        let huge = "x".repeat(16 * 1024);
        let raw = vec![format!("RULE-SET,{huge},DIRECT")];
        let err = parse_rules(&raw, &ParserContext::default(), true)
            .err()
            .expect("an unknown provider must reject under strict");
        let msg = err.to_string();
        assert!(
            msg.len() < 1024,
            "the diagnostic stays bounded, got {} bytes",
            msg.len()
        );
        assert!(
            msg.contains("unknown rule-provider '"),
            "the reason kind survives: {msg}"
        );
        assert!(
            msg.contains('…'),
            "the echoed name is truncation-marked: {msg}"
        );
        assert!(!msg.contains(&huge), "the full input is never echoed");

        let err = parse_rules(
            &["RULE-SET,nope,DIRECT".to_string()],
            &ParserContext::default(),
            true,
        )
        .err()
        .unwrap();
        assert!(
            err.to_string().contains("unknown rule-provider 'nope'"),
            "{err}"
        );
    }

    #[test]
    fn quote_config_item_escapes_and_bounds_the_echo() {
        assert_eq!(quote_config_item("a\nb\"c"), "\"a\\nb\\\"c\"");

        let long = format!("{}é", "x".repeat(200));
        let quoted = quote_config_item(&long);
        assert!(quoted.starts_with("\"xxx"), "{quoted}");
        assert!(quoted.ends_with("…\""), "{quoted}");
        assert!(quoted.len() < 180, "{quoted}");
    }

    #[test]
    fn rule_item_error_marks_backstop_truncation() {
        let reason = "r".repeat(2100);
        let msg = rule_item_error("rules", 0, "MATCH", &reason);
        assert!(msg.len() < 2400, "bounded output, got {} bytes", msg.len());
        assert!(msg.ends_with('…'), "reason truncation is marked: {msg}");
        assert!(!msg.contains(&reason), "the full input is never echoed");

        let source = format!("rules '{}'", "s".repeat(1024));
        let msg = rule_item_error(&source, 0, "MATCH", "bad");
        assert!(msg.contains('…'), "source truncation is marked: {msg}");
        assert!(msg.ends_with("bad"), "the reason survives: {msg}");
    }

    #[test]
    fn sub_rule_rejects_trailing_fields() {
        use crate::sub_rules_parser::SubRuleBlocks;
        let providers = providers();
        let sub_rules: SubRuleBlocks = HashMap::from([("blk".to_string(), Arc::new(Vec::new()))]);

        for line in [
            "SUB-RULE,blk",
            "SUB-RULE,(DOMAIN,a),blk",
            "SUB-RULE,(DOMAIN,a),blk,REJECT",
            "SUB-RULE,((DOMAIN,a)&(DOMAIN-SUFFIX,b)),blk",
            "SUB-RULE,(!(DOMAIN,b)|(DOMAIN-KEYWORD,u)),blk,DIRECT",
            "SUB-RULE,(PROCESS-NAME,x),blk",
            "SUB-RULE,(IP-CIDR,10.0.0.0/8),blk",
            "SUB-RULE,(NETWORK,tcp),blk",
        ] {
            let ok =
                parse_one_rule_or_subrule(line, &providers, &ParserContext::default(), &sub_rules);
            let rule = ok.unwrap_or_else(|e| panic!("{line}: must parse, got {e}"));
            assert_eq!(rule.payload(), &line[9..], "{line}: /rules payload");
        }

        for (line, needle) in [
            ("SUB-RULE,blk,junk", "trailing"),
            ("SUB-RULE,blk,", "trailing"),
            ("SUB-RULE,(DOMAIN,a),blk,junk,extra", "too many fields"),
            ("SUB-RULE,(DOMAIN,a,blk", "unbalanced"),
            ("SUB-RULE,DOMAIN,blk", "trailing"),
            ("SUB-RULE,(AND,(DOMAIN,a),(DOMAIN,b)),blk", "expected '('"),
            ("SUB-RULE,(GEOIP,CN),blk", "GeoIP database"),
            ("SUB-RULE,(MATCH,x),blk", "not allowed as a condition leaf"),
            (
                "SUB-RULE,(SUB-RULE,inner),blk",
                "not allowed as a condition leaf",
            ),
        ] {
            let err =
                parse_one_rule_or_subrule(line, &providers, &ParserContext::default(), &sub_rules)
                    .err()
                    .expect("malformed reference must be rejected");
            assert!(err.contains(needle), "{line}: unexpected error {err}");
        }
    }

    #[test]
    fn regex_payload_paren_does_not_trip_the_rematch_gate() {
        let ctx = ParserContext::default();
        let raw = vec![
            "DOMAIN-REGEX,x(REMATCH-NAME".to_string(),
            "MATCH,DIRECT".to_string(),
        ];

        let rules =
            parse_rules(&raw, &ctx, false).expect("lenient mode warn-skips the unparseable line");
        assert_eq!(rules.len(), 1, "only MATCH survives the skipped line");

        let err = parse_rules(&raw, &ctx, true).err().unwrap();
        assert!(
            !err.to_string().contains("malformed REMATCH-NAME predicate"),
            "strict must report the generic parse failure, got: {err}"
        );
    }

    #[test]
    fn dead_domain_payload_inside_cond_warns() {
        use crate::sub_rules_parser::SubRuleBlocks;
        let providers = providers();
        let sub_rules: SubRuleBlocks = HashMap::from([("blk".to_string(), Arc::new(Vec::new()))]);
        let rule = parse_one_rule_or_subrule(
            "SUB-RULE,(DOMAIN,a..b),blk",
            &providers,
            &ParserContext::default(),
            &sub_rules,
        )
        .expect("conditional reference must parse");
        let defect = domain_payload_defect(rule.as_ref());
        assert!(
            matches!(defect, Some(DomainPayloadDefect::Dead(_))),
            "the dead cond leaf must be flagged, got: {defect:?}"
        );
    }

    #[test]
    fn dead_domain_rule_payload_warns_lenient_errors_strict() {
        use crate::test_support::WarnCapture;
        let ctx = ParserContext::default();
        for line in [
            "DOMAIN,a..b,REJECT",
            "DOMAIN-SUFFIX,a..b,REJECT",
            "DOMAIN,x.com.,REJECT",
            "DOMAIN-SUFFIX,x.com.,REJECT",
            "DOMAIN,.,REJECT",
            "DOMAIN,*.x.com,REJECT",
            "DOMAIN-SUFFIX,+.x.com,REJECT",
            "DOMAIN,a.*.b,REJECT",
            "DOMAIN-SUFFIX,.x.com,REJECT",
            "DOMAIN,.x.com,REJECT",
            "DOMAIN,a?b,REJECT",
            "DOMAIN-SUFFIX,a@b,REJECT",
            "DOMAIN,bücher.example,REJECT",
            "DOMAIN,2130706433,REJECT",
            "DOMAIN,0177.0.0.1,REJECT",
            "DOMAIN,123.456,REJECT",
            "DOMAIN-WILDCARD,*.foo.,REJECT",
            "DOMAIN-WILDCARD,a..b,REJECT",
            "DOMAIN-WILDCARD,foo.,REJECT",
            "DOMAIN-WILDCARD,+.wild.example,REJECT",
            "DOMAIN-WILDCARD,a?b,REJECT",
            "DOMAIN-WILDCARD,,REJECT",
            "DOMAIN-KEYWORD,a..b,REJECT",
            "DOMAIN-KEYWORD,x+y,REJECT",
            "DOMAIN-KEYWORD,foo?bar,REJECT",
            "DOMAIN-KEYWORD,foo*bar,REJECT",
            "DOMAIN-KEYWORD,a/b,REJECT",
        ] {
            let raw = vec![line.to_string()];
            let cap = WarnCapture::start();
            let rules = parse_rules(&raw, &ctx, false).expect("lenient mode keeps the dead rule");
            let warns = cap.take();
            assert_eq!(rules.len(), 1, "{line}: lenient mode must keep the rule");
            assert!(
                warns.contains("dead domain payload") && warns.contains(line),
                "{line}: the dead payload must be surfaced, got: {warns}"
            );
            let err = parse_rules(&raw, &ctx, true)
                .err()
                .expect("strict mode must reject a dead domain payload");
            assert!(
                err.to_string().contains("dead domain payload"),
                "{line}: unexpected error {err}"
            );
        }
    }

    #[test]
    fn empty_domain_rule_payload_warns_host_less_match_lenient_errors_strict() {
        use crate::test_support::WarnCapture;
        let ctx = ParserContext::default();
        for (line, needle) in [
            ("DOMAIN,,REJECT", "IP-literal"),
            ("DOMAIN-SUFFIX,,REJECT", "IP-literal"),
            ("DOMAIN-REGEX,,REJECT", "matches every flow"),
        ] {
            let raw = vec![line.to_string()];
            let cap = WarnCapture::start();
            let rules = parse_rules(&raw, &ctx, false).expect("lenient mode keeps the rule");
            let warns = cap.take();
            assert_eq!(rules.len(), 1, "{line}: lenient mode must keep the rule");
            assert!(
                warns.contains(needle) && warns.contains(line),
                "{line}: the match-all defect must be surfaced, got: {warns}"
            );
            assert!(
                parse_rules(&raw, &ctx, true).is_err(),
                "{line}: strict mode must reject the empty payload"
            );
        }
    }

    #[test]
    fn empty_domain_keyword_payload_warns_match_all_lenient_errors_strict() {
        use crate::test_support::WarnCapture;
        let ctx = ParserContext::default();
        let raw = vec!["DOMAIN-KEYWORD,,REJECT".to_string()];
        let cap = WarnCapture::start();
        let rules = parse_rules(&raw, &ctx, false).expect("lenient mode keeps the rule");
        let warns = cap.take();
        assert_eq!(rules.len(), 1, "lenient mode must keep the rule");
        assert!(
            warns.contains("matches every flow") && warns.contains("DOMAIN-KEYWORD,,REJECT"),
            "the silent match-all must be surfaced, got: {warns}"
        );
        let err = parse_rules(&raw, &ctx, true)
            .err()
            .expect("strict mode must reject the empty keyword");
        assert!(
            err.to_string().contains("matches every flow"),
            "unexpected error {err}"
        );
    }

    #[test]
    fn dead_domain_payload_inside_logic_group_warns_lenient_errors_strict() {
        use crate::test_support::WarnCapture;
        let ctx = ParserContext::default();
        for line in [
            "AND,((DOMAIN,x.com.,DIRECT),(DST-PORT,9090)),REJECT",
            "OR,((DOMAIN-KEYWORD,x+y,DIRECT),(DST-PORT,443)),REJECT",
            "NOT,((DOMAIN,a..b,DIRECT)),REJECT",
            "AND,((OR,((DOMAIN,.x.com,DIRECT),(NETWORK,tcp))),(DST-PORT,80)),REJECT",
            "AND,((DST-PORT,9090),(DOMAIN-KEYWORD,a/b,DIRECT)),REJECT",
        ] {
            let raw = vec![line.to_string()];
            let cap = WarnCapture::start();
            let rules = parse_rules(&raw, &ctx, false).expect("lenient mode keeps the group");
            let warns = cap.take();
            assert_eq!(rules.len(), 1, "{line}: the group must still load");
            assert!(
                warns.contains("dead domain payload") && warns.contains(line),
                "{line}: the nested defect must be surfaced, got: {warns}"
            );
            assert!(
                parse_rules(&raw, &ctx, true).is_err(),
                "{line}: strict mode must reject the nested defect"
            );
        }
    }

    #[test]
    fn split_dead_strict_warns_dead_but_rejects_empty_payloads() {
        use crate::test_support::WarnCapture;
        let ctx = ParserContext::default();
        let providers = HashMap::new();
        let sub_rules = HashMap::new();

        let dead_lines = vec![
            "DOMAIN-SUFFIX,bücher.example,DIRECT".to_string(),
            "AND,((DOMAIN,bücher.example,DIRECT),(DST-PORT,443)),DIRECT".to_string(),
        ];
        let cap = WarnCapture::start();
        let rules = parse_rules_full_with_lenient_items(
            &dead_lines,
            &providers,
            &ctx,
            &sub_rules,
            true,
            false,
            None,
        )
        .expect("omitted-strict policy must warn and keep non-empty dead domain rules");
        let warns = cap.take();
        assert_eq!(rules.len(), 2);
        assert!(
            warns.contains("bücher.example") && warns.contains("dead domain payload"),
            "expected dead-domain warning, got: {warns}"
        );

        let mixed_lines = vec![
            "DOMAIN-SUFFIX,bücher.example,DIRECT".to_string(),
            "DOMAIN-KEYWORD,,REJECT".to_string(),
        ];
        let err = parse_rules_full_with_lenient_items(
            &mixed_lines,
            &providers,
            &ctx,
            &sub_rules,
            true,
            false,
            None,
        )
        .err()
        .expect("empty match-all after a dead domain rule must still reject");
        assert!(
            err.to_string().contains("matches every flow"),
            "unexpected error: {err}"
        );

        let mixed_or = meow_rules::logic::OrRule::new(
            vec![
                Box::new(meow_rules::domain::DomainRule::new(
                    "bücher.example",
                    "DIRECT",
                )),
                Box::new(meow_rules::domain_keyword::DomainKeywordRule::new(
                    "", "DIRECT",
                )),
            ],
            "REJECT",
        );
        assert!(matches!(
            domain_payload_defect_for_policy(&mixed_or, true, false),
            Some(DomainPayloadDefect::EmptyPayload(_))
        ));
    }

    #[test]
    fn live_domain_rule_payloads_load_in_strict_mode() {
        let ctx = ParserContext::default();
        let raw = vec![
            "DOMAIN,x.com,REJECT".to_string(),
            "DOMAIN-SUFFIX,example.com,PROXY".to_string(),
            "DOMAIN-WILDCARD,*.wild.example,DIRECT".to_string(),
            "DOMAIN-WILDCARD,a.*.b,DIRECT".to_string(),
            "DOMAIN-KEYWORD,foo.,DIRECT".to_string(),
            "DOMAIN-KEYWORD,.foo,DIRECT".to_string(),
            "DOMAIN-REGEX,^a\\.\\.b$,DIRECT".to_string(),
            "DOMAIN-REGEX,x.*$,DIRECT".to_string(),
            "DOMAIN,::1,REJECT".to_string(),
            "DOMAIN,[::1],REJECT".to_string(),
            "DOMAIN,_dmarc.example,REJECT".to_string(),
            "DOMAIN,xn--nxasmq6b.example,REJECT".to_string(),
            "DOMAIN-SUFFIX,3.4.5.6,REJECT".to_string(),
            "DOMAIN,10.0.0.1,REJECT".to_string(),
            "DOMAIN,0x7f000001,REJECT".to_string(),
            "DOMAIN-SUFFIX,2130706433,REJECT".to_string(),
            "DOMAIN-SUFFIX,0.0.1,REJECT".to_string(),
        ];
        let rules = parse_rules(&raw, &ctx, true).expect("live payloads must load");
        assert_eq!(rules.len(), 17);
    }

    #[test]
    fn rule_set_src_flag_matches_source_ip() {
        let providers = providers();
        let rule = parse_one_rule_or_subrule(
            "RULE-SET,ips,PROXY,src",
            &providers,
            &ParserContext::default(),
            &HashMap::new(),
        )
        .expect("RULE-SET,src must parse");

        let mut meta = Metadata {
            src_ip: Some("192.0.2.7".parse().unwrap()),
            dst_ip: Some("203.0.113.9".parse().unwrap()),
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&meta, &meow_common::RuleMatchHelper));

        meta.src_ip = Some("203.0.113.9".parse().unwrap());
        meta.dst_ip = Some("192.0.2.7".parse().unwrap());
        assert!(!rule.match_metadata(&meta, &meow_common::RuleMatchHelper));

        assert!(!rule.should_resolve_ip());
    }

    #[test]
    fn rule_set_src_and_no_resolve_flags_combine() {
        let providers = providers();
        let rule = parse_one_rule_or_subrule(
            "RULE-SET,ips,PROXY,no-resolve,src",
            &providers,
            &ParserContext::default(),
            &HashMap::new(),
        )
        .expect("combined flags must parse");
        let meta = Metadata {
            src_ip: Some("192.0.2.1".parse().unwrap()),
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&meta, &meow_common::RuleMatchHelper));
    }

    #[test]
    fn rule_set_without_src_matches_dst_ip() {
        let providers = providers();
        let rule = parse_one_rule_or_subrule(
            "RULE-SET,ips,PROXY,no-resolve",
            &providers,
            &ParserContext::default(),
            &HashMap::new(),
        )
        .expect("RULE-SET must parse");
        let meta = Metadata {
            dst_ip: Some("192.0.2.7".parse().unwrap()),
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&meta, &meow_common::RuleMatchHelper));
        assert!(!rule.should_resolve_ip());
    }

    #[test]
    fn rule_set_src_on_domain_provider_still_parses() {
        let providers = providers();
        let rule = parse_one_rule_or_subrule(
            "RULE-SET,doms,PROXY,src",
            &providers,
            &ParserContext::default(),
            &HashMap::new(),
        )
        .expect("src on a domain set parses (warned, not fatal)");
        let meta = Metadata {
            host: "example.com".into(),
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&meta, &meow_common::RuleMatchHelper));
    }

    #[test]
    fn rule_set_src_flag_swaps_tuple_for_classical_provider() {
        let mut providers = HashMap::new();
        let classical: Arc<dyn RuleSet> = Arc::from(build_rule_set(
            RuleSetBehavior::Classical,
            &[
                "IP-CIDR,10.0.0.0/8".to_string(),
                "DST-PORT,8080".to_string(),
                "DOMAIN,foo.example".to_string(),
            ],
            &ParserContext::default(),
        ));
        providers.insert("cls".to_string(), classical);

        let rule = parse_one_rule_or_subrule(
            "RULE-SET,cls,PROXY,src",
            &providers,
            &ParserContext::default(),
            &HashMap::new(),
        )
        .expect("RULE-SET,src on a classical set must parse");

        let meta = Metadata {
            src_ip: Some("10.1.2.3".parse().unwrap()),
            dst_ip: Some("203.0.113.9".parse().unwrap()),
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&meta, &meow_common::RuleMatchHelper));

        let meta = Metadata {
            src_port: 8080,
            dst_port: 443,
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&meta, &meow_common::RuleMatchHelper));

        let meta = Metadata {
            src_port: 443,
            dst_port: 8080,
            ..Metadata::default()
        };
        assert!(!rule.match_metadata(&meta, &meow_common::RuleMatchHelper));

        let meta = Metadata {
            host: "foo.example".into(),
            ..Metadata::default()
        };
        assert!(rule.match_metadata(&meta, &meow_common::RuleMatchHelper));
    }

    #[test]
    fn classical_provider_parses_logic_entries() {
        let set = build_rule_set(
            RuleSetBehavior::Classical,
            &[
                "AND,((DOMAIN,and.example),(DST-PORT,9090))".to_string(),
                "NOT,((DOMAIN,blocked.example))".to_string(),
            ],
            &ParserContext::default(),
        );
        assert_eq!(set.len(), 2);
        let meta = Metadata {
            host: "and.example".into(),
            dst_port: 9090,
            ..Metadata::default()
        };
        assert!(set.matches(&meta, &meow_common::RuleMatchHelper));
        let meta = Metadata {
            host: "blocked.example".into(),
            ..Metadata::default()
        };
        assert!(!set.matches(&meta, &meow_common::RuleMatchHelper));

        let and_only = build_rule_set(
            RuleSetBehavior::Classical,
            &["AND,((DOMAIN,and.example),(DST-PORT,9090))".to_string()],
            &ParserContext::default(),
        );
        let meta = Metadata {
            host: "and.example".into(),
            dst_port: 80,
            ..Metadata::default()
        };
        assert!(!and_only.matches(&meta, &meow_common::RuleMatchHelper));
    }

    #[test]
    fn rule_set_inside_logic_groups() {
        let providers = providers();
        let parse = |line: &str| {
            parse_one_rule_or_subrule(line, &providers, &ParserContext::default(), &HashMap::new())
        };
        let and = parse("AND,((NETWORK,udp),(RULE-SET,ips)),ProxyUDP").expect("AND must parse");
        let mut meta = Metadata {
            network: meow_common::Network::Udp,
            dst_ip: Some("192.0.2.7".parse().unwrap()),
            ..Metadata::default()
        };
        assert!(and.match_metadata(&meta, &meow_common::RuleMatchHelper));
        meta.network = meow_common::Network::Tcp;
        assert!(!and.match_metadata(&meta, &meow_common::RuleMatchHelper));

        let not = parse("NOT,((RULE-SET,doms)),DIRECT").expect("NOT must parse");
        let meta = Metadata {
            host: "example.com".into(),
            ..Metadata::default()
        };
        assert!(!not.match_metadata(&meta, &meow_common::RuleMatchHelper));

        let err = parse("OR,((RULE-SET,nope),(NETWORK,udp)),X")
            .err()
            .expect("an unknown provider inside a group must be an error");
        assert!(err.contains("unknown rule-provider 'nope'"), "{err}");
    }
}
