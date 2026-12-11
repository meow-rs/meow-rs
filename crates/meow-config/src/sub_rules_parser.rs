use std::collections::HashMap;
use std::sync::Arc;

use anyhow::anyhow;
use meow_common::Rule;
use meow_rules::sub_rule::{SubRuleBlock, SubRuleRule};
use meow_rules::sub_rule_cond::{parse_cond, SubRuleRef};
use meow_rules::{ParserContext, RuleSet};
use tracing::warn;

use crate::rule_parser::{
    diagnostic_source_component, domain_payload_defect_for_policy, input_excerpt,
    parse_one_rule_or_subrule, rule_item_error,
};

pub type SubRuleBlocks = HashMap<String, SubRuleBlock>;

pub fn parse_sub_rules(
    raw: &HashMap<String, Vec<String>>,
    providers: &HashMap<String, Arc<dyn RuleSet>>,
    ctx: &ParserContext,
    strict: bool,
) -> Result<SubRuleBlocks, anyhow::Error> {
    parse_sub_rules_with_policy(raw, providers, ctx, strict, strict)
}

pub(crate) fn parse_sub_rules_with_policy(
    raw: &HashMap<String, Vec<String>>,
    providers: &HashMap<String, Arc<dyn RuleSet>>,
    ctx: &ParserContext,
    rule_strict: bool,
    dead_strict: bool,
) -> Result<SubRuleBlocks, anyhow::Error> {
    let references = build_reference_graph(raw)?;
    let order = topo_order_with_cycle_check(raw, &references)?;

    let mut resolved: SubRuleBlocks = HashMap::new();
    for block_name in order {
        let raw_rules = raw.get(&block_name).expect("block name comes from raw map");
        if raw_rules.is_empty() {
            warn!(
                block = %block_name,
                "sub-rule block '{}' has no rules; will always fall through",
                block_name
            );
        }
        let mut rules: Vec<Box<dyn Rule>> = Vec::with_capacity(raw_rules.len());
        let source = format!("sub-rules '{}'", diagnostic_source_component(&block_name));
        for (index, raw_line) in raw_rules.iter().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let rule = parse_one_rule_or_subrule(line, providers, ctx, &resolved)
                .map_err(|e| anyhow!(rule_item_error(&source, index, line, e.as_str())))?;
            if let Some(defect) =
                domain_payload_defect_for_policy(rule.as_ref(), rule_strict, dead_strict)
            {
                let message = rule_item_error(&source, index, line, defect.reason());
                if defect.should_reject(rule_strict, dead_strict) {
                    return Err(anyhow!(message));
                }
                warn!("{message}");
            }
            rules.push(rule);
        }
        resolved.insert(block_name, Arc::new(rules));
    }
    Ok(resolved)
}

fn build_reference_graph(
    raw: &HashMap<String, Vec<String>>,
) -> Result<HashMap<String, Vec<String>>, anyhow::Error> {
    let mut graph = HashMap::new();
    for (name, lines) in raw {
        let mut refs = Vec::new();
        let source = format!("sub-rules '{}'", diagnostic_source_component(name));
        for (index, line) in lines.iter().enumerate() {
            if let Some(reference) = parse_sub_rule_reference(line)
                .map_err(|e| anyhow!(rule_item_error(&source, index, line, e.as_str())))?
            {
                if !raw.contains_key(&reference.name) {
                    return Err(anyhow!(rule_item_error(
                        &source,
                        index,
                        line,
                        &format!(
                            "references undefined sub-rule block '{}'",
                            input_excerpt(&reference.name)
                        ),
                    )));
                }
                refs.push(reference.name);
            }
        }
        graph.insert(name.clone(), refs);
    }
    Ok(graph)
}

pub(crate) fn parse_sub_rule_reference(line: &str) -> Result<Option<SubRuleRef>, String> {
    meow_rules::sub_rule_cond::parse_sub_rule_reference(line)
}

pub fn check_sub_rules_shape(
    raw_rules: &[String],
    sub_rules_map: &HashMap<String, Vec<String>>,
    providers: &HashMap<String, Arc<dyn RuleSet>>,
    ctx: &ParserContext,
) -> Result<SubRuleBlocks, anyhow::Error> {
    let resolved = parse_sub_rules(sub_rules_map, providers, ctx, false)?;
    for line in raw_rules {
        if let Ok(Some(reference)) = parse_sub_rule_reference(line) {
            if !sub_rules_map.contains_key(&reference.name) {
                return Err(anyhow!(
                    "rules: SUB-RULE,{} references undefined sub-rule block",
                    input_excerpt(&reference.name)
                ));
            }
        }
    }
    Ok(resolved)
}

fn topo_order_with_cycle_check(
    raw: &HashMap<String, Vec<String>>,
    graph: &HashMap<String, Vec<String>>,
) -> Result<Vec<String>, anyhow::Error> {
    #[derive(PartialEq)]
    enum State {
        Fresh,
        OnStack,
        Done,
    }
    let mut state: HashMap<String, State> = raw.keys().map(|k| (k.clone(), State::Fresh)).collect();
    let mut order: Vec<String> = Vec::with_capacity(raw.len());

    let mut roots: Vec<String> = raw.keys().cloned().collect();
    roots.sort();

    for start in &roots {
        dfs(start, graph, &mut state, &mut Vec::new(), &mut order)?;
    }

    fn dfs(
        node: &str,
        graph: &HashMap<String, Vec<String>>,
        state: &mut HashMap<String, State>,
        path: &mut Vec<String>,
        order: &mut Vec<String>,
    ) -> Result<(), anyhow::Error> {
        match state.get(node) {
            Some(State::Done) => return Ok(()),
            Some(State::OnStack) => {
                let mut cycle = path.clone();
                cycle.push(node.to_string());
                return Err(anyhow!("sub-rule cycle detected: {}", cycle.join(" -> ")));
            }
            Some(State::Fresh) => {}
            None => {
                return Err(anyhow!(
                    "sub-rule block '{node}' not defined (internal error)"
                ));
            }
        }
        state.insert(node.to_string(), State::OnStack);
        path.push(node.to_string());
        if let Some(neighbours) = graph.get(node) {
            for next in neighbours {
                dfs(next, graph, state, path, order)?;
            }
        }
        path.pop();
        state.insert(node.to_string(), State::Done);
        order.push(node.to_string());
        Ok(())
    }

    Ok(order)
}

pub fn build_sub_rule_rule(
    reference: &SubRuleRef,
    providers: &HashMap<String, Arc<dyn RuleSet>>,
    ctx: &ParserContext,
    resolved: &SubRuleBlocks,
) -> Result<Box<dyn Rule>, String> {
    let block = resolved
        .get(&reference.name)
        .ok_or_else(|| format!("sub-rule '{}' not defined", input_excerpt(&reference.name)))?;
    match &reference.cond {
        None => Ok(Box::new(SubRuleRule::new(
            &reference.name,
            Arc::clone(block),
        ))),
        Some(cond_text) => {
            let expr = parse_cond(cond_text).map_err(|e| {
                format!(
                    "SUB-RULE,{},{}: {e}",
                    input_excerpt(cond_text),
                    input_excerpt(&reference.name)
                )
            })?;
            let cond = expr.build(ctx, providers)?;
            Ok(Box::new(SubRuleRule::new_conditional(
                &reference.name,
                Arc::clone(block),
                cond,
                cond_text,
                reference.fallback.as_deref(),
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(entries: &[(&str, &[&str])]) -> HashMap<String, Vec<String>> {
        entries
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    v.iter()
                        .map(std::string::ToString::to_string)
                        .collect::<Vec<_>>(),
                )
            })
            .collect()
    }

    #[test]
    fn parses_sub_rule_reference_line() {
        let plain = parse_sub_rule_reference("SUB-RULE,LOCAL").unwrap().unwrap();
        assert_eq!(plain.name, "LOCAL");
        assert!(plain.cond.is_none() && plain.fallback.is_none());

        let spaced = parse_sub_rule_reference("  sub-rule , FOO  ")
            .unwrap()
            .unwrap();
        assert_eq!(spaced.name, "FOO");

        let cond = parse_sub_rule_reference("SUB-RULE,(DOMAIN-SUFFIX,x),blk,T")
            .unwrap()
            .unwrap();
        assert_eq!(cond.name, "blk");
        assert_eq!(cond.cond.as_deref(), Some("(DOMAIN-SUFFIX,x)"));
        assert_eq!(cond.fallback.as_deref(), Some("T"));

        assert!(parse_sub_rule_reference("DOMAIN,example.com,DIRECT")
            .unwrap()
            .is_none());
        assert!(parse_sub_rule_reference("").unwrap().is_none());
        assert!(parse_sub_rule_reference("# SUB-RULE,X").unwrap().is_none());
        assert!(parse_sub_rule_reference("SUB-RULE").unwrap().is_none());
        assert!(parse_sub_rule_reference("SUB-RULE,").is_err());
        assert!(parse_sub_rule_reference("SUB-RULE,name,junk").is_err());
        assert!(parse_sub_rule_reference("SUB-RULE,(DOMAIN,x").is_err());
    }

    #[test]
    fn sub_rule_trailing_fields_rejected_inside_block_body() {
        let raw_map = raw(&[
            ("a", &["DOMAIN-SUFFIX,x.test,DIRECT"]),
            ("b", &["SUB-RULE,a,junk"]),
        ]);
        let providers = HashMap::new();
        let err = parse_sub_rules(&raw_map, &providers, &ParserContext::default(), false)
            .err()
            .expect("SUB-RULE,a,junk inside a block body must fail");
        assert!(
            err.to_string().contains("trailing"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn conditional_reference_edges_and_forward_refs() {
        let raw_map = raw(&[
            ("b", &["SUB-RULE,(DOMAIN,x),fwd,T", "DOMAIN,y,DIRECT"]),
            (
                "fwd",
                &["SUB-RULE,(DOMAIN,j),leaf,REJECT", "DOMAIN,z,DIRECT"],
            ),
            ("leaf", &["DOMAIN,w,DIRECT"]),
        ]);
        let providers = HashMap::new();
        let resolved = parse_sub_rules(&raw_map, &providers, &ParserContext::default(), false)
            .expect("conditional references with fallback must resolve");
        assert_eq!(resolved.len(), 3);

        let bad = raw(&[("a", &["SUB-RULE,(DOMAIN,x),missing,T"])]);
        let err = parse_sub_rules(&bad, &providers, &ParserContext::default(), false)
            .err()
            .expect("conditional reference to undefined block must fail");
        assert!(err.to_string().contains("missing"), "{err}");

        let cyc = raw(&[
            ("a", &["SUB-RULE,(DOMAIN,x),b"]),
            ("b", &["SUB-RULE,(DOMAIN,y),a,T"]),
        ]);
        let err = parse_sub_rules(&cyc, &providers, &ParserContext::default(), false)
            .err()
            .expect("conditional cycle must fail");
        assert!(err.to_string().contains("cycle"), "{err}");
    }

    #[test]
    fn domain_payload_defects_inside_block_warn_lenient_error_strict() {
        use crate::test_support::WarnCapture;
        let providers = HashMap::new();
        for (line, needle) in [
            ("DOMAIN,x.com.,DIRECT", "dead domain payload"),
            ("DOMAIN-KEYWORD,,DIRECT", "matches every flow"),
        ] {
            let raw_map = raw(&[("a", &[line])]);
            let cap = WarnCapture::start();
            let block = parse_sub_rules(&raw_map, &providers, &ParserContext::default(), false)
                .expect("lenient mode keeps the defective payload");
            let warns = cap.take();
            assert_eq!(block["a"].len(), 1, "{line}");
            assert!(
                warns.contains(needle) && warns.contains("sub-rules 'a'"),
                "{line}: the lenient warning must name the defect and block, got: {warns}"
            );
            let err = parse_sub_rules(&raw_map, &providers, &ParserContext::default(), true)
                .err()
                .unwrap_or_else(|| panic!("strict mode must reject {line:?}"));
            assert!(
                err.to_string().contains(needle) && err.to_string().contains("sub-rules 'a'"),
                "{line}: unexpected error {err}"
            );
        }

        let dead_map = raw(&[("a", &["DOMAIN-SUFFIX,bücher.example,DIRECT"])]);
        let cap = WarnCapture::start();
        let block = parse_sub_rules_with_policy(
            &dead_map,
            &providers,
            &ParserContext::default(),
            true,
            false,
        )
        .expect("omitted-strict policy must keep non-empty dead domain in sub-rules");
        let warns = cap.take();
        assert_eq!(block["a"].len(), 1);
        assert!(
            warns.contains("bücher.example") && warns.contains("dead domain payload"),
            "expected dead-domain warning, got: {warns}"
        );

        let empty_map = raw(&[("a", &["DOMAIN-KEYWORD,,DIRECT"])]);
        assert!(
            parse_sub_rules_with_policy(
                &empty_map,
                &providers,
                &ParserContext::default(),
                true,
                false,
            )
            .is_err(),
            "omitted-strict policy must still reject empty match-all in sub-rules"
        );
    }

    #[test]
    fn topo_order_handles_diamond() {
        let raw_map = raw(&[
            ("A", &["SUB-RULE,B", "SUB-RULE,C"]),
            ("B", &["SUB-RULE,D"]),
            ("C", &["SUB-RULE,D"]),
            ("D", &["DOMAIN,example.com,DIRECT"]),
        ]);
        let graph = build_reference_graph(&raw_map).unwrap();
        let order = topo_order_with_cycle_check(&raw_map, &graph).unwrap();
        let idx = |name: &str| order.iter().position(|n| n == name).unwrap();
        assert!(idx("D") < idx("B"));
        assert!(idx("D") < idx("C"));
        assert!(idx("B") < idx("A"));
        assert!(idx("C") < idx("A"));
    }

    struct CycleCase {
        label: &'static str,
        blocks: &'static [(&'static str, &'static [&'static str])],
        expected: &'static [&'static str],
    }

    #[test]
    fn cycle_detected_table() {
        let cases: &[CycleCase] = &[
            CycleCase {
                label: "two-block cycle A -> B -> A",
                blocks: &[("A", &["SUB-RULE,B"]), ("B", &["SUB-RULE,A"])],
                expected: &["cycle", "A", "B"],
            },
            CycleCase {
                label: "self reference A -> A",
                blocks: &[("A", &["SUB-RULE,A"])],
                expected: &["cycle"],
            },
            CycleCase {
                label: "three-node cycle A -> B -> C -> A",
                blocks: &[
                    ("A", &["SUB-RULE,B"]),
                    ("B", &["SUB-RULE,C"]),
                    ("C", &["SUB-RULE,A"]),
                ],
                expected: &["cycle"],
            },
        ];

        let mut failures: Vec<String> = Vec::new();
        for case in cases {
            let label = case.label;
            let raw_map = raw(case.blocks);
            let graph = match build_reference_graph(&raw_map) {
                Ok(graph) => graph,
                Err(err) => {
                    failures.push(format!("{label}: building reference graph failed: {err}"));
                    continue;
                }
            };
            match topo_order_with_cycle_check(&raw_map, &graph) {
                Ok(order) => {
                    failures.push(format!(
                        "{label}: expected a cycle error, got order {order:?}"
                    ));
                }
                Err(err) => {
                    let msg = format!("{err}");
                    for needle in case.expected {
                        if !msg.contains(needle) {
                            failures
                                .push(format!("{label}: error message missing {needle:?}: {msg}"));
                        }
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "cycle detection failures: {failures:#?}"
        );
    }

    #[test]
    fn undefined_block_reference_errors() {
        let raw_map = raw(&[("A", &["SUB-RULE,MISSING"])]);
        let err = build_reference_graph(&raw_map).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("MISSING"), "unexpected: {msg}");
    }

    #[test]
    fn undefined_block_echo_stays_bounded_and_keeps_suffix() {
        let huge = "x".repeat(2100);
        let line = format!("SUB-RULE,{huge}");
        let err = crate::rule_parser::parse_rules(
            std::slice::from_ref(&line),
            &ParserContext::default(),
            true,
        )
        .err()
        .expect("an undefined sub-rule block must reject");
        let msg = err.to_string();
        assert!(msg.len() < 1024, "bounded output, got {} bytes", msg.len());
        assert!(
            msg.contains("not defined"),
            "the explanatory suffix survives: {msg}"
        );
        assert!(msg.contains('…'), "the input echo is marked: {msg}");
        assert!(!msg.contains(&huge), "the full input is never echoed");

        let raw_map = HashMap::from([("A".to_string(), vec![line])]);
        let err = parse_sub_rules(&raw_map, &HashMap::new(), &ParserContext::default(), false)
            .err()
            .expect("the graph rejects an undefined reference");
        let msg = err.to_string();
        assert!(msg.len() < 1024, "bounded output, got {} bytes", msg.len());
        assert!(
            msg.contains("references undefined sub-rule block"),
            "the explanatory suffix survives: {msg}"
        );
        assert!(msg.contains('…'), "the input echo is marked: {msg}");
    }

    #[test]
    fn conditional_error_echo_stays_bounded() {
        let huge_cond = format!("(({}))", "x".repeat(2100));
        let reference = SubRuleRef {
            name: "blk".to_string(),
            cond: Some(huge_cond.clone()),
            fallback: None,
        };
        let resolved = HashMap::from([("blk".to_string(), Arc::new(Vec::new()))]);
        let err = build_sub_rule_rule(
            &reference,
            &HashMap::new(),
            &ParserContext::default(),
            &resolved,
        )
        .err()
        .expect("a malformed condition must reject");
        assert!(err.len() < 1024, "bounded output, got {} bytes", err.len());
        assert!(
            err.contains("SUB-RULE condition"),
            "the underlying grammar error survives: {err}"
        );
        assert!(err.contains('…'), "the condition echo is marked: {err}");
        assert!(
            !err.contains(&huge_cond),
            "the full condition is never echoed"
        );
    }
}
