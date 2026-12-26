use std::collections::HashMap;
use std::sync::Arc;

use meow_common::Rule;

use crate::asn_index::AsnIndex;
use crate::country_index::CountryIndex;
use crate::domain::DomainRule;
use crate::domain_keyword::DomainKeywordRule;
use crate::domain_regex::DomainRegexRule;
use crate::domain_suffix::DomainSuffixRule;
use crate::domain_wildcard::DomainWildcardRule;
use crate::dscp::DscpRule;
use crate::final_rule::FinalRule;
use crate::geoip::GeoIpRule;
use crate::geosite::GeositeDB;
use crate::geosite_rule::GeoSiteRule;
use crate::in_name::InNameRule;
use crate::in_port::InPortRule;
use crate::in_type::InTypeRule;
use crate::in_user::InUserRule;
use crate::ip_asn::IpAsnRule;
use crate::ip_suffix::IpSuffixRule;
use crate::ipcidr::IpCidrRule;
use crate::logic::{AndRule, NotRule, OrRule};
use crate::network::NetworkRule;
use crate::port::PortRule;
use crate::process::ProcessRule;
use crate::process_path::ProcessPathRule;
use crate::process_pattern::ProcessPatternRule;
use crate::rematch_name::RematchNameRule;
use crate::rule_set::RuleSet;
use crate::rule_set_rule::RuleSetRule;
use crate::src_geoip::SrcGeoIpRule;
#[cfg(feature = "tailscale")]
use crate::tailscale::TailscaleRule;
use crate::uid::UidRule;

/// Shared context for `parse_rule` — carries resources that context-requiring
/// rule types (GEOIP, SRC-GEOIP, IP-ASN, GEOSITE) need in order to build
/// themselves. Callers that don't use any such rule types can pass
/// [`ParserContext::empty`].
#[derive(Clone, Default)]
pub struct ParserContext {
    /// Optional GeoIP country index — built once from the MMDB at config
    /// load (see [`CountryIndex::build`]) and shared across all GEOIP /
    /// SRC-GEOIP rules built through this context. `None` means those rules
    /// will parse-fail with a "no GeoIP database configured" error. The
    /// MMDB Reader itself is dropped after the index is built; per-rule
    /// matching is one binary search over a shared `IpRangeSet`, not an
    /// MMDB lookup.
    pub geoip: Option<Arc<CountryIndex>>,
    /// Optional GeoLite2-ASN range index for `IP-ASN` rules. `None` triggers
    /// a parse-time hard-error on any `IP-ASN` payload — silent skipping would
    /// misroute ASN-gated traffic (Class A per ADR-0002). The MMDB Reader
    /// itself is dropped after the index is built; per-rule matching is one
    /// binary search over a shared `IpRangeSet`, not an MMDB lookup.
    pub asn: Option<Arc<AsnIndex>>,
    /// Optional geosite database for `GEOSITE` rules. Unlike GEOIP/ASN,
    /// absence does NOT hard-error at parse time — per spec §Divergences
    /// #3, GEOSITE tolerates an absent DB (always-no-match) so that configs
    /// which conditionally load the DB still parse cleanly. A warn is
    /// emitted by the loader's discovery path, not here.
    pub geosite: Option<Arc<GeositeDB>>,
}

impl std::fmt::Debug for ParserContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParserContext")
            .field("geoip", &self.geoip.is_some())
            .field("asn", &self.asn.is_some())
            .field("geosite", &self.geosite.is_some())
            .finish()
    }
}

pub use meow_common::with_tailscale_registry_scope as with_tailscale_registry;

impl ParserContext {
    pub fn empty() -> Self {
        Self::default()
    }
}

/// Bounds for rule-line parsing. Rule text reaches this parser from remote
/// surfaces (subscriptions, rule-provider payloads): a line like
/// `AND,((AND,((…` recurses one stack frame per nesting level and copies
/// the inner text per level, so an unbounded line overflows the stack and
/// amplifies transient allocation (issue #533 review). `pub` so the config
/// loader's geo-discovery scan — which walks the same logic nesting before
/// the parser sees the line — can apply the identical bounds instead of
/// overflowing first (issue #974 review).
pub const MAX_LOGIC_DEPTH: usize = 64;
pub const MAX_RULE_LINE_LEN: usize = 64 * 1024;

/// Bounded excerpt of operator input for a reason string. Rule text
/// reaches these errors from remote surfaces — subscriptions, provider
/// payloads, API candidates — and the admission diagnostics wrapping
/// them truncate their own item preview, so an unbounded echo here
/// would defeat that bound and land whole kilobytes in API responses
/// (issue #1062 review). Char-boundary safe; truncation is marked.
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

pub(crate) fn input_excerpt(text: &str) -> String {
    truncate_excerpt(text, 120)
}

/// Bounded echo for an underlying reason string that itself embeds
/// operator input — a regex compile error replays the pattern inside its
/// caret diagram, so formatting it verbatim would re-introduce the
/// unbounded echo [`input_excerpt`] exists to prevent (issue #1062
/// review). The budget is larger than the item excerpt so the error kind
/// survives.
pub(crate) fn bounded_reason(text: &str) -> String {
    truncate_excerpt(text, 240)
}

/// Named rule-providers a `RULE-SET,<name>` sub-rule can reference.
pub type RuleSets = HashMap<String, Arc<dyn RuleSet>>;

/// Shared empty provider map for `parse_rule` — `HashMap::new` is not
/// `const`, so a `OnceLock` builds it once instead of per line parsed.
static NO_RULE_SETS: std::sync::OnceLock<RuleSets> = std::sync::OnceLock::new();

/// Parse a rule line with **no rule-provider scope**: a `RULE-SET` entry
/// (top-level or inside a logic group) always fails as unknown-provider.
/// That is the scope provider payloads get — deliberately stricter than
/// mihomo, whose `RULE-SET` parses anywhere and resolves the name lazily
/// through `tunnel.RuleProviders()` at match time (a payload may even
/// reference a provider declared later, and references may cycle — the
/// recursion just never matches). Eager resolution against a scoped map
/// keeps a payload self-contained and makes cycles impossible (Class B,
/// ADR-0002). Config `rules:` blocks that must resolve `RULE-SET` use
/// [`parse_rule_with_rule_sets`].
pub fn parse_rule(line: &str, ctx: &ParserContext) -> Result<Box<dyn Rule>, String> {
    parse_rule_depth(line, ctx, NO_RULE_SETS.get_or_init(RuleSets::new), 0)
}

/// [`parse_rule`] that also resolves `RULE-SET,<name>` — at the top level
/// and inside `AND`/`OR`/`NOT` groups (mihomo parity) — against `rule_sets`.
/// `rule_sets` is the only scope `RULE-SET` resolves against; it is for
/// the top-level `rules:` block, never for a provider's own payload (see
/// [`parse_rule`]).
pub fn parse_rule_with_rule_sets(
    line: &str,
    ctx: &ParserContext,
    rule_sets: &RuleSets,
) -> Result<Box<dyn Rule>, String> {
    parse_rule_depth(line, ctx, rule_sets, 0)
}

fn parse_rule_depth(
    line: &str,
    ctx: &ParserContext,
    rule_sets: &RuleSets,
    logic_depth: usize,
) -> Result<Box<dyn Rule>, String> {
    if line.len() > MAX_RULE_LINE_LEN {
        return Err(format!("rule line exceeds {MAX_RULE_LINE_LEN} bytes"));
    }
    // Logic rules (AND/OR/NOT) must be detected before the naive `splitn(4, ',')`
    // below, because their payloads contain parenthesised sub-rules whose
    // commas would be split incorrectly.
    if let Some((ty, rest)) = split_once_trimmed(line, ',') {
        let upper = ty.to_ascii_uppercase();
        if matches!(upper.as_str(), "AND" | "OR" | "NOT") {
            return parse_logic_rule(&upper, rest, ctx, rule_sets, logic_depth);
        }
    }

    let parts: Vec<&str> = line.splitn(4, ',').collect();

    // mihomo's API spelling (`GET /rules` reports `DomainSuffix`) maps to
    // the config grammar, so dashboard and bundled-UI round-trips parse.
    let rule_type = parts[0].trim();
    let rule_type: &str = match meow_common::RuleType::from_mihomo_name(rule_type) {
        Some(t) => t.as_str(),
        None => rule_type,
    };
    // Upstream dispatches the type field through `strings.ToUpper`, so
    // `rematch-name` parses too (issue #974). Folding every token would
    // widen the grammar past upstream's for types meow has always matched
    // exactly — keep the fold to the one token upstream guarantees.
    let rule_type: &str = if rule_type.eq_ignore_ascii_case("REMATCH-NAME") {
        "REMATCH-NAME"
    } else {
        rule_type
    };

    // MATCH only needs adapter
    if rule_type == "MATCH" {
        if parts.len() < 2 {
            return Err(format!(
                "MATCH expects 2 comma-separated fields (MATCH,<target>), got {}: {}",
                parts.len(),
                input_excerpt(line)
            ));
        }
        let adapter = parts.get(1).unwrap_or(&"DIRECT").trim();
        return Ok(Box::new(FinalRule::new(adapter)));
    }

    if parts.len() < 2 {
        return Err(format!(
            "invalid rule: expected at least 2 comma-separated fields \
             (TYPE,payload,target), got {}: {}",
            parts.len(),
            input_excerpt(line)
        ));
    }

    if parts.len() < 3 {
        return Err(format!(
            "rule needs at least 3 parts (TYPE,payload,target), got {}: {}",
            parts.len(),
            input_excerpt(line)
        ));
    }

    let payload = parts[1].trim();
    let adapter = parts[2].trim();
    let extra = parts.get(3).map(|s| s.trim());

    match rule_type {
        "RULE-SET" => {
            let set = rule_sets.get(payload).ok_or_else(|| {
                // The name is operator input of arbitrary length echoed
                // into an operator/API diagnostic — excerpt it like every
                // other input echo here (issue #1062 review).
                format!("unknown rule-provider '{}'", input_excerpt(payload))
            })?;
            Ok(Box::new(RuleSetRule::new(
                payload,
                Arc::clone(set),
                adapter,
                parse_rule_flags(extra),
            )))
        }
        "DOMAIN" => Ok(Box::new(DomainRule::new(payload, adapter))),
        "DOMAIN-SUFFIX" => Ok(Box::new(DomainSuffixRule::new(payload, adapter))),
        "DOMAIN-KEYWORD" => Ok(Box::new(DomainKeywordRule::new(payload, adapter))),
        "DOMAIN-REGEX" => {
            // Upstream comma-protects regex payloads (`ParseRulePayload`
            // with needTarget=true): the adapter is the *last* comma field
            // and the expression is everything between the type and it —
            // `DOMAIN-REGEX,a{1,3},Proxy` parses as `a{1,3}` → `Proxy`.
            // The shared `splitn(4)` above would cut the expression at its
            // first comma, so re-split `line` on the last comma instead.
            let Some((_, rest)) = line.split_once(',') else {
                return Err(format!(
                    "rule needs at least 3 parts: {}",
                    input_excerpt(line)
                ));
            };
            let (pattern, adapter) = rest
                .rsplit_once(',')
                .map(|(p, a)| (p.trim(), a.trim()))
                .ok_or_else(|| format!("rule needs at least 3 parts: {}", input_excerpt(line)))?;
            DomainRegexRule::new(pattern, adapter)
                .map(|r| Box::new(r) as Box<dyn Rule>)
                .map_err(|e| format!("invalid regex: {}", bounded_reason(&e.to_string())))
        }
        "IP-CIDR" | "IP-CIDR6" => {
            // Trailing `,src` (upstream `ParseParams`) makes the rule
            // source-axis, matching `SRC-IP-CIDR`.
            let flags = parse_rule_flags(extra);
            IpCidrRule::new(payload, adapter, flags.is_src, flags.no_resolve)
                .map(|r| Box::new(r) as Box<dyn Rule>)
                .map_err(|e| format!("invalid CIDR: {e}"))
        }
        "SRC-IP-CIDR" => IpCidrRule::new(payload, adapter, true, true)
            .map(|r| Box::new(r) as Box<dyn Rule>)
            .map_err(|e| format!("invalid CIDR: {e}")),
        "SRC-PORT" => PortRule::new(payload, adapter, true).map(|r| Box::new(r) as Box<dyn Rule>),
        "DST-PORT" => PortRule::new(payload, adapter, false).map(|r| Box::new(r) as Box<dyn Rule>),
        "NETWORK" => NetworkRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>),
        "PROCESS-NAME" => Ok(Box::new(ProcessRule::new(payload, adapter))),
        "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            // Comma-protected like DOMAIN-REGEX (upstream parser.go treats
            // both process regex types that way): the adapter is the last
            // comma field, the pattern is everything between the type and
            // it — `TYPE,pattern,DIRECT,no-resolve` therefore targets
            // `no-resolve` over the pattern `pattern,DIRECT`, never a flag.
            let ty = if rule_type == "PROCESS-NAME-REGEX" {
                meow_common::RuleType::ProcessNameRegex
            } else {
                meow_common::RuleType::ProcessPathRegex
            };
            let Some((_, rest)) = line.split_once(',') else {
                return Err(format!(
                    "rule needs at least 3 parts: {}",
                    input_excerpt(line)
                ));
            };
            let (pattern, adapter) = rest
                .rsplit_once(',')
                .map(|(p, a)| (p.trim(), a.trim()))
                .ok_or_else(|| format!("rule needs at least 3 parts: {}", input_excerpt(line)))?;
            if adapter.is_empty() {
                return Err(format!("{rule_type}: empty adapter"));
            }
            ProcessPatternRule::new_regex(ty, pattern, adapter)
                .map(|r| Box::new(r) as Box<dyn Rule>)
        }
        "PROCESS-NAME-WILDCARD" | "PROCESS-PATH-WILDCARD" => {
            // Fixed slots, not comma-protected: field 2 is the glob,
            // field 3 the target, and anything later is an upstream-style
            // params list these rules do not consume (`no-resolve`/`src`
            // included — they change nothing, like upstream).
            let ty = if rule_type == "PROCESS-NAME-WILDCARD" {
                meow_common::RuleType::ProcessNameWildcard
            } else {
                meow_common::RuleType::ProcessPathWildcard
            };
            if adapter.is_empty() {
                return Err(format!("{rule_type}: empty adapter"));
            }
            ProcessPatternRule::new_glob(ty, payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>)
        }
        "GEOIP" => {
            let index = ctx.geoip.as_ref().ok_or_else(|| {
                "GEOIP rule requires a GeoIP database, but none is configured".to_string()
            })?;
            let flags = parse_rule_flags(extra);
            let ranges = index.ranges_for(payload);
            if flags.is_src {
                // Upstream parity: `GEOIP,...,src` is a `SRC-GEOIP` rule.
                Ok(Box::new(SrcGeoIpRule::new(payload, adapter, ranges)))
            } else {
                Ok(Box::new(GeoIpRule::new(
                    payload,
                    adapter,
                    flags.no_resolve,
                    ranges,
                )))
            }
        }
        "SRC-GEOIP" => {
            let index = ctx.geoip.as_ref().ok_or_else(|| {
                "SRC-GEOIP rule requires a GeoIP database, but none is configured".to_string()
            })?;
            let ranges = index.ranges_for(payload);
            Ok(Box::new(SrcGeoIpRule::new(payload, adapter, ranges)))
        }
        "GEOSITE" => {
            let category = payload.split('@').next().unwrap_or("").trim();
            if category.is_empty() {
                return Err("GEOSITE rule requires a category name".to_string());
            }
            // `no-resolve` (extra) is accepted but vestigial — GEOSITE
            // matches domains only and never demands resolution (#625).
            Ok(Box::new(GeoSiteRule::new(
                payload,
                adapter,
                ctx.geosite.clone(),
            )))
        }
        "IN-PORT" => InPortRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>),
        "IN-NAME" => InNameRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>),
        "IN-TYPE" => InTypeRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>),
        "IN-USER" => InUserRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>),
        "REMATCH-NAME" => {
            // Field three is always the target — `splitn(4)` leaves
            // trailing params (`no-resolve` included) in `extra`, ignored
            // exactly like upstream's `ParseParams` leftovers (issue #974).
            if adapter.is_empty() {
                return Err(format!(
                    "REMATCH-NAME: missing target in '{}'",
                    input_excerpt(line)
                ));
            }
            RematchNameRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>)
        }
        "DSCP" => DscpRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>),
        "UID" => UidRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>),
        "PROCESS-PATH" => {
            ProcessPathRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>)
        }
        "DOMAIN-WILDCARD" => {
            DomainWildcardRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>)
        }
        "IP-SUFFIX" => {
            let flags = parse_rule_flags(extra);
            IpSuffixRule::new(payload, adapter, flags.is_src, flags.no_resolve)
                .map(|r| Box::new(r) as Box<dyn Rule>)
        }
        "SRC-IP-SUFFIX" => {
            IpSuffixRule::new(payload, adapter, true, true).map(|r| Box::new(r) as Box<dyn Rule>)
        }
        "IP-ASN" => {
            let index = ctx.asn.clone().ok_or_else(|| {
                "IP-ASN rule requires an ASN database (GeoLite2-ASN.mmdb or ASN.mmdb); \
                 drop the file at $XDG_CONFIG_HOME/meow/GeoLite2-ASN.mmdb, \
                 $HOME/.config/meow/GeoLite2-ASN.mmdb, or ./meow/GeoLite2-ASN.mmdb"
                    .to_string()
            })?;
            let asn = parse_asn_payload(payload)?;
            let flags = parse_rule_flags(extra);
            let ranges = index.ranges_for(asn);
            Ok(Box::new(IpAsnRule::new(
                asn,
                payload,
                adapter,
                ranges,
                flags.is_src,
                flags.no_resolve,
            )))
        }
        "SRC-IP-ASN" => {
            let index = ctx.asn.clone().ok_or_else(|| {
                "SRC-IP-ASN rule requires an ASN database (GeoLite2-ASN.mmdb or ASN.mmdb); \
                 drop the file at $XDG_CONFIG_HOME/meow/GeoLite2-ASN.mmdb, \
                 $HOME/.config/meow/GeoLite2-ASN.mmdb, or ./meow/GeoLite2-ASN.mmdb"
                    .to_string()
            })?;
            let asn = parse_asn_payload(payload)?;
            let ranges = index.ranges_for(asn);
            Ok(Box::new(IpAsnRule::new(
                asn, payload, adapter, ranges, true, true,
            )))
        }
        #[cfg(feature = "tailscale")]
        "TAILSCALE" => {
            let flags = parse_rule_flags(extra);
            let reg = meow_common::active_tailscale_registry();
            let handle = reg.route_handle_for(payload.trim());
            TailscaleRule::new(payload, adapter, handle, flags.no_resolve)
                .map(|r| Box::new(r) as Box<dyn Rule>)
        }
        #[cfg(not(feature = "tailscale"))]
        "TAILSCALE" => Err(
            "TAILSCALE rule requires a build with the 'tailscale' feature; this binary was built without it"
                .to_string(),
        ),
        _ => Err(format!("unknown rule type: {rule_type}")),
    }
}

fn parse_asn_payload(payload: &str) -> Result<u32, String> {
    payload.trim().parse().map_err(|e| {
        format!(
            "invalid IP-ASN value '{}': {}",
            input_excerpt(payload.trim()),
            e
        )
    })
}

/// Parsed trailing flags of a rule (`no-resolve`, `src`). Named fields so
/// call sites can't swap the two same-typed bools.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleFlags {
    /// `no-resolve`: never demand destination-IP resolution for this rule.
    pub no_resolve: bool,
    /// `src`: match against the source tuple instead of the destination
    /// tuple. Implies `no_resolve` — a source-axis match never needs the
    /// destination resolved (upstream `ParseParams` does the same fold).
    pub is_src: bool,
}

/// Parse the trailing flag list of a rule — the `extra` field may itself be
/// comma-separated (`IP-CIDR,x,DIRECT,no-resolve,src`). Mirrors upstream
/// `rules/common.ParseParams`.
///
/// Unknown flags are ignored — upstream does the same for params a rule
/// type does not consume. Flag names compare case-insensitively, a
/// deliberate superset of upstream's exact-match parsing, consistent with
/// the pre-existing `no-resolve` handling here.
pub fn parse_rule_flags(extra: Option<&str>) -> RuleFlags {
    let mut flags = RuleFlags::default();
    if let Some(extra) = extra {
        for flag in extra.split(',').map(str::trim) {
            if flag.eq_ignore_ascii_case("no-resolve") {
                flags.no_resolve = true;
            } else if flag.eq_ignore_ascii_case("src") {
                flags.is_src = true;
            }
        }
    }
    flags.no_resolve |= flags.is_src;
    flags
}

fn split_once_trimmed(s: &str, sep: char) -> Option<(&str, &str)> {
    s.split_once(sep).map(|(l, r)| (l.trim(), r.trim_start()))
}

/// Whether a rule line names `REMATCH-NAME` in a *type* position — the
/// head type (any spelling, config or API) or the type field of a
/// `(REMATCH-NAME,…)` predicate inside a logic group or `SUB-RULE`
/// condition. meow-config uses it to fail malformed rematch grammar
/// *structurally* instead of warn-skipping the line (issue #974): a
/// typo'd rematch predicate that silently disappears takes the flow's
/// first routing decision with it. Payload text never reports — a token
/// after a comma (`IP-CIDR,REMATCH-NAME,…`, `DOMAIN-KEYWORD,REMATCH-NAME`)
/// is data, not a declaration, and so is a `(` that opens inside a token
/// (`^(REMATCH-NAME)x` in a regex).
///
/// The scan mirrors the parser's own structure decisions rather than
/// guessing token boundaries: comma-protected regex payloads are opaque
/// regions — everything between the type head and the end of the rule
/// region is expression text, so even a `(REMATCH-NAME)` sitting exactly
/// where the naive scan reads a predicate boundary (`(x,(REMATCH-NAME),(`)
/// stays data (issue #1062 review). Malformed input fails open toward
/// detection: an unbalanced logic payload is rescanned group by group so
/// a structural rematch defect inside still escalates instead of
/// warn-skipping.
pub fn line_mentions_rematch_name(line: &str) -> bool {
    TypePositionScanner::default().scan_rule_type_positions(line.trim(), 0)
}

#[cfg(test)]
fn rematch_scan_visits_for_test(line: &str) -> (bool, usize) {
    let mut scanner = TypePositionScanner::default();
    let mentions = scanner.scan_rule_type_positions(line.trim(), 0);
    (mentions, scanner.visits)
}

/// The rematch type token in any accepted spelling — config uppercase,
/// upstream's case-folded parse, or the mihomo API name.
fn rematch_type_token(tok: &str) -> bool {
    tok.eq_ignore_ascii_case("REMATCH-NAME")
        || matches!(
            meow_common::RuleType::from_mihomo_name(tok),
            Some(meow_common::RuleType::RematchName)
        )
}

/// The canonical type name the parser's structural decisions key on —
/// mihomo API spellings translate, anything else upper-cases (the same
/// permissiveness `group_is_regex_payload` applies to type heads).
fn canonical_type_token(tok: &str) -> String {
    meow_common::RuleType::from_mihomo_name(tok)
        .map_or_else(|| tok.to_ascii_uppercase(), |t| t.as_str().to_string())
}

/// The scanner's mutually recursive interpretations of one text region.
/// They are separate memo keys because rule grammar and condition grammar
/// can classify the same bytes differently; memoizing each exact
/// `(mode, region, depth)` still collapses the exponential re-traversal
/// because malformed input may otherwise reach the same region through
/// both interpretations once per wrapper (issue #1062 BREAKER review).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ScanMode {
    Rule,
    LogicPayload,
    SubRuleHead,
    CondExpr,
    GroupRegions,
    FragileGroups,
}

/// Per-line memo table for the type-position scanner. Keys use the slice's
/// address and length rather than copying the region: every scanned slice
/// is a subslice of the immutable input line and the scanner never outlives
/// that line. The depth is part of the key because the parser budget makes
/// results depth-dependent; depths beyond the cap are saturated because
/// they all share the same false verdict.
#[derive(Default)]
struct TypePositionScanner {
    memo: HashMap<(ScanMode, usize, usize, usize), bool>,
    #[cfg(test)]
    visits: usize,
}

impl TypePositionScanner {
    fn key(mode: ScanMode, text: &str, depth: usize) -> (ScanMode, usize, usize, usize) {
        (
            mode,
            text.as_ptr() as usize,
            text.len(),
            depth.min(MAX_LOGIC_DEPTH + 1),
        )
    }

    fn memoized(
        &mut self,
        mode: ScanMode,
        text: &str,
        depth: usize,
        scan: impl FnOnce(&mut Self) -> bool,
    ) -> bool {
        let key = Self::key(mode, text, depth);
        if let Some(&hit) = self.memo.get(&key) {
            return hit;
        }
        #[cfg(test)]
        {
            self.visits += 1;
        }
        let hit = scan(self);
        self.memo.insert(key, hit);
        hit
    }
}

/// Scan a rule-line region whose head is a type token: the top-level
/// line, a logic-group leg, or a condition leaf. Only the head position
/// and the structural recursion it opens can carry further type
/// positions — every fixed-field payload is opaque, and a comma-protected
/// regex payload is opaque all the way to the region end.
impl TypePositionScanner {
    fn scan_rule_type_positions(&mut self, text: &str, depth: usize) -> bool {
        self.memoized(ScanMode::Rule, text, depth, |this| {
            if depth > MAX_LOGIC_DEPTH {
                return false;
            }
            let text = text.trim();
            if text.is_empty() {
                return false;
            }
            let (head, rest) = match text.split_once(',') {
                Some((head, rest)) => (head.trim(), rest),
                None => (text, ""),
            };
            if rematch_type_token(head) {
                return true;
            }
            match canonical_type_token(head).as_str() {
                // The depth budget spends exactly what the parser's does: one
                // level per nested rule — the increment lands where a leg or
                // condition atom is scanned, not here. Entering the payload
                // region is the same node the parser already charged for, so
                // spending again here double-counted every logic wrapper and let
                // a 33-deep wrapped rematch leg escape the fatal gate while the
                // parser's own 64-cap still accepted the line (issue #1062
                // review).
                "AND" | "OR" | "NOT" => this.scan_logic_payload_positions(rest, depth),
                "SUB-RULE" => this.scan_sub_rule_head_positions(rest, depth),
                // Everything else — including the comma-protected expression
                // payloads (DOMAIN-REGEX/PROCESS-*-REGEX), inside which no
                // structure exists — opens no type position at this level.
                _ => false,
            }
        })
    }

    /// Scan the payload region after an `AND`/`OR`/`NOT` head. Well-formed
    /// input splits into legs the way the parser does; unbalanced or
    /// mis-shaped input falls back to the fragile group scan so a malformed
    /// rematch predicate inside still reports.
    fn scan_logic_payload_positions(&mut self, rest: &str, depth: usize) -> bool {
        self.memoized(ScanMode::LogicPayload, rest, depth, |this| {
            let rest = rest.trim_start();
            if !rest.starts_with('(') {
                return false;
            }
            match matching_paren(rest) {
                Some(end) => {
                    let inner = &rest[1..end];
                    match split_logic_groups(inner) {
                        Ok(groups) => groups
                            .iter()
                            .any(|group| this.scan_rule_type_positions(group, depth + 1)),
                        Err(_) => this.scan_fragile_group_positions(inner, depth + 1),
                    }
                }
                None => this.scan_fragile_group_positions(&rest[1..], depth + 1),
            }
        })
    }

    /// Scan the region after a `SUB-RULE` head: only the conditional form's
    /// balanced `(cond)` region can carry type positions. The extraction
    /// mirrors `parse_sub_rule_reference`, including the parenthesised plain
    /// block name (`SUB-RULE,(local)`) not being a condition.
    fn scan_sub_rule_head_positions(&mut self, rest: &str, depth: usize) -> bool {
        self.memoized(ScanMode::SubRuleHead, rest, depth, |this| {
            let rest = rest.trim_start();
            if !rest.starts_with('(') {
                return false;
            }
            match matching_paren(rest) {
                Some(close) => {
                    if close == rest.len() - 1 && !rest[1..close].contains(',') {
                        return false;
                    }
                    // Entering the condition region costs no level — the parser
                    // charges one depth unit per nested atom, and the group
                    // walker inside spends it there. Charging here as well
                    // double-counted the wrapper exactly like the logic payload
                    // did (issue #1062 review).
                    this.scan_cond_expr_positions(&rest[1..close], depth)
                }
                None => this.scan_fragile_group_positions(&rest[1..], depth + 1),
            }
        })
    }

    /// Scan a `SUB-RULE` condition expression. A region opening with a type
    /// token is a leaf or prefix-combinator atom — the leaf payload behind
    /// it is opaque — anything else is a nest of parenthesised atoms, each
    /// scanned the same way. Regex-classified groups are skipped whole, so
    /// expression text never reports.
    fn scan_cond_expr_positions(&mut self, text: &str, depth: usize) -> bool {
        self.memoized(ScanMode::CondExpr, text, depth, |this| {
            if depth > MAX_LOGIC_DEPTH {
                return false;
            }
            let text = text.trim();
            if text.is_empty() {
                return false;
            }
            let head_len = text
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
                .count();
            let head = &text[..head_len];
            if !head.is_empty() {
                // Head position in a condition expression is always a type
                // position — leaf payloads only exist behind a typed head, so a
                // bare `REMATCH-NAME` token can never be data. The missing comma
                // makes the predicate malformed, but malformed rematch grammar is
                // exactly what the fatal gate exists for (issue #1062 review).
                if rematch_type_token(head) {
                    return true;
                }
                // Any other comma-followed typed head makes the region one atom —
                // leaf payloads are opaque; combinator items are still found by
                // the group scan below (a leaf carries no balanced groups but its
                // own).
                if text[head_len..].trim_start().starts_with(',')
                    && !matches!(canonical_type_token(head).as_str(), "AND" | "OR" | "NOT")
                {
                    return false;
                }
            }
            this.scan_group_regions_positions(text, depth)
        })
    }

    /// Scan every parenthesised group inside `text` for type positions —
    /// the shared walker for condition expressions and the fragile fallback.
    /// Regex-payload groups (classified exactly like the parser's paren
    /// matcher) are opaque and skipped whole; unbalanced input degrades to
    /// scanning what follows the opening paren.
    fn scan_group_regions_positions(&mut self, text: &str, depth: usize) -> bool {
        self.memoized(ScanMode::GroupRegions, text, depth, |this| {
            if depth > MAX_LOGIC_DEPTH {
                return false;
            }
            let bytes = text.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] != b'(' {
                    i += 1;
                    continue;
                }
                let after = &text[i + 1..];
                if group_is_regex_payload(after) {
                    match matching_paren(&text[i..]) {
                        Some(end) => {
                            i += end + 1;
                            continue;
                        }
                        // An unterminated regex group swallows the rest of the
                        // region as far as structure can tell — nothing after it
                        // is a type position either way.
                        None => return false,
                    }
                }
                match matching_paren(&text[i..]) {
                    Some(end) => {
                        let inner = &text[i + 1..i + end];
                        if this.scan_rule_type_positions(inner, depth + 1)
                            || this.scan_cond_expr_positions(inner, depth + 1)
                        {
                            return true;
                        }
                        i += end + 1;
                    }
                    None => {
                        return this.scan_rule_type_positions(after, depth + 1)
                            || this.scan_fragile_group_positions(after, depth + 1);
                    }
                }
            }
            false
        })
    }

    /// Best-effort scan of malformed text: the structure extraction already
    /// failed, so every remaining parenthesised opening is inspected —
    /// regex-classified groups stay opaque, anything else may still hide a
    /// malformed rematch predicate the fatal gate exists for. The fragment
    /// itself is rescanned as a type position first: a payload whose legs
    /// never formed `((r),(r))` groups is malformed grammar, but the type
    /// token opening it is still a type position (issue #1062 review).
    fn scan_fragile_group_positions(&mut self, text: &str, depth: usize) -> bool {
        self.memoized(ScanMode::FragileGroups, text, depth, |this| {
            if this.scan_rule_type_positions(text, depth) {
                return true;
            }
            // A fragment opening with a comma-protected regex head is expression
            // text all the way down — the broken parens inside it are regex
            // syntax noise, never nested predicates, so the group scan below
            // must not mine them (issue #1062 review).
            if group_is_regex_payload(text) {
                return false;
            }
            this.scan_group_regions_positions(text, depth)
        })
    }
}

/// Parse `AND,((r1),(r2),...),ADAPTER` / `OR,(...)`, / `NOT,((r1)),ADAPTER`.
/// `rule_type` is already upper-cased; `rest` is the line content after the
/// leading `TYPE,`.
fn parse_logic_rule(
    rule_type: &str,
    rest: &str,
    ctx: &ParserContext,
    rule_sets: &RuleSets,
    logic_depth: usize,
) -> Result<Box<dyn Rule>, String> {
    if logic_depth >= MAX_LOGIC_DEPTH {
        return Err(format!(
            "{rule_type} rule: nesting exceeds {MAX_LOGIC_DEPTH} levels"
        ));
    }
    let rest = rest.trim_start();
    if !rest.starts_with('(') {
        return Err(format!(
            "{rule_type} rule: expected '(' after rule type, got: {}",
            input_excerpt(rest)
        ));
    }
    // Find the matching ')' for the outer group-list parenthesis.
    let end =
        matching_paren(rest).ok_or_else(|| format!("{rule_type} rule: unbalanced parentheses"))?;
    let inner = &rest[1..end];
    let tail = rest[end + 1..].trim_start();
    // Upstream `ParseRulePayload` takes the *last* comma field as the
    // adapter on logic types (middle fields join the ignored payload
    // region). `next_back()` mirrors that exactly: `...,Proxy,src` targets
    // "src" — upstream fails the adapter lookup at config load, we warn
    // and skip at match (issue #513 continue-on-missing) — and
    // `...,src,Proxy` resolves `Proxy` like upstream. A first-field pick
    // would route the same line differently.
    let adapter = tail
        .strip_prefix(',')
        .ok_or_else(|| format!("{rule_type} rule: expected ',ADAPTER' after payload"))?
        .split(',')
        .next_back()
        .unwrap_or("")
        .trim();
    if adapter.is_empty() {
        return Err(format!("{rule_type} rule: missing adapter"));
    }

    let groups = split_logic_groups(inner).map_err(|e| format!("{rule_type} rule: {e}"))?;
    if groups.is_empty() {
        return Err(format!("{rule_type} rule: empty payload"));
    }

    let mut inner_rules: Vec<Box<dyn Rule>> = Vec::with_capacity(groups.len());
    for g in &groups {
        inner_rules.push(
            parse_inner_leg(g.trim(), ctx, rule_sets, logic_depth + 1)
                .map_err(|e| format!("{rule_type} rule: {e}"))?,
        );
    }

    match rule_type {
        "AND" => Ok(Box::new(AndRule::new(inner_rules, adapter))),
        "OR" => Ok(Box::new(OrRule::new(inner_rules, adapter))),
        "NOT" => {
            if inner_rules.len() != 1 {
                return Err(format!(
                    "NOT rule requires exactly 1 inner rule, got {}",
                    inner_rules.len()
                ));
            }
            Ok(Box::new(NotRule::new(
                inner_rules.into_iter().next().unwrap(),
                adapter,
            )))
        }
        _ => unreachable!("caller upper-cased rule_type"),
    }
}

/// The leaf types whose payload is expression text: inside a
/// `(DOMAIN-REGEX,…)` / `(PROCESS-NAME-REGEX,…)` / `(PROCESS-PATH-REGEX,…)`
/// group a `\` escapes the next byte and `[…]` is a character class, so
/// literal parens there stay data. Every other payload is literal text —
/// a glob's `[`, a path's `\` — and scans by paren count alone, the way
/// it always has (issue #974 review).
const REGEX_PAYLOAD_TYPES: [&str; 3] = ["DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"];

/// Whether the group just opened by the `(` before `after_open` is a
/// regex-payload leaf — the only context where escape/class bytes hide
/// structural parens. Reads the `TYPE,` head: an identifier run,
/// optional whitespace, a comma. Anything else — `((expr)`, `(!(expr)`,
/// `(AND,(…))`, a bare `(name` — is a plain group.
/// `pub(crate)` for `sub_rule_cond`'s item splitter, which must
/// classify the same groups identically.
pub(crate) fn group_is_regex_payload(after_open: &str) -> bool {
    let head = after_open.trim_start();
    let len = head
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
        .count();
    if !head[len..].trim_start().starts_with(',') {
        return false;
    }
    let ty = meow_common::RuleType::from_mihomo_name(&head[..len]).map_or_else(
        || head[..len].to_ascii_uppercase(),
        |t| t.as_str().to_string(),
    );
    REGEX_PAYLOAD_TYPES.contains(&ty.as_str())
}

/// Shared parenthesis/character-class state machine used by [`matching_paren`]
/// and `sub_rule_cond::split_group_items`.
///
/// Inside a regex-payload group (or any group nested inside one), `\`-escaped
/// bytes and `[...]`-class contents never count as structural parens, so a
/// literal paren inside a regex payload — `(DOMAIN-REGEX,(foo\)bar))` or
/// `(DOMAIN-REGEX,a([)]b))` — stays data instead of prematurely ending the
/// group.
#[derive(Default)]
pub(crate) struct ParenScanner {
    stack: Vec<bool>,
    class_depth: usize,
    escaped: bool,
}

impl ParenScanner {
    /// Advance the scanner by one ASCII byte at byte offset `i` within `text`.
    /// Returns `true` when `b` was a structural `)` that popped the stack.
    pub(crate) fn step(&mut self, text: &str, i: usize, b: u8) -> bool {
        if self.escaped {
            self.escaped = false;
            return false;
        }
        let in_regex = self.stack.last().copied().unwrap_or(false);
        match b {
            b'\\' if in_regex => self.escaped = true,
            b'[' if in_regex => self.class_depth += 1,
            b']' if self.class_depth > 0 => self.class_depth -= 1,
            b'(' if self.class_depth == 0 => {
                // Propagate `in_regex` into nested capturing/grouping parens
                // inside a regex payload so escapes and `[...]` stay active.
                self.stack
                    .push(in_regex || group_is_regex_payload(&text[i + 1..]));
            }
            b')' if self.class_depth == 0 => {
                self.stack.pop();
                return true;
            }
            _ => {}
        }
        false
    }

    pub(crate) fn is_top_level(&self) -> bool {
        self.stack.is_empty() && self.class_depth == 0
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.stack.is_empty()
    }
}

/// Byte offset of the `)` closing the `(` at `text[0]`, or `None` when
/// unbalanced. Inside a regex-payload group, `\`-escaped bytes and
/// `[...]`-class contents never count as structural parens, so a literal
/// paren inside a regex payload — `(DOMAIN-REGEX,a\),b)` or `[(]` —
/// stays data instead of ending the group (issue #974 review; upstream
/// counts them all, so this is a deliberate permissiveness superset).
/// Everywhere else `\` and `[` are literal payload bytes — a wildcard's
/// `worker[*` must not shadow the group's closing paren. Byte scan —
/// the structural bytes are ASCII.
pub fn matching_paren(text: &str) -> Option<usize> {
    debug_assert!(text.starts_with('('));
    let mut scanner = ParenScanner::default();
    for (i, b) in text.bytes().enumerate() {
        if scanner.step(text, i, b) && scanner.is_empty() {
            return Some(i);
        }
    }
    None
}

/// Split the body of a logic payload — a sequence of `(...)` groups
/// separated by commas/whitespace — into each group's inner text.
/// `(`/`)` recognition follows [`matching_paren`]: escaped and
/// char-class parens inside regex payloads stay literal.
pub fn split_logic_groups(inner: &str) -> Result<Vec<&str>, String> {
    let mut groups = Vec::new();
    let mut rest = inner;
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        let Some(c) = rest.chars().next() else { break };
        if c != '(' {
            return Err(format!("expected '(' starting a group, got '{c}'"));
        }
        let end = matching_paren(rest)
            .ok_or_else(|| "unbalanced parentheses in logic payload".to_string())?;
        groups.push(&rest[1..end]);
        rest = &rest[end + 1..];
    }
    Ok(groups)
}

/// The one leg grammar `AND`/`OR`/`NOT` groups and `SUB-RULE` conditions
/// share — upstream's `payloadToRule` runs the same `ParseRulePayload`
/// + `ParseRule` chain for both (rules/logic/logic.go).
///
/// Only `MATCH` (an always-true leg that would splice into a `FinalRule`)
/// and `SUB-RULE` (no adapter slot to carry the block name) are excluded
/// — every other rule type, comma-protected ones included, parses exactly
/// as it does inside a logic group.
pub(crate) fn parse_inner_leg(
    entry: &str,
    ctx: &ParserContext,
    rule_sets: &RuleSets,
    logic_depth: usize,
) -> Result<Box<dyn Rule>, String> {
    let mut fields = entry.splitn(3, ',');
    let first = fields.next().map_or("", str::trim);
    // The guards below compare the config grammar's names, so a mihomo
    // API spelling must translate first, the same way `parse_rule_depth`
    // does — otherwise `(Match,X)` parses an always-true inner leg and
    // `(DomainRegex,a,b)` silently truncates its payload.
    let first = meow_common::RuleType::from_mihomo_name(first).map_or(first, |t| t.as_str());
    if matches!(first, "MATCH" | "SUB-RULE") {
        return Err(format!("{first} is not allowed as an inner rule"));
    }
    // An empty or missing payload silently degrades to match-all for
    // the substring-match types (`DOMAIN-SUFFIX,` → ends_with(""),
    // `DOMAIN-KEYWORD,` → contains("")) — same class as MATCH.
    // Reject loudly.
    if fields.next().map_or("", str::trim).is_empty() {
        return Err(format!("'{}' has no payload", input_excerpt(entry)));
    }
    // A comma-containing DOMAIN-REGEX / process-regex payload parses
    // through the splice's last-field adapter split — upstream
    // comma-protects them identically (`ParseRulePayload` joins all
    // middle fields into the payload even at needTarget=false).
    let patched = splice_inner_adapter(entry.trim());
    parse_rule_depth(&patched, ctx, rule_sets, logic_depth)
}

/// Adapter slot filler spliced into logic sub-rules by
/// [`splice_inner_adapter`]. The owning logic/rule-set wrapper carries
/// the real adapter; the placeholder is discarded at match time.
/// `pub(crate)` so warn paths can recognise the sentinel instead of
/// printing it where a user-written adapter name would go.
pub(crate) const LOGIC_INNER_PLACEHOLDER: &str = "LOGIC-INNER-PLACEHOLDER";

/// Splice a placeholder adapter into `TYPE,PAYLOAD[,extra]` so the inner rule
/// satisfies `parse_rule`'s `TYPE,PAYLOAD,ADAPTER[,extra]` shape. The owning
/// logic/rule-set wrapper carries the real adapter; the placeholder is
/// discarded at match time.
fn splice_inner_adapter(entry: &str) -> String {
    // Logic sub-rules carry their own parenthesised payload that must not be
    // split on commas — their "adapter" slot is appended at the end.
    // DOMAIN-REGEX joins that class: its payload may contain commas and its
    // adapter slot is the *last* field, so the placeholder must likewise go
    // at the end (`DOMAIN-REGEX,a,b` → `DOMAIN-REGEX,a,b,<PH>` keeps `a,b`
    // — inserting it mid-entry would splice into the expression). The two
    // process regex types share that comma protection (issue #974).
    if let Some((ty, _)) = entry.split_once(',') {
        let ty = meow_common::RuleType::from_mihomo_name(ty.trim())
            .map_or(ty.trim(), |t| t.as_str())
            .to_ascii_uppercase();
        if matches!(
            ty.as_str(),
            "AND" | "OR" | "NOT" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
        ) {
            return format!("{entry},{LOGIC_INNER_PLACEHOLDER}");
        }
    }
    let parts: Vec<&str> = entry.splitn(3, ',').collect();
    match parts.as_slice() {
        [ty, payload] => format!(
            "{},{},{}",
            ty.trim(),
            payload.trim(),
            LOGIC_INNER_PLACEHOLDER
        ),
        [ty, payload, rest] => format!(
            "{},{},{},{}",
            ty.trim(),
            payload.trim(),
            LOGIC_INNER_PLACEHOLDER,
            rest.trim()
        ),
        _ => entry.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::{Metadata, RuleMatchHelper, RuleType};

    fn noop_helper() -> RuleMatchHelper {
        RuleMatchHelper
    }

    fn ctx() -> ParserContext {
        ParserContext::empty()
    }

    fn make_metadata(host: &str, dst_port: u16) -> Metadata {
        Metadata {
            host: host.into(),
            dst_port,
            ..Default::default()
        }
    }

    #[test]
    fn test_parse_domain() {
        let rule = parse_rule("DOMAIN,google.com,Proxy", &ctx()).unwrap();
        let meta = make_metadata("google.com", 443);
        assert!(rule.match_metadata(&meta, &noop_helper()));
    }

    #[test]
    fn test_parse_domain_suffix() {
        let rule = parse_rule("DOMAIN-SUFFIX,google.com,Proxy", &ctx()).unwrap();
        let meta = make_metadata("www.google.com", 443);
        assert!(rule.match_metadata(&meta, &noop_helper()));
        let meta2 = make_metadata("google.com", 443);
        assert!(rule.match_metadata(&meta2, &noop_helper()));
    }

    #[test]
    fn test_parse_match() {
        let rule = parse_rule("MATCH,DIRECT", &ctx()).unwrap();
        let meta = make_metadata("anything.com", 80);
        assert!(rule.match_metadata(&meta, &noop_helper()));
    }

    #[test]
    fn test_parse_port() {
        let rule = parse_rule("DST-PORT,80,DIRECT", &ctx()).unwrap();
        let meta = make_metadata("example.com", 80);
        assert!(rule.match_metadata(&meta, &noop_helper()));
        let meta2 = make_metadata("example.com", 443);
        assert!(!rule.match_metadata(&meta2, &noop_helper()));
    }

    #[test]
    fn test_parse_ip_cidr() {
        let rule = parse_rule("IP-CIDR,192.168.1.0/24,DIRECT,no-resolve", &ctx()).unwrap();
        let mut meta = make_metadata("", 80);
        meta.dst_ip = Some("192.168.1.100".parse().unwrap());
        assert!(rule.match_metadata(&meta, &noop_helper()));
    }

    #[test]
    fn test_parse_and_rule() {
        let rule = parse_rule(
            "AND,((DOMAIN-SUFFIX,example.com),(DST-PORT,443)),Proxy",
            &ctx(),
        )
        .unwrap();
        assert_eq!(rule.adapter(), "Proxy");
        let hit = make_metadata("www.example.com", 443);
        let miss_port = make_metadata("www.example.com", 80);
        let miss_host = make_metadata("other.com", 443);
        assert!(rule.match_metadata(&hit, &noop_helper()));
        assert!(!rule.match_metadata(&miss_port, &noop_helper()));
        assert!(!rule.match_metadata(&miss_host, &noop_helper()));
    }

    #[test]
    fn test_parse_or_rule() {
        let rule = parse_rule("OR,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT", &ctx()).unwrap();
        assert_eq!(rule.adapter(), "DIRECT");
        assert!(rule.match_metadata(&make_metadata("a.com", 80), &noop_helper()));
        assert!(rule.match_metadata(&make_metadata("b.com", 80), &noop_helper()));
        assert!(!rule.match_metadata(&make_metadata("c.com", 80), &noop_helper()));
    }

    #[test]
    fn test_parse_not_rule() {
        let rule = parse_rule("NOT,((DOMAIN-SUFFIX,corp.example)),DIRECT", &ctx()).unwrap();
        assert_eq!(rule.adapter(), "DIRECT");
        assert!(!rule.match_metadata(&make_metadata("host.corp.example", 80), &noop_helper()));
        assert!(rule.match_metadata(&make_metadata("other.com", 80), &noop_helper()));
    }

    #[test]
    fn test_parse_logic_nested() {
        // AND containing an OR and a NOT.
        let rule = parse_rule(
            "AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(NOT,((DST-PORT,80)))),Proxy",
            &ctx(),
        )
        .unwrap();
        assert!(rule.match_metadata(&make_metadata("a.com", 443), &noop_helper()));
        assert!(rule.match_metadata(&make_metadata("b.com", 443), &noop_helper()));
        assert!(!rule.match_metadata(&make_metadata("a.com", 80), &noop_helper()));
        assert!(!rule.match_metadata(&make_metadata("c.com", 443), &noop_helper()));
    }

    #[test]
    fn test_parse_logic_inner_with_flag() {
        // IP-CIDR inner rule carrying its own `no-resolve` flag — splicing must
        // insert the placeholder before the flag, not after it.
        let rule = parse_rule(
            "AND,((IP-CIDR,192.168.0.0/16,no-resolve),(DST-PORT,443)),DIRECT",
            &ctx(),
        )
        .unwrap();
        let mut meta = make_metadata("", 443);
        meta.dst_ip = Some("192.168.1.5".parse().unwrap());
        assert!(rule.match_metadata(&meta, &noop_helper()));
    }

    #[test]
    fn test_parse_not_requires_single_inner() {
        let err = parse_rule("NOT,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT", &ctx())
            .err()
            .expect("NOT with multiple inner rules must error");
        assert!(err.contains("NOT"), "unexpected error: {err}");
    }

    #[test]
    fn test_parse_and_missing_adapter_errors() {
        let err = parse_rule("AND,((DOMAIN,a.com))", &ctx())
            .err()
            .expect("missing adapter must error");
        assert!(err.contains("adapter") || err.contains("ADAPTER"));
    }

    #[test]
    fn test_parse_geoip_without_reader_errors() {
        let result = parse_rule("GEOIP,CN,Proxy", &ctx());
        let Err(err) = result else {
            panic!("GEOIP parsing must error when no reader is configured");
        };
        assert!(err.contains("GEOIP"), "unexpected error: {err}");
    }

    // ─── GEOSITE (M1.D-2) ───────────────────────────────────────────

    /// G1 — parse dispatches GEOSITE to GeoSiteRule.
    #[test]
    fn test_parse_geosite_dispatches() {
        let rule = parse_rule("GEOSITE,cn,DIRECT", &ctx()).unwrap();
        assert_eq!(rule.rule_type().to_string(), "GEOSITE");
        assert_eq!(rule.adapter(), "DIRECT");
    }

    /// G2 — `no-resolve` is still accepted, but GEOSITE never demands
    /// resolution regardless (upstream parity; regression for #625).
    #[test]
    fn test_parse_geosite_no_resolve_flag() {
        let rule = parse_rule("GEOSITE,cn,DIRECT,no-resolve", &ctx()).unwrap();
        assert!(!rule.should_resolve_ip());
        let rule = parse_rule("GEOSITE,cn,DIRECT", &ctx()).unwrap();
        assert!(!rule.should_resolve_ip());
    }

    /// G3 — empty category hard-errors.
    #[test]
    fn test_parse_geosite_missing_category_errors() {
        let err = parse_rule("GEOSITE,,DIRECT", &ctx())
            .err()
            .expect("GEOSITE with empty category must error");
        assert!(err.contains("GEOSITE"), "unexpected error: {err}");
    }

    /// G4 — missing target (no adapter slot) hard-errors.
    #[test]
    fn test_parse_geosite_missing_target_errors() {
        let err = parse_rule("GEOSITE,cn", &ctx())
            .err()
            .expect("GEOSITE without target must error");
        assert!(
            err.contains("rule needs at least 3 parts"),
            "unexpected error: {err}"
        );
    }

    /// GEOSITE parses successfully without a DB (Class A divergence from
    /// upstream — upstream errors at parse; we tolerate and warn+no-match).
    /// upstream: rules/geosite.go — errors at parse if DB absent.
    /// NOT a parse error here.
    #[test]
    fn test_parse_geosite_without_db_tolerated() {
        assert!(parse_rule("GEOSITE,cn,DIRECT", &ctx()).is_ok());
    }

    // ─── `,src` trailing flag (issue #625 item 11; upstream
    // `rules/common.ParseParams` + `Metadata.SwapSrcDst`) ────────────────

    /// `parse_rule_flags`: `src` implies `no-resolve`; both flags may
    /// appear in either order and tolerate whitespace.
    #[test]
    fn test_parse_rule_flags() {
        let dst = |no_resolve, is_src| RuleFlags { no_resolve, is_src };
        assert_eq!(parse_rule_flags(None), dst(false, false));
        assert_eq!(parse_rule_flags(Some("no-resolve")), dst(true, false));
        assert_eq!(parse_rule_flags(Some("src")), dst(true, true));
        assert_eq!(parse_rule_flags(Some("no-resolve,src")), dst(true, true));
        assert_eq!(parse_rule_flags(Some("src, no-resolve")), dst(true, true));
        // Flag names compare case-insensitively — a deliberate superset of
        // upstream's exact match, consistent with `no-resolve` handling.
        assert_eq!(parse_rule_flags(Some("SRC")), dst(true, true));
        assert_eq!(parse_rule_flags(Some("No-Resolve")), dst(true, false));
        // Unknown flags are ignored, matching upstream param handling.
        assert_eq!(parse_rule_flags(Some("bogus")), dst(false, false));
        // A `src`-looking flag in an unknown name doesn't activate src.
        assert_eq!(parse_rule_flags(Some("src2")), dst(false, false));
    }

    /// `IP-CIDR,...,src` matches the *source* IP — a ported
    /// `IP-CIDR` config previously parsed fine but still matched `dst_ip`
    /// (#625 item 11 silent misroute).
    #[test]
    fn test_parse_ip_cidr_src_flag() {
        let rule = parse_rule("IP-CIDR,192.168.0.0/16,DIRECT,src", &ctx()).unwrap();
        let mut meta = make_metadata("example.com", 443);
        meta.src_ip = Some("192.168.1.5".parse().unwrap());
        meta.dst_ip = Some("203.0.113.1".parse().unwrap());
        assert!(rule.match_metadata(&meta, &noop_helper()));
        // The same addresses on the opposite axes must NOT match.
        meta.src_ip = Some("203.0.113.1".parse().unwrap());
        meta.dst_ip = Some("192.168.1.5".parse().unwrap());
        assert!(!rule.match_metadata(&meta, &noop_helper()));
        // `src` implies `no-resolve`: no dst resolution demand.
        assert!(!rule.should_resolve_ip());
    }

    /// `IP-SUFFIX,...,src` likewise routes onto the source axis.
    /// (IP-SUFFIX masks the *low* bits: `x.x.x.1` matches `0.0.0.1/8`.)
    #[test]
    fn test_parse_ip_suffix_src_flag() {
        let rule = parse_rule("IP-SUFFIX,0.0.0.1/8,DIRECT,src", &ctx()).unwrap();
        let mut meta = make_metadata("", 80);
        meta.src_ip = Some("192.0.2.1".parse().unwrap());
        meta.dst_ip = Some("198.51.100.2".parse().unwrap());
        assert!(rule.match_metadata(&meta, &noop_helper()));
        // The same suffix on the *destination* must not match a src rule.
        meta.src_ip = Some("198.51.100.2".parse().unwrap());
        meta.dst_ip = Some("192.0.2.1".parse().unwrap());
        assert!(!rule.match_metadata(&meta, &noop_helper()));
        assert!(!rule.should_resolve_ip());
    }

    /// Logic rules take the *last* comma field after the payload as the
    /// adapter, mirroring upstream `ParseRulePayload` (`target =
    /// item[l-1]`). A trailing `,src` must not be silently dropped —
    /// upstream would look up "src" as the adapter and fail; absorbing
    /// `Proxy,src` into one name would also dead-route the rule.
    #[test]
    fn test_parse_logic_adapter_uses_last_tail_field() {
        // `...,Proxy,src` → adapter "src", exactly like upstream: the
        // target resolves at match time as missing → warn + fall through
        // (issue #513 continue-on-missing), never silently via `Proxy`.
        let rule = parse_rule(
            "AND,((DOMAIN,and.example),(DST-PORT,443)),Proxy,src",
            &ctx(),
        )
        .unwrap();
        assert_eq!(rule.adapter(), "src");

        // Middle fields are ignored like upstream — `...,src,Proxy`
        // still resolves `Proxy` and matches.
        let rule = parse_rule(
            "AND,((DOMAIN,and.example),(DST-PORT,443)),src,Proxy",
            &ctx(),
        )
        .unwrap();
        assert_eq!(rule.adapter(), "Proxy");
        let mut meta = make_metadata("and.example", 443);
        meta.dst_ip = Some("203.0.113.1".parse().unwrap());
        assert!(rule.match_metadata(&meta, &noop_helper()));
    }

    /// A `MATCH` leg inside a logic group must be rejected (upstream
    /// `payloadToRule` parity) — it would splice into an always-true
    /// `FinalRule` leg.
    #[test]
    fn test_parse_logic_rejects_inner_match() {
        assert!(parse_rule("OR,((MATCH,x),(DOMAIN,a.example)),Proxy", &ctx()).is_err());
        // And at arbitrary nesting depth.
        assert!(parse_rule("AND,((NOT,((MATCH,x))),(DOMAIN,a.example)),Proxy", &ctx()).is_err());
        // A comma-containing DOMAIN-REGEX leg keeps its whole payload —
        // the spliced placeholder takes the (last-field) adapter slot so
        // `(DOMAIN-REGEX,a,b)` is the regex `a,b`, not a truncation to `a`.
        let rule = parse_rule(
            "OR,((DOMAIN-REGEX,a,b),(DOMAIN-SUFFIX,ok.example)),Proxy",
            &ctx(),
        )
        .unwrap();
        assert!(rule.match_metadata(&make_metadata("a,b", 443), &noop_helper()));
        assert!(!rule.match_metadata(&make_metadata("a", 443), &noop_helper()));
        // A comma-free DOMAIN-REGEX leg still parses.
        assert!(parse_rule("AND,((DOMAIN-REGEX,a+),(DOMAIN,a.example)),Proxy", &ctx()).is_ok());
        // An empty-payload leg would silently become match-all
        // (`DOMAIN-SUFFIX,` → ends_with("") is true) — reject loudly.
        assert!(parse_rule("OR,((DOMAIN-SUFFIX,),(DOMAIN,a.example)),Proxy", &ctx()).is_err());
        // Trailing comma is load-bearing: `(DOMAIN-KEYWORD,)` splices to
        // an empty keyword (match-all) without the guard, while a bare
        // `(DOMAIN-KEYWORD)` errors downstream on `< 2 parts` either way.
        assert!(parse_rule("OR,((DOMAIN-KEYWORD,),(DOMAIN,a.example)),Proxy", &ctx()).is_err());
    }

    /// Issue #974 review — delimiter bytes are literal in non-regex
    /// payloads: a glob's `[` or a path's `\` must not shadow the
    /// structural parens around a plain leg, exactly as the naive
    /// paren count scanned them before the escape/class pass existed.
    #[test]
    fn test_parse_logic_literal_delimiters_in_plain_legs() {
        use meow_common::Network;
        // `[` inside the wildcard glob is data, not a class opener —
        // the leg's `)` must still close it.
        let rule = parse_rule(
            "AND,((PROCESS-NAME-WILDCARD,worker[*),(NETWORK,tcp)),DIRECT",
            &ctx(),
        )
        .expect("literal `[` must not unbalance the group");
        let meta = Metadata {
            process: "worker[5".into(),
            network: Network::Tcp,
            ..Default::default()
        };
        assert!(rule.match_metadata(&meta, &noop_helper()));
        let miss = Metadata {
            process: "worker5".into(),
            network: Network::Tcp,
            ..Default::default()
        };
        assert!(!rule.match_metadata(&miss, &noop_helper()));
        // A `\` in a literal payload is just a byte — it does not eat
        // the closing paren either.
        assert!(parse_rule(
            "AND,((PROCESS-PATH-WILDCARD,C:\\dir\\),(DST-PORT,443)),DIRECT",
            &ctx()
        )
        .is_ok());
        // And the regex legs keep their escapes/classes — `a\),b`
        // and `x[(]y` still scan as one group each.
        assert!(parse_rule("AND,((DOMAIN-REGEX,a\\),b),(DST-PORT,443)),Proxy", &ctx()).is_ok());
        assert!(parse_rule("AND,((DOMAIN-REGEX,x[(]y),(DST-PORT,443)),Proxy", &ctx()).is_ok());
    }

    /// The inner-leg guards compare the config grammar's names, so the
    /// mihomo API spellings `GET /rules` reports must hit them too —
    /// `(Match,X)` is still an always-true `FinalRule` leg, while
    /// `(DomainRegex,a,b)` must reach the same comma-protected regex path
    /// as its `DOMAIN-REGEX` spelling (issue #882 review).
    #[test]
    fn test_parse_logic_rejects_inner_mihomo_spellings() {
        assert!(parse_rule("OR,((Match,x),(DOMAIN,a.example)),Proxy", &ctx()).is_err());
        let rule = parse_rule(
            "OR,((DomainRegex,a,b),(DOMAIN-SUFFIX,ok.example)),Proxy",
            &ctx(),
        )
        .unwrap();
        assert!(rule.match_metadata(&make_metadata("a,b", 443), &noop_helper()));
        assert!(!rule.match_metadata(&make_metadata("a", 443), &noop_helper()));
        // A comma-free mihomo-spelled regex leg still parses.
        assert!(parse_rule("AND,((DomainRegex,a+),(DOMAIN,a.example)),Proxy", &ctx()).is_ok());
    }

    /// `DOMAIN-REGEX` is comma-protected at the top level too (upstream
    /// `ParseRulePayload`, needTarget=true): the adapter is the last comma
    /// field and the expression is everything between the type and it.
    #[test]
    fn test_parse_domain_regex_last_field_adapter() {
        let rule = parse_rule(r"DOMAIN-REGEX,^api[0-9]{1,3}\.example$,DIRECT", &ctx()).unwrap();
        assert!(rule.match_metadata(&make_metadata("api12.example", 443), &noop_helper()));
        assert!(!rule.match_metadata(&make_metadata("api1234.example", 443), &noop_helper()));
        assert_eq!(rule.adapter(), "DIRECT");
        // `DOMAIN-REGEX,a,b` keeps the ordinary reading — payload `a`,
        // adapter `b` — because the adapter column is mandatory here.
        let rule = parse_rule("DOMAIN-REGEX,a,b", &ctx()).unwrap();
        assert!(rule.match_metadata(&make_metadata("a", 443), &noop_helper()));
        assert_eq!(rule.adapter(), "b");
        // `DOMAIN-REGEX,a,b,c` is regex `a,b` routed to `c`, not `a` → `b`.
        let rule = parse_rule("DOMAIN-REGEX,a,b,c", &ctx()).unwrap();
        assert!(rule.match_metadata(&make_metadata("a,b", 443), &noop_helper()));
        assert_eq!(rule.adapter(), "c");
        // An empty payload stays a zero-width match-all — the
        // `domain_payload_defect` machinery owns that warning (issue
        // #869), same as `DOMAIN-KEYWORD,,X`.
        assert!(parse_rule("DOMAIN-REGEX,,DIRECT", &ctx()).is_ok());
    }

    /// Issue #974 — the process regex types are comma-protected exactly
    /// like `DOMAIN-REGEX` (upstream treats them through the same
    /// needTarget path): the adapter is the last comma field, the
    /// pattern is everything between the type and it — including commas
    /// and flag-looking text.
    #[test]
    fn test_parse_process_regex_comma_protected() {
        let make_proc = |name: &str| Metadata {
            process: name.into(),
            ..Default::default()
        };
        // `no-resolve` is the *target* here, not a flag — the pattern is
        // `pattern,DIRECT` and matches a literal comma in the name.
        let rule = parse_rule("PROCESS-NAME-REGEX,pattern,DIRECT,no-resolve", &ctx()).unwrap();
        assert_eq!(rule.rule_type(), RuleType::ProcessNameRegex);
        assert_eq!(rule.adapter(), "no-resolve");
        assert_eq!(rule.payload(), "pattern,DIRECT");
        assert!(rule.match_metadata(&make_proc("pattern,direct"), &noop_helper()));
        assert!(!rule.match_metadata(&make_proc("pattern"), &noop_helper()));

        // Repetition bounds keep their commas.
        let rule = parse_rule(r"PROCESS-NAME-REGEX,^fo{1,3}$,DIRECT", &ctx()).unwrap();
        assert_eq!(rule.adapter(), "DIRECT");
        assert!(rule.match_metadata(&make_proc("foo"), &noop_helper()));
        assert!(!rule.match_metadata(&make_proc("foooo"), &noop_helper()));

        // Path axis keeps the whole string; the mihomo API spelling
        // (`ProcessPathRegex`) parses too.
        let rule = parse_rule(r"ProcessPathRegex,^/usr/bin/cu[rR]l$,Proxy", &ctx()).unwrap();
        assert_eq!(rule.rule_type(), RuleType::ProcessPathRegex);
        let path_meta = Metadata {
            process_path: "/usr/bin/curl".into(),
            ..Default::default()
        };
        assert!(rule.match_metadata(&path_meta, &noop_helper()));

        // Two-field and empty-adapter lines are errors; an empty pattern
        // is rejected by the constructor.
        assert!(parse_rule("PROCESS-NAME-REGEX,onlyone", &ctx()).is_err());
        assert!(parse_rule("PROCESS-NAME-REGEX,p,", &ctx()).is_err());
        assert!(parse_rule("PROCESS-NAME-REGEX,,T", &ctx()).is_err());
        assert!(parse_rule("PROCESS-PATH-REGEX,[,T", &ctx()).is_err());
    }

    /// Wildcard process rules use fixed fields: field 2 is the glob,
    /// field 3 the target, and anything later is an unused upstream
    /// params slot (`no-resolve`/`src`/junk all ignored — issue #974).
    #[test]
    fn test_parse_process_wildcard_fixed_fields() {
        let rule = parse_rule("PROCESS-NAME-WILDCARD,Cu?l*,DIRECT,no-resolve", &ctx()).unwrap();
        assert_eq!(rule.rule_type(), RuleType::ProcessNameWildcard);
        assert_eq!(rule.adapter(), "DIRECT");
        assert_eq!(rule.payload(), "Cu?l*");
        let curl = Metadata {
            process: "CURL.EXE".into(),
            ..Default::default()
        };
        assert!(rule.match_metadata(&curl, &noop_helper()));

        let path = parse_rule("PROCESS-PATH-WILDCARD,/opt/*/tool,Proxy,src", &ctx()).unwrap();
        let meta = Metadata {
            process_path: "/opt/a/b/tool".into(),
            ..Default::default()
        };
        assert!(path.match_metadata(&meta, &noop_helper()));

        // Empty glob / empty adapter are rejected; a glob containing a
        // comma is truncated to its first field exactly like every
        // other fixed-field rule (no comma protection for wildcards).
        assert!(parse_rule("PROCESS-NAME-WILDCARD,,T", &ctx()).is_err());
        assert!(parse_rule("PROCESS-NAME-WILDCARD,g,", &ctx()).is_err());
        let comma = parse_rule("PROCESS-NAME-WILDCARD,a,b,c", &ctx()).unwrap();
        assert_eq!(comma.payload(), "a");
        assert_eq!(comma.adapter(), "b");
    }

    /// A comma-containing process regex inside a logic group must not be
    /// truncated by the placeholder splice — the same protection the
    /// top-level arm gives (issue #974).
    #[test]
    fn test_parse_process_regex_inside_logic_group() {
        let meta = Metadata {
            process: "foo,direct".into(),
            host: "a.example".into(),
            ..Default::default()
        };
        // `(PROCESS-NAME-REGEX,foo,direct)` — payload `foo,direct` keeps
        // its comma; the placeholder adapter is spliced *after* it.
        let rule = parse_rule(
            "AND,((PROCESS-NAME-REGEX,foo,direct),(DOMAIN,a.example)),Proxy",
            &ctx(),
        )
        .unwrap();
        assert!(rule.match_metadata(&meta, &noop_helper()));

        // The wildcard types splice mid-position normally.
        let rule = parse_rule(
            "AND,((PROCESS-NAME-WILDCARD,foo*),(DOMAIN,a.example)),Proxy",
            &ctx(),
        )
        .unwrap();
        let meta2 = Metadata {
            process: "foobar".into(),
            host: "a.example".into(),
            ..Default::default()
        };
        assert!(rule.match_metadata(&meta2, &noop_helper()));
    }

    /// `IP-CIDR6,...,src` shares the IP-CIDR arm — IPv6 source axis.
    #[test]
    fn test_parse_ip_cidr6_src_flag() {
        let rule = parse_rule("IP-CIDR6,2001:db8::/32,DIRECT,src", &ctx()).unwrap();
        let mut meta = make_metadata("", 443);
        meta.src_ip = Some("2001:db8::5".parse().unwrap());
        meta.dst_ip = Some("192.0.2.9".parse().unwrap());
        assert!(rule.match_metadata(&meta, &noop_helper()));
        meta.src_ip = Some("192.0.2.9".parse().unwrap());
        meta.dst_ip = Some("2001:db8::5".parse().unwrap());
        assert!(!rule.match_metadata(&meta, &noop_helper()));
    }

    /// A dst-axis rule must not accidentally pick up `src` — plain
    /// `IP-CIDR` still matches `dst_ip` and demands resolution.
    #[test]
    fn test_parse_ip_cidr_dst_unchanged() {
        let rule = parse_rule("IP-CIDR,192.168.0.0/16,DIRECT", &ctx()).unwrap();
        let mut meta = make_metadata("", 80);
        meta.dst_ip = Some("192.168.9.9".parse().unwrap());
        assert!(rule.match_metadata(&meta, &noop_helper()));
        assert!(rule.should_resolve_ip());
    }

    /// `GEOIP,...,src` cannot bypass the GeoIP-DB requirement — the flag is
    /// parsed after the context check, like every other GEOIP arm.
    #[test]
    fn test_parse_geoip_src_flag_still_needs_db() {
        let err = parse_rule("GEOIP,CN,Proxy,src", &ctx())
            .err()
            .expect("GEOIP,src without a DB must error");
        assert!(err.contains("GEOIP"), "unexpected error: {err}");
    }

    /// Same for `IP-ASN,...,src` — the ASN DB check precedes flag use.
    #[test]
    fn test_parse_ip_asn_src_flag_still_needs_db() {
        let err = parse_rule("IP-ASN,13335,DIRECT,src", &ctx())
            .err()
            .expect("IP-ASN,src without a DB must error");
        assert!(err.contains("IP-ASN"), "unexpected error: {err}");
    }

    /// With a (possibly empty) GeoIP index the `GEOIP,...,src` arm must
    /// dispatch to `SrcGeoIpRule`, not a dst-axis `GeoIpRule` — the
    /// miss-lookup path still exercises the dispatch.
    #[test]
    fn test_parse_geoip_src_flag_dispatches_src_rule() {
        let ctx = ParserContext {
            geoip: Some(Arc::new(CountryIndex::default())),
            ..ParserContext::empty()
        };
        let rule = parse_rule("GEOIP,CN,Proxy,src", &ctx).unwrap();
        assert_eq!(rule.rule_type(), RuleType::SrcGeoIp);
        assert!(!rule.should_resolve_ip());
        // Unknown country → empty ranges → no match, upstream parity.
        let mut meta = make_metadata("", 80);
        meta.src_ip = Some("1.2.3.4".parse().unwrap());
        assert!(!rule.match_metadata(&meta, &noop_helper()));
    }

    /// `IP-ASN,...,src` dispatches to a src-axis `IpAsnRule`.
    #[test]
    fn test_parse_ip_asn_src_flag_dispatches_src_rule() {
        let ctx = ParserContext {
            asn: Some(Arc::new(AsnIndex::default())),
            ..ParserContext::empty()
        };
        let rule = parse_rule("IP-ASN,13335,DIRECT,src", &ctx).unwrap();
        assert_eq!(rule.rule_type(), RuleType::SrcIpAsn);
        assert!(!rule.should_resolve_ip());
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    /// Remote rule payloads (subscriptions, provider bodies) must not be
    /// able to drive unbounded recursion or per-level copying: nesting past
    /// MAX_LOGIC_DEPTH fails the line instead of overflowing the stack
    /// (issue #533 review).
    #[test]
    fn deeply_nested_logic_rule_errors_instead_of_overflowing() {
        // Each nested level is `AND,(( <inner-rule> ))` — the inner rule
        // carries no adapter (splice_inner_adapter substitutes a
        // placeholder for logic types).
        let mut line = String::new();
        for _ in 0..200 {
            line.push_str("AND,((");
        }
        line.push_str("DOMAIN,a.com");
        for _ in 0..200 {
            line.push_str("))");
        }
        line.push_str(",DIRECT");
        let Err(err) = parse_rule(&line, &ParserContext::empty()) else {
            panic!("nesting must error");
        };
        assert!(err.contains("nesting"), "unexpected error: {err}");
    }

    /// Sane nesting still parses.
    #[test]
    fn moderately_nested_logic_rule_parses() {
        let rule = parse_rule(
            "AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(NOT,((DOMAIN,c.com)))),DIRECT",
            &ParserContext::empty(),
        );
        assert!(rule.is_ok(), "unexpected: {}", rule.err().unwrap());
    }

    /// A single line beyond the length cap fails fast — bounds the
    /// per-level copy cost to depth × cap (issue #533 review).
    #[test]
    fn overlong_rule_line_errors() {
        let line = format!("AND,(({})),DIRECT", "x".repeat(MAX_RULE_LINE_LEN));
        let Err(err) = parse_rule(&line, &ParserContext::empty()) else {
            panic!("overlong line must error");
        };
        assert!(err.contains("exceeds"), "unexpected error: {err}");
    }
}

#[cfg(test)]
mod rematch_name_tests {
    use super::*;
    use meow_common::{Metadata, RuleMatchHelper, RuleType};

    fn ctx() -> ParserContext {
        ParserContext::empty()
    }

    /// Issue #1062 BREAKER probe: malformed rule-shaped wrappers and
    /// well-formed logic wrappers must not multiply rule-path and
    /// condition-path scans of the same regions. The exact review probe is
    /// sub-1KiB but used to reach the innermost atom millions of times.
    #[test]
    fn scanner_visits_nested_malformed_regions_linearly() {
        let mut line = "DOMAIN,x".to_string();
        for _ in 0..22 {
            line = format!("AND,(x({line})),DIRECT");
        }
        for _ in 0..20 {
            line = format!("AND,(({line}),(DOMAIN,x)),DIRECT");
        }
        assert!(line.len() < 1024, "probe length: {}", line.len());
        let (mentions, visits) = rematch_scan_visits_for_test(&line);
        assert!(!mentions, "the probe carries no REMATCH-NAME token");
        assert!(
            visits <= 4096,
            "scanner must be linear on the probe: {visits} visits for {} bytes",
            line.len()
        );
    }

    /// Config and API spellings plus upstream's `ToUpper` fold all reach
    /// the one rule type, adapter in field three (issue #974).
    #[test]
    fn parses_every_spelling() {
        for line in [
            "REMATCH-NAME,stage1,REJECT",
            "rematch-name,stage1,REJECT",
            "RematchName,stage1,REJECT",
        ] {
            let rule =
                parse_rule(line, &ctx()).unwrap_or_else(|e| panic!("'{line}' must parse: {e}"));
            assert_eq!(rule.rule_type(), RuleType::RematchName, "'{line}'");
            assert_eq!(rule.adapter(), "REJECT", "'{line}'");
            assert_eq!(rule.payload(), "stage1", "'{line}'");
        }
    }

    /// A missing target and an empty alternative list both fail — the
    /// latter would otherwise read as "also match the unset marker".
    #[test]
    fn rejects_missing_target_and_empty_alternatives() {
        assert!(parse_rule("REMATCH-NAME,stage1", &ctx()).is_err());
        assert!(parse_rule("REMATCH-NAME,a//b,REJECT", &ctx()).is_err());
        assert!(parse_rule("REMATCH-NAME,,REJECT", &ctx()).is_err());
    }

    /// Extra fields after the adapter are ignored like every leaf type's
    /// `ParseParams` leftovers upstream — `no-resolve` included.
    #[test]
    fn trailing_suffixes_ignored() {
        let rule = parse_rule("REMATCH-NAME,stage1,REJECT,no-resolve", &ctx()).unwrap();
        assert_eq!(rule.rule_type(), RuleType::RematchName);
        assert_eq!(rule.adapter(), "REJECT");
    }

    /// `*` and `|` are literal bytes — no wildcard, regex, substring or
    /// pipe-alternation semantics (issue #974): `a|b` matches only the
    /// marker literally spelled `a|b`.
    #[test]
    fn special_bytes_stay_literal() {
        let rule = parse_rule("REMATCH-NAME,a|b,REJECT", &ctx()).unwrap();
        let mut m = Metadata::default();
        m.set_rematch_name("a|b");
        assert!(rule.match_metadata(&m, &RuleMatchHelper));
        for miss in ["a", "b", "a|", "|b"] {
            m.set_rematch_name(miss);
            assert!(
                !rule.match_metadata(&m, &RuleMatchHelper),
                "'{miss}' must not match 'a|b'"
            );
        }
    }

    /// A `(REMATCH-NAME,…)` leg inside a logic group parses through the
    /// shared inner-leg grammar with the group's adapter (issue #974).
    #[test]
    fn logic_leg_parses_and_matches() {
        let rule = parse_rule(
            "AND,((REMATCH-NAME,stage1),(DOMAIN-SUFFIX,x.test)),REJECT",
            &ctx(),
        )
        .unwrap();
        let mut m = Metadata {
            host: "a.x.test".into(),
            ..Default::default()
        };
        m.set_rematch_name("stage1");
        assert!(rule.match_metadata(&m, &RuleMatchHelper));
        m.set_rematch_name("other");
        assert!(!rule.match_metadata(&m, &RuleMatchHelper));
    }

    /// The `sub-rules` conditional form shares the same leg grammar — a
    /// REMATCH-NAME leaf inside `(cond)` reaches the block dispatch.
    #[test]
    fn sub_rule_condition_leaf_parses() {
        let leaf = parse_inner_leg("REMATCH-NAME,stage1", &ctx(), &Default::default(), 0)
            .expect("condition leaf parses");
        assert_eq!(leaf.rule_type(), RuleType::RematchName);
    }

    /// `line_mentions_rematch_name` is the type-position gate meow-config
    /// applies to lines that already failed to parse (issue #974): true
    /// on head spellings and nested predicates, false on unrelated lines
    /// *and on payload text* — `IP-CIDR,REMATCH-NAME,x` is a bad CIDR
    /// line, not a rematch predicate.
    #[test]
    fn mentions_gate_flags_rematch_lines() {
        for line in [
            "REMATCH-NAME,stage1,REJECT",
            "rematch-name,stage1,REJECT",
            "RematchName,stage1,REJECT",
            "AND,((REMATCH-NAME,a),(DOMAIN,x)),REJECT",
            "SUB-RULE,(REMATCH-NAME,a),blk",
            "SUB-RULE,(AND,(REMATCH-NAME,a),(DOMAIN,x)),blk",
            "REMATCH-NAME,a//b,REJECT",
        ] {
            assert!(line_mentions_rematch_name(line), "'{line}'");
        }
        for line in [
            "DOMAIN,x,REJECT",
            "MATCH,DIRECT",
            "REMATCHNAMES,x,D",
            // Payload position is data, never a type (issue #974 review).
            "IP-CIDR,REMATCH-NAME,x,REJECT",
            "DOMAIN-KEYWORD,REMATCH-NAME,REJECT",
            "AND,((DOMAIN-KEYWORD,REMATCH-NAME),(DOMAIN,x)),REJECT",
            // A `(` inside a token is payload text — regex groups do not
            // open a type position (issue #974 review).
            "DOMAIN-REGEX,^(REMATCH-NAME)x,REJECT",
            "AND,((DOMAIN-REGEX,^(REMATCH-NAME)x),(DOMAIN,y)),REJECT",
        ] {
            assert!(!line_mentions_rematch_name(line), "'{line}'");
        }
    }

    #[test]
    fn nested_parens_in_regex_payload_keep_escape_and_class_rules() {
        let ctx = ParserContext::empty();
        // Escaped `\)` inside nested capturing group `(foo\)bar)`.
        let r1 = parse_rule(
            r"AND,((DOMAIN-REGEX,(foo\)bar)),(DOMAIN-KEYWORD,foo)),DIRECT",
            &ctx,
        )
        .expect("escaped paren inside nested regex group must parse");
        assert!(r1.match_metadata(
            &meow_common::Metadata {
                host: "foo)bar".into(),
                ..Default::default()
            },
            &meow_common::RuleMatchHelper,
        ));
        // Character class `[)]` inside nested capturing group `a([)]b)`.
        let r2 = parse_rule(
            "AND,((DOMAIN-REGEX,a([)]b)),(DOMAIN-KEYWORD,a)),DIRECT",
            &ctx,
        )
        .expect("char-class paren inside nested regex group must parse");
        assert!(r2.match_metadata(
            &meow_common::Metadata {
                host: "a)b".into(),
                ..Default::default()
            },
            &meow_common::RuleMatchHelper,
        ));
        // Same nesting inside SUB-RULE condition (`split_group_items`).
        let _cond = crate::sub_rule_cond::parse_cond(
            r"(AND,((DOMAIN-REGEX,(foo\)bar)),(DOMAIN-KEYWORD,foo)))",
        )
        .expect("SUB-RULE condition must propagate in_regex into nested parens");

        // Nested / POSIX character classes containing `)` after inner `]`.
        let r3 = parse_rule(
            "AND,((DOMAIN-REGEX,[[:alpha:])]),(DOMAIN-KEYWORD,a)),DIRECT",
            &ctx,
        )
        .expect("POSIX char class containing ) must parse");
        assert!(r3.match_metadata(
            &meow_common::Metadata {
                host: "a)".into(),
                ..Default::default()
            },
            &meow_common::RuleMatchHelper,
        ));
        let r4 = parse_rule(
            "AND,((DOMAIN-REGEX,[a-z&&[^c])]),(DOMAIN-KEYWORD,a)),DIRECT",
            &ctx,
        )
        .expect("nested char class intersection containing ) must parse");
        assert!(r4.match_metadata(
            &meow_common::Metadata {
                host: "a)".into(),
                ..Default::default()
            },
            &meow_common::RuleMatchHelper,
        ));
    }
}
