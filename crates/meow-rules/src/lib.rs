//! Rule matching engine and parser for the meow-rs proxy kernel.
//!
//! Domain, IP-CIDR, GeoIP, process, and logic (`AND`/`OR`/`NOT`) rules, plus
//! the parser that turns Clash-style rule lines into matchers.

pub mod adapter;
pub mod asn_index;
pub mod country_index;
pub mod domain;
pub mod domain_key;
pub mod domain_keyword;
pub mod domain_regex;
pub mod domain_suffix;
pub mod domain_wildcard;
pub mod dscp;
pub mod final_rule;
pub mod geoip;
pub mod geosite;
pub mod geosite_dat;
pub mod geosite_rule;
pub mod in_name;
pub mod in_port;
pub mod in_type;
pub mod in_user;
pub mod ip_asn;
pub mod ip_set;
pub mod ip_suffix;
pub mod ipcidr;
pub mod logic;
pub mod mrs_parser;
pub mod network;
pub mod parser;
pub mod port;
pub mod process;
pub mod process_path;
pub mod process_pattern;
pub mod rematch_name;
pub mod rule_set;
pub mod rule_set_rule;
pub mod src_geoip;
pub mod sub_rule;
pub mod sub_rule_cond;
#[cfg(feature = "tailscale")]
pub mod tailscale;
pub mod uid;

pub use domain_key::{
    domain_exact_payload_is_dead, domain_key_defect, domain_key_has_dead_label, domain_key_is_dead,
    domain_keyword_payload_is_dead, domain_keyword_payload_matches_all,
    domain_rule_payload_is_dead, domain_wildcard_payload_is_dead, DomainKeyDefect,
};
pub use parser::{
    line_mentions_rematch_name, parse_rule, parse_rule_flags, parse_rule_with_rule_sets,
    ParserContext, RuleFlags, RuleSets,
};
pub use rule_set::{
    build_rule_set, build_rule_set_checked, build_rule_set_from_mrs,
    build_rule_set_from_mrs_with_behavior, is_mrs_bytes, ClassicalRuleSet, DomainRuleSet,
    IpCidrRuleSet, RuleSet, RuleSetBehavior, RuleSetFormat,
};
pub use rule_set_rule::RuleSetRule;
