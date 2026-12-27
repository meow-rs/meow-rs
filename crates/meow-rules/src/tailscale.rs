//! Dynamic `TAILSCALE,<proxy-name>,<target>[,no-resolve]` rule — matches
//! destination hosts and IPs belonging to an active Tailscale node's
//! lock-free [`meow_common::TailnetRouteSnapshot`] (peer addresses, accepted subnet
//! routes, Quad100, and MagicDNS / Split-DNS domains).
//!
//! While the named node is starting, logged out, or awaiting its initial
//! `MapResponse` (`snapshot.ready == false`), the rule evaluates to `false`
//! so non-tailnet CGNAT (`100.64.0.0/10`) or unrelated traffic falls through
//! cleanly instead of blackholing.

use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType, TailnetRouteHandle};
use smol_str::SmolStr;

use crate::adapter::{intern_adapter, Adapter};

pub struct TailscaleRule {
    proxy_name: SmolStr,
    adapter: Adapter,
    route_handle: TailnetRouteHandle,
    no_resolve: bool,
}

impl TailscaleRule {
    pub fn new(
        proxy_name: &str,
        adapter: &str,
        route_handle: TailnetRouteHandle,
        no_resolve: bool,
    ) -> Result<Self, String> {
        let trimmed = proxy_name.trim();
        if trimmed.is_empty() {
            return Err("TAILSCALE rule requires a non-empty tailscale proxy name".into());
        }
        let target = adapter.trim();
        if target.is_empty() {
            return Err("TAILSCALE rule requires a non-empty target adapter".into());
        }
        Ok(Self {
            proxy_name: SmolStr::new(trimmed),
            adapter: intern_adapter(target),
            route_handle,
            no_resolve,
        })
    }
}

impl Rule for TailscaleRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Tailscale
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        let snap = self.route_handle.snapshot();
        if !snap.ready {
            return false;
        }
        let host = metadata.rule_host();
        if !host.is_empty() && snap.matches_domain(host) {
            return true;
        }
        if let Some(ip) = metadata.dst_ip {
            if snap.matches_ip(ip) {
                return true;
            }
        }
        false
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.proxy_name
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use meow_common::{Metadata, RuleMatchHelper, TailnetRouteSnapshot, TailscaleRegistry};

    use super::*;

    #[test]
    fn tailscale_rule_returns_false_until_ready_then_matches_domains_and_ips() {
        let reg = TailscaleRegistry::new();
        let handle = reg.route_handle_for("ts-corp");
        let rule = TailscaleRule::new("ts-corp", "ts-corp", handle.clone(), false).unwrap();
        let helper = RuleMatchHelper;

        let mut meta_dom = Metadata {
            host: "nas.tailnet.example".into(),
            dst_port: 443,
            ..Default::default()
        };
        assert!(!rule.match_metadata(&meta_dom, &helper));
        assert!(rule.should_resolve_ip());

        let mut exact = HashSet::new();
        exact.insert(SmolStr::new("nas"));
        handle.store(TailnetRouteSnapshot {
            ready: true,
            magic_dns: true,
            self_ips: vec!["100.64.0.1".parse().unwrap()],
            routed_nets: vec![
                "100.64.0.2/32".parse().unwrap(),
                "10.42.0.0/16".parse().unwrap(),
            ],
            exact_domains: exact,
            domain_suffixes: vec![SmolStr::new("tailnet.example")],
        });

        assert!(rule.match_metadata(&meta_dom, &helper));

        meta_dom.host = "nas".into();
        assert!(rule.match_metadata(&meta_dom, &helper));

        let meta_peer_ip = Metadata {
            dst_ip: Some("100.64.0.2".parse().unwrap()),
            dst_port: 22,
            ..Default::default()
        };
        assert!(rule.match_metadata(&meta_peer_ip, &helper));

        let meta_subnet = Metadata {
            dst_ip: Some("10.42.9.15".parse().unwrap()),
            dst_port: 5432,
            ..Default::default()
        };
        assert!(rule.match_metadata(&meta_subnet, &helper));

        // Unowned CGNAT IP (`100.64.99.99`) must NOT match!
        let meta_other_cgnat = Metadata {
            dst_ip: Some("100.64.99.99".parse().unwrap()),
            dst_port: 80,
            ..Default::default()
        };
        assert!(!rule.match_metadata(&meta_other_cgnat, &helper));
    }
}
