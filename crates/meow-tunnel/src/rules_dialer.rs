//! `dns.respect-rules`: dial a nameserver's *own* connection through the
//! tunnel's rule engine.
//!
//! mihomo's `respect-rules` reuses `resolveMetadata` on a synthetic
//! `metadata` whose destination is the upstream DNS server
//! (`tunnel/dns_dialer.go`): the rules pick a proxy for the DNS server, not
//! for the domain being looked up. This module is the meow-rs counterpart —
//! it holds a weak handle to the tunnel instead of capturing a route
//! generation, so a `rules:`/`proxies:` swap is picked up by the next dial
//! with no republish (and no chance of pinning a dead generation).
//!
//! Recursion is bounded by configuration, not by this code:
//! `dns.respect-rules` requires `proxy-server-nameserver`
//! (`RawDns::respect_rules`), so the proxy's own server hostname resolves
//! through a resolver that is deliberately *not* rule-routed, and the
//! nameserver URLs themselves are resolved at build time.

use crate::tunnel::{ResolvedTarget, TunnelInner};
use meow_common::{
    AdapterType, DelayHistory, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use std::sync::{Arc, Weak};
use tracing::debug;

/// The adapter a `respect-rules` nameserver dials through: a thin router over
/// one live tunnel.
///
/// Health surface is inert — this adapter never appears in the route table and
/// no health check ever probes it, so it reports "alive while the tunnel
/// exists" and no delay history.
pub struct RulesDialer {
    inner: Weak<TunnelInner>,
    /// Resolver that fills `dst_ip` for a hostname upstream before the rule
    /// scan. mihomo resolves the nameserver with the dialer's resolver and
    /// keeps `Host`, so both domain and IP rules can match; meow-rs passes the
    /// proxy-server resolver (`dns.proxy-server-nameserver`), which is the
    /// rule-free bootstrap path the key already requires.
    resolver: Option<Arc<meow_dns::Resolver>>,
    /// Inert health cell — the router is never probed (it is not in the route
    /// table), and `ProxyAdapter::health` must return a reference that does not
    /// borrow through a lock guard.
    health: ProxyHealth,
}

impl RulesDialer {
    pub fn new(inner: Weak<TunnelInner>, resolver: Option<Arc<meow_dns::Resolver>>) -> Self {
        Self {
            inner,
            resolver,
            health: ProxyHealth::new(),
        }
    }

    /// The tunnel's decision for `metadata`, plus the route generation it came
    /// from. The caller must keep the returned target alive across the dial —
    /// it pins the generation's dialer registry (see [`ResolvedTarget`]).
    async fn resolve(&self, metadata: &Metadata) -> Result<(ResolvedTarget, Metadata)> {
        let inner = self.inner.upgrade().ok_or_else(|| {
            MeowError::Proxy("dns.respect-rules: the owning tunnel no longer exists".into())
        })?;
        // mihomo's `DNSDialer` resolves the nameserver address before the rule
        // scan and keeps `Host` — `DOMAIN` rules see the name, `IP-CIDR`/
        // `GEOIP` see a fresh address, and the adapter receives both. The
        // lookup runs on the fence-exempt proxy-server path: this dial is
        // already inside a DNS exchange, and the proxy resolver is the
        // bootstrap that must never be rule-routed.
        let mut resolved = metadata.clone();
        if resolved.dst_ip.is_none() && !resolved.host.is_empty() {
            if let Some(resolver) = &self.resolver {
                match resolver.resolve_ip_for_proxy_server(&resolved.host).await {
                    Ok(Some(ip)) => resolved.dst_ip = Some(ip),
                    Ok(None) => debug!(
                        upstream = %resolved.host,
                        "dns.respect-rules: upstream hostname has no address; IP rules will not match it"
                    ),
                    Err(error) => debug!(
                        upstream = %resolved.host,
                        %error,
                        "dns.respect-rules: upstream hostname lookup failed; IP rules will not match it"
                    ),
                }
            }
        }
        // `resolve_proxy` is mihomo's `resolveMetadata`: special-proxy forward,
        // then mode dispatch (direct/global/rule), then the rule scan with lazy
        // IP/process enrichment. `metadata.type` is `inner`, so a process rule
        // never triggers an OS lookup on the DNS path.
        let target = inner.resolve_proxy(&resolved).await.ok_or_else(|| {
            MeowError::Proxy("dns.respect-rules: the rule engine returned no decision".into())
        })?;
        debug!(
            upstream = %resolved.host,
            port = resolved.dst_port,
            adapter = target.adapter.name(),
            rule = %target.rule_name,
            "dns.respect-rules: nameserver dial routed"
        );
        Ok((target, resolved))
    }
}

/// Fill `cell` with a dialer bound to `tunnel`.
///
/// Called by the two install sites — `meow` startup and
/// `meow_api::routes::install_resolver_everywhere` — so the construction
/// contract lives in one place. Publish *before* the resolver generation
/// becomes reachable (`Tunnel::set_resolver`): a query that lands on the new
/// generation while its cell is still empty fails its rule-routed dial.
pub fn publish(
    cell: &meow_dns::RespectRulesCell,
    tunnel: &crate::Tunnel,
    resolver: Option<Arc<meow_dns::Resolver>>,
) {
    *cell.write() = Some(Arc::new(RulesDialer::new(tunnel.weak_inner(), resolver)));
}

#[async_trait::async_trait]
impl ProxyAdapter for RulesDialer {
    fn name(&self) -> &str {
        meow_dns::RESPECT_RULES_PROXY
    }

    fn addr(&self) -> &str {
        ""
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Direct
    }

    fn support_udp(&self) -> bool {
        // The matched adapter answers for itself at dial time; claiming UDP
        // here keeps the DNS build from rejecting UDP upstreams up front.
        true
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        // `target` owns the pinned route generation (see `ResolvedTarget`)
        // and stays in scope for the whole dial; `resolved` carries the
        // address the rule scan saw, so the adapter dials the same one.
        let (target, resolved) = self.resolve(metadata).await?;
        target.adapter.dial_tcp(&resolved).await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let (target, resolved) = self.resolve(metadata).await?;
        target.adapter.dial_udp(&resolved).await
    }
}

impl Proxy for RulesDialer {
    fn alive(&self) -> bool {
        self.inner.strong_count() > 0
    }

    fn alive_for_url(&self, _url: &str) -> bool {
        self.alive()
    }

    fn last_delay(&self) -> u16 {
        0
    }

    fn last_delay_for_url(&self, _url: &str) -> u16 {
        0
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_common::{ConnType, DnsMode, Network, ProxyHealth};
    use std::collections::HashMap;

    /// A proxy that records the fact it was dialled by failing with its name.
    struct Recording {
        name: &'static str,
        health: ProxyHealth,
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for Recording {
        fn name(&self) -> &str {
            self.name
        }
        fn addr(&self) -> &str {
            ""
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
            Err(MeowError::Proxy(format!("{} dialed", self.name)))
        }
        async fn dial_udp(&self, _metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            Err(MeowError::Proxy(format!("{} dialed", self.name)))
        }
    }

    impl Proxy for Recording {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    fn recording_proxies() -> HashMap<smol_str::SmolStr, Arc<dyn Proxy>> {
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        for name in ["HIT", "MISS"] {
            proxies.insert(
                smol_str::SmolStr::new(name),
                Arc::new(Recording {
                    name,
                    health: ProxyHealth::new(),
                }) as Arc<dyn Proxy>,
            );
        }
        proxies
    }

    fn rules(lines: &[&str]) -> Vec<Box<dyn meow_common::Rule>> {
        lines
            .iter()
            .map(|line| {
                meow_rules::parse_rule(line, &meow_rules::ParserContext::default()).unwrap()
            })
            .collect()
    }

    fn tunnel_with(lines: &[&str]) -> crate::Tunnel {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            true,
            false,
        ));
        let tunnel = crate::Tunnel::new(resolver);
        tunnel.update_routing(
            recording_proxies(),
            rules(lines),
            Default::default(),
            Default::default(),
        );
        tunnel
    }

    /// The metadata the DNS client builds for a proxied exchange: the
    /// upstream's own address, `type: inner`.
    fn upstream_meta(ip: &str) -> Metadata {
        Metadata {
            network: Network::Tcp,
            conn_type: ConnType::Inner,
            host: ip.into(),
            dst_ip: Some(ip.parse().unwrap()),
            dst_port: 53,
            internal: true,
            ..Default::default()
        }
    }

    /// The rules see the *nameserver* address, so an IP rule above the
    /// catch-all decides which adapter carries the DNS query.
    #[tokio::test]
    async fn routes_the_upstream_dial_by_rule() {
        let tunnel = tunnel_with(&["IP-CIDR,192.0.2.0/24,HIT", "MATCH,MISS"]);
        let dialer = RulesDialer::new(tunnel.weak_inner(), None);

        let Err(err) = dialer.dial_tcp(&upstream_meta("192.0.2.53")).await else {
            panic!("the recording proxy always fails the dial");
        };
        assert!(err.to_string().contains("HIT dialed"), "{err}");

        let Err(err) = dialer.dial_tcp(&upstream_meta("198.51.100.7")).await else {
            panic!("the recording proxy always fails the dial");
        };
        assert!(err.to_string().contains("MISS dialed"), "{err}");
    }

    /// The design promise: a `rules:` swap is seen by the *next* dial with
    /// no republish and no pinned generation.
    #[tokio::test]
    async fn rules_swap_is_seen_by_the_next_dial() {
        let tunnel = tunnel_with(&["MATCH,MISS"]);
        let dialer = RulesDialer::new(tunnel.weak_inner(), None);
        let Err(err) = dialer.dial_tcp(&upstream_meta("192.0.2.53")).await else {
            panic!("the recording proxy always fails the dial");
        };
        assert!(err.to_string().contains("MISS dialed"), "{err}");

        tunnel.update_routing(
            recording_proxies(),
            rules(&["MATCH,HIT"]),
            Default::default(),
            Default::default(),
        );
        let Err(err) = dialer.dial_tcp(&upstream_meta("192.0.2.53")).await else {
            panic!("the recording proxy always fails the dial");
        };
        assert!(err.to_string().contains("HIT dialed"), "{err}");
    }

    /// A UDP upstream goes through `dial_udp` and must honour the same rule
    /// decision.
    #[tokio::test]
    async fn udp_dials_follow_the_same_decision() {
        let tunnel = tunnel_with(&["IP-CIDR,192.0.2.0/24,HIT", "MATCH,MISS"]);
        let dialer = RulesDialer::new(tunnel.weak_inner(), None);
        let mut meta = upstream_meta("192.0.2.53");
        meta.network = Network::Udp;
        let Err(err) = dialer.dial_udp(&meta).await else {
            panic!("the recording proxy always fails the dial");
        };
        assert!(err.to_string().contains("HIT dialed"), "{err}");
    }

    fn hosts_resolver(entries: &[(&str, &str)]) -> Arc<meow_dns::Resolver> {
        let mut trie = meow_trie::DomainTrie::new();
        for (host, ip) in entries {
            assert!(trie.insert(
                host,
                meow_dns::HostEntry::Addresses(vec![ip.parse().unwrap()]),
            ));
        }
        Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            trie,
            true,
            false,
        ))
    }

    /// mihomo parity: a hostname upstream is resolved **before** the rule
    /// scan — `Host` stays for `DOMAIN` rules, `DstIP` is filled for
    /// `IP-CIDR`/`GEOIP` — and the same metadata reaches the adapter.
    #[tokio::test]
    async fn hostname_upstream_is_resolved_before_the_rule_scan() {
        let tunnel = tunnel_with(&["IP-CIDR,192.0.2.0/24,HIT", "MATCH,MISS"]);
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.test".into();
        meta.dst_ip = None;
        let Err(err) = dialer.dial_tcp(&meta).await else {
            panic!("the recording proxy always fails the dial");
        };
        assert!(err.to_string().contains("HIT dialed"), "{err}");
    }

    /// A dial after the tunnel is gone must fail loudly instead of falling
    /// back to a direct connection.
    #[tokio::test]
    async fn dead_tunnel_fails_the_dial() {
        let weak = {
            let tunnel = tunnel_with(&["MATCH,MISS"]);
            tunnel.weak_inner()
        };
        let dialer = RulesDialer::new(weak, None);
        let Err(err) = dialer.dial_tcp(&upstream_meta("192.0.2.53")).await else {
            panic!("a dead tunnel must not dial");
        };
        assert!(err.to_string().contains("no longer exists"), "{err}");
    }
}
