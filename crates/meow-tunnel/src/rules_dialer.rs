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
//! through a resolver that is deliberately *not* rule-routed. Hostname
//! nameserver URLs are resolved *per dial* through the `default-nameserver`
//! bootstrap resolver below — never the rule-routed resolver itself — and
//! the answer fills `dst_ip` before the rule scan.

use crate::tunnel::{ResolvedTarget, TunnelInner};
use meow_common::{
    AdapterType, DelayHistory, MeowError, Metadata, Proxy, ProxyAdapter, ProxyConn, ProxyHealth,
    ProxyPacketConn, Result,
};
use std::net::SocketAddr;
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
    /// scan — the `default-nameserver` bootstrap resolver, matching mihomo
    /// where every list's clients share the one `defaultResolver` view.
    /// mihomo keeps `Host` so both domain and IP rules can match; meow-rs
    /// does the same for the scan, then clears the host before the dial only
    /// where the terminal would locally re-resolve it through a different
    /// view (see `dial_tcp`/`dial_udp`) — remote-resolution UDP terminals
    /// keep it, because for them the host IS the on-wire target.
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
        // lookup runs on the dedicated default-nameserver bootstrap resolver
        // installed at construction, through the fence exemption the
        // proxy-server-resolution path uses: this dial is already inside a
        // DNS exchange, and the bootstrap must never be rule-routed itself.
        let mut resolved = metadata.clone();
        if resolved.dst_ip.is_none() && !resolved.host.is_empty() {
            let Some(resolver) = &self.resolver else {
                return Err(MeowError::Proxy(
                    "dns.respect-rules: no resolver is installed for the upstream hostname".into(),
                ));
            };
            // mihomo terminates the dial at the first address-resolution
            // failure (`tunnel/dns_dialer.go`): continuing would hand the
            // query to the next rule — usually `MATCH,DIRECT` — which would
            // resolve the same name again through the system resolver, the
            // exact leak this key exists to prevent.
            match resolver.resolve_ip_for_proxy_server(&resolved.host).await {
                Ok(Some(ip)) => resolved.dst_ip = Some(ip),
                Ok(None) => {
                    return Err(MeowError::Proxy(format!(
                        "dns.respect-rules: no address for upstream '{}'",
                        resolved.host
                    )))
                }
                Err(error) => {
                    return Err(MeowError::Proxy(format!(
                        "dns.respect-rules: upstream '{}' lookup failed: {error}",
                        resolved.host
                    )))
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

/// A packet conn whose send path ignores the caller's advisory peer and uses
/// the address the rules resolved.
///
/// A UDP nameserver with a hostname target reaches the adapter as a name only;
/// `DIRECT` then binds an unbound socket and writes to whatever peer the DNS
/// client passes — the advisory `0.0.0.0` placeholder. Adapters that carry a
/// domain write target (SOCKS5/UoT) ignore that argument, so re-pinning it is
/// a no-op for them and the difference for `DIRECT`.
struct PeerPinnedPacketConn {
    inner: Box<dyn ProxyPacketConn>,
    peer: SocketAddr,
    /// Whether the conn is a remote-resolution transport (`true`) or a
    /// wire-visible one — direct/compatible socket, WireGuard — (`false`).
    /// The dialer sets this from the SAME terminal probe that decided the
    /// host-clearing. On a remote-resolution transport the association is
    /// single-target, the outer path is authenticated by the transport
    /// itself, and the port is the only checkable wire identity: every
    /// port-matching source — unspecified bookkeeping or the remote
    /// resolver's divergent concrete answer for a name-bound association —
    /// normalizes to the pin. On a wire-visible conn an unspecified source
    /// is wire garbage and only the pin's own concrete replies pass.
    normalize_unspecified: bool,
}

#[async_trait::async_trait]
impl ProxyPacketConn for PeerPinnedPacketConn {
    /// Read contract of the single-peer wrapper: a datagram either comes
    /// from the pinned peer or is dropped — there is no third outcome. What
    /// an *unspecified* source means depends on the conn shape the dialer
    /// threaded in:
    ///
    /// Remote-resolution transports (`normalize_unspecified`): a VLESS UDP
    /// association or bound mux stream with a domain target cannot know the
    /// address the server resolved, so it synthesizes `0.0.0.0` as the read
    /// source — pure bookkeeping for "the association target", and every
    /// write this wrapper makes goes to the pin, so the target IS the pin.
    /// Normalization is required, not cosmetic: the QUIC driver feeds the
    /// source into `quiche::RecvInfo`, and quiche — connected to the
    /// bootstrap peer this wrapper pins — drops packets from a path it never
    /// dialed, so a `0.0.0.0` source kills the handshake at the path
    /// boundary. The port is evidence, not noise: every transport that
    /// synthesizes the unspecified source reports the association's own
    /// destination port (VLESS `conn.rs` and `mux/client.rs` construct the
    /// bound as unspecified-IP + `dst_port`; Trojan/UoT echo the wire port
    /// of a server replying to the single target), so a mismatched port is
    /// garbage and the datagram is dropped rather than normalized. VMess is
    /// not in this list: its read path synthesizes the source from
    /// `metadata.dst_ip` when present — always the concrete pin on this
    /// dialer's path.
    ///
    /// Wire-visible conns (direct/compatible sockets, WireGuard — the shape
    /// the host-clearing probe identifies): an unspecified source is wire
    /// garbage, not bookkeeping. A direct unbound socket reports the kernel
    /// `recv_from` verbatim, so a foreign datagram spoofed with source
    /// `0.0.0.0` would otherwise be misattributed to the pin; WireGuard is
    /// intrinsically multi-source, so unrelated tunnel traffic could carry
    /// one. No legitimate wire datagram is ever unspecified, so this shape
    /// drops them all — deliberately stricter than the pre-normalization
    /// pass-through, which accepted them unverified.
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        // Without this filter the conn is an unbound socket in the
        // `DIRECT` case: any internet host can blast a spoofed datagram
        // carrying a matching DNS ID into the exchange, where the old
        // direct path's `connect()`ed socket filtered it in the kernel.
        // Canonical comparison accepts the IPv4-mapped spelling of one
        // peer.
        loop {
            let (n, from) = self.inner.read_packet(buf).await?;
            let canonical = meow_common::canonical_socket_addr(from);
            if self.normalize_unspecified {
                // Remote-resolution transport: the association is
                // single-target by construction, so the port is the only
                // checkable wire identity — and only as garbage
                // discrimination. Unspecified sources are the transport's
                // bookkeeping for "the association target". Divergent
                // concrete sources are the remote resolver's legitimate
                // answer once the host rides the wire as a name (the
                // point of delegation is that the front's view may
                // diverge from the bootstrap answer), and even for a
                // literal target the outer path is authenticated by the
                // transport itself — TLS, cipher, or the kernel-connected
                // relay socket — so a concrete source proves nothing
                // either way. Every accepted datagram normalizes to the
                // pin: the consumer (quiche's connected path, the DNS
                // client's peer check) must see the one endpoint it
                // dialed. A mismatched port is garbage no single-target
                // association can produce — dropped like before.
                if canonical.port() == self.peer.port() {
                    return Ok((n, self.peer));
                }
                continue;
            }
            if canonical.ip().is_unspecified() {
                // Wire-visible conn: no legitimate wire datagram is ever
                // unspecified, so this is spoof garbage, not bookkeeping.
                continue;
            }
            // Deliver the canonical form of the same endpoint, not the raw
            // wire spelling: v4-mapped and plain v4 are semantically one
            // peer, but quiche opened its path with the canonical pin and
            // discards a RecvInfo source that differs in form. No consumer
            // depends on the wire spelling — the DNS client verifies by
            // canonical comparison itself.
            if canonical == meow_common::canonical_socket_addr(self.peer) {
                return Ok((n, canonical));
            }
        }
    }

    async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
        self.inner.write_packet(buf, &self.peer).await
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn close(&self) -> Result<()> {
        self.inner.close()
    }

    /// Writes are pinned locally, so where a datagram goes *is* local fact
    /// for this wrapper — with one exception: an inner conn that knows
    /// better (a direct socket `connect()`ed elsewhere under
    /// `dns.direct-nameserver`) outranks the pin. Forwarding the pin as
    /// `requested` keeps an unbound inner socket's canonical answer
    /// identical to the pin itself.
    fn local_udp_destination(&self, requested: SocketAddr) -> Option<SocketAddr> {
        let _ = requested;
        Some(
            self.inner
                .local_udp_destination(self.peer)
                .unwrap_or(self.peer),
        )
    }

    fn udp_target_is_delegated(&self) -> bool {
        self.inner.udp_target_is_delegated()
    }
}

/// mihomo's `IsL3Protocol` walk — the implementation lives in
/// [`meow_common::terminal_is_local`] so `meow-proxy`'s relay probe can
/// classify an entry dialer-proxy's front through the same group-aware
/// logic without depending on this crate. Re-exported here for the
/// tunnel and listener call sites the walk was born with.
pub use meow_common::terminal_is_local;

/// Fill `cell` with a dialer bound to `tunnel`.
///
/// Called by the two install sites — `meow` startup and
/// `meow_api::routes::publish_respect_rules` — so the construction
/// contract lives in one place. Publish deliberately runs *after* the route
/// swap (which itself follows the resolver swap): a dial landing before it
/// would route the new upstreams through the old rule table, so until this
/// runs the cell stays empty and such a dial fails closed — the contract
/// the cell exists for. The dialer the swap installs then binds the new
/// generation's route table.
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
        let (target, mut resolved) = self.resolve(metadata).await?;
        // mihomo's `DNSDialer` clears `Host` once the TCP dial is handed to
        // an L3/direct adapter (`IsL3Protocol` — `direct.go` returns true
        // "to avoid loopback"): the bootstrap resolution above already
        // produced the address, and a retained hostname would be re-resolved
        // inside the DNS-via-proxy fence — cold-cache, that is a libc
        // `getaddrinfo` that bypasses the protected DNS path and, on a
        // DNS-hijacking TUN, can loop back into the tunnel. Groups forward
        // the check to the member they select (mihomo's `Selector`/
        // `URLTest`/`Fallback`/`LoadBalance` `IsL3Protocol`), so unwrap the
        // same way before deciding.
        if resolved.dst_ip.is_some() {
            // Probe the shape the dial would have after clearing, not the
            // rule-scan shape. Consistent-hashing selects on `host` when one
            // is present and on `dst_ip` otherwise, so a pre-clearing probe
            // can pick a transparent member that the post-clearing dial
            // would not use. When this hypothetical probe answers true,
            // clearing below makes `resolved` identical to `probe`, so every
            // destination-keyed selection uses the same key; when the answer
            // is false the host stays — conservative retention, which can
            // lose the collapse optimization but never strips the domain a
            // remote pick may need.
            let mut probe = resolved.clone();
            probe.host = smol_str::SmolStr::default();
            if terminal_is_local(&target.adapter, &probe) {
                resolved.host = smol_str::SmolStr::default();
            }
        }
        target.adapter.dial_tcp(&resolved).await
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        let (target, mut resolved) = self.resolve(metadata).await?;
        // UDP host-clearing applies ONLY where it is needed — mihomo parity,
        // which fills DstIP before the UDP rule scan but never clears Host on
        // the UDP path: a terminal that would locally re-resolve the hostname
        // (direct-class leaves, including a relay chain whose UDP exit
        // collapses onto one) must not see it, or the divergent
        // direct-nameserver answer is dialed while the pin below filters
        // replies to the bootstrap answer. Remote-resolution terminals keep
        // the host: VLESS/VMess bind the association target host-first and
        // their writers ignore per-write addresses, mux streams open
        // host-first — clearing there would replace remote server-side
        // resolution with the locally bootstrapped view, wrong in
        // split-horizon egress. The same probe verdict is threaded into the
        // pin below: a retained-host conn is a remote-resolution transport
        // whose unspecified read sources are single-target bookkeeping to
        // normalize, a cleared-host conn is wire-visible and drops them as
        // garbage.
        let local_terminal = if resolved.dst_ip.is_some() {
            // Probe BOTH keying shapes. Consistent-hashing keys on `host`
            // while one is present and on `dst_ip` otherwise, so a verdict
            // read from the post-clearing shape alone describes a member the
            // real dial does not select: when the two select opposite
            // members, retaining the host keys the dial onto the host-shape
            // member — a DIRECT leaf there re-resolves the retained name
            // through its divergent direct-nameserver view while the pin
            // below filters replies to the bootstrap answer, blackholing
            // the exchange. UDP's wire format carries no server name, so
            // retention exists only to preserve a remote terminal's
            // resolution vantage; it is sound only when BOTH shapes
            // classify remote. Either-local clears the host, and the
            // ip-keyed dial then matches the post-clearing probe by
            // construction.
            let mut probe = resolved.clone();
            probe.host = smol_str::SmolStr::default();
            let post_local = terminal_is_local(&target.adapter, &probe);
            let pre_local = terminal_is_local(&target.adapter, &resolved);
            pre_local || post_local
        } else {
            terminal_is_local(&target.adapter, &resolved)
        };
        if resolved.dst_ip.is_some() && local_terminal {
            resolved.host = smol_str::SmolStr::default();
        }
        let conn = target.adapter.dial_udp(&resolved).await?;
        let normalize_unspecified = conn.udp_target_is_delegated();
        // The DNS client dials a UDP upstream with an *advisory* peer (a
        // hostname target has no literal). Pin the address the rule scan saw
        // so the send path uses it: a `DIRECT` match without
        // `dns.direct-nameserver` dials an unbound socket and forwards the
        // caller's argument verbatim — `0.0.0.0:<port>` here.
        match (resolved.dst_ip, metadata.dst_ip) {
            (Some(ip), None) => {
                let bootstrap =
                    meow_common::canonical_socket_addr(SocketAddr::new(ip, resolved.dst_port));
                let peer = conn
                    .local_udp_destination(bootstrap)
                    .map_or(bootstrap, meow_common::canonical_socket_addr);
                Ok(Box::new(PeerPinnedPacketConn {
                    inner: conn,
                    peer,
                    normalize_unspecified,
                }))
            }
            _ => Ok(conn),
        }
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

    /// A hostname UDP upstream arrives with an advisory peer (`0.0.0.0`); the
    /// address the rules resolved must be the one written to, or a `DIRECT`
    /// match on an unbound socket sends the query nowhere.
    #[tokio::test]
    async fn udp_hostname_upstream_pins_the_resolved_peer() {
        struct UdpRecording {
            health: ProxyHealth,
            wrote: Arc<std::sync::Mutex<Option<SocketAddr>>>,
        }
        struct RecordingPacket {
            wrote: Arc<std::sync::Mutex<Option<SocketAddr>>>,
        }
        #[async_trait::async_trait]
        impl ProxyPacketConn for RecordingPacket {
            async fn read_packet(&self, _buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
                Err(MeowError::Proxy("no reply".into()))
            }
            async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
                *self.wrote.lock().unwrap() = Some(*addr);
                Ok(buf.len())
            }
            fn local_addr(&self) -> Result<SocketAddr> {
                Ok("0.0.0.0:0".parse().unwrap())
            }
            fn close(&self) -> Result<()> {
                Ok(())
            }
        }
        #[async_trait::async_trait]
        impl ProxyAdapter for UdpRecording {
            fn name(&self) -> &str {
                "HIT"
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
            async fn dial_tcp(&self, _m: &Metadata) -> Result<Box<dyn ProxyConn>> {
                Err(MeowError::Proxy("tcp not expected".into()))
            }
            async fn dial_udp(&self, _m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                Ok(Box::new(RecordingPacket {
                    wrote: Arc::clone(&self.wrote),
                }))
            }
        }
        impl Proxy for UdpRecording {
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

        let wrote: Arc<std::sync::Mutex<Option<SocketAddr>>> =
            Arc::new(std::sync::Mutex::new(None));
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            smol_str::SmolStr::new("HIT"),
            Arc::new(UdpRecording {
                health: ProxyHealth::new(),
                wrote: Arc::clone(&wrote),
            }) as Arc<dyn Proxy>,
        );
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.test".into();
        meta.dst_ip = None;
        meta.network = Network::Udp;
        meta.dst_port = 5353;
        let conn = dialer.dial_udp(&meta).await.expect("udp dial");
        conn.write_packet(b"x", &"0.0.0.0:5353".parse().unwrap())
            .await
            .expect("write");
        assert_eq!(
            wrote.lock().unwrap().expect("the wrapper wrote"),
            "192.0.2.53:5353".parse::<SocketAddr>().unwrap()
        );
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

    /// mihomo `IsL3Protocol` parity: a hostname TCP upstream terminating at
    /// a direct adapter carries the resolved address with the host cleared —
    /// inside the dns-via-proxy fence a retained host would be re-resolved
    /// through libc.
    #[tokio::test]
    async fn direct_terminal_clears_the_host_after_bootstrap() {
        type SeenMeta = (String, Option<std::net::IpAddr>);
        struct MetaRecording {
            health: ProxyHealth,
            seen: Arc<std::sync::Mutex<Option<SeenMeta>>>,
        }
        #[async_trait::async_trait]
        impl ProxyAdapter for MetaRecording {
            fn name(&self) -> &str {
                "HIT"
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
            async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
                *self.seen.lock().unwrap() = Some((m.host.to_string(), m.dst_ip));
                Err(MeowError::Proxy("recorded".into()))
            }
            async fn dial_udp(&self, _m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                Err(MeowError::Proxy("udp not expected".into()))
            }
        }
        impl Proxy for MetaRecording {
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

        let seen: Arc<std::sync::Mutex<Option<SeenMeta>>> = Arc::new(std::sync::Mutex::new(None));
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            smol_str::SmolStr::new("HIT"),
            Arc::new(MetaRecording {
                health: ProxyHealth::new(),
                seen: Arc::clone(&seen),
            }) as Arc<dyn Proxy>,
        );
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.test".into();
        meta.dst_ip = None;
        let _ = dialer.dial_tcp(&meta).await;
        let (host, dst_ip) = seen
            .lock()
            .unwrap()
            .clone()
            .expect("the adapter was dialed");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert!(
            host.is_empty(),
            "the direct terminal must not re-resolve the host, got '{host}'"
        );
    }

    /// UDP analogue of `direct_terminal_clears_the_host_after_bootstrap` —
    /// and the load-bearing case: a direct adapter that still saw the
    /// hostname would re-resolve it through the `direct-nameserver` view and
    /// `connect()` the socket there, while the pinned peer stays the
    /// bootstrap answer, so divergent views would time out every exchange.
    /// Clearing the host makes the rule-scan address the dialed address.
    #[tokio::test]
    async fn direct_terminal_udp_clears_the_host_after_bootstrap() {
        type SeenMeta = (String, Option<std::net::IpAddr>);
        struct UdpMetaRecording {
            health: ProxyHealth,
            seen: Arc<std::sync::Mutex<Option<SeenMeta>>>,
        }
        #[async_trait::async_trait]
        impl ProxyAdapter for UdpMetaRecording {
            fn name(&self) -> &str {
                "HIT"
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
            async fn dial_tcp(&self, _m: &Metadata) -> Result<Box<dyn ProxyConn>> {
                Err(MeowError::Proxy("tcp not expected".into()))
            }
            async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                *self.seen.lock().unwrap() = Some((m.host.to_string(), m.dst_ip));
                Err(MeowError::Proxy("recorded".into()))
            }
        }
        impl Proxy for UdpMetaRecording {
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

        let seen: Arc<std::sync::Mutex<Option<SeenMeta>>> = Arc::new(std::sync::Mutex::new(None));
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            smol_str::SmolStr::new("HIT"),
            Arc::new(UdpMetaRecording {
                health: ProxyHealth::new(),
                seen: Arc::clone(&seen),
            }) as Arc<dyn Proxy>,
        );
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.test".into();
        meta.dst_ip = None;
        let _ = dialer.dial_udp(&meta).await;
        let (host, dst_ip) = seen
            .lock()
            .unwrap()
            .clone()
            .expect("the adapter was dialed");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert!(
            host.is_empty(),
            "the direct terminal must not re-resolve the host on the UDP path, got '{host}'"
        );
    }

    type SeenMetaCell = Arc<std::sync::Mutex<Option<(String, Option<std::net::IpAddr>)>>>;

    /// A recording UDP adapter whose `adapter_type` is selectable, so the
    /// terminal probe can be exercised across leaf classifications.
    struct TypedUdpRecording {
        health: ProxyHealth,
        adapter_type: AdapterType,
        seen: SeenMetaCell,
    }
    #[async_trait::async_trait]
    impl ProxyAdapter for TypedUdpRecording {
        fn name(&self) -> &str {
            "HIT"
        }
        fn addr(&self) -> &str {
            ""
        }
        fn adapter_type(&self) -> AdapterType {
            self.adapter_type
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _m: &Metadata) -> Result<Box<dyn ProxyConn>> {
            Err(MeowError::Proxy("tcp not expected".into()))
        }
        async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            *self.seen.lock().unwrap() = Some((m.host.to_string(), m.dst_ip));
            Err(MeowError::Proxy("recorded".into()))
        }
    }
    impl Proxy for TypedUdpRecording {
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

    /// mihomo parity: a remote-resolution terminal keeps the hostname on the
    /// UDP path — VLESS/VMess bind the association target host-first and
    /// their writers ignore per-write addresses, so the retained host IS the
    /// on-wire target. Clearing it unconditionally (the round-2 behavior)
    /// replaced remote server-side resolution with the locally bootstrapped
    /// view, wrong in split-horizon egress. `dst_ip` stays filled either way
    /// — mihomo fills it before the UDP rule scan too.
    #[tokio::test]
    async fn remote_terminal_udp_retains_the_host_after_bootstrap() {
        type SeenMeta = (String, Option<std::net::IpAddr>);
        let seen: Arc<std::sync::Mutex<Option<SeenMeta>>> = Arc::new(std::sync::Mutex::new(None));
        let adapter = Arc::new(TypedUdpRecording {
            health: ProxyHealth::new(),
            adapter_type: AdapterType::Vless,
            seen: Arc::clone(&seen),
        }) as Arc<dyn Proxy>;
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(smol_str::SmolStr::new("HIT"), adapter);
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.test".into();
        meta.dst_ip = None;
        let _ = dialer.dial_udp(&meta).await;
        let (host, dst_ip) = seen
            .lock()
            .unwrap()
            .clone()
            .expect("the adapter was dialed");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert_eq!(
            host, "dns.example.test",
            "a remote-resolution terminal must keep the host: it IS the on-wire target"
        );
    }

    /// A transparent `dialer-proxy` wrapper reads `Direct` through its
    /// borrowed type tag, but its UDP path is entirely the configured
    /// front's association: the terminal probe must look through the
    /// wrapper and classify the front, recursively. A remote-resolution
    /// front means the host must survive — the name-capable association
    /// is the whole path.
    #[tokio::test]
    async fn transparent_dialer_proxy_udp_classifies_through_to_its_front() {
        use meow_proxy::dialer::{DialerTarget, ProxyRegistry};
        let registry = ProxyRegistry::default();
        let remote_front = udp_typed(
            "remote-front",
            AdapterType::Vless,
            Arc::new(std::sync::Mutex::new(None)),
        );
        let direct_front = udp_typed(
            "direct-front",
            AdapterType::Direct,
            Arc::new(std::sync::Mutex::new(None)),
        );
        let mut fronts: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        fronts.insert("remote-front".into(), remote_front);
        fronts.insert("direct-front".into(), direct_front);
        registry.publish(Arc::new(fronts));

        let meta = || {
            let mut m = upstream_meta("192.0.2.53");
            m.network = Network::Udp;
            m
        };
        for (front, expect_local) in [("remote-front", false), ("direct-front", true)] {
            let inner = udp_typed(
                "inner-direct",
                AdapterType::Direct,
                Arc::new(std::sync::Mutex::new(None)),
            );
            let proxy_dpa: Arc<dyn Proxy> = Arc::new(meow_proxy::DialerProxyAdapter::new(
                inner,
                DialerTarget::new(front, &registry),
            ));
            let as_adapter = Arc::clone(&proxy_dpa) as Arc<dyn ProxyAdapter>;
            assert_eq!(
                terminal_is_local(&as_adapter, &meta()),
                expect_local,
                "front {front}: the transparent wrapper must classify through \
                 to its front, not stop at the borrowed Direct tag"
            );
        }
    }

    /// A leaf MASQUE adapter resolves its targets locally (preferring
    /// `dst_ip`, never delegating to a remote resolver): the tunnel wire
    /// format is IP packets, exactly the WireGuard shape the trait default
    /// already classifies local. The walker must agree with that default.
    #[tokio::test]
    async fn leaf_masque_classifies_local_in_the_walker() {
        let masque = udp_typed(
            "masque",
            AdapterType::Masque,
            Arc::new(std::sync::Mutex::new(None)),
        );
        let as_adapter = Arc::clone(&masque) as Arc<dyn ProxyAdapter>;
        let mut meta = upstream_meta("192.0.2.53");
        meta.network = Network::Udp;
        assert!(
            terminal_is_local(&as_adapter, &meta),
            "a leaf Masque adapter must classify local-resolution, matching the trait default"
        );
    }

    /// A UDP recording leaf with configurable name and type — consistent-
    /// hashing member arrangements need two distinguishable instances.
    fn udp_typed(
        name: &'static str,
        adapter_type: AdapterType,
        seen: SeenMetaCell,
    ) -> Arc<dyn Proxy> {
        struct Named {
            name: &'static str,
            inner_type: AdapterType,
            health: ProxyHealth,
            seen: SeenMetaCell,
        }
        #[async_trait::async_trait]
        impl ProxyAdapter for Named {
            fn name(&self) -> &str {
                self.name
            }
            fn addr(&self) -> &str {
                "node.test:443"
            }
            fn adapter_type(&self) -> AdapterType {
                self.inner_type
            }
            fn health(&self) -> &ProxyHealth {
                &self.health
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _m: &Metadata) -> Result<Box<dyn ProxyConn>> {
                Err(MeowError::Proxy("tcp not expected".into()))
            }
            async fn dial_udp(&self, m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                *self.seen.lock().unwrap() = Some((m.host.to_string(), m.dst_ip));
                Err(MeowError::Proxy(format!("{} recorded", self.name)))
            }
        }
        impl Proxy for Named {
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
        Arc::new(Named {
            name,
            inner_type: adapter_type,
            health: ProxyHealth::new(),
            seen,
        })
    }

    /// The consistent-hashing member flip, UDP arm: `example.com` keys onto
    /// slot 0 (a direct leaf) and `192.0.2.53` onto slot 1 (a remote leaf)
    /// for two members, as the TCP arm's test documents. The post-clearing
    /// probe alone sees the REMOTE member and retains the host — but the
    /// host-keyed real dial then lands on DIRECT, which re-resolves the
    /// retained name through the divergent `dns.direct-nameserver` view and
    /// connects there while the pin filters replies to the bootstrap answer:
    /// the exchange blackholes. Retention is sound only when BOTH shapes
    /// classify remote — UDP wire format carries no server name, so a local
    /// terminal under either key must force the bootstrap-literal dial.
    /// Here the host-keyed shape is local, so the dial must clear the host
    /// and the ip-keyed REMOTE member must carry the exchange instead.
    #[tokio::test]
    async fn consistent_hashing_udp_key_flip_never_hands_direct_a_retained_host() {
        let direct_seen: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let remote_seen: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let direct = udp_typed("lb-direct", AdapterType::Direct, Arc::clone(&direct_seen));
        let remote = udp_typed("lb-remote", AdapterType::Vless, Arc::clone(&remote_seen));
        let lb: Arc<dyn Proxy> = Arc::new(meow_proxy::LoadBalanceGroup::new(
            "lb",
            vec![direct, remote],
            meow_proxy::LbStrategy::ConsistentHashing,
        ));
        // Pin the arrangement the test's reasoning depends on: the host key
        // selects the direct member, the bootstrap-IP key the remote one.
        let mut host_shape = upstream_meta("192.0.2.53");
        host_shape.network = Network::Udp;
        host_shape.host = "dns.example.com".into();
        assert_eq!(
            lb.unwrap_proxy(&host_shape, false)
                .map(|p| p.name().to_string()),
            Some("lb-direct".to_string()),
            "the host key must select the direct member"
        );
        let mut ip_shape = host_shape.clone();
        ip_shape.host = smol_str::SmolStr::default();
        assert_eq!(
            lb.unwrap_proxy(&ip_shape, false)
                .map(|p| p.name().to_string()),
            Some("lb-remote".to_string()),
            "the bootstrap-ip key must select the remote member"
        );

        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(smol_str::SmolStr::new("HIT"), lb);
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.com", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.com".into();
        meta.dst_ip = None;
        meta.network = Network::Udp;
        meta.dst_port = 5353;
        let _ = dialer.dial_udp(&meta).await;

        assert!(
            direct_seen.lock().unwrap().is_none(),
            "the direct member must never be dialed in the flip arrangement: a \
             retained host there is re-resolved through the divergent direct view \
             while the pin filters replies to the bootstrap answer — the blackhole"
        );
        let (host, dst_ip) = remote_seen
            .lock()
            .unwrap()
            .clone()
            .expect("the ip-keyed dial must select the remote member");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert!(
            host.is_empty(),
            "either-local means cleared: the remote member carries the bootstrap \
             literal, got '{host}'"
        );
    }

    /// A relay whose members are all transparent direct hops collapses its
    /// UDP onto the first hop — a leaf no `unwrap_proxy` walk can see, since
    /// that API reports rematch leaves only. The probe must answer through
    /// the relay's real UDP exit: the host is cleared, so the direct exit
    /// cannot re-resolve it through the divergent direct-nameserver view and
    /// strand the pinned single peer.
    #[tokio::test]
    async fn relay_of_directs_udp_clears_the_host_after_bootstrap() {
        type SeenMeta = (String, Option<std::net::IpAddr>);
        let seen: Arc<std::sync::Mutex<Option<SeenMeta>>> = Arc::new(std::sync::Mutex::new(None));
        let hop = || {
            Arc::new(TypedUdpRecording {
                health: ProxyHealth::new(),
                adapter_type: AdapterType::Direct,
                seen: Arc::clone(&seen),
            }) as Arc<dyn Proxy>
        };
        let relay =
            Arc::new(meow_proxy::RelayGroup::new("HIT", vec![hop(), hop()])) as Arc<dyn Proxy>;
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(smol_str::SmolStr::new("HIT"), relay);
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.test".into();
        meta.dst_ip = None;
        let _ = dialer.dial_udp(&meta).await;
        let (host, dst_ip) = seen
            .lock()
            .unwrap()
            .clone()
            .expect("the relay exit hop was dialed");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert!(
            host.is_empty(),
            "the relay's transparent UDP exit must not re-resolve the host, got '{host}'"
        );
    }

    /// One end of an in-memory pipe as a `ProxyConn` — hop 0 of a relay
    /// chain must succeed for the chain to reach the final hop's
    /// `connect_over`; the bytes themselves never matter to the recording.
    struct PipeConn(tokio::io::DuplexStream);
    impl tokio::io::AsyncRead for PipeConn {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl tokio::io::AsyncWrite for PipeConn {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
    impl ProxyConn for PipeConn {}

    /// A TCP recording adapter with a selectable type: `dial_tcp` captures
    /// the metadata hop 0 of a relay chain is given, `connect_over` captures
    /// what the final hop is asked to carry — the two observations a relay
    /// chain offers about the host-clearing decision.
    struct TypedTcpRecording {
        health: ProxyHealth,
        name: &'static str,
        adapter_type: AdapterType,
        addr: &'static str,
        dial_seen: SeenMetaCell,
        over_seen: SeenMetaCell,
    }

    fn tcp_recording(
        name: &'static str,
        adapter_type: AdapterType,
        addr: &'static str,
        dial_seen: SeenMetaCell,
        over_seen: SeenMetaCell,
    ) -> Arc<dyn Proxy> {
        Arc::new(TypedTcpRecording {
            health: ProxyHealth::new(),
            name,
            adapter_type,
            addr,
            dial_seen,
            over_seen,
        })
    }
    #[async_trait::async_trait]
    impl ProxyAdapter for TypedTcpRecording {
        fn name(&self) -> &str {
            self.name
        }
        fn addr(&self) -> &str {
            self.addr
        }
        fn adapter_type(&self) -> AdapterType {
            self.adapter_type
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_udp(&self, _m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
            Err(MeowError::Proxy("udp not expected".into()))
        }
        async fn dial_tcp(&self, m: &Metadata) -> Result<Box<dyn ProxyConn>> {
            *self.dial_seen.lock().unwrap() = Some((m.host.to_string(), m.dst_ip));
            let (a, _b) = tokio::io::duplex(64);
            std::mem::forget(_b);
            Ok(Box::new(PipeConn(a)))
        }
        async fn connect_over(
            &self,
            _stream: Box<dyn ProxyConn>,
            m: &Metadata,
        ) -> Result<Box<dyn ProxyConn>> {
            *self.over_seen.lock().unwrap() = Some((m.host.to_string(), m.dst_ip));
            Err(MeowError::Proxy("recorded".into()))
        }
    }
    impl Proxy for TypedTcpRecording {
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

    /// The tunnel is returned because the dialer holds only a weak handle
    /// to it — dropping it here would invalidate every later dial.
    fn tcp_relay_dialer_for_host(
        relay: Arc<dyn Proxy>,
        host: &str,
    ) -> (RulesDialer, Metadata, crate::Tunnel) {
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(smol_str::SmolStr::new("HIT"), relay);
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[(host, "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = host.into();
        meta.dst_ip = None;
        (dialer, meta, tunnel)
    }

    fn tcp_relay_dialer(relay: Arc<dyn Proxy>) -> (RulesDialer, Metadata, crate::Tunnel) {
        tcp_relay_dialer_for_host(relay, "dns.example.test")
    }

    /// The TCP twin of the UDP collapse: a relay whose chain is entirely
    /// transparent hands hop 0 the final target verbatim
    /// (`metadata_for_next_hop` falls through when no non-transparent hop
    /// remains), and that DIRECT hop re-resolves a retained hostname through
    /// the divergent direct-nameserver view even though `dst_ip` is present.
    /// The probe must see the collapse — no `unwrap_proxy` walk can — so the
    /// dialer hands down the bootstrap answer with the host cleared.
    #[tokio::test]
    async fn relay_of_directs_tcp_clears_the_host_after_bootstrap() {
        type SeenMeta = (String, Option<std::net::IpAddr>);
        let dial_seen: Arc<std::sync::Mutex<Option<SeenMeta>>> =
            Arc::new(std::sync::Mutex::new(None));
        let sink: Arc<std::sync::Mutex<Option<SeenMeta>>> = Arc::new(std::sync::Mutex::new(None));
        let hop = || {
            tcp_recording(
                "hop",
                AdapterType::Direct,
                "",
                Arc::clone(&dial_seen),
                Arc::clone(&sink),
            )
        };
        let relay =
            Arc::new(meow_proxy::RelayGroup::new("HIT", vec![hop(), hop()])) as Arc<dyn Proxy>;
        let (dialer, meta, _tunnel) = tcp_relay_dialer(relay);
        let _ = dialer.dial_tcp(&meta).await;
        let (host, dst_ip) = dial_seen
            .lock()
            .unwrap()
            .clone()
            .expect("the relay's first hop was dialed");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert!(
            host.is_empty(),
            "the transparent relay collapse must not re-resolve the host, got '{host}'"
        );
    }

    /// A mixed chain keeps the host: hop 0 dials the proxy's server, and the
    /// final hop is asked to carry the final target — the hostname IS the
    /// on-wire target the remote server resolves, exactly as a leaf remote
    /// terminal keeps it.
    #[tokio::test]
    async fn mixed_relay_tcp_retains_the_host_after_bootstrap() {
        type SeenMeta = (String, Option<std::net::IpAddr>);
        let sink: Arc<std::sync::Mutex<Option<SeenMeta>>> = Arc::new(std::sync::Mutex::new(None));
        let over_seen: Arc<std::sync::Mutex<Option<SeenMeta>>> =
            Arc::new(std::sync::Mutex::new(None));
        let direct = tcp_recording(
            "direct",
            AdapterType::Direct,
            "",
            Arc::clone(&sink),
            Arc::clone(&sink),
        );
        let remote = tcp_recording(
            "remote",
            AdapterType::Vless,
            "node.test:443",
            Arc::clone(&sink),
            Arc::clone(&over_seen),
        );
        let relay =
            Arc::new(meow_proxy::RelayGroup::new("HIT", vec![direct, remote])) as Arc<dyn Proxy>;
        let (dialer, meta, _tunnel) = tcp_relay_dialer(relay);
        let _ = dialer.dial_tcp(&meta).await;
        let (host, dst_ip) = over_seen
            .lock()
            .unwrap()
            .clone()
            .expect("the final hop was asked to carry the target");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert_eq!(
            host, "dns.example.test",
            "a mixed chain forwards the host to the remote-resolution hop"
        );
    }

    /// `[DPA(direct→socks5), DIRECT]` is not a transparent chain on TCP:
    /// flattening preserves the entry wrapper precisely so its `dial_tcp`
    /// can traverse the configured front. The probe must not clear the host
    /// merely because the wrapper delegates `adapter_type()` to its direct
    /// inner — the front is the remote-resolution terminal that needs the
    /// domain form.
    #[tokio::test]
    async fn entry_dialer_proxy_relay_tcp_retains_the_host_for_its_front() {
        let front_dial: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let sink: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let front = tcp_recording(
            "front",
            AdapterType::Socks5,
            "front.test:1080",
            Arc::clone(&front_dial),
            Arc::clone(&sink),
        );
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let mut front_proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        front_proxies.insert("front".into(), Arc::clone(&front));
        registry.publish(Arc::new(front_proxies));

        let inner = tcp_recording(
            "direct-inner",
            AdapterType::Direct,
            "",
            Arc::clone(&sink),
            Arc::clone(&sink),
        );
        let entry_dpa: Arc<dyn Proxy> = Arc::new(meow_proxy::DialerProxyAdapter::new(
            inner,
            meow_proxy::dialer::DialerTarget::new("front", &registry),
        ));
        let tail = tcp_recording(
            "tail",
            AdapterType::Direct,
            "",
            Arc::clone(&sink),
            Arc::clone(&sink),
        );
        let relay =
            Arc::new(meow_proxy::RelayGroup::new("HIT", vec![entry_dpa, tail])) as Arc<dyn Proxy>;
        let (dialer, meta, _tunnel) = tcp_relay_dialer(relay);
        let _ = dialer.dial_tcp(&meta).await;

        let (host, dst_ip) = front_dial
            .lock()
            .unwrap()
            .clone()
            .expect("the entry DPA dialed its configured front");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert_eq!(
            host, "dns.example.test",
            "the socks5 front must receive the domain form, not only the bootstrap IP"
        );
    }

    /// Consistent-hashing keys on `host` while it is present and on `dst_ip`
    /// after clearing. For two members, `example.com` selects slot 0 and
    /// `192.0.2.53` selects slot 1 under the fixed FNV/jump-hash mapping;
    /// both public-suffix configurations reduce `dns.example.com` to
    /// `example.com`. The pre-fix probe therefore saw the direct member,
    /// cleared the host, and the real dial selected the remote member with
    /// an empty host. Probing the post-clearing shape refuses the local
    /// verdict for that no-fixed-point case, so the host survives end to
    /// end (the conservative direction) instead of being stripped before a
    /// member the probe did not select.
    #[tokio::test]
    async fn consistent_hashing_relay_tcp_retains_host_when_member_key_would_change() {
        let direct_dial: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let remote_dial: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let sink: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let direct = tcp_recording(
            "lb-direct",
            AdapterType::Direct,
            "",
            Arc::clone(&direct_dial),
            Arc::clone(&sink),
        );
        let remote = tcp_recording(
            "lb-remote",
            AdapterType::Vless,
            "node.test:443",
            Arc::clone(&remote_dial),
            Arc::clone(&sink),
        );
        let lb: Arc<dyn Proxy> = Arc::new(meow_proxy::LoadBalanceGroup::new(
            "lb",
            vec![direct, remote],
            meow_proxy::LbStrategy::ConsistentHashing,
        ));
        let tail = tcp_recording(
            "tail",
            AdapterType::Direct,
            "",
            Arc::clone(&sink),
            Arc::clone(&sink),
        );
        let relay = Arc::new(meow_proxy::RelayGroup::new("HIT", vec![lb, tail])) as Arc<dyn Proxy>;
        let (dialer, meta, _tunnel) = tcp_relay_dialer_for_host(relay, "dns.example.com");
        let _ = dialer.dial_tcp(&meta).await;

        assert!(
            remote_dial.lock().unwrap().is_none(),
            "the retained host keys the real dial to the direct member"
        );
        let (host, dst_ip) = direct_dial
            .lock()
            .unwrap()
            .clone()
            .expect("the host-keyed dial selected the direct member");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert_eq!(
            host, "dns.example.com",
            "a member-key change must never leave a remote hop with an empty host"
        );
    }

    /// The bare entry shape of the relay test above: a transparent
    /// `dialer-proxy` leaf as the rule target itself. Its `adapter_type()`
    /// borrows `Direct` from the inner, but the TCP path dials the final
    /// target verbatim through the configured front — the front is the
    /// terminal that answers the host question. With a remote-resolution
    /// front the host must survive end to end: the front's server view is
    /// where the name belongs, not the bootstrap answer.
    #[tokio::test]
    async fn bare_transparent_dialer_proxy_tcp_retains_the_host_for_its_front() {
        let front_dial: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let sink: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let front = tcp_recording(
            "front",
            AdapterType::Socks5,
            "front.test:1080",
            Arc::clone(&front_dial),
            Arc::clone(&sink),
        );
        let registry = meow_proxy::dialer::ProxyRegistry::default();
        let mut front_proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        front_proxies.insert("front".into(), Arc::clone(&front));
        registry.publish(Arc::new(front_proxies));

        let inner = tcp_recording(
            "direct-inner",
            AdapterType::Direct,
            "",
            Arc::clone(&sink),
            Arc::clone(&sink),
        );
        let dpa: Arc<dyn Proxy> = Arc::new(meow_proxy::DialerProxyAdapter::new(
            inner,
            meow_proxy::dialer::DialerTarget::new("front", &registry),
        ));
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(smol_str::SmolStr::new("HIT"), dpa);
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.test".into();
        meta.dst_ip = None;
        let _ = dialer.dial_tcp(&meta).await;

        let (host, dst_ip) = front_dial
            .lock()
            .unwrap()
            .clone()
            .expect("the transparent wrapper dialed its configured front");
        assert_eq!(dst_ip, Some("192.0.2.53".parse().unwrap()));
        assert_eq!(
            host, "dns.example.test",
            "the front is the terminal: the domain form must reach it, not the cleared shape"
        );
    }

    /// A packet conn replaying a scripted sequence of read sources — after
    /// the script runs out the last entry repeats. The read counter is
    /// shared in behind the box, so a test can tell a normalized datagram
    /// (exactly one inner read) from a dropped one (the filter loop consumed
    /// another).
    struct ScriptedPacket {
        sources: Vec<SocketAddr>,
        next: Arc<std::sync::atomic::AtomicUsize>,
        delegated: bool,
    }
    #[async_trait::async_trait]
    impl ProxyPacketConn for ScriptedPacket {
        async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
            let n = self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            buf[0] = b'r';
            let src = self.sources[usize::min(n, self.sources.len() - 1)];
            Ok((1, src))
        }
        async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
            Ok(buf.len())
        }
        fn local_addr(&self) -> Result<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }

        fn udp_target_is_delegated(&self) -> bool {
            self.delegated
        }
    }

    fn scripted_pin(
        sources: &[&str],
        normalize_unspecified: bool,
    ) -> (PeerPinnedPacketConn, Arc<std::sync::atomic::AtomicUsize>) {
        let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let pinned = PeerPinnedPacketConn {
            inner: Box::new(ScriptedPacket {
                sources: sources.iter().map(|s| s.parse().unwrap()).collect(),
                next: Arc::clone(&next),
                delegated: false,
            }),
            peer: "192.0.2.53:853".parse().unwrap(),
            normalize_unspecified,
        };
        (pinned, next)
    }

    /// The normalization decision is the successful conn's target shape,
    /// not the remote/local terminal classification. A plain SOCKS5-style
    /// terminal still classifies remote, but when bootstrap supplied
    /// `dst_ip` its literal association must filter wire sources strictly.
    #[tokio::test]
    async fn udp_pin_normalization_follows_successful_delegation_shape() {
        struct ShapeUdpProxy {
            health: ProxyHealth,
            sources: Vec<SocketAddr>,
            next: Arc<std::sync::atomic::AtomicUsize>,
            delegated: bool,
        }
        #[async_trait::async_trait]
        impl ProxyAdapter for ShapeUdpProxy {
            fn name(&self) -> &str {
                "shape"
            }
            fn addr(&self) -> &str {
                ""
            }
            fn adapter_type(&self) -> AdapterType {
                AdapterType::Socks5
            }
            fn health(&self) -> &ProxyHealth {
                &self.health
            }
            fn support_udp(&self) -> bool {
                true
            }
            async fn dial_tcp(&self, _m: &Metadata) -> Result<Box<dyn ProxyConn>> {
                Err(MeowError::Proxy("tcp not expected".into()))
            }
            async fn dial_udp(&self, _m: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
                Ok(Box::new(ScriptedPacket {
                    sources: self.sources.clone(),
                    next: Arc::clone(&self.next),
                    delegated: self.delegated,
                }))
            }
        }
        impl Proxy for ShapeUdpProxy {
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

        for (delegated, expected_reads) in [(false, 2usize), (true, 1usize)] {
            let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let proxy = Arc::new(ShapeUdpProxy {
                health: ProxyHealth::new(),
                sources: vec![
                    "0.0.0.0:53".parse().unwrap(),
                    "192.0.2.53:53".parse().unwrap(),
                ],
                next: Arc::clone(&next),
                delegated,
            }) as Arc<dyn Proxy>;
            let tunnel = crate::Tunnel::new(Arc::new(meow_dns::Resolver::new(
                vec![],
                vec![],
                DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                true,
                false,
            )));
            tunnel.update_routing(
                HashMap::from([(smol_str::SmolStr::new("shape"), proxy)]),
                rules(&["IP-CIDR,192.0.2.0/24,shape"]),
                Default::default(),
                Default::default(),
            );
            let dialer = RulesDialer::new(
                tunnel.weak_inner(),
                Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
            );
            let mut meta = upstream_meta("192.0.2.53");
            meta.host = "dns.example.test".into();
            meta.dst_ip = None;
            let conn = dialer.dial_udp(&meta).await.unwrap();
            let mut buf = [0u8; 8];
            let (_, from) = conn.read_packet(&mut buf).await.unwrap();
            assert_eq!(from, "192.0.2.53:53".parse().unwrap());
            assert_eq!(
                next.load(std::sync::atomic::Ordering::SeqCst),
                expected_reads,
                "delegated={delegated}: literal dispatch must drop the unspecified source"
            );
        }
    }

    /// Retained-host shape (remote-resolution transport): unspecified read
    /// sources are single-target bookkeeping and normalize to the pin — in
    /// every spelling (`0.0.0.0`, `[::]`, v4-mapped `[::ffff:0.0.0.0]`) — but
    /// only while the port matches the pin: every transport that synthesizes
    /// the unspecified source reports the association target port, so a
    /// mismatched port is garbage and drops, exactly like a concrete
    /// same-IP-wrong-port datagram.
    #[tokio::test]
    async fn pinned_packet_conn_normalizes_unspecified_sources_with_port_discipline() {
        let pin: SocketAddr = "192.0.2.53:853".parse().unwrap();
        let (pinned, _) = scripted_pin(
            &[
                "0.0.0.0:853",
                "[::]:853",
                "[::ffff:0.0.0.0]:853",
                "0.0.0.0:5353",
                "192.0.2.53:5353",
                "192.0.2.53:853",
            ],
            true,
        );
        let mut buf = [0u8; 8];
        for spelling in ["0.0.0.0", "[::]", "[::ffff:0.0.0.0]"] {
            let (_, from) = pinned.read_packet(&mut buf).await.expect("read");
            assert_eq!(
                from, pin,
                "unspecified source {spelling} with the pin port must normalize to the pin"
            );
        }
        // Entries 3 (unspecified, wrong port) and 4 (concrete pin IP, wrong
        // port) are both garbage: the fourth accepted read must be entry 5,
        // the pin's own concrete reply.
        let (_, from) = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(
            from, pin,
            "wrong-port datagrams — unspecified or concrete — must be dropped"
        );
    }

    /// Cleared-host shape (wire-visible conn — direct/compatible socket,
    /// WireGuard): an unspecified source is wire garbage, never bookkeeping,
    /// because no legitimate wire datagram is ever unspecified. Even one
    /// carrying the pin's port is dropped — the strictened filter — while
    /// the pin's concrete replies pass. The inner-read counter discriminates:
    /// normalization would accept the first datagram after exactly one inner
    /// read; dropping consumes a second.
    #[tokio::test]
    async fn pinned_packet_conn_drops_unspecified_sources_on_wire_visible_conns() {
        let pin: SocketAddr = "192.0.2.53:853".parse().unwrap();
        let (pinned, inner_reads) = scripted_pin(&["0.0.0.0:853", "192.0.2.53:853"], false);
        let mut buf = [0u8; 8];
        let (_, from) = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(from, pin);
        assert_eq!(
            inner_reads.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the unspecified datagram must consume an inner read — dropped, not normalized"
        );
    }

    /// A v4-mapped concrete source is the same endpoint as its plain v4
    /// spelling — validation accepts it by canonical comparison, and what
    /// the consumer receives must be the canonical form: quiche opened the
    /// path with the canonical pin and discards a `RecvInfo` source that
    /// differs in form, so passing the raw mapped spelling through would
    /// drop every such reply at the path boundary (a bootstrap answer in
    /// mapped form — a hosts entry or a hostile AAAA `::ffff:192.0.2.53` —
    /// through a transport reporting `dst_ip` verbatim is the concrete
    /// trigger).
    #[tokio::test]
    async fn pinned_packet_conn_delivers_mapped_sources_in_canonical_form() {
        let pin: SocketAddr = "192.0.2.53:853".parse().unwrap();
        let (pinned, _) = scripted_pin(
            &[
                "[::ffff:192.0.2.53]:853",
                "192.0.2.53:5353",
                "192.0.2.53:853",
            ],
            true,
        );
        let mut buf = [0u8; 8];
        let (_, from) = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(
            from, pin,
            "the mapped spelling must be delivered canonically, not verbatim"
        );
        // The wrong-port entry in between drops; the second accepted read is
        // the pin's own concrete reply.
        let (_, from) = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(from, pin);
    }

    /// Name-bound shape (the wire contract once a retained host reaches a
    /// remote-resolution front): the front resolves the name with its own
    /// server view, so replies legitimately arrive from an address the
    /// bootstrap resolution never produced — divergence is the POINT of
    /// delegation (split-horizon egress), not spoof evidence. The pin
    /// cannot hold on the concrete source: every remote proxy transport
    /// authenticates its outer path (TLS, cipher, or the kernel-connected
    /// relay socket), and the server-to-target last mile is unauthenticated
    /// UDP either way, so the only checkable wire identity is the
    /// association port. A port-matching divergent concrete source must be
    /// accepted and normalized to the pin — the consumer (quiche's
    /// connected path, the DNS client's peer check) sees one endpoint —
    /// while a wrong-port datagram is garbage no single-target association
    /// can produce and still drops.
    #[tokio::test]
    async fn pinned_packet_conn_normalizes_divergent_sources_on_remote_transports() {
        let pin: SocketAddr = "192.0.2.53:853".parse().unwrap();
        let (pinned, inner_reads) = scripted_pin(
            &[
                "203.0.113.9:853",   // the remote resolver's answer — legitimate
                "[2001:db8::9]:853", // a different family, same association
                "203.0.113.9:5353",  // wrong port — garbage
                "192.0.2.53:853",
            ],
            true,
        );
        let mut buf = [0u8; 8];
        let (_, from) = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(
            from, pin,
            "a divergent remote-resolved source must normalize to the pin, not drop"
        );
        assert_eq!(
            inner_reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the divergent datagram is accepted on the first inner read — \
             a drop would consume a second"
        );
        let (_, from) = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(
            from, pin,
            "a divergent v6 source with the association port must normalize too"
        );
        assert_eq!(
            inner_reads.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the v6 datagram is accepted on its own first inner read"
        );
        // The wrong-port entry drops; the next accepted read is the pin's own.
        let (_, from) = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(from, pin);
        assert_eq!(
            inner_reads.load(std::sync::atomic::Ordering::SeqCst),
            4,
            "the wrong-port datagram is consumed — dropped, not normalized"
        );
    }

    /// End-to-end wire shape through a transparent dialer-proxy: the
    /// bootstrap fills `dst_ip` before the rule scan, classification
    /// retains the host because the DPA's front resolves remotely, and the
    /// retention IS the wire contract — the front must receive the NAME
    /// (`host` set, `dst_ip` absent), not the bootstrap literal. Before
    /// the fix the DPA built `UdpTarget::Addr` whenever `dst_ip` was
    /// present, so the front never saw the domain the retention kept.
    #[tokio::test]
    async fn transparent_dialer_proxy_udp_front_receives_the_retained_name() {
        use meow_proxy::dialer::{DialerTarget, ProxyRegistry};
        let front_seen: SeenMetaCell = Arc::new(std::sync::Mutex::new(None));
        let front = udp_typed("remote-front", AdapterType::Vless, Arc::clone(&front_seen));
        let registry = ProxyRegistry::default();
        let mut fronts: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        fronts.insert("remote-front".into(), front);
        registry.publish(Arc::new(fronts));

        let inner = udp_typed(
            "inner-direct",
            AdapterType::Direct,
            Arc::new(std::sync::Mutex::new(None)),
        );
        let dpa: Arc<dyn Proxy> = Arc::new(meow_proxy::DialerProxyAdapter::new(
            inner,
            DialerTarget::new("remote-front", &registry),
        ));
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(smol_str::SmolStr::new("HIT"), dpa);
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
            proxies,
            rules(&["IP-CIDR,192.0.2.0/24,HIT"]),
            Default::default(),
            Default::default(),
        );
        let dialer = RulesDialer::new(
            tunnel.weak_inner(),
            Some(hosts_resolver(&[("dns.example.test", "192.0.2.53")])),
        );
        let mut meta = upstream_meta("192.0.2.53");
        meta.host = "dns.example.test".into();
        meta.dst_ip = None;
        meta.network = Network::Udp;
        let _ = dialer.dial_udp(&meta).await;

        let (host, dst_ip) = front_seen
            .lock()
            .unwrap()
            .clone()
            .expect("the DPA's front was dialed");
        assert_eq!(
            host, "dns.example.test",
            "the retained host is the wire contract — the front must receive the name"
        );
        assert_eq!(
            dst_ip, None,
            "a name delegation carries no literal; got {dst_ip:?}"
        );
    }

    /// Discriminating counter-check on the retained shape: normalization
    /// accepts an unspecified datagram in exactly one inner read.
    #[tokio::test]
    async fn pinned_packet_conn_normalization_costs_one_inner_read() {
        let (pinned, inner_reads) = scripted_pin(&["0.0.0.0:853", "192.0.2.53:853"], true);
        let mut buf = [0u8; 8];
        let _ = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(
            inner_reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a normalized datagram is accepted on the first inner read"
        );
    }

    /// The pinned packet conn filters replies by source: a spoofed datagram
    /// from a foreign peer is dropped, the pinned peer's reply is accepted.
    /// The old direct path got this filtering from the kernel on a
    /// `connect()`ed socket; the `DIRECT` adapter's unbound socket does not.
    #[tokio::test]
    async fn pinned_packet_conn_drops_foreign_sources() {
        struct SpoofPacket {
            sent: std::sync::atomic::AtomicUsize,
        }
        #[async_trait::async_trait]
        impl ProxyPacketConn for SpoofPacket {
            async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
                let n = self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    buf[0] = b's';
                    Ok((1, "203.0.113.9:53".parse().unwrap()))
                } else {
                    buf[0] = b'g';
                    Ok((1, "192.0.2.53:5353".parse().unwrap()))
                }
            }
            async fn write_packet(&self, buf: &[u8], _addr: &SocketAddr) -> Result<usize> {
                Ok(buf.len())
            }
            fn local_addr(&self) -> Result<SocketAddr> {
                Ok("0.0.0.0:0".parse().unwrap())
            }
            fn close(&self) -> Result<()> {
                Ok(())
            }
        }

        let pinned = PeerPinnedPacketConn {
            inner: Box::new(SpoofPacket {
                sent: std::sync::atomic::AtomicUsize::new(0),
            }),
            peer: "192.0.2.53:5353".parse().unwrap(),
            normalize_unspecified: false,
        };
        let mut buf = [0u8; 8];
        let (n, from) = pinned.read_packet(&mut buf).await.expect("read");
        assert_eq!(n, 1);
        assert_eq!(buf[0], b'g', "the spoofed datagram must be filtered out");
        assert_eq!(from, "192.0.2.53:5353".parse::<SocketAddr>().unwrap());
        // The wrapper reports its pinned destination as local fact — the
        // DoQ driver depends on it to learn the pre-handshake peer.
        assert_eq!(
            pinned.local_udp_destination("0.0.0.0:853".parse().unwrap()),
            Some("192.0.2.53:5353".parse().unwrap())
        );
    }
}
