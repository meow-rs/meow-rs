use std::net::{Ipv4Addr, SocketAddr};

use meow_common::{AdapterType, Metadata, ProxyPacketConn};
use meow_proxy::group::{prime_udp_selection_shape, UdpSelectionLease};
use meow_tunnel::{ResolvedTarget, TunnelInner};

/// Resolve an explicit `hosts:` override for a name-carrying flow before the
/// rule scan. Only hosts entries pay here: fixed entries answer locally, while
/// an alias that leaves the hosts table uses the ordinary resolver pipeline —
/// the same resolution the eager UDP path used to perform. The original name
/// stays in metadata throughout rule matching.
///
/// A configured override that yields no enabled address fails the flow rather
/// than silently falling back to the overridden name. The failure is the DNS
/// lookup error/empty answer, so operators see and correct the bad alias.
pub(crate) async fn resolve_hosts_override(
    inner: &TunnelInner,
    metadata: &mut Metadata,
) -> meow_common::Result<bool> {
    if metadata.domain_udp_target().is_none() {
        return Ok(false);
    }
    match inner
        .resolver()
        .resolve_hosts_override(&metadata.host)
        .await
        .into_option()
    {
        None => Ok(false),
        Some(Some(ip)) => {
            metadata.dst_ip = Some(ip);
            Ok(true)
        }
        Some(None) => Err(meow_common::MeowError::Dns(format!(
            "hosts override for {} resolved no enabled address",
            metadata.host
        ))),
    }
}

/// Dial the committed route as a name when possible. If the outbound needs
/// a literal, resolve it and retry the dial without scanning the rules again.
pub(crate) async fn dial(
    inner: &TunnelInner,
    target: &ResolvedTarget,
    metadata: &mut Metadata,
    claimed: Option<SocketAddr>,
    hosts_override: bool,
) -> meow_common::Result<(Box<dyn ProxyPacketConn>, SocketAddr)> {
    let proxy = &target.adapter;
    // A successful hosts override is authoritative at the terminal dial:
    // the terminal receives the override literal, never the overridden name.
    // Selection, however, is not part of the terminal shape. Clearing the
    // host before a consistent-hashing pick would re-key the flow onto the
    // override address and can move it to a different egress member. Prime
    // and pin all nested group picks with the original host-keyed metadata,
    // then clear the name only for the terminal dial that same lease
    // performs. Resolver/sniffer evidence for the same name is not override
    // provenance and never enters this branch.
    let conn = if hosts_override && metadata.dst_ip.is_some() {
        let mut lease = UdpSelectionLease::default();
        lease
            .dial(async {
                prime_udp_selection_shape(proxy.as_ref(), metadata).await;
                metadata.host = Default::default();
                inner
                    .dial_udp_with_literal_retry_routed(
                        proxy.as_ref(),
                        metadata,
                        &target.rule_name,
                        &target.rule_payload,
                    )
                    .await
            })
            .await?
    } else {
        inner
            .dial_udp_with_literal_retry_routed(
                proxy.as_ref(),
                metadata,
                &target.rule_name,
                &target.rule_payload,
            )
            .await?
    };

    // The DNS outbound echoes the claimed destination as the reply source.
    // A name-bound conn ignores the wildcard write address.
    let dst_addr = if proxy.adapter_type() == AdapterType::Dns {
        metadata.dns_udp_dst(claimed)
    } else {
        SocketAddr::new(
            metadata.dst_ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into()),
            metadata.dst_port,
        )
    };
    Ok((conn, dst_addr))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use meow_common::{MeowError, ProxyAdapter, ProxyConn, ProxyHealth};
    use meow_config::proxy_parser::WrappedProxy;
    use meow_proxy::dialer::UdpTarget;
    use meow_rules::domain::DomainRule;
    use meow_tunnel::Tunnel;
    use std::collections::HashMap;
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::sync::{mpsc, Mutex};
    use tokio::time::timeout;

    pub(crate) const HOST: &str = "lazy.example";
    pub(crate) const PORT: u16 = 443;
    pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);
    type Writes = mpsc::Receiver<(&'static str, UdpTarget)>;

    #[derive(Clone, Copy)]
    pub(crate) enum EchoMode {
        Literal,
        Named,
        #[cfg(feature = "listener-socks5")]
        Bound,
    }

    struct EchoProxy {
        name: &'static str,
        mode: EchoMode,
        adapter_type: AdapterType,
        health: ProxyHealth,
        writes: mpsc::Sender<(&'static str, UdpTarget)>,
    }

    /// A host-first echo member whose type tag is selectable, so consistent-
    /// hashing terminal probes can classify it local or remote. The type tag
    /// steers only the probe: the wire encoding stays host-first either way,
    /// the shape a VMess/VLESS member would present when the hashing lands
    /// on it.
    pub(crate) fn echo_member(
        name: &'static str,
        adapter_type: AdapterType,
        writes: mpsc::Sender<(&'static str, UdpTarget)>,
    ) -> Arc<WrappedProxy> {
        Arc::new(WrappedProxy::new(Box::new(EchoProxy {
            name,
            mode: EchoMode::Named,
            adapter_type,
            health: ProxyHealth::new(),
            writes,
        })))
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for EchoProxy {
        fn name(&self) -> &str {
            self.name
        }

        fn adapter_type(&self) -> AdapterType {
            self.adapter_type
        }

        fn addr(&self) -> &str {
            "echo"
        }

        fn support_udp(&self) -> bool {
            true
        }

        fn health(&self) -> &ProxyHealth {
            &self.health
        }

        async fn dial_tcp(&self, _: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
            unreachable!("UDP test outbound")
        }

        async fn dial_udp(
            &self,
            metadata: &Metadata,
        ) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
            let name_capable = match self.mode {
                EchoMode::Literal => false,
                EchoMode::Named => true,
                #[cfg(feature = "listener-socks5")]
                EchoMode::Bound => true,
            };
            // Host-first encoders prefer a retained hostname even when the
            // metadata also carries an IP. That shape is exactly what host
            // clearing controls, so the fixture must reproduce it rather
            // than collapsing to a literal whenever `dst_ip` is populated.
            let host_first = !metadata.host.is_empty()
                && meow_common::metadata_ip_literal(&metadata.host).is_none();
            let name = match (name_capable, host_first, metadata.dst_ip) {
                (false, true, None) => {
                    return Err(MeowError::NotSupported("literal-only outbound".into()));
                }
                (true, true, _) => Some(UdpTarget::named(&metadata.host, metadata.dst_port)),
                _ => None,
            };
            let (tx, rx) = mpsc::channel(4);
            Ok(Box::new(EchoConn {
                proxy: self.name,
                name,
                #[cfg(feature = "listener-socks5")]
                mode: self.mode,
                writes: self.writes.clone(),
                tx,
                rx: Mutex::new(rx),
            }))
        }
    }

    struct EchoConn {
        proxy: &'static str,
        name: Option<UdpTarget>,
        #[cfg(feature = "listener-socks5")]
        mode: EchoMode,
        writes: mpsc::Sender<(&'static str, UdpTarget)>,
        tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
        rx: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    }

    #[async_trait::async_trait]
    impl ProxyPacketConn for EchoConn {
        async fn read_packet(&self, buf: &mut [u8]) -> meow_common::Result<(usize, SocketAddr)> {
            let (payload, src) = self.rx.lock().await.recv().await.unwrap();
            buf[..payload.len()].copy_from_slice(&payload);
            Ok((payload.len(), src))
        }

        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> meow_common::Result<usize> {
            let (target, reply) = match &self.name {
                Some(name) => {
                    // The listener may pass a concrete advisory address when
                    // rule matching resolved the destination. A host-first
                    // encoder ignores it for the wire target, just as it
                    // ignores the wildcard placeholder of an unresolved lazy
                    // bind.
                    // Native bound UDP (such as VMess CommandUDP) carries
                    // no source on the wire and reports its bound address.
                    let reply = SocketAddr::from(([203, 0, 113, 12], addr.port()));
                    #[cfg(feature = "listener-socks5")]
                    let reply = if matches!(self.mode, EchoMode::Bound) {
                        *addr
                    } else {
                        reply
                    };
                    (name.clone(), reply)
                }
                None => (UdpTarget::Addr(*addr), *addr),
            };
            self.writes.send((self.proxy, target)).await.unwrap();
            self.tx.send((buf.to_vec(), reply)).await.unwrap();
            Ok(buf.len())
        }

        fn udp_target_is_delegated(&self) -> bool {
            self.name.is_some()
        }

        fn local_addr(&self) -> meow_common::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 0)))
        }

        fn close(&self) -> meow_common::Result<()> {
            Ok(())
        }
    }

    pub(crate) async fn route_fixture(
        ipv6: bool,
        name_capable: bool,
    ) -> (Tunnel, UdpSocket, Writes) {
        let mode = if name_capable {
            EchoMode::Named
        } else {
            EchoMode::Literal
        };
        route_fixture_with(ipv6, mode, "").await
    }

    pub(crate) async fn route_fixture_with(
        ipv6: bool,
        mode: EchoMode,
        extra_yaml: &str,
    ) -> (Tunnel, UdpSocket, Writes) {
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut raw = meow_config::parse_raw_yaml(&format!(
            "ipv6: {ipv6}\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  use-system-hosts: false\n  nameserver: ['{}']\n  fake-ip-range: 198.18.0.1/16\n{extra_yaml}",
            dns.local_addr().unwrap()
        ))
        .unwrap();
        if ipv6 {
            raw.dns.as_mut().unwrap().fake_ip_range6 = Some("fdfe:1234::1/64".into());
        }
        let dns_config =
            meow_config::parse_dns_from_raw(&raw, None, &HashMap::new(), None, None, None, None)
                .await
                .unwrap();
        let (tx, rx) = mpsc::channel(8);
        let mut rebuilt = meow_config::rebuild_from_raw(&Default::default()).unwrap();
        for name in ["first", "second"] {
            let adapter = EchoProxy {
                name,
                mode,
                adapter_type: AdapterType::Socks5,
                health: ProxyHealth::new(),
                writes: tx.clone(),
            };
            rebuilt
                .proxies
                .insert(name.into(), Arc::new(WrappedProxy::new(Box::new(adapter))));
        }
        let tunnel = Tunnel::new(dns_config.resolver);
        tunnel.update_proxies(rebuilt.proxies, rebuilt.dialer_registry);
        tunnel.update_rules(vec![Box::new(DomainRule::new(HOST, "first"))]);
        (tunnel, dns, rx)
    }

    pub(crate) async fn udp_reply(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut packet = vec![0; 512];
        let (n, peer) = timeout(TIMEOUT, socket.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
        packet.truncate(n);
        (packet, peer)
    }

    fn question_name(query: &[u8]) -> (String, usize) {
        let mut pos = 12;
        let mut labels = Vec::new();
        while query[pos] != 0 {
            let len = usize::from(query[pos]);
            pos += 1;
            labels.push(std::str::from_utf8(&query[pos..pos + len]).unwrap());
            pos += len;
        }
        (labels.join("."), pos + 1)
    }

    #[cfg(feature = "listener-socks5")]
    pub(crate) async fn dns_answer(dns: &UdpSocket, ip: [u8; 4]) -> String {
        let (mut query, peer) = udp_reply(dns).await;
        // Keep only the header and question, since the query may carry
        // an EDNS OPT record. The answer below is a single A record. Parse
        // the uncompressed question name rather than assuming the fixture's
        // primary host: hosts aliases can legitimately resolve another name.
        let (name, name_end) = question_name(&query);
        assert_eq!(&query[name_end..name_end + 4], &[0, 1, 0, 1]);
        query.truncate(name_end + 4);
        query[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        query.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        query.extend_from_slice(&ip);
        dns.send_to(&query, peer).await.unwrap();
        name
    }

    /// Answer NXDOMAIN for the next A query and return its question name.
    pub(crate) async fn dns_nxdomain(dns: &UdpSocket) -> String {
        let (mut query, peer) = udp_reply(dns).await;
        let (name, name_end) = question_name(&query);
        assert_eq!(&query[name_end..name_end + 4], &[0, 1, 0, 1]);
        query.truncate(name_end + 4);
        query[2..12].copy_from_slice(&[0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]);
        dns.send_to(&query, peer).await.unwrap();
        name
    }

    pub(crate) fn assert_no_dns_query(dns: &UdpSocket) {
        let mut packet = [0; 512];
        assert!(
            matches!(
                dns.try_recv_from(&mut packet),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock
            ),
            "unexpected local DNS query"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{echo_member, route_fixture, HOST, PORT};
    use meow_common::{AdapterType, Metadata, Network, Proxy, ProxyAdapter};
    use meow_config::proxy_parser::WrappedProxy;
    use meow_proxy::direct::DirectAdapter;
    use meow_proxy::group::load_balance::{LbStrategy, LoadBalanceGroup};
    use meow_proxy::group::relay::RelayGroup;
    use meow_rules::domain::DomainRule;
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    fn host_metadata() -> Metadata {
        Metadata {
            network: Network::Udp,
            host: HOST.into(),
            dst_port: PORT,
            dst_ip: Some(Ipv4Addr::new(203, 0, 113, 44).into()),
            ..Default::default()
        }
    }

    /// A populated `dst_ip` alone is not hosts provenance: it may be the
    /// client's literal destination or resolver/sniffer evidence. Only the
    /// pre-scan that actually applied a hosts override may clear the name for
    /// a host-first wire encoder.
    #[tokio::test]
    async fn udp_host_clearing_requires_hosts_override_provenance() {
        for hosts_override in [false, true] {
            let (tunnel, _dns, _writes) = route_fixture(false, true).await;
            let mut metadata = host_metadata();
            let resolved = tunnel.inner().resolve_proxy(&metadata).await.unwrap();
            let _conn = super::dial(
                tunnel.inner(),
                &resolved,
                &mut metadata,
                None,
                hosts_override,
            )
            .await
            .unwrap();
            if hosts_override {
                assert!(
                    metadata.host.is_empty(),
                    "hosts result must become the wire target"
                );
            } else {
                assert_eq!(
                    metadata.host.as_str(),
                    HOST,
                    "ordinary dst_ip evidence is not hosts provenance"
                );
            }
        }
    }

    /// Terminal classification must walk a group to its leaf. A group object
    /// itself is never a local-resolution terminal; before the walk, even a
    /// group whose only member is DIRECT looked like a remote-resolution
    /// outbound and lost the hostname here.
    #[tokio::test]
    async fn udp_host_clearing_walks_groups_to_the_terminal() {
        let (tunnel, _dns, _writes) = route_fixture(false, true).await;
        let direct: Arc<dyn Proxy> = Arc::new(WrappedProxy::new(Box::new(DirectAdapter::new())));
        let group = LoadBalanceGroup::new("local-group", vec![direct], LbStrategy::RoundRobin);
        tunnel.update_proxies(
            HashMap::from([("local-group".into(), Arc::new(group) as _)]),
            Default::default(),
        );
        tunnel.update_rules(vec![Box::new(DomainRule::new(HOST, "local-group"))]);

        let mut metadata = host_metadata();
        let resolved = tunnel.inner().resolve_proxy(&metadata).await.unwrap();
        let _conn = super::dial(tunnel.inner(), &resolved, &mut metadata, None, true)
            .await
            .unwrap();
        assert!(
            metadata.host.is_empty(),
            "even a local-resolution terminal must dial the authoritative hosts answer"
        );
    }

    /// Peek the member a consistent-hashing group selects for one metadata
    /// shape — the key `get_key` derives is the whole question here.
    fn ch_pick(group: &LoadBalanceGroup, host: &str, ip: Option<std::net::IpAddr>) -> String {
        let meta = Metadata {
            network: Network::Udp,
            host: host.into(),
            dst_ip: ip,
            dst_port: PORT,
            ..Default::default()
        };
        group
            .unwrap_proxy(&meta, false)
            .map(|pick| pick.name().to_string())
            .unwrap_or_default()
    }

    /// Consistent-hashing keys on `host` while one is present and on
    /// `dst_ip` otherwise. A hosts override must not let the post-clearing
    /// literal key move the flow to a different egress: selection is fixed
    /// by the ORIGINAL host-keyed shape, while only the terminal receives
    /// the authoritative override literal. Arrange host→remote and
    /// override-IP→direct; the dial must remain on the remote member even
    /// though its wire datagram carries the literal.
    #[tokio::test]
    async fn udp_host_override_selection_stays_host_keyed_while_terminal_uses_literal() {
        use meow_proxy::dialer::UdpTarget;
        use tokio::sync::mpsc;

        let (tx, mut writes) = mpsc::channel(8);
        let remote = echo_member("remote", AdapterType::Socks5, tx.clone());
        let direct = echo_member("direct", AdapterType::Direct, tx.clone());
        let group = LoadBalanceGroup::new(
            "lb",
            vec![remote as _, direct as _],
            LbStrategy::ConsistentHashing,
        );

        // The arrangement is deterministic under the fixed FNV/jump-hash
        // mapping but key-dependent; scan a few candidates for a host keyed
        // to the remote member and an override IP keyed to the direct one.
        let host = (0..64u8)
            .map(|i| format!("lazy{i}.example{i}.net"))
            .find(|host| ch_pick(&group, host, None) == "remote")
            .expect("some host key must hash to the remote member");
        let ip = (0..=255u8)
            .map(|i| std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)))
            .find(|ip| ch_pick(&group, "", Some(*ip)) == "direct")
            .expect("some ip key must hash to the direct member");
        assert_eq!(
            ch_pick(&group, &host, Some(ip)),
            "remote",
            "the retained-host shape must key to the remote member"
        );

        let (tunnel, _dns, _fixture_writes) = route_fixture(false, true).await;
        tunnel.update_proxies(
            HashMap::from([("lb".into(), Arc::new(group) as _)]),
            Default::default(),
        );
        tunnel.update_rules(vec![Box::new(DomainRule::new(&host, "lb"))]);
        let mut metadata = Metadata {
            network: Network::Udp,
            host: host.as_str().into(),
            dst_port: PORT,
            dst_ip: Some(ip),
            ..Default::default()
        };
        let resolved = tunnel.inner().resolve_proxy(&metadata).await.unwrap();
        let (conn, dst_addr) = super::dial(tunnel.inner(), &resolved, &mut metadata, None, true)
            .await
            .unwrap();
        assert!(
            metadata.host.is_empty(),
            "a remote pre-clearing shape must force clearing even when the \
             post-clearing shape is local, got '{}'",
            metadata.host
        );
        conn.write_packet(b"x", &dst_addr).await.unwrap();
        let (member, target) = tokio::time::timeout(super::test_support::TIMEOUT, writes.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            member, "remote",
            "member selection must stay with the original host-keyed shape"
        );
        assert_eq!(
            target,
            UdpTarget::Addr(std::net::SocketAddr::new(ip, PORT)),
            "the hosts override address is the terminal wire target, not the original name"
        );
    }

    /// Relay flattening — not the relay's deliberately non-committing
    /// `unwrap_proxy` probe — is where the real UDP dial resolves nested
    /// group members. The hosts-override prime must walk that same path:
    /// `[DIRECT, consistent-hashing-group]`, host key → member A and
    /// override-IP key → member B, still finishes on A while A receives the
    /// authoritative literal.
    #[tokio::test]
    async fn udp_host_override_primes_relay_flattened_group_path() {
        use meow_proxy::dialer::UdpTarget;
        use tokio::sync::mpsc;

        let (tx, mut writes) = mpsc::channel(8);
        let member_a = echo_member("member-a", AdapterType::Socks5, tx.clone());
        let member_b = echo_member("member-b", AdapterType::Socks5, tx.clone());
        let group = Arc::new(LoadBalanceGroup::new(
            "nested-lb",
            vec![member_a as _, member_b as _],
            LbStrategy::ConsistentHashing,
        ));

        let host = (0..64u8)
            .map(|i| format!("relay{i}.example{i}.net"))
            .find(|host| ch_pick(&group, host, None) == "member-a")
            .expect("some host key must hash to member A");
        let ip = (0..=255u8)
            .map(|i| std::net::IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)))
            .find(|ip| ch_pick(&group, "", Some(*ip)) == "member-b")
            .expect("some ip key must hash to member B");
        assert_eq!(
            ch_pick(&group, &host, Some(ip)),
            "member-a",
            "the retained-host shape must key to member A"
        );

        let direct_entry: Arc<dyn Proxy> =
            Arc::new(WrappedProxy::new(Box::new(DirectAdapter::new())));
        let relay = RelayGroup::new("relay-chain", vec![direct_entry, group]);
        let (tunnel, _dns, _fixture_writes) = route_fixture(false, true).await;
        tunnel.update_proxies(
            HashMap::from([("relay-chain".into(), Arc::new(relay) as _)]),
            Default::default(),
        );
        tunnel.update_rules(vec![Box::new(DomainRule::new(&host, "relay-chain"))]);
        let mut metadata = Metadata {
            network: Network::Udp,
            host: host.as_str().into(),
            dst_port: PORT,
            dst_ip: Some(ip),
            ..Default::default()
        };
        let resolved = tunnel.inner().resolve_proxy(&metadata).await.unwrap();
        let (conn, dst_addr) = super::dial(tunnel.inner(), &resolved, &mut metadata, None, true)
            .await
            .unwrap();
        assert!(metadata.host.is_empty());
        conn.write_packet(b"x", &dst_addr).await.unwrap();
        let (member, target) = tokio::time::timeout(super::test_support::TIMEOUT, writes.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            member, "member-a",
            "relay flattening must replay the original host-keyed group pick"
        );
        assert_eq!(
            target,
            UdpTarget::Addr(std::net::SocketAddr::new(ip, PORT)),
            "the terminal still receives the authoritative hosts override literal"
        );
    }

    #[tokio::test]
    async fn resolve_hosts_override_uses_single_decision_with_runtime_system_hosts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "meow-listener-udp-route-hosts-{}-{id}.hosts",
            std::process::id()
        ));
        std::fs::write(
            &path,
            "10.77.0.1 sys.example\n2001:db8::77 v6only.example\n",
        )
        .unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());

        let store = Arc::new(
            meow_dns::SystemHosts::from_path(&path)
                .with_refresh_interval(std::time::Duration::ZERO),
        );
        let resolver = Arc::new(
            meow_dns::Resolver::new(
                vec![],
                vec![],
                meow_common::DnsMode::Normal,
                meow_trie::DomainTrie::new(),
                true,
                /* ipv6 = */ false,
            )
            .with_system_hosts(Some(store)),
        );
        let tunnel = meow_tunnel::Tunnel::new(resolver);

        // Enabled system hosts entry sets dst_ip and returns Ok(true).
        let mut meta = Metadata {
            network: Network::Udp,
            host: "sys.example".into(),
            dst_port: PORT,
            ..Default::default()
        };
        assert!(super::resolve_hosts_override(tunnel.inner(), &mut meta)
            .await
            .unwrap());
        assert_eq!(meta.dst_ip, Some(Ipv4Addr::new(10, 77, 0, 1).into()));

        // Disabled-family system hosts override fails closed.
        let mut meta_v6 = Metadata {
            network: Network::Udp,
            host: "v6only.example".into(),
            dst_port: PORT,
            ..Default::default()
        };
        assert!(super::resolve_hosts_override(tunnel.inner(), &mut meta_v6)
            .await
            .is_err());

        // Removing the system hosts entry returns Ok(false) without touching dst_ip.
        std::fs::write(&path, "").unwrap();
        let mut meta_removed = Metadata {
            network: Network::Udp,
            host: "sys.example".into(),
            dst_port: PORT,
            ..Default::default()
        };
        assert!(
            !super::resolve_hosts_override(tunnel.inner(), &mut meta_removed)
                .await
                .unwrap()
        );
        assert_eq!(meta_removed.dst_ip, None);
    }
}
