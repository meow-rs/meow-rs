use std::net::{Ipv4Addr, SocketAddr};

use meow_common::{AdapterType, Metadata, ProxyAdapter, ProxyPacketConn};
use meow_tunnel::TunnelInner;

/// Resolve an explicit `hosts:` override for a name-carrying flow before the
/// rule scan. Only hosts entries pay here: fixed entries answer locally, while
/// an alias that leaves the hosts table uses the ordinary resolver pipeline —
/// the same resolution the eager UDP path used to perform. The original name
/// stays in metadata throughout rule matching.
pub(crate) async fn resolve_hosts_override(inner: &TunnelInner, metadata: &mut Metadata) {
    if metadata.domain_udp_target().is_none() || !inner.resolver().has_hosts_entry(&metadata.host) {
        return;
    }
    metadata.dst_ip = inner.resolver().resolve_ip_real(&metadata.host).await;
}

/// Dial the committed route as a name when possible. If the outbound needs
/// a literal, resolve it and retry the dial without scanning the rules again.
pub(crate) async fn dial(
    inner: &TunnelInner,
    proxy: &dyn ProxyAdapter,
    metadata: &mut Metadata,
    claimed: Option<SocketAddr>,
) -> meow_common::Result<(Box<dyn ProxyPacketConn>, SocketAddr)> {
    // A static hosts result is the dial target, not merely rule-scan evidence.
    // Host-first wire encoders (VMess/VLESS) would otherwise keep sending the
    // original name and let the remote resolver discard the local override.
    if metadata.dst_ip.is_some()
        && inner.resolver().has_hosts_entry(&metadata.host)
        && !proxy.terminal_is_local_resolution(metadata)
    {
        metadata.host = Default::default();
    }
    let conn = inner.dial_udp_with_literal_retry(proxy, metadata).await?;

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
    use meow_common::{MeowError, ProxyConn, ProxyHealth};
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
    #[cfg(feature = "listener-socks5")]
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
        health: ProxyHealth,
        writes: mpsc::Sender<(&'static str, UdpTarget)>,
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for EchoProxy {
        fn name(&self) -> &str {
            self.name
        }

        fn adapter_type(&self) -> AdapterType {
            AdapterType::Socks5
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
            let name = match metadata.domain_udp_target() {
                Some(_) if matches!(self.mode, EchoMode::Literal) => {
                    return Err(MeowError::NotSupported("literal-only outbound".into()));
                }
                Some((host, port)) => Some(UdpTarget::named(host, port)),
                None => None,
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
                    assert!(
                        addr.ip().is_unspecified(),
                        "name-bound write needs no local address"
                    );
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

    #[cfg(feature = "listener-socks5")]
    pub(crate) async fn udp_reply(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut packet = vec![0; 512];
        let (n, peer) = timeout(TIMEOUT, socket.recv_from(&mut packet))
            .await
            .unwrap()
            .unwrap();
        packet.truncate(n);
        (packet, peer)
    }

    #[cfg(feature = "listener-socks5")]
    pub(crate) async fn dns_answer(dns: &UdpSocket, ip: [u8; 4]) {
        let (mut query, peer) = udp_reply(dns).await;
        // Keep only the header and question, since the query may carry
        // an EDNS OPT record. The answer below is a single A record. Parse
        // the uncompressed question name rather than assuming the fixture's
        // primary host: hosts aliases can legitimately resolve another name.
        let mut zero = 12;
        while query[zero] != 0 {
            zero += usize::from(query[zero]) + 1;
        }
        let name_end = zero + 1;
        assert_eq!(&query[name_end..name_end + 4], &[0, 1, 0, 1]);
        query.truncate(name_end + 4);
        query[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        query.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        query.extend_from_slice(&ip);
        dns.send_to(&query, peer).await.unwrap();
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
