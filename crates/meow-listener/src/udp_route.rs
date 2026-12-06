use std::net::{Ipv4Addr, SocketAddr};

use meow_common::{AdapterType, MeowError, Metadata, ProxyAdapter, ProxyPacketConn};
use meow_tunnel::TunnelInner;

/// Dial the committed route as a name when possible. If the outbound needs
/// a literal, resolve it and retry the dial without scanning the rules again.
pub(crate) async fn dial(
    inner: &TunnelInner,
    proxy: &dyn ProxyAdapter,
    metadata: &mut Metadata,
    claimed: Option<SocketAddr>,
) -> meow_common::Result<(Box<dyn ProxyPacketConn>, SocketAddr)> {
    let conn = match inner.dial_udp(proxy, metadata).await {
        Err(MeowError::NotSupported(_)) if metadata.domain_udp_target().is_some() => {
            metadata.dst_ip = inner.resolver().resolve_ip_real(&metadata.host).await;
            if metadata.dst_ip.is_none() {
                return Err(MeowError::Dns(format!(
                    "failed to resolve {}",
                    metadata.host
                )));
            }
            inner.dial_udp(proxy, metadata).await?
        }
        result => result?,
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
    use meow_common::{ProxyConn, ProxyHealth};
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

    struct EchoProxy {
        name: &'static str,
        name_capable: bool,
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
                Some((host, port)) if self.name_capable => Some(UdpTarget::named(host, port)),
                Some(_) => return Err(MeowError::NotSupported("literal-only outbound".into())),
                None => None,
            };
            let (tx, rx) = mpsc::channel(4);
            Ok(Box::new(EchoConn {
                proxy: self.name,
                name,
                writes: self.writes.clone(),
                tx,
                rx: Mutex::new(rx),
            }))
        }
    }

    struct EchoConn {
        proxy: &'static str,
        name: Option<UdpTarget>,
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
                    (
                        name.clone(),
                        SocketAddr::from(([203, 0, 113, 12], addr.port())),
                    )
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
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut raw = meow_config::parse_raw_yaml(&format!(
            "ipv6: {ipv6}\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  use-system-hosts: false\n  nameserver: ['{}']\n  fake-ip-range: 198.18.0.1/16\n",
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
                name_capable,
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
        // an EDNS OPT record. The answer below is a single A record.
        let name_end = 12 + HOST.len() + 2;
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
