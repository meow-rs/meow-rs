use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

type ServerList = Arc<[SocketAddr]>;

static HOST: RwLock<Option<ServerList>> = RwLock::new(None);
static PLATFORM: tokio::sync::Mutex<Option<(Instant, ServerList)>> =
    tokio::sync::Mutex::const_new(None);

#[cfg(test)]
pub(crate) static HOST_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
pub(crate) struct RestoreHostServers;

#[cfg(test)]
impl Drop for RestoreHostServers {
    fn drop(&mut self) {
        update_system_nameservers(None);
    }
}

/// Replace the recursive servers used by configured `system` clients.
///
/// `None` (the default) uses platform discovery. An explicit empty list
/// disables discovery and makes `system` unavailable. Existing exchanges
/// retain their server-list snapshot. Embedders that retain a resolver can
/// clear its answer cache at the same network-change boundary, or publish a
/// fresh resolver so exchanges from the old network cannot refill the cache.
pub fn update_system_nameservers(servers: Option<Vec<SocketAddr>>) {
    *HOST.write() = servers.map(Arc::from);
}

pub(crate) async fn nameservers() -> ServerList {
    if let Some(servers) = HOST.read().clone() {
        return servers;
    }
    let mut platform = PLATFORM.lock().await;
    let now = Instant::now();
    if let Some((read_at, servers)) = platform.as_ref() {
        if now.duration_since(*read_at) < Duration::from_secs(300) {
            return HOST.read().clone().unwrap_or_else(|| Arc::clone(servers));
        }
    }
    let servers = discover().await;
    *platform = Some((now, Arc::clone(&servers)));
    HOST.read().clone().unwrap_or(servers)
}

async fn discover() -> ServerList {
    if !cfg!(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "dragonfly",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
    )) {
        return Arc::from([]);
    }
    let contents = tokio::fs::read_to_string("/etc/resolv.conf")
        .await
        .unwrap_or_default();
    parse_resolv_conf(&contents).into()
}

fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    let mut servers = Vec::new();
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        if let Some(address) = fields.next().and_then(parse_nameserver) {
            if !servers.contains(&address) {
                servers.push(address);
            }
        }
    }
    servers
}

/// Parse a `resolv.conf` nameserver address. An IPv6 zone can name an
/// interface (`fe80::1%en0`) or give its index (`fe80::1%2`).
fn parse_nameserver(token: &str) -> Option<SocketAddr> {
    let (address, zone) = match token.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (token, None),
    };
    match (address.parse::<IpAddr>().ok()?, zone) {
        (IpAddr::V4(ip), None) => Some(SocketAddr::new(ip.into(), 53)),
        (IpAddr::V4(_), Some(_)) => None,
        (IpAddr::V6(ip), zone) => {
            let scope = match zone {
                Some(zone) => zone_index(zone)?,
                None => 0,
            };
            Some(SocketAddrV6::new(ip, 53, 0, scope).into())
        }
    }
}

fn zone_index(zone: &str) -> Option<u32> {
    zone.parse().ok().or_else(|| interface_index(zone))
}

#[cfg(unix)]
fn interface_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: `name` is a valid NUL-terminated string for the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(not(unix))]
fn interface_index(_name: &str) -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsClient, Resolver};
    use hickory_proto::op::{Message, MessageType};
    use hickory_proto::rr::{
        rdata::{A, TXT},
        RData, Record, RecordType,
    };
    use hickory_proto::serialize::binary::BinEncodable;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    fn answer(wire: &[u8], data: RData, truncated: bool) -> Vec<u8> {
        let mut reply = Message::from_vec(wire).unwrap();
        reply.metadata.message_type = MessageType::Response;
        reply.metadata.truncation = truncated;
        if !truncated {
            reply.add_answer(Record::from_rdata(
                reply.queries[0].name().clone(),
                120,
                data,
            ));
        }
        reply.to_bytes().unwrap()
    }

    async fn local_server(data: RData, truncated: bool) -> SocketAddr {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            let reply = answer(&buf[..len], data.clone(), truncated);
            udp.send_to(&reply, peer).await.unwrap();
            if truncated {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let len = stream.read_u16().await.unwrap() as usize;
                stream.read_exact(&mut buf[..len]).await.unwrap();
                let reply = answer(&buf[..len], data, false);
                stream
                    .write_u16(u16::try_from(reply.len()).unwrap())
                    .await
                    .unwrap();
                stream.write_all(&reply).await.unwrap();
            }
        });
        address
    }

    async fn recording_server() -> (SocketAddr, tokio::sync::oneshot::Receiver<()>) {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp.recv_from(&mut buf).await.unwrap();
            let reply = answer(
                &buf[..len],
                RData::A(A(std::net::Ipv4Addr::new(192, 0, 2, 53))),
                false,
            );
            udp.send_to(&reply, peer).await.unwrap();
            let _ = seen_tx.send(());
        });
        (address, seen_rx)
    }

    /// Refuses every dial while recording whether either proxy entry point was
    /// reached. A system upstream has no meaningful proxy dial target, so the
    /// correct failure happens before both the adapter and the network.
    struct DenyingProxy {
        seen: std::sync::Mutex<Vec<meow_common::Metadata>>,
        health: meow_common::ProxyHealth,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for DenyingProxy {
        fn name(&self) -> &str {
            "deny"
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            metadata: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.seen.lock().unwrap().push(metadata.clone());
            Err(meow_common::MeowError::NotSupported(
                "denying proxy refuses connections".into(),
            ))
        }
        async fn dial_udp(
            &self,
            metadata: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            self.seen.lock().unwrap().push(metadata.clone());
            Err(meow_common::MeowError::NotSupported(
                "denying proxy refuses connections".into(),
            ))
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
    }

    impl meow_common::Proxy for DenyingProxy {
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
        fn delay_history(&self) -> Vec<meow_common::DelayHistory> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn proxied_system_client_fails_before_proxy_or_network_io() {
        let _lock = HOST_TEST.lock().await;
        let _restore = RestoreHostServers;
        let (address, server_seen) = recording_server().await;
        update_system_nameservers(Some(vec![address]));
        let proxy = Arc::new(DenyingProxy {
            seen: std::sync::Mutex::new(Vec::new()),
            health: meow_common::ProxyHealth::new(),
        });
        let client = Resolver::build_single_resolver_with_proxy(
            &crate::NameServerUrl::System,
            &std::collections::HashMap::new(),
            Some(proxy.clone()),
        );

        let err = client
            .query("proxied-system.test", RecordType::A)
            .await
            .unwrap_err();
        assert!(
            matches!(err, crate::ClientError::Protocol(message) if message.contains("system")),
            "expected an explicit system-proxy rejection, got {err:?}"
        );
        assert!(
            proxy.seen.lock().unwrap().is_empty(),
            "the invalid combination must not reach the proxy adapter"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(150), server_seen)
                .await
                .is_err(),
            "the invalid combination must not fall back to a direct system query"
        );
    }

    #[test]
    fn resolv_conf_keeps_scoped_ipv6_nameservers() {
        let contents = "# comment\nnameserver 192.0.2.1\nnameserver fe80::2%7\n\
                        nameserver 2001:db8::1\nnameserver 192.0.2.1\n\
                        nameserver fe80::3%missing-interface0\nnameserver 192.0.2.2%7\n\
                        search example.test\n";
        let expected: Vec<SocketAddr> = vec![
            "192.0.2.1:53".parse().unwrap(),
            SocketAddrV6::new("fe80::2".parse().unwrap(), 53, 0, 7).into(),
            "[2001:db8::1]:53".parse().unwrap(),
        ];
        assert_eq!(parse_resolv_conf(contents), expected);
    }

    #[cfg(unix)]
    #[test]
    fn resolv_conf_resolves_ipv6_interface_zones() {
        let loopback = if cfg!(target_os = "linux") {
            "lo"
        } else {
            "lo0"
        };
        let index = interface_index(loopback).unwrap();
        assert_eq!(
            parse_resolv_conf(&format!("nameserver fe80::1%{loopback}\n")),
            [SocketAddrV6::new("fe80::1".parse().unwrap(), 53, 0, index).into()],
        );
    }

    #[tokio::test]
    async fn host_update_changes_queries_and_tcp_recovers_truncated_txt() {
        let _lock = HOST_TEST.lock().await;
        let _restore = RestoreHostServers;
        let configured = DnsClient::system();
        for (text, truncated) in [("first", true), ("second", false)] {
            let expected = text.repeat(40);
            let address =
                local_server(RData::TXT(TXT::new(vec![expected.clone(); 3])), truncated).await;
            update_system_nameservers(Some(vec![address]));
            let reply = configured
                .query("system.test", RecordType::TXT)
                .await
                .unwrap();
            let RData::TXT(data) = &reply.answers[0].data else {
                panic!("missing TXT")
            };
            assert_eq!(data.txt_data.len(), 3);
            for part in &*data.txt_data {
                assert_eq!(&**part, expected.as_bytes());
            }
            assert!(reply.to_bytes().unwrap().len() > 512);
            assert!(!reply.metadata.truncation);
            assert_eq!(reply.answers[0].ttl, 120);
        }

        update_system_nameservers(Some(Vec::new()));
        assert!(matches!(
            configured.query("system.test", RecordType::A).await,
            Err(crate::ClientError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[tokio::test]
    async fn configured_system_upstream_precedes_os_hostname_fallback() {
        let _lock = HOST_TEST.lock().await;
        let _restore = RestoreHostServers;
        let ip = std::net::Ipv4Addr::new(192, 0, 2, 17);
        let address = local_server(RData::A(A(ip)), false).await;
        update_system_nameservers(Some(vec![address]));
        let resolver = Resolver::new_with_bootstrap(
            vec![crate::NameServerUrl::parse("system").unwrap()],
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            false,
            None,
            None,
        )
        .await
        .unwrap();

        let resolve = || {
            meow_common::socket_protect::dns_via_proxy_dial_scope(resolver.resolve_ips("localhost"))
        };
        assert_eq!(resolve().await.unwrap(), Some(vec![ip.into()]));
        assert_eq!(resolver.resolve_ips_local("localhost"), None);

        update_system_nameservers(Some(Vec::new()));
        let fallback = resolve().await.unwrap().unwrap();
        assert!(!fallback.is_empty());
        assert!(fallback.iter().all(std::net::IpAddr::is_loopback));
    }
}
