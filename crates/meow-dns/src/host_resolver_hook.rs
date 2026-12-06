//! Bridge between [`crate::Resolver`] and the global
//! [`meow_common::HostResolver`] hook consulted by
//! [`meow_common::connect_tcp_host`] / [`meow_common::resolve_host`].
//!
//! Compiled on every platform (the `meow_common::HostResolver` trait is now
//! cross-platform): Android installs it alongside the `SocketProtector`, iOS
//! installs it on its own from the NE FFI engine start.
//!
//! See `meow-common/src/socket_protect.rs` for *why* this hook exists:
//! `getaddrinfo` queries from libc bypass the per-fd protection and loop DNS
//! back through meow-rs's own tunnel; even where they don't loop, they run on
//! the blocking pool one thread per lookup. Routing the lookup through
//! `Resolver::resolve_ips` instead resolves async, coalesces + caches, and
//! keeps the query off the tunnel.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use meow_common::HostResolver;

use crate::Resolver;

/// Adapter that implements `meow_common::HostResolver` by delegating to
/// `Resolver::resolve_ips` — i.e. the same path `DirectAdapter` uses, so
/// hosts file entries and fake-IP rules behave consistently between the
/// direct outbound and the socket-protect dial path.
///
/// When `dns.proxy-server-nameserver` is configured, `proxy_resolver` is
/// `Some` and takes over exclusively (mihomo `ProxyServerHostResolver`):
/// proxy server hostnames resolve only through those nameservers — there is
/// no fallback to the main resolver on failure, matching mihomo's
/// `LookupIPWithResolver`, which never retries a failed preferred resolver
/// against the default one.
pub struct ResolverHostHook {
    resolver: Arc<Resolver>,
    proxy_resolver: Option<Arc<Resolver>>,
}

impl ResolverHostHook {
    pub fn new(resolver: Arc<Resolver>) -> Self {
        Self {
            resolver,
            proxy_resolver: None,
        }
    }

    pub fn new_with_proxy_resolver(
        resolver: Arc<Resolver>,
        proxy_resolver: Option<Arc<Resolver>>,
    ) -> Self {
        Self {
            resolver,
            proxy_resolver,
        }
    }

    /// The resolver proxy server hostnames go through: the dedicated
    /// `proxy-server-nameserver` resolver when configured, else the main one.
    fn active(&self) -> &Arc<Resolver> {
        self.proxy_resolver.as_ref().unwrap_or(&self.resolver)
    }

    /// `true` when the active resolver is the dedicated
    /// `proxy-server-nameserver` one — only then may the lookup use the
    /// fence-exempt proxy-server path.
    ///
    /// The exemption re-runs the resolver's real upstream pipeline inside a
    /// DNS-via-proxy dial. That is safe for the dedicated resolver because
    /// its upstreams are untagged bootstrap entries that never dial back
    /// through the proxy being resolved. The MAIN resolver is the opposite:
    /// it may be serving the very lookup whose exchange is dialing this
    /// proxy (a `#NODE` upstream answering for `NODE`'s own server name) —
    /// the exempt pipeline would re-enter the same single-flight entry and
    /// wait on itself until the upstream timeout. The fenced path checks
    /// hosts and cache, then queries unproxied nameservers independently.
    fn dedicated(&self) -> bool {
        self.proxy_resolver.is_some()
    }
}

#[async_trait]
impl HostResolver for ResolverHostHook {
    async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
        // `Err` propagates verbatim — it carries the upstream failure's
        // `raw_os_error` (e.g. EMFILE opening the resolver socket), which
        // `is_local_resource_error` needs to see to keep local resource
        // exhaustion off the proxy-member health ledger (#682).
        let result = if self.dedicated() {
            self.active().resolve_ip_for_proxy_server(host).await
        } else {
            // The main resolver may already be serving the query that
            // issued this dial, so keep its bootstrap lookup fenced.
            self.active().resolve_ip(host).await
        };
        match result {
            Ok(Some(ip)) => Ok(ip),
            Ok(None) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("meow-dns resolver: no address for {host}"),
            )),
            Err(e) => Err(e),
        }
    }

    async fn resolve_all(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let result = if self.dedicated() {
            self.active().resolve_ips_for_proxy_server(host).await
        } else {
            self.active().resolve_ips(host).await
        };
        match result {
            Ok(Some(ips)) => Ok(ips),
            Ok(None) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("meow-dns resolver: no address for {host}"),
            )),
            Err(e) => Err(e),
        }
    }

    async fn resolve_all_bootstrap(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.active()
            .resolve_ips_bootstrap_only(host, meow_common::IpVersion::Dual)
            .await
    }

    async fn resolve_all_bootstrap_for(
        &self,
        host: &str,
        ip_version: meow_common::IpVersion,
    ) -> Option<Vec<IpAddr>> {
        self.active()
            .resolve_ips_bootstrap_only(host, ip_version)
            .await
    }

    fn resolve_all_local(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.active().resolve_ips_local(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolver::HostEntry;
    use meow_common::DnsMode;
    use meow_trie::DomainTrie;

    /// A resolver that answers only from its hosts trie — never touches the
    /// network, so tests stay offline.
    fn hosts_only_resolver(entries: &[(&str, &str)]) -> Arc<Resolver> {
        let mut trie = DomainTrie::new();
        for (host, ip) in entries {
            assert!(trie.insert(
                host,
                HostEntry::Addresses(vec![ip.parse().expect("valid IP literal")]),
            ));
        }
        Arc::new(Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            trie,
            true,
            true,
        ))
    }

    /// Counting mock: every `dial_tcp` is one upstream exchange attempt —
    /// observable proof the pipeline ran. Fails the dial instantly.
    struct Counting {
        health: meow_common::ProxyHealth,
        dials: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl meow_common::ProxyAdapter for Counting {
        fn name(&self) -> &str {
            "counting"
        }
        fn addr(&self) -> &str {
            ""
        }
        fn adapter_type(&self) -> meow_common::AdapterType {
            meow_common::AdapterType::Direct
        }
        fn health(&self) -> &meow_common::ProxyHealth {
            &self.health
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(
            &self,
            _m: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
            self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(meow_common::MeowError::Proxy("no upstream".into()))
        }
        async fn dial_udp(
            &self,
            _m: &meow_common::Metadata,
        ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
            self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(meow_common::MeowError::Proxy("no upstream".into()))
        }
    }

    impl meow_common::Proxy for Counting {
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

    fn pipeline_counting_resolver(dials: Arc<std::sync::atomic::AtomicUsize>) -> Arc<Resolver> {
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            true,
        );
        resolver.replace_main_for_test(vec![Arc::new(
            crate::client::DnsClient::udp("192.0.2.53:53".parse().unwrap()).with_proxy(Arc::new(
                Counting {
                    health: meow_common::ProxyHealth::new(),
                    dials,
                },
            )),
        )]);
        Arc::new(resolver)
    }

    #[tokio::test]
    async fn without_proxy_resolver_uses_main_resolver() {
        let main = hosts_only_resolver(&[("node.example", "192.0.2.1")]);
        let hook = ResolverHostHook::new(main);
        let ip = hook.resolve("node.example").await.unwrap();
        assert_eq!(ip, "192.0.2.1".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn proxy_resolver_takes_precedence_over_main() {
        let main = hosts_only_resolver(&[("node.example", "192.0.2.1")]);
        let proxy = hosts_only_resolver(&[("node.example", "192.0.2.2")]);
        let hook = ResolverHostHook::new_with_proxy_resolver(main, Some(proxy));

        let ip = hook.resolve("node.example").await.unwrap();
        assert_eq!(ip, "192.0.2.2".parse::<IpAddr>().unwrap());

        let all = hook.resolve_all("node.example").await.unwrap();
        assert_eq!(all, vec!["192.0.2.2".parse::<IpAddr>().unwrap()]);

        let local = hook.resolve_all_local("node.example").unwrap();
        assert_eq!(local, vec!["192.0.2.2".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn proxy_resolver_miss_does_not_fall_back_to_main() {
        // mihomo LookupIPWithResolver: a configured ProxyServerHostResolver
        // is authoritative — failure never retries the default resolver.
        let main = hosts_only_resolver(&[("node.example", "192.0.2.1")]);
        let proxy = hosts_only_resolver(&[]);
        let hook = ResolverHostHook::new_with_proxy_resolver(main, Some(proxy));

        assert!(hook.resolve("node.example").await.is_err());
        assert!(hook.resolve_all_local("node.example").is_none());
    }

    /// Inside a DNS-via-proxy dial the *main* resolver must stay on the
    /// fenced path: running its upstream pipeline re-enters the very lookup
    /// whose exchange is dialing (single-flight self-wait until timeout).
    /// Only a dedicated proxy-server resolver — a disjoint object that can
    /// never serve the main lookup — may use the exemption.
    #[tokio::test]
    async fn in_fence_only_a_dedicated_resolver_runs_the_pipeline() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // No dedicated resolver: the hook is the main resolver — inside the
        // fence it skips proxied nameservers, including the counting upstream.
        let dials = Arc::new(AtomicUsize::new(0));
        let main = pipeline_counting_resolver(Arc::clone(&dials));
        let hook = ResolverHostHook::new(main);
        meow_common::socket_protect::dns_via_proxy_dial_scope(async {
            let _ = hook.resolve_all("not-in-hosts.invalid").await;
        })
        .await;
        assert_eq!(
            dials.load(Ordering::SeqCst),
            0,
            "the main resolver must stay fenced inside a dns-via-proxy dial"
        );

        // A dedicated proxy-server resolver is a disjoint object — the
        // exemption applies and its pipeline does run.
        let dials = Arc::new(AtomicUsize::new(0));
        let dedicated = pipeline_counting_resolver(Arc::clone(&dials));
        let hook =
            ResolverHostHook::new_with_proxy_resolver(hosts_only_resolver(&[]), Some(dedicated));
        meow_common::socket_protect::dns_via_proxy_dial_scope(async {
            let _ = hook.resolve_all("not-in-hosts.invalid").await;
        })
        .await;
        assert!(
            dials.load(Ordering::SeqCst) > 0,
            "the dedicated proxy-server resolver keeps the exemption"
        );
    }

    /// The hook's re-entry view is the same bootstrap-only tier pass the
    /// fenced resolver uses: unproxied upstreams may answer, proxied ones
    /// are skipped even outside an explicit DNS-via-proxy scope.
    #[tokio::test]
    async fn bootstrap_hook_view_uses_only_unproxied_upstreams() {
        use hickory_proto::op::{Message, MessageType, OpCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record};
        use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let expected = Ipv4Addr::new(192, 0, 2, 23);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = socket.recv_from(&mut buf).await.unwrap();
            let request = Message::from_bytes(&buf[..len]).unwrap();
            let query = request.queries[0].clone();
            let mut response =
                Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            response.add_query(query.clone());
            response.add_answer(Record::from_rdata(query.name, 60, RData::A(A(expected))));
            socket
                .send_to(&response.to_bytes().unwrap(), peer)
                .await
                .unwrap();
        });

        let dials = Arc::new(AtomicUsize::new(0));
        let mut resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
        );
        resolver.replace_main_for_test(vec![
            Arc::new(
                crate::client::DnsClient::udp(upstream).with_proxy(Arc::new(Counting {
                    health: meow_common::ProxyHealth::new(),
                    dials: Arc::clone(&dials),
                })),
            ),
            Arc::new(crate::client::DnsClient::udp(upstream)),
        ]);
        let hook = ResolverHostHook::new(Arc::new(resolver));

        assert_eq!(
            hook.resolve_all_bootstrap("node.example").await,
            Some(vec![IpAddr::V4(expected)])
        );
        assert_eq!(
            dials.load(Ordering::SeqCst),
            0,
            "bootstrap-only lookup must skip proxied upstreams"
        );
    }
}
