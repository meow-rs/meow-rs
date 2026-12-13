#[cfg(all(test, unix))]
mod unix_tests {
    use super::super::*;
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use async_trait::async_trait;

    /// Records every fd handed to it; never fails.
    struct Counting {
        count: AtomicUsize,
        seen_fds: parking_lot::Mutex<Vec<RawFd>>,
    }
    impl Counting {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                count: AtomicUsize::new(0),
                seen_fds: parking_lot::Mutex::new(Vec::new()),
            })
        }
        fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }
    impl SocketProtector for Counting {
        fn protect(&self, fd: RawFd) -> io::Result<()> {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.seen_fds.lock().push(fd);
            Ok(())
        }
    }

    /// Always errors — used to verify failure propagation.
    struct Failing;
    impl SocketProtector for Failing {
        fn protect(&self, _fd: RawFd) -> io::Result<()> {
            Err(io::Error::other("protect denied"))
        }
    }

    /// Counts every resolver call and returns fixed `IpAddr` candidates.
    struct FixedResolver {
        ips: Vec<IpAddr>,
        count: AtomicUsize,
        last_host: parking_lot::Mutex<Option<String>>,
    }
    impl FixedResolver {
        fn new(ip: IpAddr) -> Arc<Self> {
            Self::new_all(vec![ip])
        }

        fn new_all(ips: Vec<IpAddr>) -> Arc<Self> {
            Arc::new(Self {
                ips,
                count: AtomicUsize::new(0),
                last_host: parking_lot::Mutex::new(None),
            })
        }
        fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
        fn last_host(&self) -> Option<String> {
            self.last_host.lock().clone()
        }
    }
    #[async_trait]
    impl HostResolver for FixedResolver {
        async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
            self.count.fetch_add(1, Ordering::SeqCst);
            *self.last_host.lock() = Some(host.to_string());
            self.ips
                .first()
                .copied()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no fixed address"))
        }

        async fn resolve_all(&self, host: &str) -> io::Result<Vec<IpAddr>> {
            self.count.fetch_add(1, Ordering::SeqCst);
            *self.last_host.lock() = Some(host.to_string());
            Ok(self.ips.clone())
        }
    }

    /// Errors on every `resolve`.
    struct FailingResolver;
    #[async_trait]
    impl HostResolver for FailingResolver {
        async fn resolve(&self, _host: &str) -> io::Result<IpAddr> {
            Err(io::Error::other("resolve denied"))
        }

        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            Err(io::Error::other("resolve denied"))
        }
    }

    /// Tracks the order of calls — used to verify protect runs BEFORE
    /// connect/bind. The fd argument must already be a valid (created) socket
    /// when protect is called, but the kernel `connect()` syscall must not
    /// have fired yet. We approximate this by observing that the fd is open
    /// (`fcntl(F_GETFD)` succeeds) but `getpeername` returns ENOTCONN.
    struct OrderingProbe {
        was_pre_connect: parking_lot::Mutex<Option<bool>>,
    }
    impl OrderingProbe {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                was_pre_connect: parking_lot::Mutex::new(None),
            })
        }
        fn was_pre_connect(&self) -> Option<bool> {
            *self.was_pre_connect.lock()
        }
    }
    impl SocketProtector for OrderingProbe {
        fn protect(&self, fd: RawFd) -> io::Result<()> {
            // SAFETY: fd is owned by the caller (still in socket2 wrapper);
            // F_GETFD doesn't mutate state, getpeername reads kernel state.
            let fd_open = unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
            let mut sa: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of_val(&sa) as libc::socklen_t;
            let getpeer = unsafe {
                libc::getpeername(fd, &mut sa as *mut _ as *mut libc::sockaddr, &mut len)
            };
            let not_yet_connected = getpeer == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOTCONN);
            *self.was_pre_connect.lock() = Some(fd_open && not_yet_connected);
            Ok(())
        }
    }

    /// Serialise tests that touch process-global state (protector,
    /// resolver, `GLOBAL_INTERFACE_NAME`) — they would otherwise race
    /// each other and `outbound_iface`'s bound-path assertions. Shared
    /// with that module under `TEST_DIAL_STATE_LOCK`.
    use super::super::TEST_DIAL_STATE_LOCK as LOCK;

    // ─── connect_tcp ─────────────────────────────────────────────────────────

    #[tokio::test]
    async fn no_protector_falls_back_to_plain_tokio() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = connect_tcp(addr).await.expect("connect");
        let _ = accept.await.unwrap();
        // Round-trips like a normal stream.
        drop(stream);
    }

    #[tokio::test]
    async fn connect_tcp_invokes_protector_against_real_listener() {
        let _g = LOCK.lock().await;
        let counter = Counting::new();
        set_socket_protector(Arc::clone(&counter) as Arc<dyn SocketProtector>);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = connect_tcp(addr).await.expect("connect");
        let _ = accept.await.unwrap();
        drop(stream);
        assert_eq!(counter.count(), 1, "protector must be called exactly once");
        clear_socket_protector();
    }

    #[tokio::test]
    async fn connect_tcp_propagates_protector_failure() {
        let _g = LOCK.lock().await;
        set_socket_protector(Arc::new(Failing) as Arc<dyn SocketProtector>);
        // Real listener so the error can only come from the protector, not
        // a network error masquerading as one.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let err = connect_tcp(addr).await.expect_err("protect should fail");
        assert!(err.to_string().contains("protect denied"), "{err}");
        clear_socket_protector();
    }

    #[tokio::test]
    async fn protect_runs_before_connect_syscall() {
        let _g = LOCK.lock().await;
        let probe = OrderingProbe::new();
        set_socket_protector(Arc::clone(&probe) as Arc<dyn SocketProtector>);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let _stream = connect_tcp(addr).await.expect("connect");
        let _ = accept.await.unwrap();
        assert_eq!(
            probe.was_pre_connect(),
            Some(true),
            "fd must be open but not-yet-connected at the moment protect() runs — \
             this is the invariant Android's VpnService.protect relies on"
        );
        clear_socket_protector();
    }

    // ─── connect_tcp_host ────────────────────────────────────────────────────

    #[tokio::test]
    async fn connect_tcp_host_with_ip_literal_skips_resolver() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        clear_host_resolver();
        // Install a resolver that would fail if it were called — proving
        // the IP-literal short-circuit really did skip it.
        set_host_resolver(Arc::new(FailingResolver) as Arc<dyn HostResolver>);
        let counter = Counting::new();
        set_socket_protector(Arc::clone(&counter) as Arc<dyn SocketProtector>);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let _stream = connect_tcp_host("127.0.0.1", port).await.expect("connect");
        let _ = accept.await.unwrap();
        assert_eq!(counter.count(), 1, "protector still applies to literal");

        clear_socket_protector();
        clear_host_resolver();
    }

    /// Issue #701: a bracketed IPv6 display form (`server: "[::1]"`) must
    /// fold to the literal inside `resolve_addrs` — never reach the
    /// resolver, which would fail on the bracketed "domain".
    #[tokio::test]
    async fn connect_tcp_host_with_bracketed_ipv6_literal_skips_resolver() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        clear_host_resolver();
        set_host_resolver(Arc::new(FailingResolver) as Arc<dyn HostResolver>);

        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let _stream = connect_tcp_host("[::1]", port).await.expect("connect");
        let _ = accept.await.unwrap();

        clear_host_resolver();
    }

    #[tokio::test]
    async fn connect_tcp_host_uses_installed_resolver_when_protected() {
        let _g = LOCK.lock().await;
        let counter = Counting::new();
        set_socket_protector(Arc::clone(&counter) as Arc<dyn SocketProtector>);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let resolver = FixedResolver::new_all(vec![
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::from([127, 0, 0, 1]),
        ]);
        set_host_resolver(Arc::clone(&resolver) as Arc<dyn HostResolver>);

        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let _stream = connect_tcp_host("example.invalid", port)
            .await
            .expect("connect");
        let _ = accept.await.unwrap();

        assert_eq!(resolver.count(), 1, "resolver must be consulted once");
        assert_eq!(resolver.last_host().as_deref(), Some("example.invalid"));
        assert_eq!(
            counter.count(),
            2,
            "protector must apply to each resolved connect candidate"
        );

        clear_host_resolver();
        clear_socket_protector();
    }

    #[tokio::test]
    async fn connect_tcp_host_propagates_resolver_failure() {
        let _g = LOCK.lock().await;
        let counter = Counting::new();
        set_socket_protector(Arc::clone(&counter) as Arc<dyn SocketProtector>);
        set_host_resolver(Arc::new(FailingResolver) as Arc<dyn HostResolver>);

        let err = connect_tcp_host("example.invalid", 80)
            .await
            .expect_err("resolver should fail");
        assert!(err.to_string().contains("resolve denied"), "{err}");

        clear_host_resolver();
        clear_socket_protector();
    }

    #[tokio::test]
    async fn connect_tcp_host_without_protector_uses_plain_tokio() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        clear_host_resolver();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let _stream = connect_tcp_host("127.0.0.1", port).await.expect("connect");
        let _ = accept.await.unwrap();
    }

    // ─── outbound keepalive policy (issue #974) ────────────────────────

    /// The installed `OutboundTcpKeepalive` lands on the dialed stream —
    /// SO_KEEPALIVE plus the configured timing — and the disabled posture
    /// clears it instead. Serialized under LOCK: the policy is a
    /// process-global. Gated to the targets `OutboundTcpKeepalive::apply`
    /// performs setsockopts on (the BSD stub would leave SO_KEEPALIVE
    /// unset and fail the assertion).
    #[cfg(any(
        target_os = "android",
        target_os = "ios",
        target_os = "linux",
        target_os = "macos",
        target_os = "tvos",
        target_os = "windows"
    ))]
    #[tokio::test]
    async fn connect_tcp_applies_installed_keepalive_policy() {
        use crate::tcp_opts::{
            outbound_tcp_keepalive, set_outbound_tcp_keepalive, OutboundTcpKeepalive,
        };

        let _g = LOCK.lock().await;
        clear_socket_protector();
        clear_host_resolver();
        let prior = outbound_tcp_keepalive();

        let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let port = listener.local_addr().unwrap().port();

        let enabled_policy = OutboundTcpKeepalive {
            enabled: true,
            idle: std::time::Duration::from_secs(60),
            interval: std::time::Duration::from_secs(5),
            probes: 9,
        };
        set_outbound_tcp_keepalive(enabled_policy);
        let accept = tokio::spawn({
            let listener = Arc::clone(&listener);
            async move { listener.accept().await.unwrap() }
        });
        let stream = connect_tcp(format!("127.0.0.1:{port}").parse().unwrap())
            .await
            .expect("connect");
        let _ = accept.await.unwrap();
        let sock = socket2::SockRef::from(&stream);
        assert!(
            sock.keepalive().unwrap(),
            "enabled policy must set SO_KEEPALIVE"
        );
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                sock.tcp_keepalive_time().unwrap(),
                std::time::Duration::from_secs(60)
            );
            assert_eq!(
                sock.tcp_keepalive_interval().unwrap(),
                std::time::Duration::from_secs(5)
            );
            assert_eq!(sock.tcp_keepalive_retries().unwrap(), 9);
        }
        drop(stream);

        // The disabled posture clears SO_KEEPALIVE rather than leaving
        // the kernel default.
        set_outbound_tcp_keepalive(OutboundTcpKeepalive {
            enabled: false,
            ..enabled_policy
        });
        let accept = tokio::spawn({
            let listener = Arc::clone(&listener);
            async move { listener.accept().await.unwrap() }
        });
        let stream = connect_tcp(format!("127.0.0.1:{port}").parse().unwrap())
            .await
            .expect("connect");
        let _ = accept.await.unwrap();
        assert!(
            !socket2::SockRef::from(&stream).keepalive().unwrap(),
            "disabled policy must clear SO_KEEPALIVE"
        );
        drop(stream);

        set_outbound_tcp_keepalive(prior);
    }

    // ─── bind_udp ────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn bind_udp_invokes_protector() {
        let _g = LOCK.lock().await;
        let counter = Counting::new();
        set_socket_protector(Arc::clone(&counter) as Arc<dyn SocketProtector>);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sock = bind_udp(addr).await.expect("bind");
        assert!(sock.local_addr().unwrap().port() != 0);
        assert_eq!(counter.count(), 1);
        let peer_sock = bind_udp_for_peer(addr.ip()).await.expect("peer bind");
        assert!(peer_sock.local_addr().unwrap().port() != 0);
        assert_eq!(counter.count(), 2);
        clear_socket_protector();
    }

    #[tokio::test]
    async fn bind_udp_for_peer_follows_the_canonical_peer_family() {
        // Under LOCK: another test's protector must not count these binds.
        let _g = LOCK.lock().await;
        for (peer, v4) in [
            ("127.0.0.1", true),
            ("192.0.2.1", true),
            ("::ffff:127.0.0.1", true),
            ("::ffff:192.0.2.1", true),
            ("::1", false),
            ("fe80::1", false),
            ("2001:db8::1", false),
        ] {
            let sock = bind_udp_for_peer(peer.parse().unwrap())
                .await
                .expect("peer bind");
            let local = sock.local_addr().unwrap();
            assert_eq!(local.is_ipv4(), v4, "{peer}");
            assert!(local.ip().is_unspecified(), "{peer}: wildcard bind");
        }
    }

    #[test]
    fn canonical_socket_addr_unmaps_ipv4_and_keeps_ipv6_scope() {
        let cases = [
            ("[::ffff:127.0.0.1]:53", "127.0.0.1:53"),
            ("[::ffff:192.0.2.1]:443", "192.0.2.1:443"),
            ("192.0.2.1:80", "192.0.2.1:80"),
            ("[::1]:53", "[::1]:53"),
            ("[2001:db8::1]:443", "[2001:db8::1]:443"),
        ];
        for (input, want) in cases {
            let input: SocketAddr = input.parse().unwrap();
            assert_eq!(canonical_socket_addr(input), want.parse().unwrap());
        }
        // A link-local peer's scope id (and flow info) survive.
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            5353,
            7,
            3,
        ));
        let SocketAddr::V6(out) = canonical_socket_addr(scoped) else {
            panic!("family changed");
        };
        assert_eq!((out.scope_id(), out.flowinfo(), out.port()), (3, 7, 5353));
    }

    #[tokio::test]
    async fn bind_udp_propagates_protector_failure() {
        let _g = LOCK.lock().await;
        set_socket_protector(Arc::new(Failing) as Arc<dyn SocketProtector>);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let err = bind_udp(addr).await.expect_err("protect should fail");
        assert!(err.to_string().contains("protect denied"), "{err}");
        clear_socket_protector();
    }

    #[tokio::test]
    async fn bind_udp_no_protector_falls_back_to_plain_tokio() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let sock = bind_udp(addr).await.expect("bind");
        assert!(sock.local_addr().unwrap().port() != 0);
    }

    // ─── resolve_host / resolve_host_all ─────────────────────────────────────

    #[tokio::test]
    async fn resolve_host_all_ip_literal_is_single_candidate() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        clear_host_resolver();
        // Installing a failing resolver + protector proves the literal
        // short-circuit never consults the hook chain.
        set_socket_protector(Counting::new() as Arc<dyn SocketProtector>);
        set_host_resolver(Arc::new(FailingResolver) as Arc<dyn HostResolver>);

        let addrs = resolve_host_all("192.0.2.7", 443).await.expect("literal");
        assert_eq!(addrs, vec!["192.0.2.7:443".parse().unwrap()]);

        clear_host_resolver();
        clear_socket_protector();
    }

    #[tokio::test]
    async fn resolve_host_all_uses_installed_resolver_when_protected() {
        let _g = LOCK.lock().await;
        set_socket_protector(Counting::new() as Arc<dyn SocketProtector>);
        let resolver = FixedResolver::new_all(vec![
            IpAddr::from([127, 0, 0, 1]),
            IpAddr::from([127, 0, 0, 2]),
        ]);
        set_host_resolver(Arc::clone(&resolver) as Arc<dyn HostResolver>);

        let addrs = resolve_host_all("example.invalid", 8388)
            .await
            .expect("resolve");
        assert_eq!(
            addrs,
            vec![
                "127.0.0.1:8388".parse().unwrap(),
                "127.0.0.2:8388".parse().unwrap()
            ]
        );
        assert_eq!(resolver.count(), 1, "resolver must be consulted once");

        clear_host_resolver();
        clear_socket_protector();
    }

    #[tokio::test]
    async fn resolve_host_first_matches_resolve_host_all_head() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        clear_host_resolver();

        // `localhost` resolves through the system resolver (/etc/hosts) and
        // may legitimately return both families — exactly the multi-candidate
        // shape resolve_host_all exists for.
        let all = resolve_host_all("localhost", 1080).await.expect("resolve");
        assert!(!all.is_empty(), "resolve_host_all never returns empty Ok");
        let single = resolve_host("localhost", 1080).await.expect("resolve");
        assert_eq!(
            single, all[0],
            "resolve_host must stay an alias for the first candidate"
        );
    }

    // ─── registry semantics ─────────────────────────────────────────────────

    #[tokio::test]
    async fn protector_set_get_clear_round_trip() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        assert!(socket_protector().is_none());

        let c = Counting::new();
        set_socket_protector(Arc::clone(&c) as Arc<dyn SocketProtector>);
        assert!(socket_protector().is_some(), "registered protector visible");

        clear_socket_protector();
        assert!(
            socket_protector().is_none(),
            "clear must remove the registration"
        );
    }

    #[tokio::test]
    async fn protector_replacement_takes_effect_for_subsequent_lookups() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        let first = Counting::new();
        set_socket_protector(Arc::clone(&first) as Arc<dyn SocketProtector>);

        let second = Counting::new();
        set_socket_protector(Arc::clone(&second) as Arc<dyn SocketProtector>);

        // The currently-installed pointer is the second one.
        let snap = socket_protector().expect("protector installed");
        let _ = snap.protect(0); // arbitrary fd; Counting accepts any
        assert_eq!(first.count(), 0, "old protector must be detached");
        assert_eq!(second.count(), 1, "new protector receives calls");

        clear_socket_protector();
    }

    #[tokio::test]
    async fn host_resolver_set_get_clear_round_trip() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        assert!(host_resolver().is_none());

        let r = FixedResolver::new(IpAddr::from([127, 0, 0, 1]));
        set_host_resolver(Arc::clone(&r) as Arc<dyn HostResolver>);
        assert!(host_resolver().is_some());

        clear_host_resolver();
        assert!(host_resolver().is_none());
    }

    /// Stands in for a `#PROXY`-tagged nameserver: answering a lookup means
    /// dialing a proxy, which resolves that proxy's own server hostname.
    struct ReentrantResolver {
        calls: AtomicUsize,
        inner: parking_lot::Mutex<Option<io::Result<Vec<SocketAddr>>>>,
    }
    #[async_trait]
    impl HostResolver for ReentrantResolver {
        async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
            self.resolve_all(host).await.map(|ips| ips[0])
        }

        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // The nested dial the DNS upstream would make.
            *self.inner.lock() = Some(resolve_host_all("localhost", 53).await);
            Ok(vec![IpAddr::from([203, 0, 113, 7])])
        }
    }

    #[tokio::test]
    async fn nested_dial_inside_the_hook_uses_the_system_resolver() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        let r = Arc::new(ReentrantResolver {
            calls: AtomicUsize::new(0),
            inner: parking_lot::Mutex::new(None),
        });
        set_host_resolver(Arc::clone(&r) as Arc<dyn HostResolver>);

        let addrs = resolve_host_all("proxy.example", 443)
            .await
            .expect("outer lookup answered by the hook");
        assert_eq!(addrs, vec![SocketAddr::from(([203, 0, 113, 7], 443))]);

        // One hook call, not two: the nested dial must not re-enter it, or a
        // real resolver's single-flight map would deadlock the pair.
        assert_eq!(r.calls.load(Ordering::SeqCst), 1);
        let inner = r.inner.lock().take().expect("nested dial ran");
        let inner = inner.expect("system resolver answered the nested dial");
        assert!(
            inner.iter().all(|a| a.ip().is_loopback()),
            "nested dial must come from the system resolver, got {inner:?}"
        );

        clear_host_resolver();
    }

    /// Same nesting, but the hook knows the inner host statically (a `hosts:`
    /// entry or a warm cache line), so the system resolver is never reached.
    struct LocalAnswerResolver {
        local_calls: AtomicUsize,
        inner: parking_lot::Mutex<Option<io::Result<Vec<SocketAddr>>>>,
    }
    #[async_trait]
    impl HostResolver for LocalAnswerResolver {
        async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
            self.resolve_all(host).await.map(|ips| ips[0])
        }

        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            *self.inner.lock() = Some(resolve_host_all("node.example", 8388).await);
            Ok(vec![IpAddr::from([203, 0, 113, 7])])
        }

        fn resolve_all_local(&self, _host: &str) -> Option<Vec<IpAddr>> {
            self.local_calls.fetch_add(1, Ordering::SeqCst);
            Some(vec![IpAddr::from([192, 0, 2, 55])])
        }
    }

    #[tokio::test]
    async fn nested_dial_prefers_the_hooks_local_answer() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        let r = Arc::new(LocalAnswerResolver {
            local_calls: AtomicUsize::new(0),
            inner: parking_lot::Mutex::new(None),
        });
        set_host_resolver(Arc::clone(&r) as Arc<dyn HostResolver>);

        resolve_host_all("proxy.example", 443).await.unwrap();

        assert_eq!(r.local_calls.load(Ordering::SeqCst), 1);
        let inner = r.inner.lock().take().unwrap().unwrap();
        assert_eq!(
            inner,
            vec![SocketAddr::from(([192, 0, 2, 55], 8388))],
            "the nested hop must take the hook's local answer, not the OS resolver"
        );

        clear_host_resolver();
    }

    /// A re-entered production hook may have an unproxied bootstrap upstream
    /// even when its synchronous local view is empty. The nested dial must
    /// use that bootstrap-only view — not the system resolver immediately,
    /// and never the unrestricted hook pipeline that could wait on itself.
    struct BootstrapAnswerResolver {
        resolve_calls: AtomicUsize,
        bootstrap_calls: AtomicUsize,
        inner: parking_lot::Mutex<Option<io::Result<Vec<SocketAddr>>>>,
    }
    #[async_trait]
    impl HostResolver for BootstrapAnswerResolver {
        async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
            self.resolve_all(host).await.map(|ips| ips[0])
        }

        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            *self.inner.lock() = Some(resolve_host_all("node.example", 8388).await);
            Ok(vec![IpAddr::from([203, 0, 113, 7])])
        }

        async fn resolve_all_bootstrap(&self, _host: &str) -> Option<Vec<IpAddr>> {
            self.bootstrap_calls.fetch_add(1, Ordering::SeqCst);
            Some(vec![IpAddr::from([192, 0, 2, 55])])
        }
    }

    #[tokio::test]
    async fn nested_dial_uses_the_hooks_bootstrap_answer() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        let r = Arc::new(BootstrapAnswerResolver {
            resolve_calls: AtomicUsize::new(0),
            bootstrap_calls: AtomicUsize::new(0),
            inner: parking_lot::Mutex::new(None),
        });
        set_host_resolver(Arc::clone(&r) as Arc<dyn HostResolver>);

        resolve_host_all("proxy.example", 443).await.unwrap();

        assert_eq!(
            r.resolve_calls.load(Ordering::SeqCst),
            1,
            "the nested hop must not re-enter the unrestricted hook"
        );
        assert_eq!(r.bootstrap_calls.load(Ordering::SeqCst), 1);
        let inner = r.inner.lock().take().unwrap().unwrap();
        assert_eq!(
            inner,
            vec![SocketAddr::from(([192, 0, 2, 55], 8388))],
            "the nested hop must use the bootstrap-only answer"
        );

        clear_host_resolver();
    }

    /// The first-order hook call strips node socket options for DNS plumbing,
    /// but the family constraint is resolution metadata and must still reach
    /// the nested bootstrap lookup. This models the self-referential
    /// `#PROXY` nameserver path before any adapter re-installs its own scope.
    struct BootstrapFamilyProbe {
        versions: parking_lot::Mutex<Vec<IpVersion>>,
    }
    #[async_trait]
    impl HostResolver for BootstrapFamilyProbe {
        async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
            self.resolve_all(host).await.map(|ips| ips[0])
        }

        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            // Re-enter while the primary hook scope is active. The host is
            // localhost only so the system fallback remains hermetic; the
            // assertion below is on the family passed to bootstrap.
            let _ = resolve_host_all("localhost", 8388).await;
            Ok(vec![IpAddr::from([203, 0, 113, 7])])
        }

        async fn resolve_all_bootstrap(&self, _host: &str) -> Option<Vec<IpAddr>> {
            Some(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)])
        }

        async fn resolve_all_bootstrap_for(
            &self,
            host: &str,
            ip_version: IpVersion,
        ) -> Option<Vec<IpAddr>> {
            self.versions.lock().push(ip_version);
            // Mirror the trait default's exact-family filtering while
            // recording the argument: exact ipv4 turns this AAAA-only answer
            // into a bootstrap miss.
            match ip_version {
                IpVersion::Ipv4 | IpVersion::Ipv6 => {
                    self.resolve_all_bootstrap(host).await.map(|ips| {
                        ips.into_iter()
                            .filter(|ip| {
                                if ip_version == IpVersion::Ipv4 {
                                    ip.to_canonical().is_ipv4()
                                } else {
                                    ip.to_canonical().is_ipv6()
                                }
                            })
                            .collect()
                    })
                }
                _ => self.resolve_all_bootstrap(host).await,
            }
        }
    }

    #[tokio::test]
    async fn primary_hook_carries_the_nodes_family_into_nested_bootstrap() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        let r = Arc::new(BootstrapFamilyProbe {
            versions: parking_lot::Mutex::new(Vec::new()),
        });
        set_host_resolver(Arc::clone(&r) as Arc<dyn HostResolver>);
        let node = DialerOpts {
            ip_version: IpVersion::Ipv4,
            ..Default::default()
        };

        dialer_opts_scope(node, resolve_host_all("proxy.example", 443))
            .await
            .unwrap();

        assert_eq!(
            r.versions.lock().as_slice(),
            &[IpVersion::Ipv4],
            "global_only may strip socket options, not the resolution family"
        );
        clear_host_resolver();
    }

    #[tokio::test]
    async fn hook_applies_again_after_the_nested_scope_ends() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        let r = FixedResolver::new(IpAddr::from([198, 51, 100, 4]));
        set_host_resolver(Arc::clone(&r) as Arc<dyn HostResolver>);

        for _ in 0..2 {
            let addrs = resolve_host_all("node.example", 8388).await.unwrap();
            assert_eq!(addrs, vec![SocketAddr::from(([198, 51, 100, 4], 8388))]);
        }
        assert_eq!(r.count(), 2, "the guard must not leak across calls");

        clear_host_resolver();
    }

    #[tokio::test]
    async fn injected_resolver_lookup_is_scoped_outside_a_hook() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        let r = FixedResolver::new(IpAddr::from([203, 0, 113, 9]));
        let addrs = resolve_host_all_via(r.as_ref(), "wg.example", 51820)
            .await
            .expect("caller-supplied resolver answers");
        assert_eq!(addrs, vec![SocketAddr::from(([203, 0, 113, 9], 51820))]);
        assert_eq!(r.count(), 1);
    }

    /// An adapter resolving its endpoint *inside* a global-hook call —
    /// e.g. the nameserver answering the query is `#PROXY`-tagged through
    /// this very adapter — must hit the same re-entry fence as the
    /// installed hook: answer from the system resolver, never call the
    /// injected hook again (the real resolver's single-flight map would
    /// deadlock the pair).
    #[tokio::test]
    async fn injected_resolver_inside_a_hook_scope_uses_the_system_resolver() {
        let _g = LOCK.lock().await;
        clear_host_resolver();

        struct Outer {
            inner: parking_lot::Mutex<Option<io::Result<Vec<SocketAddr>>>>,
            via: Arc<FixedResolver>,
        }
        #[async_trait]
        impl HostResolver for Outer {
            async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
                self.resolve_all(host).await.map(|ips| ips[0])
            }
            async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
                *self.inner.lock() =
                    Some(resolve_host_all_via(self.via.as_ref(), "localhost", 51820).await);
                Ok(vec![IpAddr::from([203, 0, 113, 7])])
            }
        }

        let injected = FixedResolver::new(IpAddr::from([203, 0, 113, 9]));
        let outer = Arc::new(Outer {
            inner: parking_lot::Mutex::new(None),
            via: Arc::clone(&injected),
        });
        set_host_resolver(Arc::clone(&outer) as Arc<dyn HostResolver>);

        resolve_host_all("proxy.example", 443).await.unwrap();

        let inner = outer.inner.lock().take().expect("nested lookup ran");
        let inner = inner.expect("system resolver answered the re-entrant lookup");
        assert!(
            inner.iter().all(|a| a.ip().is_loopback()),
            "re-entrant injected lookup must use the system resolver, got {inner:?}"
        );
        assert_eq!(
            injected.count(),
            0,
            "the re-entrant call must not reach the injected resolver"
        );

        clear_host_resolver();
    }

    // ─── per-node dialer opts (issue #974) ─────────────────────────────────

    #[test]
    fn ip_version_names_roundtrip_and_reject_unknown() {
        for (name, want) in [
            ("dual", IpVersion::Dual),
            ("ipv4", IpVersion::Ipv4),
            ("ipv6", IpVersion::Ipv6),
            ("ipv4-prefer", IpVersion::Ipv4Prefer),
            ("ipv6-prefer", IpVersion::Ipv6Prefer),
        ] {
            assert_eq!(IpVersion::from_name(name), Some(want), "{name}");
            assert_eq!(want.to_string(), name, "{name}");
        }
        for bad in ["", "ipv4prefer", "v4", "IPV4", "dual-stack"] {
            assert_eq!(IpVersion::from_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn resolve_fills_node_over_global() {
        let node = crate::NodeDialerOpts {
            routing_mark: Some(7),
            ..Default::default()
        };
        let global = GlobalDialerOpts {
            routing_mark: Some(3),
            interface_name: Some(Arc::from("en0")),
        };
        let resolved = DialerOpts::resolve(&node, &global);
        // Set node fields win; unset ones inherit the global.
        assert_eq!(resolved.routing_mark, Some(7));
        assert_eq!(resolved.interface_name.as_deref(), Some("en0"));
        // A node interface-name shadows the global.
        let node = crate::NodeDialerOpts {
            interface_name: Some(Arc::from("utun3")),
            ..Default::default()
        };
        let resolved = DialerOpts::resolve(&node, &global);
        assert_eq!(resolved.routing_mark, Some(3));
        assert_eq!(resolved.interface_name.as_deref(), Some("utun3"));
    }

    #[test]
    fn needs_socket2_only_for_socket_options() {
        assert!(!DialerOpts::default().needs_socket2());
        // `ip-version` is resolution-time — never enough by itself.
        assert!(!DialerOpts {
            ip_version: IpVersion::Ipv6,
            ..Default::default()
        }
        .needs_socket2());
        assert!(DialerOpts {
            routing_mark: Some(1),
            ..Default::default()
        }
        .needs_socket2());
        assert!(DialerOpts {
            interface_name: Some(Arc::from("en0")),
            ..Default::default()
        }
        .needs_socket2());
        assert!(DialerOpts {
            tfo: true,
            ..Default::default()
        }
        .needs_socket2());
        assert!(DialerOpts {
            mptcp: true,
            ..Default::default()
        }
        .needs_socket2());
    }

    #[tokio::test]
    async fn scope_replaces_nested_and_reads_globals_outside() {
        let _g = LOCK.lock().await;
        set_global_interface_name(Some("en0"));
        let outer = DialerOpts {
            ip_version: IpVersion::Ipv6,
            tfo: true,
            ..Default::default()
        };
        let inner = DialerOpts {
            ip_version: IpVersion::Ipv4,
            ..Default::default()
        };
        dialer_opts_scope(outer, async {
            let opts = dialer_opts();
            assert_eq!(opts.ip_version, IpVersion::Ipv6);
            assert!(opts.tfo);
            // An unset slot still inherits the global.
            assert_eq!(opts.interface_name.as_deref(), Some("en0"));
            dialer_opts_scope(inner, async {
                // Nesting REPLACES — the front hop's own options, never a
                // merge of the rear's.
                let opts = dialer_opts();
                assert_eq!(opts.ip_version, IpVersion::Ipv4);
                assert!(!opts.tfo);
            })
            .await;
            // The enclosing scope is restored on the way out.
            assert_eq!(dialer_opts().ip_version, IpVersion::Ipv6);
        })
        .await;
        // Outside any scope: defaults plus globals.
        let opts = dialer_opts();
        assert_eq!(opts.ip_version, IpVersion::Dual);
        assert_eq!(opts.interface_name.as_deref(), Some("en0"));
        set_global_interface_name(None);
        assert!(dialer_opts().interface_name.is_none());
    }

    #[test]
    fn ip_version_filter_modes_stable_order_and_canonical() {
        let v4a: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v4b: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let v6a: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let mixed = vec![v4a, v6a, v4b, v6b];

        // `dual` is the identity — resolver order untouched.
        assert_eq!(
            apply_ip_version_filter(mixed.clone(), IpVersion::Dual).unwrap(),
            mixed
        );
        // Exact modes keep one family, in resolver order.
        assert_eq!(
            apply_ip_version_filter(mixed.clone(), IpVersion::Ipv4).unwrap(),
            vec![v4a, v4b]
        );
        assert_eq!(
            apply_ip_version_filter(mixed.clone(), IpVersion::Ipv6).unwrap(),
            vec![v6a, v6b]
        );
        // Prefer modes stable-reorder: family first, order inside each
        // family preserved.
        assert_eq!(
            apply_ip_version_filter(mixed.clone(), IpVersion::Ipv4Prefer).unwrap(),
            vec![v4a, v4b, v6a, v6b]
        );
        assert_eq!(
            apply_ip_version_filter(mixed, IpVersion::Ipv6Prefer).unwrap(),
            vec![v6a, v6b, v4a, v4b]
        );
        // An empty family errors for the exact modes…
        let v4_only = vec![v4a, v4b];
        assert!(apply_ip_version_filter(v4_only.clone(), IpVersion::Ipv6).is_err());
        // …but a prefer mode over one family still returns it.
        assert_eq!(
            apply_ip_version_filter(v4_only.clone(), IpVersion::Ipv4Prefer).unwrap(),
            v4_only
        );
        // An IPv4-mapped IPv6 address classifies as IPv4 (`to_canonical`),
        // the same fold the egress checks downstream apply.
        let mapped: SocketAddr = "[::ffff:192.0.2.9]:443".parse().unwrap();
        assert_eq!(
            apply_ip_version_filter(vec![v6a, mapped], IpVersion::Ipv4).unwrap(),
            vec![mapped]
        );
        // Empty input errors rather than passing through silently.
        assert!(apply_ip_version_filter(Vec::new(), IpVersion::Dual)
            .unwrap()
            .is_empty());
        assert!(apply_ip_version_filter(Vec::new(), IpVersion::Ipv4).is_err());
    }

    #[tokio::test]
    async fn resolve_addrs_literal_bypasses_filter_and_resolver() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        set_host_resolver(Arc::new(FailingResolver) as Arc<dyn HostResolver>);
        // Even under an `ipv6` scope a literal returns verbatim — it is
        // not resolution output (bracketed forms fold the same way).
        let scoped = DialerOpts {
            ip_version: IpVersion::Ipv6,
            ..Default::default()
        };
        let literal: SocketAddr = "127.0.0.1:53".parse().unwrap();
        assert_eq!(
            dialer_opts_scope(scoped.clone(), resolve_addrs("127.0.0.1", 53))
                .await
                .unwrap(),
            vec![literal]
        );
        let v6_literal: SocketAddr = "[::1]:53".parse().unwrap();
        assert_eq!(
            dialer_opts_scope(scoped, resolve_addrs("[::1]", 53))
                .await
                .unwrap(),
            vec![v6_literal]
        );
        clear_host_resolver();
    }

    #[tokio::test]
    async fn resolve_addrs_filters_all_resolution_paths() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        let v4: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::5]:53".parse().unwrap();
        let resolver =
            FixedResolver::new_all(vec![v6.ip(), v4.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        set_host_resolver(Arc::clone(&resolver) as Arc<dyn HostResolver>);
        let scoped = |ip_version| DialerOpts {
            ip_version,
            ..Default::default()
        };
        // The installed-hook path filters like the system path would.
        let got = dialer_opts_scope(scoped(IpVersion::Ipv4), resolve_addrs("h.test", 53))
            .await
            .unwrap();
        assert_eq!(got, vec![v4], "ipv4 keeps only the v4 candidate");
        let got = dialer_opts_scope(scoped(IpVersion::Ipv6Prefer), resolve_addrs("h.test", 53))
            .await
            .unwrap();
        assert_eq!(got.first(), Some(&v6), "prefer reorders, keeps both");
        assert_eq!(got.len(), 3);
        // A filtered-out family is a resolution failure with context.
        let resolver_v6 = FixedResolver::new_all(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        set_host_resolver(Arc::clone(&resolver_v6) as Arc<dyn HostResolver>);
        let err = dialer_opts_scope(scoped(IpVersion::Ipv4), resolve_addrs("h.test", 53))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("h.test"), "{err}");
        assert!(err.to_string().contains("ipv4"), "{err}");
        // The wrap is per-name — the port is not part of the constraint.
        assert!(!err.to_string().contains(":53"), "{err}");
        clear_host_resolver();
    }

    #[tokio::test]
    async fn resolve_host_all_via_filters_under_scope() {
        let _g = LOCK.lock().await;
        let v4 = IpAddr::from([192, 0, 2, 1]);
        let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let resolver = FixedResolver::new_all(vec![v4, v6]);
        let scoped = DialerOpts {
            ip_version: IpVersion::Ipv6,
            ..Default::default()
        };
        // The injected-resolver path (WireGuard's endpoint lookup) takes
        // the same filter — it must not escape `ip-version`.
        let got = dialer_opts_scope(
            scoped,
            resolve_host_all_via(resolver.as_ref(), "ep.test", 51820),
        )
        .await
        .unwrap();
        assert_eq!(got, vec![SocketAddr::new(v6, 51820)]);
    }

    #[tokio::test]
    async fn global_interface_name_round_trip() {
        let _g = LOCK.lock().await;
        assert!(global_interface_name().is_none());
        set_global_interface_name(Some("en0"));
        assert_eq!(global_interface_name().as_deref(), Some("en0"));
        // The global reaches the resolved dialer opts of an unscoped read.
        assert_eq!(
            dialer_opts().interface_name.as_deref(),
            Some("en0"),
            "unscoped callers still see the global"
        );
        // …and of a scoped read whose node set nothing.
        let scoped = DialerOpts {
            ip_version: IpVersion::Ipv4,
            ..Default::default()
        };
        dialer_opts_scope(scoped, async {
            assert_eq!(dialer_opts().interface_name.as_deref(), Some("en0"));
        })
        .await;
        set_global_interface_name(None);
        assert!(global_interface_name().is_none());
        assert!(dialer_opts().interface_name.is_none());
    }

    /// The setter normalizes rather than trusting its input (issue #974
    /// review): a whitespace-padded name stores trimmed, an empty or
    /// NUL-bearing name stores as unset — a NUL would otherwise make
    /// Linux `SO_BINDTODEVICE` silently bind the truncated prefix.
    #[tokio::test]
    async fn set_global_interface_name_normalizes() {
        let _g = LOCK.lock().await;
        set_global_interface_name(Some("  en0  "));
        assert_eq!(global_interface_name().as_deref(), Some("en0"));
        set_global_interface_name(Some("   "));
        assert!(global_interface_name().is_none());
        set_global_interface_name(Some("en0\0x"));
        assert!(global_interface_name().is_none());
        set_global_interface_name(None);
    }

    /// A node's `interface-name` must not strand loopback peers on the
    /// named interface — the same `binds_peer` exemption the TUN/global
    /// binding gets (spec §1.2). The bogus name proves no bind ran:
    /// reaching `bind_socket_to_name` would error instead of connecting.
    /// The second half proves the binding path itself is armed, so the
    /// exemption — not a skipped option — is what let the dial through.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn loopback_peer_is_exempt_from_node_interface_name() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        // Short enough for `IFNAMSIZ` — the point is a missing
        // interface, not an over-long name.
        let scoped = || DialerOpts {
            interface_name: Some(Arc::from("no-such0")),
            ..Default::default()
        };
        let stream = dialer_opts_scope(scoped(), connect_tcp(addr))
            .await
            .expect("loopback peer bypasses the interface binding");
        let _ = accept.await.unwrap();
        drop(stream);
        let err = dialer_opts_scope(scoped(), connect_tcp("192.0.2.1:9".parse().unwrap()))
            .await
            .expect_err("a nonexistent interface must fail closed");
        #[cfg(target_os = "macos")]
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
        #[cfg(target_os = "linux")]
        assert_eq!(err.raw_os_error(), Some(libc::ENODEV), "{err}");
    }

    /// Inside the resolver hook the scope is global-only — DNS upstream
    /// sockets are meow plumbing, not the node's egress — while the
    /// node's `ip-version` still filters the lookup's *result* on this
    /// side of the scope (issue #974 review).
    struct ScopeCapturingResolver {
        ips: Vec<IpAddr>,
        seen: parking_lot::Mutex<Option<DialerOpts>>,
    }
    #[async_trait]
    impl HostResolver for ScopeCapturingResolver {
        async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
            self.resolve_all(host).await.map(|ips| ips[0])
        }
        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            *self.seen.lock() = Some(dialer_opts());
            Ok(self.ips.clone())
        }
    }

    #[tokio::test]
    async fn resolver_hook_runs_under_global_only_scope() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        set_global_interface_name(Some("en0"));
        let resolver = Arc::new(ScopeCapturingResolver {
            ips: vec![IpAddr::from([203, 0, 113, 8])],
            seen: parking_lot::Mutex::new(None),
        });
        set_host_resolver(Arc::clone(&resolver) as Arc<dyn HostResolver>);

        let node = DialerOpts {
            interface_name: Some(Arc::from("utun9")),
            ip_version: IpVersion::Ipv4,
            tfo: true,
            ..Default::default()
        };
        let addrs = dialer_opts_scope(node, resolve_addrs("node.example", 443))
            .await
            .expect("the hook resolves under the global-only scope");
        assert_eq!(addrs, vec![SocketAddr::from(([203, 0, 113, 8], 443))]);
        {
            let seen = resolver.seen.lock();
            let opts = seen.as_ref().expect("the hook ran");
            // The node's fields never reach the hook; the global does.
            assert_eq!(opts.interface_name.as_deref(), Some("en0"));
            assert!(!opts.tfo);
            assert_eq!(opts.ip_version, IpVersion::Dual);
        }
        // …while the node's `ip-version` still filters the hook's answer.
        let node = DialerOpts {
            ip_version: IpVersion::Ipv6,
            ..Default::default()
        };
        let err = dialer_opts_scope(node, resolve_addrs("node.example", 443))
            .await
            .expect_err("an ipv4-only answer fails the ipv6 filter");
        assert!(err.to_string().contains("ipv6"), "{err}");

        set_global_interface_name(None);
        clear_host_resolver();
    }

    /// Off-Linux the TCP-only knobs warn once and skip — they never fail
    /// a dial (spec §1.4/§1.5). Linux lands them on the socket instead,
    /// where the outcome depends on the running kernel, so only the
    /// non-Linux leg asserts success.
    #[tokio::test]
    async fn tfo_and_mptcp_skip_off_linux() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let scoped = DialerOpts {
            tfo: true,
            mptcp: true,
            ..Default::default()
        };
        // Linux lands the options on the socket — the outcome depends
        // on the running kernel (MPTCP needs ≥5.6), so an `Err` just
        // ends the test early; off-Linux the warn-and-skip path must
        // never fail the dial.
        #[cfg(target_os = "linux")]
        let Ok(stream) = dialer_opts_scope(scoped, connect_tcp(addr)).await
        else {
            return;
        };
        #[cfg(not(target_os = "linux"))]
        let stream = dialer_opts_scope(scoped, connect_tcp(addr))
            .await
            .expect("tfo/mptcp warn-and-skip must not fail the dial");
        let _ = accept.await.unwrap();
        drop(stream);
    }

    // ─── TCP Brutal carrier scope (smux.brutal-opts, issue #974) ────────

    /// The cell is visible to `connect_tcp` inside
    /// `brutal_carrier_scope` — across a nested `dialer_opts_scope`
    /// replacement, which is what a `dialer-proxy` front hop installs —
    /// and gone again on unwind. On Linux the loopback socket must land
    /// in the stash.
    #[tokio::test]
    async fn carrier_scope_collects_sockets_across_opts_replacement() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        let carrier = Arc::new(BrutalCarrier::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

        assert!(brutal_carrier().is_none(), "no cell outside a scope");
        let stream = brutal_carrier_scope(Some(Arc::clone(&carrier)), async {
            assert!(brutal_carrier().is_some());
            let stream = connect_tcp(addr).await.expect("connect");
            dialer_opts_scope(DialerOpts::default(), async {
                assert!(
                    brutal_carrier().is_some(),
                    "a front hop's dialer-opts replacement must not hide the cell"
                );
            })
            .await;
            stream
        })
        .await;
        let _ = accept.await.unwrap();
        drop(stream);
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        assert_eq!(
            carrier.stashed(),
            1,
            "the loopback dial must stash its socket"
        );
        assert!(brutal_carrier().is_none(), "the scope must unwind");
    }

    /// The resolver hook must see `None` — sockets a DNS-via-proxy
    /// upstream dials inside the lookup are plumbing, not carrier egress.
    struct CarrierCapturingResolver {
        seen: parking_lot::Mutex<Option<bool>>,
    }
    #[async_trait]
    impl HostResolver for CarrierCapturingResolver {
        async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
            self.resolve_all(host).await.map(|ips| ips[0])
        }
        async fn resolve_all(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
            *self.seen.lock() = Some(brutal_carrier().is_some());
            Ok(vec![IpAddr::from([203, 0, 113, 9])])
        }
    }

    #[tokio::test]
    async fn resolve_via_hook_and_host_all_via_clear_the_carrier_cell() {
        let _g = LOCK.lock().await;
        clear_host_resolver();
        let carrier = Arc::new(BrutalCarrier::new());

        // The installed-hook path (`resolve_addrs` → `resolve_via_hook`).
        let hooked = Arc::new(CarrierCapturingResolver {
            seen: parking_lot::Mutex::new(None),
        });
        set_host_resolver(Arc::clone(&hooked) as Arc<dyn HostResolver>);
        let got = brutal_carrier_scope(
            Some(Arc::clone(&carrier)),
            resolve_addrs("node.example", 443),
        )
        .await
        .expect("hook answers");
        assert_eq!(got, vec![SocketAddr::from(([203, 0, 113, 9], 443))]);
        assert_eq!(
            *hooked.seen.lock(),
            Some(false),
            "the hook must observe the cleared cell"
        );
        clear_host_resolver();

        // The caller-supplied-resolver path (`resolve_host_all_via`,
        // WireGuard's endpoint lookup) — its hook call goes through the
        // same `resolve_via_hook`, so it must see the same `None`.
        let injected = Arc::new(CarrierCapturingResolver {
            seen: parking_lot::Mutex::new(None),
        });
        let got = brutal_carrier_scope(
            Some(carrier),
            resolve_host_all_via(injected.as_ref(), "ep.example", 51820),
        )
        .await
        .expect("injected resolver answers");
        assert_eq!(got, vec![SocketAddr::from(([203, 0, 113, 9], 51820))]);
        assert_eq!(
            *injected.seen.lock(),
            Some(false),
            "the injected-resolver call must observe the cleared cell"
        );
    }

    /// `apply_rate` on a real stashed socket: on Linux the pair either
    /// lands (tcp-brutal module loaded) or debug-logs ENOPROTOOPT, and
    /// off-Linux the upstream stub arm returns 0 — never fatal.
    #[tokio::test]
    async fn apply_rate_on_a_stashed_socket_is_never_fatal() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        let carrier = Arc::new(BrutalCarrier::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = brutal_carrier_scope(Some(Arc::clone(&carrier)), connect_tcp(addr))
            .await
            .expect("connect");
        let _ = accept.await.unwrap();

        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        {
            let applied = carrier.apply_rate(1_000_000);
            assert!(
                applied <= carrier.stashed(),
                "apply count {applied} cannot exceed the stash"
            );
        }
        #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
        assert_eq!(
            carrier.apply_rate(1_000_000),
            0,
            "the non-Linux stub applies nothing"
        );
        drop(stream);
    }

    /// `scope(None)` shadows an outer cell — the mechanism a non-brutal
    /// mux session's `create_session` uses so its kernel sockets can never
    /// feed a rear node's carrier under mux-over-mux `dialer-proxy`.
    #[tokio::test]
    async fn none_scope_shadows_an_outer_carrier() {
        let _g = LOCK.lock().await;
        clear_socket_protector();
        let outer = Arc::new(BrutalCarrier::new());
        let inner = Arc::new(BrutalCarrier::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let _ = listener.accept().await.unwrap();
            let _ = listener.accept().await.unwrap();
        });

        brutal_carrier_scope(Some(Arc::clone(&outer)), async {
            // The shadowed dial — a non-brutal front's session dial under
            // a rear node's carrier scope.
            let _shadowed = brutal_carrier_scope(None, connect_tcp(addr))
                .await
                .expect("shadowed connect");
            // A nested brutal cell still collects its own sockets.
            let _nested = brutal_carrier_scope(Some(Arc::clone(&inner)), connect_tcp(addr))
                .await
                .expect("nested connect");
        })
        .await;
        accept.await.unwrap();

        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        {
            assert_eq!(outer.stashed(), 0, "the shadowed dial fed no socket");
            assert_eq!(inner.stashed(), 1, "the nested cell kept its own");
        }
    }
}

#[cfg(test)]
mod candidate_progress_regression {
    use super::super::*;

    #[tokio::test(start_paused = true)]
    async fn stalled_first_family_does_not_starve_reachable_second_family() {
        let addrs = vec![
            "[::1]:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        ];
        let result = tokio::time::timeout(
            crate::dial::DIAL_TIMEOUT,
            connect_resolved_candidates(addrs, |addr| async move {
                if addr.is_ipv6() {
                    std::future::pending::<()>().await;
                }
                Ok(addr)
            }),
        )
        .await;
        assert!(
            result.is_ok(),
            "reachable IPv4 candidate must be tried before the dial deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fast_preferred_family_does_not_start_fallback() {
        let calls = std::sync::Mutex::new(Vec::new());
        let addrs = vec![
            "[::1]:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        ];
        let winner = connect_resolved_candidates(addrs, |addr| {
            calls.lock().unwrap().push(addr);
            async move { Ok(addr) }
        })
        .await
        .unwrap();
        assert!(winner.is_ipv6());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_family_advances_immediately_in_resolver_order() {
        let calls = std::sync::Mutex::new(Vec::new());
        let addrs: Vec<SocketAddr> = ["[::1]:443", "127.0.0.1:443", "[::2]:443"]
            .into_iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let start = tokio::time::Instant::now();
        connect_resolved_candidates(addrs.clone(), |addr| {
            calls.lock().unwrap().push(addr);
            async move {
                if addr.is_ipv6() {
                    Err(io::ErrorKind::ConnectionRefused.into())
                } else {
                    Ok(addr)
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(*calls.lock().unwrap(), vec![addrs[0], addrs[2], addrs[1]]);
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }

    struct PendingGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for PendingGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn winner_drops_stalled_loser_in_both_family_orders() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        for first_v6 in [true, false] {
            let active = Arc::new(AtomicUsize::new(0));
            let mut addrs: Vec<SocketAddr> = ["[::1]:443", "127.0.0.1:443"]
                .into_iter()
                .map(|s| s.parse().unwrap())
                .collect();
            if !first_v6 {
                addrs.reverse();
            }
            let start = tokio::time::Instant::now();
            let winner = connect_resolved_candidates(addrs, |addr| {
                let active = Arc::clone(&active);
                async move {
                    let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                    assert!(count <= 2);
                    let _guard = PendingGuard(active);
                    if addr.is_ipv6() == first_v6 {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                }
            })
            .await
            .unwrap();
            assert_ne!(winner.is_ipv6(), first_v6);
            assert_eq!(start.elapsed(), std::time::Duration::from_millis(250));
            assert_eq!(active.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn caller_deadline_cancels_both_candidates_without_resetting_budget() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let active = Arc::new(AtomicUsize::new(0));
        let started = AtomicUsize::new(0);
        let start = tokio::time::Instant::now();
        let result = crate::dial::with_dial_timeout("test", async {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            let addrs = vec![
                "[::1]:443".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            ];
            connect_resolved_candidates(addrs, |_| {
                let active = Arc::clone(&active);
                let started = &started;
                async move {
                    assert_eq!(
                        crate::dial::dial_deadline(),
                        Some(start + crate::dial::DIAL_TIMEOUT)
                    );
                    started.fetch_add(1, Ordering::SeqCst);
                    active.fetch_add(1, Ordering::SeqCst);
                    let _guard = PendingGuard(active);
                    std::future::pending::<io::Result<()>>().await
                }
            })
            .await
            .map_err(crate::MeowError::Io)
        })
        .await;
        assert!(result.is_err());
        assert_eq!(start.elapsed(), crate::dial::DIAL_TIMEOUT);
        assert_eq!(started.load(Ordering::SeqCst), 2);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn all_failures_preserve_errno_and_empty_input_error() {
        let addrs = vec![
            "[::1]:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        ];
        let error = connect_resolved_candidates(addrs, |addr| async move {
            if addr.is_ipv6() {
                Err::<(), _>(io::Error::from_raw_os_error(24))
            } else {
                Err(io::Error::other("synthetic failure"))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(24));
        let error = connect_resolved_candidates(Vec::new(), |_| async { Ok(()) })
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[cfg(test)]
mod same_family_progress {
    use super::super::*;
    use std::time::Duration;
    #[tokio::test(start_paused = true)]
    async fn surviving_candidate_reclaims_budget_after_others_fail() {
        // `connect_tcp_candidates` reads the `tcp-concurrent` process-global
        // — serialize against the `tcp_concurrent_policy` test that flips
        // it, or this run would take the sequential walk (issue #974).
        let _serial = crate::dial::tcp_concurrent_serial().lock().await;
        let addrs = (1..=3)
            .map(|p| SocketAddr::from(([192, 0, 2, 1], p)))
            .collect();
        let start = tokio::time::Instant::now();
        let result = crate::dial::with_dial_timeout("reclaim fixture", async {
            Ok(connect_tcp_candidates(addrs, |addr| async move {
                if addr.port() == 1 {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    Ok(addr)
                } else {
                    Err(io::ErrorKind::ConnectionRefused.into())
                }
            })
            .await?)
        })
        .await;
        assert_eq!(result.unwrap().port(), 1);
        assert_eq!(start.elapsed(), Duration::from_secs(3));
    }
    #[tokio::test(start_paused = true)]
    async fn stalled_same_family_addresses_do_not_starve_later_candidates() {
        let _serial = crate::dial::tcp_concurrent_serial().lock().await;
        let addresses = (1..=3)
            .map(|port| SocketAddr::from(([192, 0, 2, 1], port)))
            .collect();
        let start = tokio::time::Instant::now();
        let result = crate::dial::with_dial_timeout("same-family fixture", async {
            Ok(connect_tcp_candidates(addresses, |addr| async move {
                if addr.port() != 3 {
                    std::future::pending::<()>().await;
                }
                Ok(addr)
            })
            .await?)
        })
        .await;
        assert_eq!(result.unwrap().port(), 3);
        assert!(start.elapsed() < crate::dial::DIAL_TIMEOUT);
    }
    #[tokio::test(start_paused = true)]
    async fn no_caller_deadline_does_not_introduce_five_second_limit() {
        let _serial = crate::dial::tcp_concurrent_serial().lock().await;
        let addr = SocketAddr::from(([192, 0, 2, 1], 1));
        let start = tokio::time::Instant::now();
        let result = connect_tcp_candidates(vec![addr], |address| async move {
            tokio::time::sleep(Duration::from_secs(6)).await;
            Ok(address)
        })
        .await
        .unwrap();
        assert_eq!(result, addr);
        assert_eq!(start.elapsed(), Duration::from_secs(6));
    }

    #[tokio::test(start_paused = true)]
    async fn shared_deadline_race_bounds_and_drops_pending_attempts() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _serial = crate::dial::tcp_concurrent_serial().lock().await;
        struct Live(Arc<AtomicUsize>);
        impl Drop for Live {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let live = Arc::new(AtomicUsize::new(0));
        let addrs = (1..=4)
            .map(|p| SocketAddr::from(([192, 0, 2, 1], p)))
            .collect();
        let race = crate::dial::with_dial_timeout::<_, ()>("cancel fixture", async {
            Ok(connect_tcp_candidates(addrs, |_| {
                let live = Arc::clone(&live);
                async move {
                    assert!(live.fetch_add(1, Ordering::SeqCst) < 2);
                    let _guard = Live(live);
                    std::future::pending::<io::Result<()>>().await
                }
            })
            .await?)
        });
        assert!(tokio::time::timeout(Duration::from_secs(1), race)
            .await
            .is_err());
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod tcp_concurrent_policy {
    use super::super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// Mixed-family list: `connect_candidates_before` interleaves
    /// families — under `false` the call order must be the *resolver*
    /// order instead (the deliberate divergence documented on
    /// `connect_tcp_candidates`).
    const MIXED: [&str; 4] = [
        "[2001:db8::1]:443",
        "192.0.2.1:443",
        "[2001:db8::2]:443",
        "192.0.2.2:443",
    ];

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    struct LiveCount(Arc<AtomicUsize>);
    impl Drop for LiveCount {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Sequential under a shared deadline walks the list strictly in
    /// order — no family interleave, at most one live connect even past
    /// the 250 ms the racer would have staggered by.
    #[tokio::test(start_paused = true)]
    async fn sequential_preserves_list_order_without_overlap() {
        let live = Arc::new(AtomicUsize::new(0));
        let calls = Mutex::new(Vec::<SocketAddr>::new());
        let addrs = addrs(&MIXED);
        let result = crate::dial::with_dial_timeout("seq order", async {
            Ok(dispatch_tcp_candidates(
                addrs.clone(),
                |addr| {
                    let calls = &calls;
                    let live = &live;
                    let win = addrs[2];
                    async move {
                        assert_eq!(
                            live.fetch_add(1, Ordering::SeqCst),
                            0,
                            "a second connect must never overlap"
                        );
                        calls.lock().unwrap().push(addr);
                        // Past the 250 ms stagger the race would have used.
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        live.fetch_sub(1, Ordering::SeqCst);
                        if addr == win {
                            Ok(addr)
                        } else {
                            Err(io::ErrorKind::ConnectionRefused.into())
                        }
                    }
                },
                false,
            )
            .await?)
        })
        .await;
        assert_eq!(result.unwrap(), addrs[2]);
        assert_eq!(*calls.lock().unwrap(), addrs[..3]);
    }

    /// A black-holed first candidate gets only its fair share — every
    /// later candidate still runs (the primary regression risk).
    #[tokio::test(start_paused = true)]
    async fn sequential_stalled_candidate_gets_only_its_share() {
        let live = Arc::new(AtomicUsize::new(0));
        let started = Mutex::new(Vec::<SocketAddr>::new());
        let addrs = addrs(&MIXED[..3]);
        let start = tokio::time::Instant::now();
        let result = crate::dial::with_dial_timeout("seq stall", async {
            Ok(dispatch_tcp_candidates(
                addrs.clone(),
                |addr| {
                    let started = &started;
                    let live = &live;
                    let win = addrs[2];
                    async move {
                        assert_eq!(live.fetch_add(1, Ordering::SeqCst), 0);
                        let _guard = LiveCount(Arc::clone(live));
                        started.lock().unwrap().push(addr);
                        if addr == win {
                            return Ok(addr);
                        }
                        std::future::pending::<io::Result<SocketAddr>>().await
                    }
                },
                false,
            )
            .await?)
        })
        .await;
        assert_eq!(result.unwrap(), addrs[2]);
        assert_eq!(*started.lock().unwrap(), addrs);
        // c1: 5s/3 = ~1667ms; c2: (5s − ~1667ms)/2 = ~1667ms → c3 at ~3333ms.
        let elapsed = start.elapsed();
        assert!(
            elapsed < crate::dial::DIAL_TIMEOUT,
            "later candidates must run before the shared deadline: {elapsed:?}"
        );
    }

    /// The budget share recomputes after each attempt: an instant failure
    /// hands the next candidate the larger remaining slice.
    #[tokio::test(start_paused = true)]
    async fn sequential_recomputes_share_after_fast_failures() {
        let addrs = addrs(&MIXED[..3]);
        let start = tokio::time::Instant::now();
        let stalls = Mutex::new(Vec::<SocketAddr>::new());
        let result = crate::dial::with_dial_timeout("seq recompute", async {
            Ok(dispatch_tcp_candidates(
                addrs.clone(),
                |addr| {
                    let stalls = &stalls;
                    let first = addrs[0];
                    let second = addrs[1];
                    async move {
                        if addr == first {
                            return Err(io::ErrorKind::ConnectionRefused.into());
                        }
                        if addr == second {
                            stalls.lock().unwrap().push(addr);
                            std::future::pending::<io::Result<SocketAddr>>().await
                        } else {
                            Ok(addr)
                        }
                    }
                },
                false,
            )
            .await?)
        })
        .await;
        assert_eq!(result.unwrap(), addrs[2]);
        // c2 stalled on a recomputed ~2.5s share ((5s − ~0)/2), not 5/3.
        let elapsed = start.elapsed();
        assert!(
            elapsed > Duration::from_secs(2),
            "c2 must get the recomputed larger share, elapsed {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "c2 must still be dropped in time for c3, elapsed {elapsed:?}"
        );
        assert_eq!(*stalls.lock().unwrap(), vec![addrs[1]]);
    }

    /// Every candidate pending: the deadline splits fairly — all of them
    /// get an attempt before the shared budget expires.
    #[tokio::test(start_paused = true)]
    async fn sequential_all_stalled_still_attempts_every_candidate() {
        let started = AtomicUsize::new(0);
        let addrs = addrs(&MIXED);
        let start = tokio::time::Instant::now();
        let result = crate::dial::with_dial_timeout::<_, SocketAddr>("seq all stall", async {
            dispatch_tcp_candidates(
                addrs,
                |_| {
                    started.fetch_add(1, Ordering::SeqCst);
                    std::future::pending::<io::Result<SocketAddr>>()
                },
                false,
            )
            .await
            .map_err(crate::MeowError::Io)
        })
        .await;
        assert!(result.is_err());
        assert_eq!(
            started.load(Ordering::SeqCst),
            4,
            "each candidate deserves its share before the deadline"
        );
        assert_eq!(start.elapsed(), crate::dial::DIAL_TIMEOUT);
    }

    /// Immediate failure then success, in order, with no delay.
    #[tokio::test(start_paused = true)]
    async fn sequential_fast_fail_then_success() {
        let calls = Mutex::new(Vec::<SocketAddr>::new());
        let addrs = addrs(&MIXED[..2]);
        let start = tokio::time::Instant::now();
        let winner = crate::dial::with_dial_timeout("seq fail-ok", async {
            Ok(dispatch_tcp_candidates(
                addrs.clone(),
                |addr| {
                    calls.lock().unwrap().push(addr);
                    let first = addrs[0];
                    async move {
                        if addr == first {
                            Err(io::ErrorKind::ConnectionRefused.into())
                        } else {
                            Ok(addr)
                        }
                    }
                },
                false,
            )
            .await?)
        })
        .await
        .unwrap();
        assert_eq!(winner, addrs[1]);
        assert_eq!(*calls.lock().unwrap(), addrs);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// An errno-backed error outranks later context-only failures —
    /// including the synthesized per-candidate timeout.
    #[tokio::test(start_paused = true)]
    async fn sequential_errno_preference_survives_timeout_tail() {
        let addrs = addrs(&MIXED[..3]);
        let err = crate::dial::with_dial_timeout::<_, SocketAddr>("seq errno", async {
            dispatch_tcp_candidates(
                addrs,
                |addr| async move {
                    if addr.port() == 443 && addr.ip().is_ipv6() {
                        Err(io::Error::from_raw_os_error(61))
                    } else if addr.ip().is_ipv4() {
                        std::future::pending::<io::Result<SocketAddr>>().await
                    } else {
                        Err(io::Error::other("context only"))
                    }
                },
                false,
            )
            .await
            .map_err(crate::MeowError::Io)
        })
        .await
        .unwrap_err();
        let crate::MeowError::Io(err) = err else {
            panic!("expected io error, got {err:?}");
        };
        assert_eq!(err.raw_os_error(), Some(61));
    }

    /// Empty input fails immediately; a singleton runs under the same
    /// rules and a stalled singleton burns the whole remaining budget —
    /// it IS the final candidate.
    #[tokio::test(start_paused = true)]
    async fn sequential_empty_and_singleton() {
        let err = crate::dial::with_dial_timeout::<_, ()>("seq empty", async {
            dispatch_tcp_candidates(Vec::new(), |_| async { Ok(()) }, false)
                .await
                .map_err(crate::MeowError::Io)
        })
        .await
        .unwrap_err();
        let crate::MeowError::Io(err) = err else {
            panic!("expected io error, got {err:?}");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let addr = addrs(&["192.0.2.7:443"])[0];
        let winner = crate::dial::with_dial_timeout("seq singleton", async {
            Ok(dispatch_tcp_candidates(vec![addr], |a| async move { Ok(a) }, false).await?)
        })
        .await
        .unwrap();
        assert_eq!(winner, addr);

        let start = tokio::time::Instant::now();
        let err = crate::dial::with_dial_timeout::<_, SocketAddr>("seq singleton stall", async {
            dispatch_tcp_candidates(
                vec![addr],
                |_| std::future::pending::<io::Result<SocketAddr>>(),
                false,
            )
            .await
            .map_err(crate::MeowError::Io)
        })
        .await
        .unwrap_err();
        let crate::MeowError::Io(err) = err else {
            panic!("expected io error, got {err:?}");
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            start.elapsed(),
            crate::dial::DIAL_TIMEOUT,
            "the final candidate owns the remaining budget"
        );
    }

    /// Without a caller deadline the plain serial loop runs — same order,
    /// no injected timeout, no family stagger.
    #[tokio::test(start_paused = true)]
    async fn sequential_without_deadline_uses_plain_serial_loop() {
        let calls = Mutex::new(Vec::<SocketAddr>::new());
        let addrs = addrs(&MIXED[..3]);
        let winner = dispatch_tcp_candidates(
            addrs.clone(),
            |addr| {
                let calls = &calls;
                let win = addrs[1];
                async move {
                    calls.lock().unwrap().push(addr);
                    if addr == win {
                        // Well past the 250 ms family stagger; nothing races.
                        tokio::time::sleep(Duration::from_secs(6)).await;
                        Ok(addr)
                    } else {
                        Err(io::ErrorKind::ConnectionRefused.into())
                    }
                }
            },
            false,
        )
        .await
        .unwrap();
        assert_eq!(winner, addrs[1]);
        assert_eq!(*calls.lock().unwrap(), addrs[..2]);
    }

    /// `true` keeps both deadline and deadline-free race behaviour: the
    /// fallback candidate wins on the 250 ms stagger while the stalled
    /// preferred candidate is still live.
    #[tokio::test(start_paused = true)]
    async fn concurrent_true_keeps_the_race() {
        for deadline in [true, false] {
            let live = Arc::new(AtomicUsize::new(0));
            let max_live = Arc::new(AtomicUsize::new(0));
            let addrs = addrs(&["[2001:db8::1]:443", "192.0.2.1:443"]);
            let start = tokio::time::Instant::now();
            let dial = |addr: SocketAddr| {
                let live = Arc::clone(&live);
                let max_live = Arc::clone(&max_live);
                async move {
                    let n = live.fetch_add(1, Ordering::SeqCst) + 1;
                    max_live.fetch_max(n, Ordering::SeqCst);
                    let _guard = LiveCount(live);
                    if addr.is_ipv6() {
                        std::future::pending::<io::Result<SocketAddr>>().await
                    } else {
                        Ok(addr)
                    }
                }
            };
            let run = dispatch_tcp_candidates(addrs, dial, true);
            let winner = if deadline {
                crate::dial::with_dial_timeout("race", async { Ok(run.await?) })
                    .await
                    .unwrap()
            } else {
                run.await.unwrap()
            };
            assert!(winner.is_ipv4());
            assert_eq!(max_live.load(Ordering::SeqCst), 2, "the race must overlap");
            assert_eq!(start.elapsed(), Duration::from_millis(250));
        }
    }

    /// Dropping the selector future mid-attempt cancels the in-flight
    /// connect — the candidate's guard unwinds.
    #[tokio::test(start_paused = true)]
    async fn dropped_selector_cancels_inflight_attempt() {
        let live = Arc::new(AtomicUsize::new(0));
        let addrs = addrs(&["192.0.2.1:443"]);
        let counter = Arc::clone(&live);
        let handle = tokio::spawn(crate::dial::with_dial_timeout("seq cancel", async move {
            let _ = dispatch_tcp_candidates(
                addrs,
                move |_| {
                    let live = Arc::clone(&counter);
                    async move {
                        live.fetch_add(1, Ordering::SeqCst);
                        let _guard = LiveCount(live);
                        std::future::pending::<io::Result<SocketAddr>>().await
                    }
                },
                false,
            )
            .await;
            Ok::<(), crate::MeowError>(())
        }));
        tokio::task::yield_now().await;
        assert_eq!(live.load(Ordering::SeqCst), 1);
        handle.abort();
        let _ = handle.await;
        assert_eq!(live.load(Ordering::SeqCst), 0);
    }

    /// The shared selector honours the process-global: `connect_tcp_host`
    /// and `DirectAdapter::dial_tcp` both delegate to
    /// `connect_tcp_candidates` — the function driven here — so one
    /// toggle proves the policy reaches both production paths. The flag
    /// is restored on drop even through a panic; `false` can only ever
    /// make a sibling test's selector call *more* conservative, so the
    /// brief window cannot flip another test's expectation.
    #[tokio::test(start_paused = true)]
    async fn selector_reads_the_live_global_once() {
        // Mutating the process-global must not leak into a sibling's
        // `connect_tcp_candidates` walk — the serial excludes them.
        let _serial = crate::dial::tcp_concurrent_serial().lock().await;
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                crate::dial::set_tcp_concurrent(true);
            }
        }
        let _reset = Reset;
        crate::dial::set_tcp_concurrent(false);

        let live = Arc::new(AtomicUsize::new(0));
        let addrs = addrs(&["[2001:db8::1]:443", "192.0.2.1:443"]);
        let start = tokio::time::Instant::now();
        let winner = crate::dial::with_dial_timeout("selector", async {
            Ok(connect_tcp_candidates(addrs.clone(), |addr| {
                let live = &live;
                async move {
                    assert_eq!(live.fetch_add(1, Ordering::SeqCst), 0);
                    let _guard = LiveCount(Arc::clone(live));
                    if addr.is_ipv6() {
                        std::future::pending::<io::Result<SocketAddr>>().await
                    } else {
                        Ok(addr)
                    }
                }
            })
            .await?)
        })
        .await
        .unwrap();
        assert!(winner.is_ipv4());
        // Sequential: v6 burned its 5s/2 share before v4 ran.
        assert_eq!(start.elapsed(), Duration::from_millis(2500));

        crate::dial::set_tcp_concurrent(true);
        let winner = crate::dial::with_dial_timeout("selector", async {
            Ok(connect_tcp_candidates(addrs, |addr| async move {
                if addr.is_ipv6() {
                    std::future::pending::<io::Result<SocketAddr>>().await
                } else {
                    Ok(addr)
                }
            })
            .await?)
        })
        .await
        .unwrap();
        assert!(winner.is_ipv4());
        assert_eq!(start.elapsed(), Duration::from_millis(2750));
    }
}
