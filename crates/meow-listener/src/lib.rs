//! Inbound protocol listeners for the meow-rs proxy kernel.
//!
//! Mixed, HTTP, SOCKS5, and TProxy/Redir acceptors, plus feature-gated TUN
//! (`listener-tun`), Shadowsocks (`listener-shadowsocks`), WireGuard
//! (`listener-wireguard`), AnyTLS (`listener-anytls`), and VLESS
//! (`listener-vless`) inbounds.

pub mod sniffer;

// Inbound-socket TCP posture applied at accept time — compiled only when
// at least one TCP listener that calls it is enabled (a listener-less
// build would otherwise trip dead-code lints on it).
#[cfg(any(
    feature = "listener-mixed",
    feature = "listener-tproxy",
    feature = "listener-shadowsocks",
    feature = "listener-anytls",
    feature = "listener-vless"
))]
mod tcp_posture;

/// Register an active inbound TCP listener with its tunnel's direct policy so
/// `DIRECT` outbounds refuse to dial back into this listener. Inspects
/// `IPV6_V6ONLY` on `[::]` binds so a v6-only wildcard does not falsely block
/// IPv4 targets on the same port.
#[cfg(any(
    feature = "listener-mixed",
    feature = "listener-tproxy",
    feature = "listener-shadowsocks",
    feature = "listener-anytls",
    feature = "listener-vless"
))]
pub(crate) fn register_tcp_listener(
    tunnel: &meow_tunnel::Tunnel,
    listener: &tokio::net::TcpListener,
    bound: std::net::SocketAddr,
) -> meow_common::LocalTcpListenerGuard {
    let is_v6_wildcard = matches!(bound.ip(), std::net::IpAddr::V6(ip) if ip.is_unspecified());
    let v6_wildcard_accepts_v4 = is_v6_wildcard
        && socket2::SockRef::from(listener)
            .only_v6()
            .map_or(true, |only_v6| !only_v6);
    tunnel
        .direct_policy_cell()
        .register_local_tcp_listener(bound, v6_wildcard_accepts_v4)
}

pub const DEFAULT_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Process-wide monotonic timestamp in milliseconds. Used by UDP flow tables
/// (SOCKS5-UDP, the shadowsocks listener, AnyTLS UoT and VLESS XUDP) for
/// idle eviction. The `START` instant is lazily initialized on the first
/// call and never changes.
#[cfg(any(
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
    feature = "listener-anytls",
    feature = "listener-vless"
))]
pub(crate) fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

#[cfg(feature = "listener-anytls")]
pub mod anytls;
#[cfg(feature = "listener-anytls")]
pub(crate) mod anytls_uot;
#[cfg(feature = "listener-http")]
pub mod http_proxy;
#[cfg(feature = "listener-mixed")]
pub mod mixed;
#[cfg(feature = "listener-shadowsocks")]
pub mod shadowsocks;
#[cfg(feature = "listener-socks5")]
pub mod socks5;
#[cfg(feature = "listener-socks5")]
mod socks5_udp;
#[cfg(feature = "listener-tailscale")]
pub mod tailscale;
#[cfg(feature = "listener-tproxy")]
pub mod tproxy;
#[cfg(feature = "listener-tun")]
pub mod tun;
#[cfg(any(feature = "listener-anytls", feature = "listener-vless"))]
pub(crate) mod udp_assoc;
#[cfg(any(
    feature = "listener-anytls",
    feature = "listener-vless",
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
    all(feature = "listener-tproxy", any(target_os = "linux", test)),
    feature = "listener-tun",
    feature = "listener-wireguard",
    feature = "listener-tailscale",
))]
pub(crate) mod udp_guard;
#[cfg(any(feature = "listener-socks5", feature = "listener-tun"))]
mod udp_route;
#[cfg(feature = "listener-vless")]
pub mod vless;
#[cfg(feature = "listener-vless")]
pub(crate) mod vless_mimic;
#[cfg(feature = "listener-vless")]
pub(crate) mod vless_xudp;
#[cfg(feature = "listener-wireguard")]
pub mod wireguard;

/// First-payload sniff window shared by the userspace-stack inbounds
/// (TUN lwIP, WireGuard smoltcp, Tailscale smoltcp): the client's opening
/// bytes double as the relay prefix after a TLS/HTTP sniff pass.
#[cfg(any(
    feature = "listener-tun",
    feature = "listener-wireguard",
    feature = "listener-tailscale",
))]
pub(crate) mod stream_sniff;

#[cfg(feature = "listener-anytls")]
pub use anytls::{validate_listener_spec, AnytlsListener, AnytlsListenerSpec};
#[cfg(feature = "listener-mixed")]
pub use mixed::MixedListener;
#[cfg(feature = "listener-shadowsocks")]
pub use shadowsocks::{validate_listener_material, ShadowsocksListener, SsObfsMode};
pub use sniffer::SnifferRuntime;
#[cfg(feature = "listener-tun")]
pub(crate) mod sniffer_quic;
#[cfg(feature = "listener-tailscale")]
pub use tailscale::{TailscaleListener, TailscaleListenerGuard, TailscaleListenerSpec};
#[cfg(feature = "listener-tproxy")]
pub use tproxy::TProxyListener;
#[cfg(feature = "listener-tun")]
pub use tun::{OutboundBinding, TunListener, TunListenerConfig, TunReady, TunRouteScope, TunStack};
#[cfg(feature = "listener-vless")]
pub use vless::{
    validate_security_spec as validate_vless_security_spec, VlessFallbackLimit, VlessListener,
    VlessListenerSpec, VlessRealityMimicMode, VlessRealityMimicSpec, VlessRealitySpec,
    VlessSecuritySpec, VlessUserSpec,
};
#[cfg(feature = "listener-vless")]
pub use vless_mimic::RealityV2MetricsSnapshot;
#[cfg(feature = "listener-wireguard")]
pub use wireguard::{WgListenerSpec, WgPeerSpec, WireGuardListener, WireGuardListenerGuard};

#[cfg(all(
    test,
    any(
        feature = "listener-socks5",
        feature = "listener-tun",
        feature = "listener-shadowsocks"
    )
))]
fn test_rule_tunnel() -> meow_tunnel::Tunnel {
    let resolver = std::sync::Arc::new(meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        false,
        true,
    ));
    let tunnel = meow_tunnel::Tunnel::new(resolver);
    let res = meow_config::rebuild_from_raw(&Default::default()).unwrap();
    tunnel.update_proxies(res.proxies, res.dialer_registry);
    tunnel.update_rules(vec![Box::new(meow_rules::final_rule::FinalRule::new(
        "REJECT",
    ))]);
    tunnel
}

#[cfg(all(test, any(feature = "listener-http", feature = "listener-tproxy")))]
pub(crate) fn install_capture_fallback() {
    use tracing::span::{Attributes, Id, Record};
    use tracing::subscriber::Interest;
    use tracing::{Event, Metadata, Subscriber};

    struct Fallback;

    impl Subscriber for Fallback {
        fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
            Interest::sometimes()
        }
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            false
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &Event<'_>) {}
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = tracing::subscriber::set_global_default(Fallback);
    });
}

#[cfg(all(test, any(feature = "listener-http", feature = "listener-tproxy")))]
pub(crate) fn capture_warns<R>(f: impl FnOnce() -> R) -> (R, String) {
    install_capture_fallback();
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
        type Writer = Sink;
        fn make_writer(&'a self) -> Sink {
            self.clone()
        }
    }
    let sink = Sink(std::sync::Arc::new(std::sync::Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let captured = sink.0.lock().unwrap();
    (out, String::from_utf8_lossy(&captured).into_owned())
}

#[cfg(all(test, any(feature = "listener-http", feature = "listener-tproxy")))]
pub(crate) struct FailingTestProxy {
    name: &'static str,
    health: meow_common::ProxyHealth,
}

#[cfg(all(test, any(feature = "listener-http", feature = "listener-tproxy")))]
impl FailingTestProxy {
    pub(crate) fn arc(name: &'static str) -> std::sync::Arc<dyn meow_common::Proxy> {
        std::sync::Arc::new(Self {
            name,
            health: meow_common::ProxyHealth::new(),
        })
    }
}

#[cfg(all(test, any(feature = "listener-http", feature = "listener-tproxy")))]
#[async_trait::async_trait]
impl meow_common::ProxyAdapter for FailingTestProxy {
    fn name(&self) -> &str {
        self.name
    }
    fn adapter_type(&self) -> meow_common::AdapterType {
        meow_common::AdapterType::Socks5
    }
    fn addr(&self) -> &str {
        "127.0.0.1:1"
    }
    fn support_udp(&self) -> bool {
        true
    }
    async fn dial_tcp(
        &self,
        _metadata: &meow_common::Metadata,
    ) -> meow_common::Result<Box<dyn meow_common::ProxyConn>> {
        Err(meow_common::MeowError::Proxy("dial refused".into()))
    }
    async fn dial_udp(
        &self,
        _metadata: &meow_common::Metadata,
    ) -> meow_common::Result<Box<dyn meow_common::ProxyPacketConn>> {
        Err(meow_common::MeowError::Proxy("dial refused".into()))
    }
    fn health(&self) -> &meow_common::ProxyHealth {
        &self.health
    }
}

#[cfg(all(test, any(feature = "listener-http", feature = "listener-tproxy")))]
impl meow_common::Proxy for FailingTestProxy {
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
