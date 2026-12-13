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
/// (TUN lwIP, WireGuard smoltcp): the client's opening bytes double as
/// the relay prefix after a TLS/HTTP sniff pass.
#[cfg(any(feature = "listener-tun", feature = "listener-wireguard"))]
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

/// Snapshot every `AF_INET`/`AF_INET6` interface address on this host via
/// `getifaddrs(3)` (loopbacks included). Shared by the TProxy self-target
/// check and VLESS REALITY cover-target self-check.
#[cfg(all(unix, any(feature = "listener-tproxy", feature = "listener-vless")))]
pub(crate) fn local_interface_addrs() -> Option<std::collections::HashSet<std::net::IpAddr>> {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let mut addrs = HashSet::new();
    // SAFETY: `getifaddrs` fills `ifaddrs` on success; the list is walked
    // only within this scope and released by `freeifaddrs` before return.
    unsafe {
        let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifaddrs) != 0 {
            return None;
        }
        let mut cur = ifaddrs;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                match (*ifa.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        addrs.insert(IpAddr::V4(Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr))));
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        addrs.insert(IpAddr::V6(Ipv6Addr::from(sa.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifaddrs);
    }
    (!addrs.is_empty()).then_some(addrs)
}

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
