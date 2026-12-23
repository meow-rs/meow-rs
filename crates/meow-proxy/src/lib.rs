//! Outbound proxy protocol implementations and groups for the meow-rs kernel.
//!
//! Adapters for Shadowsocks, Trojan, VLESS, VMess, Hysteria2, Snell, AnyTLS,
//! WireGuard, HTTP, SOCKS5, Direct, and Reject, plus Selector, URLTest,
//! Fallback, LoadBalance, and Relay groups.

/// BoringSSL record-layer AEAD shared by Snell, VMess and VLESS encryption.
#[cfg(any(feature = "snell", feature = "vmess", feature = "vless-encryption"))]
mod aead;
#[cfg(any(
    feature = "gost-plugin",
    feature = "shadow-tls",
    feature = "restls",
    feature = "anytls"
))]
mod certificate_pin;
pub mod dialer;
pub mod direct;
pub mod dns_adapter;
#[cfg(feature = "ss-obfs")]
mod first_flight;
pub mod group;
pub mod health;
pub mod http_adapter;
#[cfg(feature = "mux")]
pub mod mux;
pub mod reject;
pub mod rematch;
pub mod socks5_adapter;
pub mod stream_conn;
#[cfg(any(feature = "vmess", feature = "vless-encryption"))]
pub(crate) mod tasked_duplex;
pub mod transport_chain;
#[cfg(feature = "trusttunnel")]
pub mod trusttunnel;
pub mod unavailable;

#[cfg(test)]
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

// Windows `libc` errno constants belong to the MSVC CRT, while socket
// errors use the Winsock namespace.
#[cfg(all(
    test,
    any(unix, windows),
    any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "masque"
    )
))]
mod test_socket_errno {
    #[cfg(unix)]
    pub(crate) const SOCKET_ENOBUFS: i32 = libc::ENOBUFS;
    #[cfg(windows)]
    pub(crate) const SOCKET_ENOBUFS: i32 = 10055;

    #[cfg(unix)]
    pub(crate) const SOCKET_EMSGSIZE: i32 = libc::EMSGSIZE;
    #[cfg(windows)]
    pub(crate) const SOCKET_EMSGSIZE: i32 = 10040;
}

/// Thread-local allocation counter for regression tests that must prove a
/// hot path is allocation-free. Counting is opt-in per thread, so parallel
/// unit tests do not contaminate one another.
#[cfg(all(
    test,
    any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "masque"
    )
))]
mod test_alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local! {
        static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
        static COUNTING: Cell<bool> = const { Cell::new(false) };
    }

    struct CountingAllocator;

    unsafe impl GlobalAlloc for CountingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if COUNTING.with(Cell::get) {
                ALLOCATIONS.with(|a| a.set(a.get() + 1));
            }
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static ALLOCATOR: CountingAllocator = CountingAllocator;

    pub(crate) fn allocation_count<T>(f: impl FnOnce() -> T) -> (usize, T) {
        COUNTING.with(|c| c.set(true));
        ALLOCATIONS.with(|a| a.set(0));
        let out = f();
        COUNTING.with(|c| c.set(false));
        (ALLOCATIONS.with(Cell::get), out)
    }
}

#[cfg(feature = "ech-tls-tunnel")]
pub mod ech_tls_tunnel;
#[cfg(feature = "gost-plugin")]
pub mod gost_plugin;
#[cfg(feature = "jls")]
pub mod jls_plugin;
#[cfg(feature = "kcptun")]
pub mod kcptun_plugin;
// The shared SIP003 opts helpers are consumed only by the built-in plugin
// transports — each an opt-in feature on top of `ss`.
#[cfg(any(
    feature = "ss-v2ray-plugin",
    feature = "gost-plugin",
    feature = "shadow-tls",
    feature = "restls",
    feature = "jls",
    feature = "kcptun",
    feature = "ech-tls-tunnel"
))]
mod plugin_util;
#[cfg(feature = "restls")]
pub mod restls_plugin;
#[cfg(feature = "shadow-tls")]
pub mod shadow_tls_plugin;
#[cfg(feature = "ss")]
pub mod shadowsocks_adapter;
#[cfg(feature = "ss")]
pub mod shadowsocks_fast;
#[cfg(feature = "ss-v2ray-plugin")]
pub mod v2ray_plugin;

/// `uot.AddrParser` per-packet address headers — shared by the anytls and
/// kcptun UDP-over-TCP relays.
#[cfg(any(feature = "anytls", feature = "kcptun", feature = "tuic"))]
mod uot;

#[cfg(feature = "trojan")]
pub mod trojan;

#[cfg(feature = "snell")]
pub mod snell;
#[cfg(feature = "snell")]
pub use snell::{SnellAdapter, SnellObfs, SnellV6Mode, SnellVersion};

#[cfg(feature = "anytls")]
pub mod anytls_adapter;
#[cfg(feature = "anytls")]
pub use anytls_adapter::{AnytlsAdapter, AnytlsPoolOptions, AnytlsTlsOptions};

#[cfg(feature = "hysteria2")]
mod hysteria2;
#[cfg(feature = "hysteria2")]
pub mod hysteria2_adapter;
#[cfg(feature = "hysteria2")]
pub use hysteria2::ReceiveWindows as Hy2ReceiveWindows;
#[cfg(feature = "hysteria2")]
pub use hysteria2::{DEFAULT_QUIC_CONNECTIONS, MAX_QUIC_CONNECTIONS};
#[cfg(feature = "hysteria2")]
pub use hysteria2_adapter::{Hy2Adapter, Hy2HopInterval, Hy2Obfs, Hy2Options};
#[cfg(feature = "tuic")]
pub mod tuic;
#[cfg(feature = "tuic")]
pub mod tuic_adapter;
#[cfg(feature = "tuic")]
pub use tuic_adapter::{TuicAdapter, TuicOptions};
/// Cloudflare WARP MASQUE outbound (`type: masque`) — cf-connect-ip inner
/// IP packets as QUIC DATAGRAM payloads; opt-in feature `masque`
/// (issue #1043).
#[cfg(feature = "masque")]
pub mod masque;
#[cfg(feature = "masque")]
pub use masque::{MasqueAdapter, MasqueConfig};
/// WireGuard outbound (`type: wireguard`), userspace boringtun + smoltcp —
/// opt-in feature `wireguard` (issue #899 Phase-1).
#[cfg(feature = "wireguard")]
pub mod wireguard;
#[cfg(feature = "wireguard")]
pub use wireguard::{WireGuardAdapter, WireGuardConfig};

#[cfg(feature = "vless")]
pub(crate) mod vless;
#[cfg(feature = "vless")]
pub mod vless_adapter;

#[cfg(feature = "vmess")]
pub mod vmess;

pub use direct::DirectAdapter;
pub use dns_adapter::DnsAdapter;
pub use group::dialer_proxy::DialerProxyAdapter;
pub use group::fallback::FallbackGroup;
pub use group::load_balance::{LbStrategy, LoadBalanceGroup};
pub use group::relay::RelayGroup;
pub use group::selector::SelectorGroup;
pub use group::selector_store::{SelectionBacking, SelectorStore, SelectorWriter};
pub use group::urltest::UrlTestGroup;
pub use http_adapter::HttpAdapter;
pub use reject::RejectAdapter;
pub use rematch::RematchAdapter;
#[cfg(feature = "ss")]
pub use shadowsocks_adapter::ShadowsocksAdapter;
pub use socks5_adapter::Socks5Adapter;
pub use stream_conn::StreamConn;
pub use transport_chain::TransportChain;
#[cfg(feature = "trojan")]
pub use trojan::{TrojanAdapter, TrojanTransportMode};
pub use unavailable::{UnavailableAdapter, UnavailableCause};

#[cfg(feature = "vless")]
pub use vless_adapter::{VlessAdapter, VlessFlow};

#[cfg(feature = "vless")]
pub use vless::encryption_format::validate_client_encryption_format as validate_vless_client_encryption_format;

/// Inbound (server-side) VLESS Vision protocol surface: bounded request
/// decoder, constant response header and the role-separated server padding
/// codec.  Internal modules stay crate-private behind it.
#[cfg(feature = "vless-vision")]
pub use vless::inbound as vless_inbound;

#[cfg(feature = "vless-encryption")]
pub use vless::encryption::{parse_client_encryption, ClientInstance as VlessEncryptionClient};
#[cfg(feature = "vmess")]
pub use vmess::VmessAdapter;

// ─── Stream-desync poison ────────────────────────────────────────────────────

/// Drop guard shared by stream-framed UDP packet conns (trojan, vless,
/// vmess, anytls-uot, kcptun-uot, snell).
/// Unless `complete` is set, dropping the guard — via an early `?` return
/// OR the future being cancelled mid-frame — marks the conn desynced:
/// consumed read bytes cannot be un-read and a partially written frame
/// leaves the peer parsing garbage, so either way the only safe recovery
/// is to fail fast and let the tunnel tear the session down and re-dial
/// (issue #514).
#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "anytls",
    feature = "kcptun",
    feature = "snell",
    feature = "vmess"
))]
pub(crate) struct PoisonOnIncomplete<'a> {
    flag: &'a std::sync::atomic::AtomicBool,
    pub(crate) complete: bool,
}

#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "anytls",
    feature = "kcptun",
    feature = "snell",
    feature = "vmess"
))]
impl<'a> PoisonOnIncomplete<'a> {
    pub(crate) fn new(flag: &'a std::sync::atomic::AtomicBool) -> Self {
        Self {
            flag,
            complete: false,
        }
    }
}

#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "anytls",
    feature = "kcptun",
    feature = "snell",
    feature = "vmess"
))]
impl Drop for PoisonOnIncomplete<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Fail-fast check shared by the stream-framed packet conns. Every consumer
/// calls it at `read_packet`/`write_packet` entry; consumers whose parked
/// operations could otherwise miss the poison re-check after acquiring the
/// direction lock. Consumers that cannot tear their direction's framing
/// skip the re-check deliberately (e.g. snell/vless reads — the codec keeps
/// mid-frame state internally; see call sites).
#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "anytls",
    feature = "kcptun",
    feature = "snell",
    feature = "vmess"
))]
pub(crate) fn check_not_desynced(
    flag: &std::sync::atomic::AtomicBool,
) -> Result<(), meow_common::MeowError> {
    if flag.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(meow_common::MeowError::Proxy(
            "udp-over-tcp: connection desynced by an earlier incomplete frame".into(),
        ));
    }
    Ok(())
}

// ─── Error bridge ────────────────────────────────────────────────────────────

/// Convert a `TransportError` into a `MeowError`.
///
/// A `From<TransportError> for MeowError` blanket impl is not possible here
/// due to Rust's orphan rules (neither type is local to `meow-proxy`).
/// Adapters call `.map_err(transport_to_proxy_err)?` at the connection
/// boundary instead — or hand-roll the identical `Io`-arm-preserving
/// match inline where a per-site context string is needed (e.g.
/// `socks5_adapter`, `anytls_adapter`).
///
/// ADR-0001 §1 invariants still hold:
/// - No adapter constructs `TransportError` variants by hand.
/// - No `anyhow::Error` crosses the `meow-transport` boundary.
#[allow(clippy::needless_pass_by_value)] // used as map_err(fn) callback — must take by value
pub(crate) fn transport_to_proxy_err(e: meow_transport::TransportError) -> meow_common::MeowError {
    // An `Io` arm carries the real io error — `raw_os_error` survives for
    // `DialFailureTracker`'s local-resource classification (issue #668);
    // stringifying it would dead-mark members for EMFILE & friends.
    match e {
        meow_transport::TransportError::Io(e) => meow_common::MeowError::Io(e),
        other => meow_common::MeowError::Proxy(other.to_string()),
    }
}
