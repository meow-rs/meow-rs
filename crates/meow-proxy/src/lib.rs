//! Proxy protocol adapters and groups.

#[cfg(any(feature = "snell", feature = "vmess", feature = "vless-encryption"))]
mod aead;
#[cfg(any(
    feature = "ss-v2ray-plugin",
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
#[cfg(any(feature = "trusttunnel-h3", feature = "xhttp-h3"))]
mod http3_client;
pub mod http_adapter;
#[cfg(feature = "mux")]
pub mod mux;
pub mod reject;
pub mod rematch;
pub mod socks5_adapter;
pub mod stream_conn;
#[cfg(feature = "vmess")]
pub(crate) mod tasked_duplex;
pub mod transport_chain;
#[cfg(feature = "trusttunnel")]
pub mod trusttunnel;
pub mod unavailable;
#[cfg(feature = "xhttp-h3")]
pub mod xhttp_h3;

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

// Windows socket errors use Winsock codes rather than MSVC CRT errno.
#[cfg(all(
    test,
    any(unix, windows),
    any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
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

/// Opt-in per-thread counter so parallel tests do not contaminate one another.
#[cfg(all(
    test,
    any(
        feature = "kcptun",
        feature = "hysteria2",
        feature = "tuic",
        feature = "trusttunnel-h3",
        feature = "xhttp-h3",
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
#[cfg(any(
    feature = "ss-obfs",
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
pub use tuic_adapter::{TuicAdapter, TuicCongestionController, TuicOptions, TuicUdpRelayMode};
#[cfg(feature = "masque")]
pub mod masque;
#[cfg(feature = "masque")]
pub use masque::{MasqueAdapter, MasqueConfig};
#[cfg(feature = "wireguard")]
pub mod wireguard;
#[cfg(feature = "wireguard")]
pub use wireguard::{WireGuardAdapter, WireGuardConfig};
#[cfg(feature = "tailscale")]
pub mod tailscale;
#[cfg(feature = "tailscale")]
pub use tailscale::{
    TailscaleAdapter, TailscaleConfig, TailscaleDialers, TailscaleMutablePrefs, TailscaleNode,
};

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

#[cfg(feature = "vless-vision")]
pub use vless::inbound as vless_inbound;

#[cfg(feature = "vless-encryption")]
pub use vless::encryption::{parse_client_encryption, ClientInstance as VlessEncryptionClient};
#[cfg(feature = "vmess")]
pub use vmess::VmessAdapter;

/// Marks the conn desynced on drop unless `complete` is set; a partial frame leaves the stream unrecoverable.
#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "anytls",
    feature = "tuic",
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
    feature = "tuic",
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
    feature = "tuic",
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

/// Fails fast if an incomplete frame poisoned the stream; stateless callers re-check after locking.
#[cfg(any(
    feature = "trojan",
    feature = "vless",
    feature = "anytls",
    feature = "tuic",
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

/// Manual bridge instead of `From` (orphan rules); preserves `Io` for OS-errno classification.
#[allow(clippy::needless_pass_by_value)] // Passed as map_err(fn) callback.
pub(crate) fn transport_to_proxy_err(e: meow_transport::TransportError) -> meow_common::MeowError {
    // Keep raw_os_error intact for DialFailureTracker (stringifying would dead-mark on EMFILE).
    match e {
        meow_transport::TransportError::Io(e) => meow_common::MeowError::Io(e),
        other => meow_common::MeowError::Proxy(other.to_string()),
    }
}
