//! Shared RAII cleanup guards and bounded-byte queue metering for UDP
//! inbound listeners.

use std::sync::Arc;

use meow_common::ProxyPacketConn;

/// RAII owner for a flow's `ProxyPacketConn`: normal return or task abort
/// closes the conn exactly once.
pub(crate) struct ConnGuard(pub(crate) Arc<dyn ProxyPacketConn>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

/// Aborts a spawned helper task when dropped so cancellation or early return
/// never detaches a background reader/relay loop.
#[cfg(any(
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
    all(feature = "listener-tproxy", any(target_os = "linux", test)),
    feature = "listener-wireguard",
))]
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::AbortHandle);

#[cfg(any(
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
    all(feature = "listener-tproxy", any(target_os = "linux", test)),
    feature = "listener-wireguard",
))]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(any(
    feature = "listener-anytls",
    feature = "listener-vless",
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
))]
pub(crate) const CONN_QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// Atomic byte reservation against a shared UDP queue meter, released on Drop
/// whichever queueing path owns it.
#[cfg(any(
    feature = "listener-anytls",
    feature = "listener-vless",
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
))]
pub(crate) struct MeterCharge {
    bytes: usize,
    meter: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(any(
    feature = "listener-anytls",
    feature = "listener-vless",
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
))]
impl MeterCharge {
    pub(crate) fn acquire(
        meter: &Arc<std::sync::atomic::AtomicUsize>,
        bytes: usize,
    ) -> Option<Self> {
        use std::sync::atomic::Ordering;
        // Hand-written CAS loop instead of `fetch_update`, which Rust 1.99
        // deprecates in favour of `try_update` (newer than MSRV 1.91).
        let mut pending = meter.load(Ordering::Relaxed);
        loop {
            let charged = pending.checked_add(bytes)?;
            if charged > CONN_QUEUE_BYTES {
                return None;
            }
            match meter.compare_exchange_weak(
                pending,
                charged,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => pending = actual,
            }
        }
        Some(Self {
            bytes,
            meter: Arc::clone(meter),
        })
    }
}

#[cfg(any(
    feature = "listener-anytls",
    feature = "listener-vless",
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
))]
impl Drop for MeterCharge {
    fn drop(&mut self) {
        self.meter
            .fetch_sub(self.bytes, std::sync::atomic::Ordering::Relaxed);
    }
}

/// One queued ingress datagram bundled with its byte-meter charge.
#[cfg(any(
    feature = "listener-anytls",
    feature = "listener-vless",
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
))]
pub(crate) struct QueuedPacket {
    pub(crate) bytes: bytes::Bytes,
    pub(crate) _charge: MeterCharge,
}
