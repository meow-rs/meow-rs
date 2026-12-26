use std::sync::Arc;

use meow_common::ProxyPacketConn;

pub(crate) struct ConnGuard(pub(crate) Arc<dyn ProxyPacketConn>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

#[cfg(any(
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
    all(feature = "listener-tproxy", any(target_os = "linux", test)),
    feature = "listener-wireguard",
    feature = "listener-tailscale",
))]
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::AbortHandle);

#[cfg(any(
    feature = "listener-socks5",
    feature = "listener-shadowsocks",
    all(feature = "listener-tproxy", any(target_os = "linux", test)),
    feature = "listener-wireguard",
    feature = "listener-tailscale",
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
    #[cfg(any(
        feature = "listener-anytls",
        feature = "listener-vless",
        feature = "listener-socks5",
    ))]
    pub(crate) fn acquire(
        meter: &Arc<std::sync::atomic::AtomicUsize>,
        bytes: usize,
    ) -> Option<Self> {
        Self::acquire_with_cap(meter, bytes, CONN_QUEUE_BYTES)
    }

    pub(crate) fn acquire_with_cap(
        meter: &Arc<std::sync::atomic::AtomicUsize>,
        bytes: usize,
        cap: usize,
    ) -> Option<Self> {
        use std::sync::atomic::Ordering;
        // CAS loop instead of fetch_update (deprecated in Rust 1.99) to preserve MSRV 1.91.
        let mut pending = meter.load(Ordering::Relaxed);
        loop {
            let charged = pending.checked_add(bytes)?;
            if charged > cap {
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

/// Release-stores monotonic ms so concurrent [`elapsed_since`] never reads a stamp newer than its clock.
#[cfg(any(
    feature = "listener-anytls",
    feature = "listener-vless",
    feature = "listener-shadowsocks",
))]
pub(crate) fn touch_activity(stamp: &meow_common::atomic::AtomicU) {
    stamp.store(
        crate::monotonic_ms() as meow_common::atomic::Uint,
        std::sync::atomic::Ordering::Release,
    );
}

/// Acquire-loads `stamp` before reading the clock so concurrent updates cannot cause wrapping underflow.
#[cfg(any(
    feature = "listener-anytls",
    feature = "listener-vless",
    feature = "listener-shadowsocks",
))]
pub(crate) fn elapsed_since(stamp: &meow_common::atomic::AtomicU) -> meow_common::atomic::Uint {
    let last = stamp.load(std::sync::atomic::Ordering::Acquire);
    (crate::monotonic_ms() as meow_common::atomic::Uint).wrapping_sub(last)
}

#[cfg(feature = "listener-shadowsocks")]
pub(crate) fn is_transient_reply_send_error(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::EMSGSIZE | libc::ENOBUFS)) {
        return true;
    }
    #[cfg(windows)]
    // 10040 = WSAEMSGSIZE
    if e.raw_os_error() == Some(10040) {
        return true;
    }
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    )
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
