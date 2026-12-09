#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
use std::io;
use std::sync::Arc;

// ─── TCP Brutal carrier sockets (smux.brutal-opts, issue #974) ─────────────
//
// mihomo's `smux.brutal-opts` negotiates a TCP Brutal rate cap on the mux
// carrier (sing-mux's `_BrutalBwExchange` control stream) and applies it to
// the carrier's *physical* socket: `SetBrutalOptions` unwraps every
// TLS/proxy wrapper down to the bottom `syscall.Conn` — under
// `dialer-proxy` that is the *front hop's* socket. meow's socket helpers
// already sit at that bottom: a mux session dial wrapped in
// [`brutal_carrier_scope`] collects the `TcpStream` clone every
// [`connect_tcp`] hands upward, and `apply_rate` sets the negotiated rate
// on each stash. This deliberately is a *separate* task-local from
// `DIALER_OPTS`: a `dialer-proxy` front hop REPLACES the dialer-opts scope
// for its own physical dial, while the carrier cell must survive that
// replacement so the front's socket is still the one captured.
//
// Resolver-internal sockets are excluded: `resolve_via_hook` and
// `resolve_host_all_via` clear the cell for the lookup, so sockets a
// DNS-via-proxy dial opens never land in a carrier's set.

/// The kernel TCP sockets one brutal-enabled mux session dial opened,
/// stashed by [`super::connect_tcp`] (Linux only — elsewhere the cell stays empty
/// and [`apply_rate`](BrutalCarrier::apply_rate) is the upstream stub's
/// behavior). The stash holds `dup`'d fd handles of the same kernel
/// sockets — so the set stays referencable after the dial wraps each
/// original in TLS/proxy layers, and closing a dropped clone can never
/// disturb the live socket.
#[derive(Debug, Default)]
pub struct BrutalCarrier {
    /// Stashed socket clones — Linux only; the field stays compiled out
    /// elsewhere so the cell is provably empty on those builds.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    sockets: parking_lot::Mutex<Vec<std::net::TcpStream>>,
}

impl BrutalCarrier {
    /// An empty carrier — one per new mux session dial (`create_session`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one dialled socket. The `dup`'d fd shares the kernel
    /// socket, so `apply_rate`'s setsockopts land on the socket the dial
    /// is using, not a copy of it.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub(super) fn stash(&self, stream: std::net::TcpStream) {
        self.sockets.lock().push(stream);
    }

    /// How many sockets the dial stashed (test observability).
    #[cfg(all(test, target_os = "linux", not(target_env = "ohos")))]
    pub(super) fn stashed(&self) -> usize {
        self.sockets.lock().len()
    }

    /// Apply the negotiated rate cap (bytes/s) to every stashed socket —
    /// `TCP_CONGESTION "brutal"` then `TCP_BRUTAL_PARAMS{rate, cwnd_gain
    /// 20}`, mirroring sing-mux `brutal_linux.go` (requires the apernet
    /// tcp-brutal kernel module). Failures are `debug!`-only, never
    /// fatal — upstream logs the same error at Debug and keeps the
    /// carrier. Returns the count of sockets that took both setsockopts.
    ///
    /// Parallel `connect_tcp_candidates` may stash losing candidates; an
    /// applied-then-closed loser wastes one setsockopt pair, which is
    /// bounded and harmless.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub fn apply_rate(&self, rate_bps: u64) -> usize {
        let sockets = self.sockets.lock();
        if sockets.is_empty() {
            // e.g. mux-over-mux: the carrier's bottom conn is another
            // mux's stream, not a kernel socket — the same "cannot
            // convert to syscall.Conn" outcome upstream debug-logs.
            tracing::debug!("brutal: no kernel socket to apply TCP Brutal to");
            return 0;
        }
        let mut applied = 0;
        for stream in sockets.iter() {
            match apply_brutal_rate(stream, rate_bps) {
                Ok(()) => applied += 1,
                Err(error) => tracing::debug!(
                    %error,
                    "brutal: failed to enable TCP Brutal at client \
                     (the tcp-brutal kernel module may be missing)"
                ),
            }
        }
        applied
    }

    /// Non-Linux stub. The `_BrutalBwExchange` negotiation still ran — the
    /// server applied its half of the rate — so this mirrors upstream's
    /// `SetBrutalOptions` build-stub error, which sing-mux logs at Debug
    /// and treats as non-fatal.
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    pub fn apply_rate(&self, _rate_bps: u64) -> usize {
        tracing::debug!("brutal: TCP Brutal is only supported on Linux");
        0
    }
}

tokio::task_local! {
    /// The [`BrutalCarrier`] collecting kernel sockets for the mux session
    /// dial it wraps. `None` inside resolver internals (`resolve_via_hook`
    /// / `resolve_host_all_via`): DNS plumbing sockets are meow's own, not
    /// the dialing node's carrier egress.
    pub(super) static BRUTAL_CARRIER: Option<Arc<BrutalCarrier>>;
}

/// Run `fut` with the carrier cell set to `carrier`: `Some` collects every
/// [`super::connect_tcp`] socket the dial opens (the scope a brutal-enabled mux
/// client installs around its session dial); `None` shadows an outer cell
/// so a *non-brutal* mux session's dial cannot feed a rear node's carrier
/// under `dialer-proxy` mux-over-mux — Go's "nested multiplexing is not
/// supported" verdict by construction (the rear's `apply_rate` then finds
/// no kernel socket and debug-logs, matching upstream's cannot-convert).
pub async fn brutal_carrier_scope<F: std::future::Future>(
    carrier: Option<Arc<BrutalCarrier>>,
    fut: F,
) -> F::Output {
    BRUTAL_CARRIER.scope(carrier, fut).await
}

/// The carrier whose dial scope the current task is inside, if any.
/// Compiled for Linux (the stash path) and unix tests (scope assertions —
/// `mod tests` is `cfg(unix)`, so `test` alone would be dead on Windows).
#[cfg(any(all(target_os = "linux", not(target_env = "ohos")), all(test, unix)))]
pub(super) fn brutal_carrier() -> Option<Arc<BrutalCarrier>> {
    BRUTAL_CARRIER.try_with(Clone::clone).ok().flatten()
}

/// `TCP_BRUTAL_PARAMS` (23301) payload — apernet tcp-brutal's
/// `TCPBrutalParams` as sing-mux writes it: rate in bytes/s plus the
/// hysteria2-default cwnd_gain. 16 bytes; the tail padding is an explicit
/// field so the option buffer is fully initialized.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
#[repr(C)]
pub(super) struct TcpBrutalParams {
    rate: u64,
    cwnd_gain: u32,
    _pad: u32,
}

/// One socket's pair of setsockopts, sing-mux `brutal_linux.go` verbatim:
/// pick the `brutal` congestion-control algorithm, then feed it the rate.
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
fn apply_brutal_rate(stream: &std::net::TcpStream, rate_bps: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
    const CWND_GAIN: u32 = 20;
    let fd = stream.as_raw_fd();
    let congestion = b"brutal\0";
    // SAFETY: `stream` owns the fd for the call; `congestion` is a valid
    // NUL-terminated name buffer of the length passed.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            congestion.as_ptr().cast(),
            congestion.len() as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let params = TcpBrutalParams {
        rate: rate_bps,
        cwnd_gain: CWND_GAIN,
        _pad: 0,
    };
    // SAFETY: `params` outlives the call and is the exact layout the
    // tcp-brutal module reads at `size_of::<TcpBrutalParams>()` = 16.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            std::ptr::addr_of!(params).cast(),
            std::mem::size_of::<TcpBrutalParams>() as libc::socklen_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
