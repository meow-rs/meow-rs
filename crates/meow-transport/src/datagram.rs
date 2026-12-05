//! `SocketIo` — a connected datagram endpoint shared by every QUIC/UDP
//! transport in meow-rs.
//!
//! Gated by the `datagram` feature: `kcptun` (the `kcptun` feature) and the
//! QUIC client drivers `hysteria2` / `trusttunnel-h3` in `meow-proxy` all
//! consume the same `poll_send`/`poll_recv` surface, so the trait lives
//! beside the transports rather than inside any one of them.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

/// A connected datagram endpoint: `poll_send`/`poll_recv` exchange datagrams
/// with one fixed peer, mirroring `UdpSocket`'s connected-mode surface.
///
/// `UdpSocket` itself covers the direct path; proxy-tunneled endpoints
/// (`dialer-proxy` chains, where a raw UDP socket would leak the real source
/// path) implement this over `ProxyPacketConn` inside `meow-proxy` — the
/// transport crate stays free of proxy-layer types.
/// A send outcome reported after the datagram was accepted for an
/// asynchronous pump. `packet_len` is the wire datagram length that was
/// actually rejected; it deliberately is not inferred from whatever packet
/// a caller happens to be sending when the feedback is observed.
pub struct SocketSendError {
    pub packet_len: usize,
    pub error: io::Error,
    /// `false` for per-packet/congestion refusals the association survives
    /// (`EMSGSIZE`, explicit payload-budget refusal, transient local
    /// pressure); `true` when the write side itself is terminal.
    pub terminal: bool,
}

struct TimedSocketSendError {
    error: Arc<io::Error>,
    at: Instant,
}

#[derive(Default)]
struct SocketSendErrorEvidenceInner {
    recoverable: Option<TimedSocketSendError>,
    /// First recoverable error that specifically means local resource
    /// exhaustion. Size feedback and congestion may arrive earlier without
    /// being allowed to mask this health classification.
    local_resource: Option<TimedSocketSendError>,
    terminal: Option<TimedSocketSendError>,
}

/// First asynchronous send-error evidence of each severity, timestamped
/// before the record becomes visible. The original error object is retained
/// behind an `Arc` because proxy-layer errors can carry classification data
/// that `io::ErrorKind` cannot represent. `local_resource` is orthogonal to
/// the first recoverable error: EMSGSIZE-shaped path feedback may be the
/// first recoverable outcome while a later ENOBUFS is still the first local
/// exhaustion outcome.
#[derive(Clone, Default)]
pub struct SocketSendErrorEvidence {
    inner: Arc<Mutex<SocketSendErrorEvidenceInner>>,
}

impl SocketSendErrorEvidence {
    /// Record one pump-observed send error. The caller supplies
    /// `local_resource` because this leaf transport crate deliberately has
    /// no access to meow-common's error-classification markers.
    pub fn record(&self, error: io::Error, terminal: bool, local_resource: bool) {
        let error = Arc::new(error);
        let at = Instant::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = if terminal {
            &mut guard.terminal
        } else {
            &mut guard.recoverable
        };
        if slot.is_none() {
            *slot = Some(TimedSocketSendError {
                error: Arc::clone(&error),
                at,
            });
        }
        if !terminal && local_resource && guard.local_resource.is_none() {
            guard.local_resource = Some(TimedSocketSendError { error, at });
        }
    }

    fn before(
        evidence: &Option<TimedSocketSendError>,
        deadline: Instant,
    ) -> Option<(Arc<io::Error>, Instant)> {
        let evidence = evidence.as_ref()?;
        (evidence.at <= deadline).then(|| (Arc::clone(&evidence.error), evidence.at))
    }

    pub fn terminal_before(&self, deadline: Instant) -> Option<(Arc<io::Error>, Instant)> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::before(&guard.terminal, deadline)
    }

    pub fn recoverable_before(&self, deadline: Instant) -> Option<(Arc<io::Error>, Instant)> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::before(&guard.recoverable, deadline)
    }

    pub fn local_resource_before(&self, deadline: Instant) -> Option<(Arc<io::Error>, Instant)> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::before(&guard.local_resource, deadline)
    }

    /// Causal evidence for deadline adjudication: terminal refusal outranks
    /// local exhaustion, which in turn outranks ordinary recoverable
    /// pressure; each class preserves its first error independently.
    pub fn adjudication_before(&self, deadline: Instant) -> Option<(Arc<io::Error>, Instant)> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::before(&guard.terminal, deadline)
            .or_else(|| Self::before(&guard.local_resource, deadline))
            .or_else(|| Self::before(&guard.recoverable, deadline))
    }

    pub fn terminal(&self) -> Option<Arc<io::Error>> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .terminal
            .as_ref()
            .map(|entry| Arc::clone(&entry.error))
    }
}

/// Completion signal for an endpoint's asynchronous write pump. QUIC
/// drivers must be able both to wake when the pump dies on its own and
/// to wait for the pump when the endpoint is torn down; a dropped
/// `JoinHandle` alone proves neither.
#[derive(Clone)]
pub struct SocketIoStop {
    stopped: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl SocketIoStop {
    pub fn new() -> Self {
        Self {
            stopped: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub fn mark(&self) {
        self.stopped.store(true, Ordering::Release);
        self.notify.notify_waiters();
        self.notify.notify_one();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    pub async fn wait(&self) {
        if self.is_stopped() {
            return;
        }
        self.notify.notified().await;
    }
}

impl Default for SocketIoStop {
    fn default() -> Self {
        Self::new()
    }
}

pub trait SocketIo: Send + Sync {
    /// `UdpSocket::poll_send` semantics: one call = one datagram.
    fn poll_send(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    /// `UdpSocket::poll_recv` semantics: fills `buf` with one datagram.
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>>;
    /// Take the oldest asynchronous send failure, if one has been reported.
    /// Synchronous `poll_send` errors are returned directly instead. The
    /// default raw-socket path has no asynchronous pump and therefore none.
    fn take_send_error(&mut self) -> Option<SocketSendError> {
        None
    }
    /// Take the smallest unconsumed datagram-size rejection, if the
    /// endpoint retained one independently of the bounded feedback queue.
    /// PMTU shrinking is cumulative: losing the smallest rejection because
    /// ordinary congestion filled the queue would leave QUIC probing above
    /// a size the path has already refused.
    fn take_size_rejection(&mut self) -> Option<SocketSendError> {
        None
    }
    /// Completion of the asynchronous write pump, when the endpoint has
    /// one. Raw sockets have none: dropping the socket is synchronous.
    fn write_stop(&self) -> Option<SocketIoStop> {
        None
    }
    /// The terminal write-side cause, rebuilt fresh for the caller.
    /// This is independent of the bounded [`SocketSendError`] feedback
    /// queue, which may be full or may already have been drained.
    fn terminal_send_error(&self) -> Option<io::Error> {
        None
    }
    /// Direct, timestamped first asynchronous send-error evidence. Unlike
    /// the bounded feedback queue, this cell is readable even when the
    /// consumer never gets another chance to drain feedback.
    fn send_error_evidence(&self) -> Option<SocketSendErrorEvidence> {
        None
    }
    /// Commit one datagram only when the endpoint can move it
    /// synchronously, inside this call. Terminal control traffic whose
    /// permission to leave is revoked asynchronously (a connection close
    /// racing a generation reset) may never be parked in an endpoint-side
    /// queue a write pump could flush after the revocation edge: either the
    /// datagram moves inline now, or the endpoint reports failure and the
    /// caller drops the attempt. The default is the conservative answer —
    /// an endpoint that cannot prove synchronous delivery refuses.
    fn try_send_sync(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = buf;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "endpoint has no synchronous send path",
        ))
    }
    /// Stop asynchronous pump work and close the underlying association.
    /// The default raw-socket endpoint needs no separate close phase.
    fn close(&mut self) {}
    /// Upstream `SetReadBuffer`/`SetWriteBuffer`/`SetDSCP`. A no-op default —
    /// tunneled endpoints have no kernel socket to tune. `dscp` is the raw
    /// TOS byte value, matching kcp-go's `SetTOS` verbatim.
    fn apply_socket_options(&self, _sock_buf: usize, _dscp: u8) {}
    /// The local address quiche should record as this path's `to`, if the
    /// endpoint knows one. `None` — the default — means "no real socket
    /// address": the caller falls back to an unspecified placeholder of the
    /// peer's family (a bound proxy association owns no local tuple the
    /// peer could dial back to anyway). A raw `UdpSocket` reports its real
    /// `local_addr`.
    fn local_addr_hint(&self) -> Option<SocketAddr> {
        None
    }
    /// The largest UDP payload this path should carry, if the endpoint
    /// knows one. `None` — the default — leaves the caller's own ceiling
    /// in place: a raw `UdpSocket` relies on PMTUD to discover the path's.
    /// A tunneled endpoint reports a conservative cap when its per-packet
    /// encapsulation makes the stock ceiling unsafe (a ~1452-byte QUIC
    /// datagram plus a front proxy's header/AEAD overhead fragments at a
    /// 1500 path MTU, and a lost fragment kills the whole datagram).
    fn mtu_hint(&self) -> Option<usize> {
        None
    }
}

/// One non-blocking `poll_recv` for the drain pass that follows an
/// awaited read — `Ok(None)` on `Pending` ends the batch.
///
/// Waker contract: this polls once under a noop waker, so the poll
/// registers no wakeup of its own. That is only sound where the
/// enclosing select's next wakeup re-polls `poll_recv` with the real
/// task waker, and only for an endpoint that re-checks its queue before
/// answering `Pending` — a channel-backed endpoint's `Pending` already
/// means "empty at poll time", so nothing can be lost between the two
/// polls. The hysteria2 and trusttunnel-h3 drivers both meet this: the
/// drain pass runs inside the same select loop as the awaited read.
pub fn try_poll_recv_once<I: SocketIo + ?Sized>(
    io: &mut I,
    buf: &mut [u8],
) -> io::Result<Option<usize>> {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut rb = ReadBuf::new(buf);
    match io.poll_recv(&mut cx, &mut rb) {
        Poll::Ready(Ok(())) => Ok(Some(rb.filled().len())),
        Poll::Ready(Err(e)) => Err(e),
        Poll::Pending => Ok(None),
    }
}

impl SocketIo for UdpSocket {
    fn poll_send(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        UdpSocket::poll_send(self, cx, buf)
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        UdpSocket::poll_recv(self, cx, buf)
    }
    fn try_send_sync(&mut self, buf: &[u8]) -> io::Result<usize> {
        // A kernel datagram socket is the synchronous boundary itself:
        // the datagram either enters the kernel buffer now or the kernel
        // refuses, and no task of ours can flush it later.
        UdpSocket::try_send(self, buf)
    }
    fn apply_socket_options(&self, sock_buf: usize, dscp: u8) {
        let sock = socket2::SockRef::from(self);
        if sock_buf > 0 {
            let _ = sock.set_recv_buffer_size(sock_buf);
            let _ = sock.set_send_buffer_size(sock_buf);
        }
        if dscp > 0 {
            // Upstream `UDPSession.SetDSCP`: IPv4 carries the 6-bit DSCP
            // field inside the TOS byte (`dscp << 2` | ECN); IPv6 sets the
            // traffic class raw. `& 0xff` mirrors the kernel's u8 TOS store
            // for a >63 value.
            let _ = sock.set_tos(((dscp as u32) << 2) & 0xff);
            // socket2 only has `set_tclass_v6` on the targets listed here
            // (not on Windows, iOS or tvOS); elsewhere the IPv6 DSCP is
            // simply not applied (best-effort like the rest). Keep the list
            // in step with socket2's own `cfg` on that method.
            #[cfg(any(
                target_os = "android",
                target_os = "cygwin",
                target_os = "dragonfly",
                target_os = "freebsd",
                target_os = "fuchsia",
                target_os = "linux",
                target_os = "macos",
                target_os = "netbsd",
                target_os = "openbsd",
            ))]
            let _ = sock.set_tclass_v6(dscp as u32);
        }
    }
    fn local_addr_hint(&self) -> Option<SocketAddr> {
        self.local_addr().ok()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Asynchronous pump feedback is evidence at the instant the pump saw
    /// it, not at the later instant a consumer happened to drain a queue.
    /// Terminal causality outranks pressure, while each severity keeps its
    /// first original errno.
    #[cfg(unix)]
    #[test]
    fn send_error_evidence_preserves_first_errno_and_observation_time() {
        let evidence = SocketSendErrorEvidence::default();
        let before_record = Instant::now();
        evidence.record(io::Error::from_raw_os_error(libc::EMSGSIZE), false, false);
        evidence.record(io::Error::from_raw_os_error(libc::ENOBUFS), false, true);
        evidence.record(io::Error::from_raw_os_error(libc::EPERM), false, false);
        evidence.record(
            io::Error::from_raw_os_error(libc::ECONNREFUSED),
            true,
            false,
        );
        evidence.record(io::Error::from_raw_os_error(libc::EPIPE), true, false);
        let after_record = Instant::now();

        let (error, at) = evidence
            .adjudication_before(after_record)
            .expect("timely pump evidence is directly readable");
        assert_eq!(error.raw_os_error(), Some(libc::ECONNREFUSED));
        assert!(before_record <= at && at <= after_record);
        let (pressure, _) = evidence
            .recoverable_before(after_record)
            .expect("the first ordinary recoverable error is independent");
        assert_eq!(pressure.raw_os_error(), Some(libc::EMSGSIZE));
        let (local, _) = evidence
            .local_resource_before(after_record)
            .expect("local pressure is not masked by earlier size feedback");
        assert_eq!(local.raw_os_error(), Some(libc::ENOBUFS));
        assert!(evidence
            .adjudication_before(before_record - Duration::from_nanos(1))
            .is_none());

        let local_only = SocketSendErrorEvidence::default();
        local_only.record(io::Error::from_raw_os_error(libc::EMSGSIZE), false, false);
        local_only.record(io::Error::from_raw_os_error(libc::ENOBUFS), false, true);
        let (error, _) = local_only
            .adjudication_before(Instant::now())
            .expect("local pressure outranks earlier non-local recoverable feedback");
        assert_eq!(error.raw_os_error(), Some(libc::ENOBUFS));
    }
}
