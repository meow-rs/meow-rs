//! Shared raw HTTP/2 stream plumbing for the h2 transport and sing-h2mux.

use bytes::{Bytes, BytesMut};
use http::StatusCode;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
#[cfg(any(feature = "grpc", feature = "xhttp"))]
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::TransportError;

/// Grace window for an h2 conn driver to finish after its last stream
/// drops; the driver is aborted past it (wedged-flush peers could
/// otherwise pin the socket indefinitely, issue #669).
pub(crate) const DRIVER_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Extract the inner [`io::Error`] from an `h2::Error`, preserving the
/// raw OS error (errno) for callers that classify local-resource
/// failures — stringifying `ENOBUFS`/`ENOMEM` into `io::Error::other`
/// would erase the signal `DialFailureTracker` relies on (issue #680).
pub(crate) fn h2_to_io(e: h2::Error) -> io::Error {
    if e.is_io() {
        match e.into_io() {
            Some(io) => io,
            // `is_io()` implies `into_io()` is Some; stay panic-free.
            None => io::Error::other("h2 io error"),
        }
    } else {
        io::Error::other(e)
    }
}

/// Same extraction for the connect path: io-bearing h2 errors become
/// [`TransportError::Io`], everything else keeps its per-layer tag.
pub(crate) fn h2_to_transport(e: h2::Error, tag: fn(String) -> TransportError) -> TransportError {
    // `get_io` borrows first so the non-io Display survives `into_io`'s
    // consume-either-way semantics.
    if e.get_io().is_some() {
        match e.into_io() {
            Some(io) => return TransportError::Io(io),
            None => return tag("h2 io error".into()),
        }
    }
    tag(e.to_string())
}

/// Poll `send.poll_capacity(cx)`, falling back to any already-assigned
/// capacity when `h2`'s `send_capacity_inc` edge flag was already cleared.
pub(crate) fn poll_send_capacity(
    send: &mut h2::SendStream<Bytes>,
    cx: &mut Context<'_>,
) -> Poll<Option<Result<usize, h2::Error>>> {
    match send.poll_capacity(cx) {
        Poll::Pending => {
            let cap = send.capacity();
            if cap > 0 {
                Poll::Ready(Some(Ok(cap)))
            } else {
                Poll::Pending
            }
        }
        ready => ready,
    }
}

/// Per-stream receive window advertised in the client SETTINGS
/// (`SETTINGS_INITIAL_WINDOW_SIZE`).  h2's default is the RFC 9113 initial
/// value, 65 535 bytes — sized for browser page loads.  A proxied TCP
/// connection is one bulk stream, and with a 64 KiB window its download
/// side stalls every 64 KiB waiting for a WINDOW_UPDATE round-trip, which
/// caps throughput at roughly 64 KiB per RTT.  4 MiB matches Go's
/// `http2.Transport` default (`transportDefaultStreamFlow`), i.e. what
/// mihomo's gun / h2 clients and sing-mux's h2mux client advertise, so the
/// download direction can now keep as much in flight as the upload
/// direction already could (issue #495 item 12).
pub const INITIAL_STREAM_WINDOW: u32 = 4 * 1024 * 1024;

/// Connection-level receive window, sent as a WINDOW_UPDATE on stream 0
/// right after the preface.  It must exceed the per-stream window or a
/// single stream could never use its full allowance; 16 MiB lets a few
/// concurrent h2mux streams run at full rate while still bounding how much
/// unread data one physical connection can hold (per-stream windows bound
/// the rest).
pub const INITIAL_CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;

/// Maximum HTTP/2 DATA frame payload (`SETTINGS_MAX_FRAME_SIZE`) advertised to
/// the peer. 64 KiB matches the relay bulk buffer and Go `x/net/http2`'s server
/// capability, cutting downlink H2 framing and lock cycles by 4x vs 16 KiB.
pub const INITIAL_MAX_FRAME_SIZE: u32 = 64 * 1024;

/// Per-stream outbound send buffer cap (`8 * 64 KiB = 512 KiB`). `h2`'s 400 KiB
/// default (`6 * 64 KiB + 16 KiB`) is not a multiple of the 64 KiB write slab,
/// which permanently phase-chops every 64 KiB `WriteBytes` slab into `16 KiB +
/// 48 KiB` pairs once the buffer fills.
pub const INITIAL_MAX_SEND_BUFFER_SIZE: usize = 8 * WRITE_STASH_CAP;

/// h2 client builder carrying the flow-control windows above.  Every
/// client-side h2 handshake in the workspace (gRPC, h2, xhttp, sing-h2mux)
/// goes through this so the windows cannot silently fall back to the
/// 64 KiB default at one site but not another.
///
/// Server push is disabled (`SETTINGS_ENABLE_PUSH = 0`, issue #736): no
/// client here consumes pushed streams, and left enabled a peer could park
/// unread `PUSH_PROMISE` streams on the shared connection window.
pub fn client_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .enable_push(false)
        .max_frame_size(INITIAL_MAX_FRAME_SIZE)
        .max_send_buffer_size(INITIAL_MAX_SEND_BUFFER_SIZE)
        .initial_window_size(INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(INITIAL_CONNECTION_WINDOW);
    builder
}

/// Accepted response status for a lazily resolved HTTP/2 body.
#[derive(Clone, Copy)]
pub enum StatusPolicy {
    Success,
    Exact(StatusCode),
}

enum RecvInner {
    Pending(h2::client::ResponseFuture),
    Ready(h2::RecvStream),
    Failed,
}

/// Receive half of a client-initiated h2 request, resolved lazily on first
/// read so servers that wait for request DATA cannot deadlock setup.
pub struct RecvState {
    inner: RecvInner,
    status: StatusPolicy,
    label: &'static str,
    /// True once response headers arrived (even if the status was rejected),
    /// so callers can credit peer liveness before dropping the stream.
    response_seen: bool,
}

impl RecvState {
    pub fn new(response: h2::client::ResponseFuture) -> Self {
        Self::with_status(response, StatusPolicy::Success, "h2")
    }

    pub fn with_status(
        response: h2::client::ResponseFuture,
        status: StatusPolicy,
        label: &'static str,
    ) -> Self {
        Self {
            inner: RecvInner::Pending(response),
            status,
            label,
            response_seen: false,
        }
    }

    fn accepts(&self, status: StatusCode) -> bool {
        match self.status {
            StatusPolicy::Success => status.is_success(),
            StatusPolicy::Exact(expected) => status == expected,
        }
    }

    /// Drive the response future far enough that [`Self::stream`] returns the
    /// body. Once this resolves `Ready(Ok(()))`, the body is retained.
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            RecvInner::Ready(_) => return Poll::Ready(Ok(())),
            RecvInner::Failed => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("{}: response stream already failed", self.label),
                )))
            }
            RecvInner::Pending(future) => match Pin::new(future).poll(cx) {
                Poll::Pending => {}
                Poll::Ready(Ok(response)) => {
                    self.response_seen = true;
                    let status = response.status();
                    if !self.accepts(status) {
                        self.inner = RecvInner::Failed;
                        return Poll::Ready(Err(io::Error::other(format!(
                            "{}: unexpected response status {status}",
                            self.label
                        ))));
                    }
                    self.inner = RecvInner::Ready(response.into_body());
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => {
                    self.inner = RecvInner::Failed;
                    return Poll::Ready(Err(h2_to_io(error)));
                }
            },
        }

        Poll::Pending
    }

    #[cfg(feature = "xhttp")]
    pub(crate) fn response_seen(&self) -> bool {
        self.response_seen
    }

    pub fn stream(&mut self) -> Option<&mut h2::RecvStream> {
        match &mut self.inner {
            RecvInner::Ready(stream) => Some(stream),
            _ => None,
        }
    }

    pub(crate) async fn drain(mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_ready(cx)).await?;
        let Some(stream) = self.stream() else {
            return Ok(());
        };
        while let Some(item) = stream.data().await {
            match item {
                Ok(bytes) => {
                    let _ = stream.flow_control().release_capacity(bytes.len());
                }
                Err(error) => return Err(h2_to_io(error)),
            }
        }
        Ok(())
    }
}

/// Per-poll cap on the bytes copied into `pending_write`.  Without a cap,
/// a large write under backpressure re-copies the whole shrinking
/// remainder on every `write_all` resubmission (a 1 MiB write through a
/// 64 KiB window costs ~16 allocations / ~8 MiB of memcpy); capping the
/// stash bounds every copy to one window's worth.  64 KiB is chosen to
/// exceed h2's default 65535-byte initial window, so writes that fit the
/// default window keep their single-poll behaviour.
pub(crate) const WRITE_STASH_CAP: usize = 64 * 1024;

// ─── Shared client connection (gRPC, XHTTP) ───────────────────
// Only the multiplexing layers pool one h2 connection per proxy; the h2
// layer and h2mux open a connection per tunnel, so this whole block is
// dead code under `h2`-only builds and gated on the pooling features.

/// After this long without *received* bytes on any of its streams, a
/// reused connection is PINGed first (a NAT or the server may have
/// dropped it silently).
#[cfg(any(feature = "grpc", feature = "xhttp"))]
const REUSE_IDLE_PING: Duration = Duration::from_secs(30);

/// Bound on `h2.ready()` when adding a stream to a *reused* connection —
/// doubles as the PING RTT budget in `alive`. `ready()` resolves
/// instantly while the peer's `max_concurrent_streams` leaves room
/// (capacity is pre-checked by `has_room`), so only a saturated
/// connection runs the timeout out and is replaced by a fresh dial.
#[cfg(any(feature = "grpc", feature = "xhttp"))]
const REUSE_READY_TIMEOUT: Duration = Duration::from_secs(2);

/// Bound on `h2.ready()` for a connection's first stream — mirrors
/// `H2Layer`'s and h2mux's `OPEN_TIMEOUT`. Readiness resolves instantly
/// once the peer's SETTINGS arrive; the bound only matters for a peer
/// holding `max_concurrent_streams` at 0.
#[cfg(any(feature = "h2", feature = "grpc", feature = "xhttp"))]
pub(crate) const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// Validate and normalize an HTTP/2 `:authority` (bracketing bare IPv6
/// literals and rejecting userinfo/path/query/fragment/control injection).
#[cfg(any(feature = "h2", feature = "grpc", feature = "xhttp"))]
pub(crate) fn parse_h2_authority(
    authority: &str,
    layer: &str,
) -> crate::Result<http::uri::Authority> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
    {
        return Err(TransportError::Config(format!(
            "{layer}: invalid request config: invalid authority {authority:?}"
        )));
    }
    let formatted = if !authority.starts_with('[')
        && authority.contains(':')
        && authority.parse::<std::net::Ipv6Addr>().is_ok()
    {
        format!("[{authority}]")
    } else {
        authority.to_string()
    };
    formatted.parse::<http::uri::Authority>().map_err(|e| {
        TransportError::Config(format!(
            "{layer}: invalid request config: invalid authority {authority:?}: {e}"
        ))
    })
}

/// Build an HTTP/2 request URI from validated scheme, authority, and path.
#[cfg(any(feature = "h2", feature = "grpc", feature = "xhttp"))]
pub(crate) fn build_h2_uri(
    scheme: &str,
    authority: &str,
    path: &str,
    layer: &str,
) -> crate::Result<http::Uri> {
    let auth = parse_h2_authority(authority, layer)?;
    if !path.starts_with('/') || path.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#') {
        return Err(TransportError::Config(format!(
            "{layer}: invalid request config: invalid path {path:?}"
        )));
    }
    let pq = path.parse::<http::uri::PathAndQuery>().map_err(|e| {
        TransportError::Config(format!(
            "{layer}: invalid request config: invalid path {path:?}: {e}"
        ))
    })?;
    http::Uri::builder()
        .scheme(scheme)
        .authority(auth)
        .path_and_query(pq)
        .build()
        .map_err(|e| TransportError::Config(format!("{layer}: invalid request config: {e}")))
}

/// New streams stop going to a connection this old (Xray's xmux rotates
/// connections after 30-50 min); streams already on it run to completion.
#[cfg(any(feature = "grpc", feature = "xhttp"))]
const REUSE_MAX_AGE: Duration = Duration::from_secs(30 * 60);

/// The h2 connection driver task, shared by a [`SharedH2`] and the streams
/// opened on it, plus the connection liveness state those streams report.
/// The conn owns the inner stream's fd: once every send/recv ref is gone
/// the driver self-terminates, but only if its closing flush can make
/// progress — so the last owner bounds that wait (issue #669).
#[cfg(any(feature = "grpc", feature = "xhttp"))]
pub(crate) struct ConnDriver {
    handle: Option<tokio::task::JoinHandle<()>>,
    born: Instant,
    /// Monotonic elapsed ms since `born` of the last peer activity seen on any
    /// stream of the connection (`Relaxed` atomic so per-DATA-frame updates do
    /// not contend on a mutex across multiplexed streams). `send_request`
    /// merely queues bytes into a possibly-black-holed socket, so submissions
    /// must not refresh it.
    last_recv_ms: std::sync::atomic::AtomicU64,
    /// A stream ended having seen no response bytes: the connection may
    /// be a corpse whose queued writes reported success, so the next
    /// `alive` check must PING instead of trusting recent submissions.
    suspect: std::sync::atomic::AtomicBool,
}

#[cfg(any(feature = "grpc", feature = "xhttp"))]
impl ConnDriver {
    fn is_finished(&self) -> bool {
        self.handle
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.born.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Stamp confirmed liveness: the peer sent response headers or a DATA
    /// frame. Called from the streams' recv paths (never from submits).
    fn note_recv(&self) {
        self.last_recv_ms
            .store(self.elapsed_ms(), std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(any(feature = "grpc", feature = "xhttp"))]
impl Drop for ConnDriver {
    fn drop(&mut self) {
        let Some(mut driver) = self.handle.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            driver.abort();
            return;
        };
        runtime.spawn(async move {
            if tokio::time::timeout(DRIVER_DRAIN_TIMEOUT, &mut driver)
                .await
                .is_err()
            {
                driver.abort();
                let _ = driver.await;
            }
        });
    }
}

/// One client h2 connection that a multiplexing layer (gRPC, XHTTP) opens
/// every tunnel of a proxy on, as mihomo/Xray clients do — instead of a new
/// TCP + TLS/REALITY session per tunnel.
#[cfg(any(feature = "grpc", feature = "xhttp"))]
#[derive(Clone)]
pub(crate) struct SharedH2 {
    h2: h2::client::SendRequest<Bytes>,
    driver: Arc<ConnDriver>,
    /// Open streams on the connection ([`StreamLease`]s alive, one per actual
    /// h2 request stream), checked atomically against the peer's
    /// `SETTINGS_MAX_CONCURRENT_STREAMS`.
    open: Arc<std::sync::atomic::AtomicUsize>,
    /// Upload headroom reserved by live packet-up tunnels. New normal/packet-up
    /// GETs must leave this many slots free so their upload POSTs cannot be
    /// starved by long-lived GET downlinks consuming the whole limit.
    reserved: Arc<std::sync::atomic::AtomicUsize>,
    /// Serializes lease/reservation increments against the peer's limit.
    /// Drops only free capacity, so they do not need this lock.
    admission: Arc<std::sync::Mutex<()>>,
    /// Signalled whenever a stream or reservation finishes, waking waiters.
    room: Arc<tokio::sync::Notify>,
    ping: Arc<tokio::sync::Mutex<Option<h2::PingPong>>>,
    born: Instant,
}

/// Headroom held by one live packet-up tunnel for its upload POSTs; dropping
/// it releases the reserved slot and wakes admission waiters.
#[cfg(feature = "xhttp")]
pub(crate) struct UploadReservation {
    reserved: Arc<std::sync::atomic::AtomicUsize>,
    admission: Arc<std::sync::Mutex<()>>,
    room: Arc<tokio::sync::Notify>,
}

#[cfg(feature = "xhttp")]
impl Drop for UploadReservation {
    fn drop(&mut self) {
        {
            let _admission = self
                .admission
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.reserved
                .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.room.notify_waiters();
    }
}

/// A stream's hold on a [`SharedH2`] connection: keeps the driver alive,
/// counts as one open h2 stream, and releases a slot waiter on drop.
#[cfg(any(feature = "grpc", feature = "xhttp"))]
pub(crate) struct StreamLease {
    driver: Arc<ConnDriver>,
    open: Arc<std::sync::atomic::AtomicUsize>,
    admission: Arc<std::sync::Mutex<()>>,
    room: Arc<tokio::sync::Notify>,
    /// This stream saw response headers or body. A lease dropped without
    /// it marks the connection [`ConnDriver::suspect`] — an early stream
    /// failure is how a silently-dead connection first shows itself.
    received: std::sync::atomic::AtomicBool,
}

#[cfg(any(feature = "grpc", feature = "xhttp"))]
impl StreamLease {
    /// Record peer activity seen by this stream (response headers or body
    /// bytes): confirms the connection is alive and clears this stream's
    /// early-failure signal.
    pub(crate) fn note_recv(&self) {
        self.received
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.driver.note_recv();
    }

    /// Release a lease whose stream never reached h2 (send-request failure):
    /// it must not mark the connection suspect.
    pub(crate) fn disarm(&self) {
        self.received
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(any(feature = "grpc", feature = "xhttp"))]
impl Drop for StreamLease {
    fn drop(&mut self) {
        {
            let _admission = self
                .admission
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.open.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        }
        if !self.received.load(std::sync::atomic::Ordering::Relaxed) {
            // Early stream failure: the stream ended before any response
            // byte arrived, which is exactly how a corpse connection
            // (queued writes reporting success) first surfaces. Marking
            // the conn suspect makes the next `alive` PING verify it
            // rather than blindly queueing another tunnel on it.
            self.driver
                .suspect
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.room.notify_waiters();
    }
}

/// Disarms a freshly acquired lease unless the request is actually submitted
/// to h2; cancellation or `ready()` failure must not mark the connection
/// suspect even though no stream was ever created.
#[cfg(any(feature = "grpc", feature = "xhttp"))]
pub(crate) struct PendingLease(Option<StreamLease>);

#[cfg(any(feature = "grpc", feature = "xhttp"))]
impl PendingLease {
    pub(crate) fn new(lease: StreamLease) -> Self {
        Self(Some(lease))
    }

    pub(crate) fn take(mut self) -> StreamLease {
        self.0.take().expect("lease taken once")
    }
}

#[cfg(any(feature = "grpc", feature = "xhttp"))]
impl Drop for PendingLease {
    fn drop(&mut self) {
        if let Some(lease) = self.0.take() {
            lease.disarm();
        }
    }
}

#[cfg(any(feature = "grpc", feature = "xhttp"))]
impl SharedH2 {
    /// Spawn the driver for a fresh connection.
    pub(crate) fn spawn<T>(
        h2: h2::client::SendRequest<Bytes>,
        mut conn: h2::client::Connection<T, Bytes>,
    ) -> Self
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let ping = conn.ping_pong();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let born = Instant::now();
        Self {
            h2,
            driver: Arc::new(ConnDriver {
                handle: Some(driver),
                born,
                // The just-completed handshake (peer SETTINGS) already
                // proved the connection live.
                last_recv_ms: std::sync::atomic::AtomicU64::new(0),
                suspect: std::sync::atomic::AtomicBool::new(false),
            }),
            open: Arc::default(),
            reserved: Arc::default(),
            admission: Arc::new(std::sync::Mutex::new(())),
            room: Arc::new(tokio::sync::Notify::new()),
            ping: Arc::new(tokio::sync::Mutex::new(ping)),
            born,
        }
    }

    fn new_lease(&self) -> StreamLease {
        StreamLease {
            driver: Arc::clone(&self.driver),
            open: Arc::clone(&self.open),
            admission: Arc::clone(&self.admission),
            room: Arc::clone(&self.room),
            received: std::sync::atomic::AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn open_count(&self) -> usize {
        self.open.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn is_suspect(&self) -> bool {
        self.driver
            .suspect
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Atomically reserve `n` h2 stream slots. `use_reserved` lets packet-up
    /// uploads consume the upload headroom; normal streams and packet-up GETs
    /// must leave reserved headroom free.
    fn try_lease_many(&self, n: usize, use_reserved: bool) -> Option<Vec<StreamLease>> {
        let _admission = self
            .admission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let max = self.h2.current_max_send_streams();
        let open = self.open.load(std::sync::atomic::Ordering::Relaxed);
        let reserved = if use_reserved {
            0
        } else {
            self.reserved.load(std::sync::atomic::Ordering::Relaxed)
        };
        let needed = open.checked_add(reserved)?.checked_add(n)?;
        if needed > max {
            return None;
        }
        self.open.fetch_add(n, std::sync::atomic::Ordering::AcqRel);
        Some((0..n).map(|_| self.new_lease()).collect())
    }

    /// Reserve `n` stream slots. `wait` controls whether a saturated connection
    /// waits for room; `timeout` optionally bounds that wait (without it, only
    /// the caller's cancellation ends the wait).
    async fn acquire_slots(
        &self,
        n: usize,
        wait: bool,
        use_reserved: bool,
        timeout: Option<Duration>,
        tag: fn(String) -> TransportError,
    ) -> Result<Vec<StreamLease>, TransportError> {
        if let Some(leases) = self.try_lease_many(n, use_reserved) {
            return Ok(leases);
        }
        if !wait {
            return Err(tag("connection full".into()));
        }
        if self.h2.current_max_send_streams() < n {
            let max = self.h2.current_max_send_streams();
            return Err(tag(format!(
                "peer SETTINGS_MAX_CONCURRENT_STREAMS ({max}) cannot fit {n} concurrent streams"
            )));
        }
        let wait_for_room = async {
            loop {
                let notified = self.room.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(leases) = self.try_lease_many(n, use_reserved) {
                    return leases;
                }
                // Peer SETTINGS can raise MAX_CONCURRENT_STREAMS without a
                // local lease dropping; wake periodically to re-check.
                let _ = tokio::time::timeout(Duration::from_millis(50), notified).await;
            }
        };
        match timeout {
            Some(timeout) => tokio::time::timeout(timeout, wait_for_room)
                .await
                .map_err(|_| tag("timed out waiting for a stream slot".into())),
            None => Ok(wait_for_room.await),
        }
    }

    /// Wait for one PING/PONG round-trip so the peer's initial SETTINGS frame
    /// has been processed (frames on the connection are ordered) and
    /// `current_max_send_streams()` reflects the server's real limit before
    /// the first XHTTP split-mode reservation is checked.
    #[cfg(feature = "xhttp")]
    pub(crate) async fn wait_ready(
        &self,
        tag: fn(String) -> TransportError,
    ) -> Result<(), TransportError> {
        let mut ping = self.ping.lock().await;
        let Some(ping) = ping.as_mut() else {
            return Ok(());
        };
        match tokio::time::timeout(OPEN_TIMEOUT, ping.ping(h2::Ping::opaque())).await {
            Ok(Ok(_)) => {
                self.driver.note_recv();
                Ok(())
            }
            Ok(Err(error)) => Err(h2_to_transport(error, tag)),
            Err(_) => Err(tag("timed out waiting for initial SETTINGS".into())),
        }
    }

    /// Reserve normal stream slots (respecting packet-up upload headroom).
    #[cfg(feature = "xhttp")]
    pub(crate) async fn acquire_stream_leases(
        &self,
        n: usize,
        wait: bool,
        tag: fn(String) -> TransportError,
    ) -> Result<Vec<StreamLease>, TransportError> {
        self.acquire_slots(n, wait, false, Some(OPEN_TIMEOUT), tag)
            .await
    }

    /// Reserve one GET slot plus one upload headroom slot for a packet-up
    /// tunnel. Fails fast when the peer's limit cannot fit both.
    #[cfg(feature = "xhttp")]
    pub(crate) async fn acquire_packet_up_lease(
        &self,
        wait: bool,
        tag: fn(String) -> TransportError,
    ) -> Result<(StreamLease, UploadReservation), TransportError> {
        let try_packet_up = || {
            let _admission = self
                .admission
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let max = self.h2.current_max_send_streams();
            let open = self.open.load(std::sync::atomic::Ordering::Relaxed);
            let reserved = self.reserved.load(std::sync::atomic::Ordering::Relaxed);
            if open.checked_add(reserved)?.checked_add(2)? > max {
                return None;
            }
            self.open.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.reserved
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            Some((
                self.new_lease(),
                UploadReservation {
                    reserved: Arc::clone(&self.reserved),
                    admission: Arc::clone(&self.admission),
                    room: Arc::clone(&self.room),
                },
            ))
        };
        if let Some(pair) = try_packet_up() {
            return Ok(pair);
        }
        if !wait {
            return Err(tag("connection full".into()));
        }
        if self.h2.current_max_send_streams() < 2 {
            let max = self.h2.current_max_send_streams();
            return Err(tag(format!(
                "peer SETTINGS_MAX_CONCURRENT_STREAMS ({max}) cannot fit xhttp packet-up (requires 2 concurrent streams)"
            )));
        }
        let wait_for_room = async {
            loop {
                let notified = self.room.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(pair) = try_packet_up() {
                    return pair;
                }
                // Peer SETTINGS can raise MAX_CONCURRENT_STREAMS without a
                // local lease dropping; wake periodically to re-check.
                let _ = tokio::time::timeout(Duration::from_millis(50), notified).await;
            }
        };
        tokio::time::timeout(OPEN_TIMEOUT, wait_for_room)
            .await
            .map_err(|_| tag("timed out waiting for a stream slot".into()))
    }

    /// Open a request stream and return its stream lease with it. `wait`
    /// bounds slot and send readiness by [`OPEN_TIMEOUT`]; otherwise by
    /// [`REUSE_READY_TIMEOUT`] so a saturated connection is replaced.
    /// `end_stream` finishes the request body immediately (bodyless GET).
    pub(crate) async fn send_request(
        &self,
        request: http::Request<()>,
        wait: bool,
        end_stream: bool,
        tag: fn(String) -> TransportError,
    ) -> Result<
        (
            h2::client::ResponseFuture,
            h2::SendStream<Bytes>,
            StreamLease,
        ),
        TransportError,
    > {
        let mut leases = self
            .acquire_slots(1, wait, false, Some(OPEN_TIMEOUT), tag)
            .await?;
        let lease = leases.pop().expect("one stream lease");
        self.send_request_with_lease(request, wait, end_stream, lease, tag)
            .await
    }

    /// Open a packet-up upload POST stream using the tunnel's reserved
    /// headroom (existing uploads may use capacity beyond the reservations).
    #[cfg(feature = "xhttp")]
    pub(crate) async fn send_packet_request(
        &self,
        request: http::Request<()>,
        wait: bool,
        end_stream: bool,
        tag: fn(String) -> TransportError,
    ) -> Result<
        (
            h2::client::ResponseFuture,
            h2::SendStream<Bytes>,
            StreamLease,
        ),
        TransportError,
    > {
        let mut leases = self.acquire_slots(1, wait, true, None, tag).await?;
        let lease = leases.pop().expect("one stream lease");
        self.send_request_with_lease(request, wait, end_stream, lease, tag)
            .await
    }

    /// Submit `request` using a lease reserved by the caller. A failure before
    /// the request reaches h2 disarms the lease so it cannot mark the
    /// connection suspect.
    pub(crate) async fn send_request_with_lease(
        &self,
        request: http::Request<()>,
        wait: bool,
        end_stream: bool,
        lease: StreamLease,
        tag: fn(String) -> TransportError,
    ) -> Result<
        (
            h2::client::ResponseFuture,
            h2::SendStream<Bytes>,
            StreamLease,
        ),
        TransportError,
    > {
        let lease = PendingLease::new(lease);
        let ready = self.h2.clone().ready();
        let (timeout, timeout_msg) = if wait {
            (
                OPEN_TIMEOUT,
                "timed out waiting for send readiness".to_string(),
            )
        } else {
            (REUSE_READY_TIMEOUT, "connection busy".to_string())
        };
        let mut h2 = match tokio::time::timeout(timeout, ready).await {
            Ok(Ok(h2)) => h2,
            Ok(Err(e)) => return Err(h2_to_transport(e, tag)),
            Err(_) => return Err(tag(timeout_msg)),
        };
        match h2.send_request(request, end_stream) {
            Ok((response, send)) => Ok((response, send, lease.take())),
            Err(e) => Err(h2_to_transport(e, tag)),
        }
    }

    /// False when the connection ended, is too old to take new streams, or
    /// — silent on the receive side for a while — does not answer a PING
    /// in time.
    async fn alive(&self) -> bool {
        if self.driver.is_finished() || self.born.elapsed() > REUSE_MAX_AGE {
            return false;
        }
        // Liveness must be proven by the peer, not by submissions: a
        // corpse connection still accepts `send_request`s, so only a
        // receive-silent stretch — or a stream that dropped unanswered —
        // earns the PING probe below.
        let last_ms = self
            .driver
            .last_recv_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        let silent = Duration::from_millis(self.driver.elapsed_ms().saturating_sub(last_ms));
        let suspect = self
            .driver
            .suspect
            .swap(false, std::sync::atomic::Ordering::Relaxed);
        if silent < REUSE_IDLE_PING && !suspect {
            return true;
        }
        let mut ping = self.ping.lock().await;
        let Some(ping) = ping.as_mut() else {
            return true;
        };
        match tokio::time::timeout(REUSE_READY_TIMEOUT, ping.ping(h2::Ping::opaque())).await {
            Ok(Ok(_)) => {
                // The pong is itself received bytes — restart the
                // silence clock so the next check does not re-ping.
                self.driver.note_recv();
                true
            }
            // A timed-out ping leaves PingPong at PENDING_PONG, so later
            // probes fail fast; `SharedH2Slot::live` then forgets this
            // session outright, so `live` returns None rather than
            // re-pinging a dead conn.
            _ => false,
        }
    }
}

/// The shared connection and the generation it was stored under; `None`
/// when empty or superseded by `clear`. One mutex covers both, so the
/// bump in `clear` and the slot write are a single atomic step.
#[cfg(any(feature = "grpc", feature = "xhttp"))]
#[derive(Default)]
struct SharedH2SlotState {
    session: Option<(SharedH2, u64)>,
    /// Bumped by `SharedH2Slot::clear` (`Transport::reset`, issue #695):
    /// a dial that straddles a reset predates the flush, so `set`
    /// discards it (`MuxClient`'s `generation` does the same).
    generation: u64,
}

/// The connection a layer currently shares (the last one it opened),
/// behind a generation counter and a single-flight dial gate.
#[cfg(any(feature = "grpc", feature = "xhttp"))]
#[derive(Default)]
pub(crate) struct SharedH2Slot {
    state: std::sync::Mutex<SharedH2SlotState>,
    /// Serializes `connect_shared` slot misses so two concurrent misses
    /// do not each dial and `set` last-writer-wins (orphaning a conn).
    /// Held across the dial, so it must be a tokio Mutex; the plain
    /// `connect` path never touches it.
    pub(crate) dial: tokio::sync::Mutex<()>,
}

#[cfg(any(feature = "grpc", feature = "xhttp"))]
impl SharedH2Slot {
    /// The shared connection if it is still usable; a dead one is dropped.
    pub(crate) async fn live(&self) -> Option<SharedH2> {
        let session = {
            let mut state = self.state.lock().ok()?;
            let live = match &state.session {
                // A stored generation older than the current one predates
                // a `clear`: the connection is pre-flush and never offered.
                Some((session, gen)) if *gen == state.generation => Some(session.clone()),
                _ => None,
            };
            if live.is_none() {
                state.session = None;
            }
            live?
        };
        if session.alive().await {
            Some(session)
        } else {
            self.forget(&session);
            None
        }
    }

    /// The value a dial passes back to [`Self::set`] so a `clear` landing
    /// mid-dial makes the store a no-op.
    pub(crate) fn generation(&self) -> Option<u64> {
        self.state.lock().ok().map(|state| state.generation)
    }

    /// Offer `session` for [`Self::live`]; discarded when `generation` has
    /// moved on, i.e. `reset` ran during the dial — a straddling
    /// connection predates the flush (issue #695) and is never stored.
    pub(crate) fn set(&self, session: SharedH2, generation: u64) {
        if let Ok(mut state) = self.state.lock() {
            if generation == state.generation {
                state.session = Some((session, generation));
            }
        }
    }

    /// Drop the shared connection (streams open on it keep it alive) and
    /// invalidate any dial still in flight — its `set` sees the bumped
    /// generation and discards.
    pub(crate) fn clear(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.generation += 1;
            state.session = None;
        }
    }

    /// Drop the shared connection if it is still `stale`.
    pub(crate) fn forget(&self, stale: &SharedH2) {
        if let Ok(mut state) = self.state.lock() {
            if state
                .session
                .as_ref()
                .is_some_and(|(s, _)| Arc::ptr_eq(&s.driver, &stale.driver))
            {
                state.session = None;
            }
        }
    }
}

struct H2ReadState {
    recv: Option<RecvState>,
    read_buf: Bytes,
    pending_read_err: Option<io::Error>,
    remote_no_error_is_eof: bool,
}

impl H2ReadState {
    fn new(recv: RecvState) -> Self {
        Self {
            recv: Some(recv),
            read_buf: Bytes::new(),
            pending_read_err: None,
            remote_no_error_is_eof: false,
        }
    }

    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        #[cfg(feature = "xhttp")] shared_driver: Option<&StreamLease>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let filled_before = buf.filled().len();
        if !self.read_buf.is_empty() {
            let count = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..count]);
            let _ = self.read_buf.split_to(count);
            if buf.remaining() == 0 || self.pending_read_err.is_some() {
                return Poll::Ready(Ok(()));
            }
        } else if let Some(err) = self.pending_read_err.take() {
            return Poll::Ready(Err(err));
        }

        let Some(recv) = self.recv.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        #[cfg(feature = "xhttp")]
        let awaiting_headers = recv.stream().is_none();
        match recv.poll_ready(cx) {
            Poll::Pending => {
                return if buf.filled().len() > filled_before {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                };
            }
            Poll::Ready(Err(error)) => {
                return if buf.filled().len() > filled_before {
                    self.pending_read_err = Some(error);
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(error))
                };
            }
            Poll::Ready(Ok(())) =>
            {
                #[cfg(feature = "xhttp")]
                if awaiting_headers {
                    if let Some(lease) = shared_driver {
                        lease.note_recv();
                    }
                }
            }
        }

        let recv_stream = recv.stream().expect("poll_ready resolved Ok");
        let mut released = 0usize;
        let mut reached_eof = false;
        let mut finish = None;
        while buf.remaining() > 0 {
            match recv_stream.poll_data(cx) {
                Poll::Pending => break,
                Poll::Ready(None) => {
                    reached_eof = true;
                    finish = Some(Ok(()));
                    break;
                }
                Poll::Ready(Some(Err(error))) => {
                    if self.remote_no_error_is_eof
                        && error.is_reset()
                        && error.is_remote()
                        && error.reason() == Some(h2::Reason::NO_ERROR)
                    {
                        reached_eof = true;
                        finish = Some(Ok(()));
                    } else if buf.filled().len() > filled_before {
                        self.pending_read_err = Some(h2_to_io(error));
                        finish = Some(Ok(()));
                    } else {
                        finish = Some(Err(h2_to_io(error)));
                    }
                    break;
                }
                Poll::Ready(Some(Ok(mut bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    released += bytes.len();
                    let take = bytes.len().min(buf.remaining());
                    buf.put_slice(&bytes[..take]);
                    if take < bytes.len() {
                        let _ = bytes.split_to(take);
                        self.read_buf = bytes;
                        break;
                    }
                }
            }
        }
        if released > 0 {
            let _ = recv_stream.flow_control().release_capacity(released);
            #[cfg(feature = "xhttp")]
            if let Some(lease) = shared_driver {
                lease.note_recv();
            }
        }
        if reached_eof {
            self.recv = None;
        }
        if let Some(res) = finish {
            return Poll::Ready(res);
        }
        if buf.filled().len() > filled_before {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

pub(crate) struct H2WriteState {
    send: h2::SendStream<Bytes>,
    pub(crate) pending_write: Option<Bytes>,
    wb_reserved: usize,
    eos_sent: bool,
}

impl H2WriteState {
    pub(crate) fn new(send: h2::SendStream<Bytes>) -> Self {
        Self {
            send,
            pending_write: None,
            wb_reserved: 0,
            eos_sent: false,
        }
    }

    #[cfg(feature = "xhttp")]
    pub(crate) fn eos_sent(&self) -> bool {
        self.eos_sent
    }

    pub(crate) fn close_result(&mut self) -> io::Result<()> {
        if self.eos_sent {
            return Ok(());
        }
        self.eos_sent = true;
        if self.wb_reserved > 0 {
            self.wb_reserved = 0;
            self.send.reserve_capacity(0);
        }
        let data = self.pending_write.take().unwrap_or_default();
        self.send.send_data(data, true).map_err(h2_to_io)
    }

    pub(crate) fn best_effort_eos(&mut self) {
        let _ = self.close_result();
    }

    #[cfg(feature = "xhttp")]
    pub(crate) fn abort(&mut self) {
        if self.eos_sent {
            return;
        }
        self.eos_sent = true;
        self.wb_reserved = 0;
        self.pending_write = None;
        self.send.send_reset(h2::Reason::CANCEL);
    }

    fn poll_drain_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_write.is_some() {
            match poll_send_capacity(&mut self.send, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2: send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(error))) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(h2_to_io(error)));
                }
                Poll::Ready(Some(Ok(capacity))) => {
                    let mut data = self.pending_write.take().expect("checked Some");
                    let allowed = capacity.min(data.len());
                    if allowed == 0 {
                        self.pending_write = Some(data);
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let chunk = data.split_to(allowed);
                    if !data.is_empty() {
                        self.pending_write = Some(data);
                    }
                    self.send.send_data(chunk, false).map_err(h2_to_io)?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn poll_write_bytes(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        if self.eos_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2: send stream closed",
            )));
        }
        if self.pending_write.is_some() {
            std::task::ready!(self.poll_drain_pending_write(cx))?;
        }
        let Some(len) = bytes.as_ref().map(BytesMut::len) else {
            return Poll::Ready(Ok(()));
        };
        if len == 0 {
            *bytes = None;
            return Poll::Ready(Ok(()));
        }
        let want = len.min(WRITE_STASH_CAP);
        if self.wb_reserved != want {
            self.send.reserve_capacity(want);
            self.wb_reserved = want;
        }
        match poll_send_capacity(&mut self.send, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.wb_reserved = 0;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2: send stream closed",
                )))
            }
            Poll::Ready(Some(Err(error))) => {
                self.wb_reserved = 0;
                Poll::Ready(Err(h2_to_io(error)))
            }
            Poll::Ready(Some(Ok(capacity))) => {
                let allowed = capacity.min(want);
                if allowed == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.wb_reserved = 0;
                let full = allowed == len;
                let chunk = if full {
                    bytes.take().expect("checked Some").freeze()
                } else {
                    bytes
                        .as_mut()
                        .expect("checked Some")
                        .split_to(allowed)
                        .freeze()
                };
                self.send.send_data(chunk, false).map_err(h2_to_io)?;
                if !full {
                    self.send.reserve_capacity(0);
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    #[cfg(feature = "xhttp")]
    pub(crate) fn poll_send_slice_eos(
        &mut self,
        cx: &mut Context<'_>,
        body: &[u8],
        offset: &mut usize,
    ) -> Poll<io::Result<()>> {
        if self.eos_sent {
            return Poll::Ready(Ok(()));
        }
        while *offset < body.len() {
            let rem = body.len() - *offset;
            let want = rem.min(WRITE_STASH_CAP);
            if self.wb_reserved != want {
                self.send.reserve_capacity(want);
                self.wb_reserved = want;
            }
            match poll_send_capacity(&mut self.send, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.wb_reserved = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2: send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(error))) => {
                    self.wb_reserved = 0;
                    return Poll::Ready(Err(h2_to_io(error)));
                }
                Poll::Ready(Some(Ok(capacity))) => {
                    let allowed = capacity.min(want);
                    if allowed == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    self.wb_reserved = 0;
                    let chunk = Bytes::copy_from_slice(&body[*offset..*offset + allowed]);
                    *offset += allowed;
                    let is_eos = *offset == body.len();
                    if is_eos {
                        self.eos_sent = true;
                    }
                    self.send.send_data(chunk, is_eos).map_err(h2_to_io)?;
                }
            }
        }
        if !self.eos_sent {
            self.eos_sent = true;
            self.send.send_data(Bytes::new(), true).map_err(h2_to_io)?;
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.eos_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2: send stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(data) = &self.pending_write {
            if buf.len() < data.len() || &buf[..data.len()] != data.as_ref() {
                self.send.reserve_capacity(0);
                self.pending_write = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "h2: write buffer changed after Pending; \
                     AsyncWrite requires retrying with the same buffer",
                )));
            }
        } else {
            let stash_len = buf.len().min(WRITE_STASH_CAP);
            let data = Bytes::copy_from_slice(&buf[..stash_len]);
            self.wb_reserved = 0;
            self.send.reserve_capacity(data.len());
            self.pending_write = Some(data);
        }
        match poll_send_capacity(&mut self.send, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.pending_write = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2: send stream closed",
                )))
            }
            Poll::Ready(Some(Err(error))) => {
                self.pending_write = None;
                Poll::Ready(Err(h2_to_io(error)))
            }
            Poll::Ready(Some(Ok(capacity))) => {
                let data = self.pending_write.take().expect("set above");
                let allowed = capacity.min(data.len());
                if allowed == 0 {
                    debug_assert!(allowed > 0, "h2: zero capacity grant with pending data");
                    self.pending_write = Some(data);
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let chunk = data.slice(..allowed);
                if let Err(error) = self.send.send_data(chunk, false) {
                    return Poll::Ready(Err(h2_to_io(error)));
                }
                if allowed < data.len() {
                    self.send.reserve_capacity(0);
                }
                Poll::Ready(Ok(allowed))
            }
        }
    }
}

fn teardown_h2_stream(
    recv: Option<RecvState>,
    conn_driver: Option<tokio::task::JoinHandle<()>>,
    #[cfg(feature = "xhttp")] shared_driver: Option<Arc<StreamLease>>,
) {
    #[cfg(feature = "xhttp")]
    if let Some(shared) = shared_driver {
        if let (Some(recv), Ok(runtime)) = (recv, tokio::runtime::Handle::try_current()) {
            runtime.spawn(async move {
                let _ = tokio::time::timeout(DRIVER_DRAIN_TIMEOUT, recv.drain()).await;
                drop(shared);
            });
        }
        return;
    }
    let Some(mut driver) = conn_driver else {
        return;
    };
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        driver.abort();
        return;
    };
    runtime.spawn(async move {
        let finish = async {
            let drain = async {
                if let Some(recv) = recv {
                    let _ = recv.drain().await;
                }
            };
            let _ = tokio::join!(drain, &mut driver);
        };
        if tokio::time::timeout(DRIVER_DRAIN_TIMEOUT, finish)
            .await
            .is_err()
        {
            driver.abort();
            let _ = driver.await;
        }
    });
}

/// Raw bidirectional bytes over one HTTP/2 request/response pair.
pub struct H2Stream {
    read: H2ReadState,
    write: Option<H2WriteState>,
    conn_driver: Option<tokio::task::JoinHandle<()>>,
    #[cfg(feature = "xhttp")]
    shared_driver: Option<Arc<StreamLease>>,
}

fn h2_is_instance(any: &dyn std::any::Any) -> bool {
    any.is::<H2Stream>()
}

fn h2_poll_write_bytes(
    any: &mut dyn std::any::Any,
    cx: &mut Context<'_>,
    bytes: &mut Option<BytesMut>,
) -> Poll<io::Result<()>> {
    any.downcast_mut::<H2Stream>()
        .expect("type checked above")
        .poll_write_bytes(cx, bytes)
}

fn h2_into_split(stream: Box<dyn crate::Stream>) -> crate::SplitStream {
    <dyn crate::Stream>::into_any(stream)
        .downcast::<H2Stream>()
        .expect("type checked above")
        .into_split()
}

impl H2Stream {
    pub fn new(send: h2::SendStream<Bytes>, recv: RecvState) -> Self {
        crate::register_h2_stream_hooks(crate::DynamicStreamHooks {
            is_instance: h2_is_instance,
            poll_write_bytes: h2_poll_write_bytes,
            into_split: h2_into_split,
        });
        Self {
            read: H2ReadState::new(recv),
            write: Some(H2WriteState::new(send)),
            conn_driver: None,
            #[cfg(feature = "xhttp")]
            shared_driver: None,
        }
    }

    /// Keep a shared connection alive while this stream lives; on drop the
    /// response is drained (bounded) so its flow-control window returns to
    /// the connection the other streams keep using.
    #[cfg(feature = "xhttp")]
    pub(crate) fn with_shared_driver(mut self, driver: StreamLease) -> Self {
        self.shared_driver = Some(Arc::new(driver));
        self
    }

    pub fn with_conn_driver(mut self, driver: tokio::task::JoinHandle<()>) -> Self {
        self.conn_driver = Some(driver);
        self
    }

    pub fn with_remote_no_error_eof(mut self) -> Self {
        self.read.remote_no_error_is_eof = true;
        self
    }

    /// Immediately reset the HTTP/2 stream with `RST_STREAM(CANCEL)` and
    /// release any shared stream lease without spawning a drain task.
    #[cfg(feature = "xhttp")]
    pub(crate) fn cancel(&mut self) {
        if let Some(write) = &mut self.write {
            write.eos_sent = true;
            write.wb_reserved = 0;
            write.pending_write = None;
            write.send.send_reset(h2::Reason::CANCEL);
        }
        self.read.read_buf = Bytes::new();
        self.read.pending_read_err = None;
        self.read.recv = None;
        self.shared_driver = None;
    }

    pub(crate) fn poll_write_bytes(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.write
            .as_mut()
            .expect("write state present")
            .poll_write_bytes(cx, bytes)
    }

    pub(crate) fn into_split(mut self) -> crate::SplitStream {
        let read = std::mem::replace(
            &mut self.read,
            H2ReadState {
                recv: None,
                read_buf: Bytes::new(),
                pending_read_err: None,
                remote_no_error_is_eof: false,
            },
        );
        let write = self.write.take().expect("write state present");
        let conn_driver = self.conn_driver.take();
        #[cfg(feature = "xhttp")]
        let shared_driver = self.shared_driver.take();
        #[cfg(feature = "xhttp")]
        let read_lease = shared_driver.clone();

        let teardown = Arc::new(H2Teardown {
            recv: std::sync::Mutex::new(None),
            conn_driver: std::sync::Mutex::new(conn_driver),
            #[cfg(feature = "xhttp")]
            shared_driver: std::sync::Mutex::new(shared_driver),
        });
        (
            Box::new(H2ReadHalf {
                read,
                #[cfg(feature = "xhttp")]
                shared_driver: read_lease,
                teardown: Arc::clone(&teardown),
            }),
            Box::new(H2WriteHalf { write, teardown }),
        )
    }
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        if let Some(write) = &mut self.write {
            write.best_effort_eos();
        }
        teardown_h2_stream(
            self.read.recv.take(),
            self.conn_driver.take(),
            #[cfg(feature = "xhttp")]
            self.shared_driver.take(),
        );
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(
            cx,
            buf,
            #[cfg(feature = "xhttp")]
            this.shared_driver.as_deref(),
        )
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .write
            .as_mut()
            .expect("write state present")
            .poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .write
            .as_mut()
            .expect("write state present")
            .best_effort_eos();
        Poll::Ready(Ok(()))
    }
}

impl Unpin for H2Stream {}

struct H2Teardown {
    recv: std::sync::Mutex<Option<RecvState>>,
    conn_driver: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    #[cfg(feature = "xhttp")]
    shared_driver: std::sync::Mutex<Option<Arc<StreamLease>>>,
}

impl Drop for H2Teardown {
    fn drop(&mut self) {
        let recv = self
            .recv
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let conn_driver = self
            .conn_driver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        #[cfg(feature = "xhttp")]
        let shared_driver = self
            .shared_driver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        teardown_h2_stream(
            recv,
            conn_driver,
            #[cfg(feature = "xhttp")]
            shared_driver,
        );
    }
}

struct H2ReadHalf {
    read: H2ReadState,
    #[cfg(feature = "xhttp")]
    shared_driver: Option<Arc<StreamLease>>,
    teardown: Arc<H2Teardown>,
}

impl AsyncRead for H2ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(
            cx,
            buf,
            #[cfg(feature = "xhttp")]
            this.shared_driver.as_deref(),
        )
    }
}

impl Drop for H2ReadHalf {
    fn drop(&mut self) {
        #[cfg(feature = "xhttp")]
        {
            self.shared_driver = None;
        }
        if let Some(recv) = self.read.recv.take() {
            *self
                .teardown
                .recv
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(recv);
        }
    }
}

struct H2WriteHalf {
    write: H2WriteState,
    #[allow(
        dead_code,
        reason = "retains shared stream teardown until both halves drop"
    )]
    teardown: Arc<H2Teardown>,
}

impl AsyncWrite for H2WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().write.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().write.best_effort_eos();
        Poll::Ready(Ok(()))
    }
}

impl crate::SplitStreamWrite for H2WriteHalf {
    fn supports_write_bytes(&self) -> bool {
        true
    }

    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().write.poll_write_bytes(cx, bytes)
    }
}

impl Drop for H2WriteHalf {
    fn drop(&mut self) {
        self.write.best_effort_eos();
    }
}

/// Stalled-h2-server harness shared with the `h2_test` integration suite
/// (single source in `tests/support/h2_stalled.rs`, see its module docs).
#[cfg(test)]
#[path = "../tests/support/h2_stalled.rs"]
mod h2_stalled;

#[cfg(test)]
mod tests {
    use super::h2_stalled::{stalled_h2_parts, STALLED_PAYLOAD_LEN};
    use super::*;
    use std::future::poll_fn;
    use tokio::io::AsyncWriteExt as _;

    async fn stalled_h2_stream() -> (H2Stream, tokio::task::JoinHandle<()>) {
        let (send_stream, response, server) = stalled_h2_parts().await;
        (H2Stream::new(send_stream, RecvState::new(response)), server)
    }

    /// Poll `poll_write` exactly once, surfacing `Pending` as `None` instead
    /// of parking the test.
    async fn poll_write_once(stream: &mut H2Stream, buf: &[u8]) -> Option<io::Result<usize>> {
        poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut *stream).poll_write(cx, buf) {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await
    }

    /// Issue #423: `pending_write` must not survive a partial
    /// `Ready(Ok(n))`.  After a short write the caller may legally submit a
    /// *different* buffer; the changed-buffer guard applies only to retries
    /// after `Pending`.
    #[tokio::test]
    async fn partial_write_then_different_buffer_is_accepted() {
        let (mut stream, _server) = stalled_h2_stream().await;
        let payload = vec![b'a'; STALLED_PAYLOAD_LEN];

        // Drive the first logical write to its first Ready(Ok(n)).  The send
        // window (at most 64 KiB) cannot cover the payload, so the write is
        // necessarily partial.  Deadline-bounded so a regression that never
        // yields Ready fails with a diagnostic instead of hanging CI.
        let sent = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match poll_write_once(&mut stream, &payload).await {
                    // Capacity not assigned yet — let the connection task run.
                    None => tokio::task::yield_now().await,
                    Some(Ok(n)) => break n,
                    Some(Err(error)) => panic!("unexpected write error: {error}"),
                }
            }
        })
        .await
        .expect("first write must reach Ready(Ok(n)) once capacity is assigned");
        assert!(sent < payload.len(), "expected a partial write");

        // Submit a buffer with different contents.  Before the fix this
        // tripped the identity guard and failed with InvalidInput; it must
        // be treated as a fresh logical write.
        let decoy = vec![b'b'; 64 * 1024];
        loop {
            match poll_write_once(&mut stream, &decoy).await {
                // Parked on flow control — expected once the window is gone.
                None => break,
                Some(Ok(n)) => {
                    assert!(n > 0, "poll_write must not return Ok(0) for data");
                }
                Some(Err(error)) => {
                    panic!("a different buffer after a partial write must be accepted: {error}")
                }
            }
        }
    }

    /// The stash is capped at [`WRITE_STASH_CAP`], so a parked large write
    /// retried with the same *full* remainder (longer than the stash) must
    /// keep parking: the changed-buffer guard compares the stash against
    /// the retry buffer's prefix of the stash's length, not the whole
    /// buffer.  Before the cap the two were always the same length, so an
    /// exact comparison sufficed; with the cap an exact comparison would
    /// falsely reject every `write_all` resubmission of a > 64 KiB buffer.
    #[tokio::test]
    async fn capped_stash_accepts_same_full_buffer_retry() {
        let (mut stream, _server) = stalled_h2_stream().await;
        let payload = vec![b'a'; STALLED_PAYLOAD_LEN];

        // Exhaust the send window (at most 65535 bytes accepted), leaving a
        // remainder strictly longer than WRITE_STASH_CAP parked in
        // pending_write as a capped prefix.  A poll is treated as parked
        // only after several consecutive Pendings with yields in between,
        // so a capacity grant split across connection-task runs cannot
        // race the assertions below.
        let sent = tokio::time::timeout(Duration::from_secs(5), async {
            let mut sent = 0usize;
            let mut idle_polls = 0usize;
            loop {
                match poll_write_once(&mut stream, &payload[sent..]).await {
                    None => {
                        idle_polls += 1;
                        if sent > 0 && idle_polls >= 3 {
                            break sent;
                        }
                        tokio::task::yield_now().await;
                    }
                    Some(Ok(n)) => {
                        sent += n;
                        idle_polls = 0;
                    }
                    Some(Err(error)) => panic!("unexpected write error: {error}"),
                }
            }
        })
        .await
        .expect("the stalled window must park the write, not spin forever");
        let remainder = &payload[sent..];
        assert!(
            remainder.len() > WRITE_STASH_CAP,
            "setup: the parked remainder must exceed the stash cap"
        );

        // Contract-abiding retry with the same (uncapped) remainder: must
        // stay Pending, never trip the changed-buffer guard.
        for _ in 0..3 {
            let polled = poll_write_once(&mut stream, remainder).await;
            assert!(
                polled.is_none(),
                "same-buffer retry of a capped stash must stay Pending, got {polled:?}"
            );
        }
    }

    /// A large write against a peer with plenty of window is accepted in
    /// at most [`WRITE_STASH_CAP`]-byte chunks per poll, so `write_all`
    /// resubmissions copy bounded chunks instead of re-copying the whole
    /// shrinking remainder each time.
    #[tokio::test]
    async fn large_write_accepts_at_most_stash_cap_per_poll() {
        const PAYLOAD_LEN: usize = 1024 * 1024;

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);

        // Server with windows large enough to cover the whole payload, so
        // only the stash cap can bound a single accept.  It drains the
        // request body while keeping the connection driven.
        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .initial_window_size(2 * 1024 * 1024)
                .initial_connection_window_size(2 * 1024 * 1024)
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("server handshake");
            let (request, respond) = connection
                .accept()
                .await
                .expect("one request")
                .expect("accept ok");
            let mut body = request.into_body();
            let drain = async {
                let mut total = 0usize;
                while let Some(data) = body.data().await {
                    let bytes = data.expect("body data");
                    total += bytes.len();
                    let _ = body.flow_control().release_capacity(bytes.len());
                }
                total
            };
            let drive = async {
                while connection.accept().await.is_some() {}
                std::future::pending::<()>().await;
            };
            let total = tokio::select! {
                total = drain => total,
                () = drive => unreachable!("drive never resolves"),
            };
            assert_eq!(total, PAYLOAD_LEN, "server must receive every byte");
            drop(respond); // kept alive until here so the stream is not reset
        });

        let (send_request, connection) = h2::client::handshake(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost")
            .body(())
            .expect("static request");
        let mut send_request = send_request.ready().await.expect("send_request ready");
        let (response, send_stream) = send_request
            .send_request(request, false)
            .expect("send_request");
        let mut stream = H2Stream::new(send_stream, RecvState::new(response));

        let payload = vec![b'z'; PAYLOAD_LEN];
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut sent = 0usize;
            while sent < payload.len() {
                match poll_write_once(&mut stream, &payload[sent..]).await {
                    None => tokio::task::yield_now().await,
                    Some(Ok(n)) => {
                        assert!(
                            n <= WRITE_STASH_CAP,
                            "a single poll accepted {n} bytes, more than the stash cap"
                        );
                        sent += n;
                    }
                    Some(Err(error)) => panic!("unexpected write error: {error}"),
                }
            }
        })
        .await
        .expect("the whole payload must be accepted against an open window");

        // Half-close so the server's body drain sees end-of-stream.
        poll_fn(|cx| Pin::new(&mut stream).poll_shutdown(cx))
            .await
            .expect("shutdown");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server must finish draining")
            .expect("server task");
    }

    /// Open one client stream against a server that accepts the request,
    /// responds 200, and then *hoards* request-body flow-control capacity:
    /// it consumes DATA frames without releasing the receive window until
    /// the returned release sender fires, after which it drains the body to
    /// end-of-stream and hands the collected bytes back through the returned
    /// receiver.  Keeping the window shut parks `poll_write` in the
    /// `Pending` + stashed-payload state.
    async fn hoarding_h2_stream() -> (
        H2Stream,
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<Vec<u8>>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (release_tx, mut release_rx) = tokio::sync::oneshot::channel::<()>();
        let (body_tx, body_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

        tokio::spawn(async move {
            let Ok(mut conn) = h2::server::handshake(server_io).await else {
                return;
            };
            let Some(Ok((request, mut respond))) = conn.accept().await else {
                return;
            };
            // Drive connection-level frames in the background.
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let _ = respond.send_response(http::Response::new(()), false);

            let mut body = request.into_body();
            let mut received = Vec::new();
            // Hoard: consume DATA but never release capacity, so the
            // client's send window (65535 initial) empties and stays empty.
            loop {
                tokio::select! {
                    chunk = body.data() => match chunk {
                        Some(Ok(chunk)) => received.extend_from_slice(&chunk),
                        Some(Err(_)) => return, // reset — client went away
                        None => {
                            let _ = body_tx.send(received);
                            return;
                        }
                    },
                    _ = &mut release_rx => break,
                }
            }
            // Reopen the window, then drain to end-of-stream.
            let _ = body.flow_control().release_capacity(received.len());
            loop {
                match body.data().await {
                    Some(Ok(chunk)) => {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        received.extend_from_slice(&chunk);
                    }
                    Some(Err(_)) => return,
                    None => {
                        let _ = body_tx.send(received);
                        return;
                    }
                }
            }
        });

        let (send_request, connection) = h2::client::handshake(client_io)
            .await
            .expect("client handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost")
            .body(())
            .expect("static request");
        let mut send_request = send_request.ready().await.expect("send_request ready");
        let (response, send_stream) = send_request
            .send_request(request, false)
            .expect("send_request");

        (
            H2Stream::new(send_stream, RecvState::new(response)),
            release_tx,
            body_rx,
        )
    }

    /// Drive writes against `stream` until exactly `payload.len()` bytes have
    /// been accepted (the h2 window may grant capacity piecemeal).
    async fn write_all_yielding(stream: &mut H2Stream, payload: &[u8]) {
        let mut sent = 0;
        while sent < payload.len() {
            match poll_write_once(stream, &payload[sent..]).await {
                // Capacity not assigned yet — let the connection task run.
                None => tokio::task::yield_now().await,
                Some(Ok(n)) => sent += n,
                Some(Err(error)) => panic!("window-filling write failed: {error}"),
            }
        }
    }

    /// `poll_shutdown` must flush a payload stashed by a cancelled write
    /// together with the closing EOS frame instead of silently discarding it
    /// behind an empty DATA+EOS (follow-up to the #440 review; mirrors
    /// `grpc_shutdown_flushes_stashed_frame_before_eos` for GunStream).
    #[tokio::test]
    async fn shutdown_flushes_stashed_pending_write() {
        let (mut stream, release_tx, body_rx) = hoarding_h2_stream().await;

        // Exhaust the 65535-byte initial send window…
        let fill = vec![b'a'; 65535];
        write_all_yielding(&mut stream, &fill).await;

        // …so this write parks on flow control with its payload stashed.
        let tail = b"tail-after-cancelled-write";
        assert!(
            poll_write_once(&mut stream, tail).await.is_none(),
            "tail write must park on flow control"
        );
        assert!(
            stream.write.as_ref().unwrap().pending_write.is_some(),
            "payload must be stashed"
        );

        // The parked write is never retried (cancellation); shutdown must
        // flush the stashed payload, not drop it.
        stream.shutdown().await.expect("shutdown");
        assert!(
            stream.write.as_ref().unwrap().pending_write.is_none(),
            "shutdown must consume the stashed payload"
        );

        release_tx.send(()).expect("server task alive");
        let received = tokio::time::timeout(Duration::from_secs(5), body_rx)
            .await
            .expect("server must observe end-of-stream")
            .expect("server sent collected body");

        let mut expected = fill;
        expected.extend_from_slice(tail);
        assert_eq!(
            received, expected,
            "stashed payload must be delivered before EOS"
        );
    }

    /// Companion: a payload cleared by the changed-buffer `InvalidInput`
    /// rejection must NOT be resurrected by a later shutdown — only a frame
    /// stashed by a cancelled write gets flushed.
    #[tokio::test]
    async fn shutdown_after_rejected_buffer_does_not_resurrect_payload() {
        let (mut stream, release_tx, body_rx) = hoarding_h2_stream().await;

        let fill = vec![b'a'; 65535];
        write_all_yielding(&mut stream, &fill).await;

        assert!(
            poll_write_once(&mut stream, b"stashed-then-rejected")
                .await
                .is_none(),
            "write must park on flow control"
        );

        // Retrying with a different buffer trips the guard and clears the
        // stash.
        let error = match poll_write_once(&mut stream, b"different-buffer").await {
            Some(Err(error)) => error,
            other => panic!("changed buffer after Pending must be rejected, got {other:?}"),
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        stream.shutdown().await.expect("shutdown");
        release_tx.send(()).expect("server task alive");
        let received = tokio::time::timeout(Duration::from_secs(5), body_rx)
            .await
            .expect("server must observe end-of-stream")
            .expect("server sent collected body");
        assert_eq!(
            received, fill,
            "a payload cleared by the changed-buffer rejection must not reappear at shutdown"
        );
    }

    /// Dropping an `H2Stream` half-closes the request body with a clean
    /// `end_of_stream` DATA frame instead of resetting the stream, so bytes
    /// already accepted by the peer are not torn down retroactively.  This
    /// pins the behaviour for both the plain `network: h2` transport and
    /// h2mux, which share this type (issue #423, follow-up to #417).
    #[tokio::test]
    async fn drop_sends_end_of_stream_not_reset() {
        let (client_io, server_io) = tokio::io::duplex(64);

        let server = tokio::spawn(async move {
            let mut connection = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("server handshake");
            let (request, mut respond) = connection
                .accept()
                .await
                .expect("one request")
                .expect("accept ok");
            let mut body = request.into_body();
            respond
                .send_response(http::Response::new(()), true)
                .expect("send response");

            // Read the request body to completion while a second future
            // keeps the connection driven (RecvStream does not drive IO).
            let read_body = async {
                let mut received = Vec::new();
                loop {
                    match body.data().await {
                        Some(Ok(bytes)) => {
                            let _ = body.flow_control().release_capacity(bytes.len());
                            received.extend_from_slice(&bytes);
                        }
                        Some(Err(error)) => return Err(error),
                        None => return Ok(received),
                    }
                }
            };
            let drive = async {
                while connection.accept().await.is_some() {}
                std::future::pending::<()>().await;
            };
            tokio::select! {
                body_result = read_body => {
                    let received = body_result.expect("drop must end the stream cleanly, not reset it");
                    assert_eq!(received, vec![42u8; 4096], "bytes written before drop must survive");
                }
                () = drive => unreachable!("drive never resolves"),
            }
        });

        let (send_request, connection) = h2::client::handshake(client_io)
            .await
            .expect("client handshake");
        let driver_task = tokio::spawn(async move {
            let _ = connection.await;
        });
        let abort_handle = driver_task.abort_handle();
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost")
            .body(())
            .expect("static request");
        let mut send_request = send_request.ready().await.expect("send_request ready");
        let (response, send_stream) = send_request
            .send_request(request, false)
            .expect("send_request");
        let mut stream =
            H2Stream::new(send_stream, RecvState::new(response)).with_conn_driver(driver_task);

        drop(send_request);
        let mut response_body = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut response_body)
            .await
            .expect("read response EOF before upload");
        stream.write_all(&vec![42u8; 4096]).await.expect("write");
        drop(stream);

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server must observe end-of-stream")
            .expect("server task");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !abort_handle.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("driver must terminate after drop");
    }
}

#[cfg(test)]
mod io_preserve_tests {
    use super::*;

    /// An inner stream that fails every operation with a raw errno —
    /// stands in for socket-level resource exhaustion (issue #680).
    #[derive(Debug)]
    struct ErrnoStream(i32);

    impl AsyncRead for ErrnoStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::from_raw_os_error(self.0)))
        }
    }

    impl AsyncWrite for ErrnoStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::from_raw_os_error(self.0)))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::from_raw_os_error(self.0)))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::from_raw_os_error(self.0)))
        }
    }

    /// Decode the SETTINGS entries of a client's initial frame (issue #736).
    async fn initial_settings(builder: h2::client::Builder) -> Vec<(u16, u32)> {
        use tokio::io::AsyncReadExt;
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let handshake = tokio::spawn(async move {
            let (_send, conn) = builder.handshake::<_, Bytes>(client_io).await.unwrap();
            let _ = conn.await;
        });
        let mut preface = [0u8; 24];
        server_io.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let mut head = [0u8; 9];
        server_io.read_exact(&mut head).await.unwrap();
        assert_eq!(head[3], 4, "first frame must be SETTINGS");
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let mut payload = vec![0u8; len];
        server_io.read_exact(&mut payload).await.unwrap();
        handshake.abort();
        payload
            .as_chunks::<6>()
            .0
            .iter()
            .map(|e| {
                (
                    u16::from_be_bytes([e[0], e[1]]),
                    u32::from_be_bytes([e[2], e[3], e[4], e[5]]),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn client_builder_disables_server_push() {
        let settings = initial_settings(client_builder()).await;
        assert!(
            settings.contains(&(0x2, 0)),
            "initial SETTINGS must carry ENABLE_PUSH = 0, got {settings:?}"
        );
    }

    async fn handshake_errno_error() -> h2::Error {
        // 105 = ENOBUFS on Linux; the value is opaque here — the test
        // asserts round-trip preservation, not the platform meaning.
        let raw = 105;
        client_builder()
            .handshake::<_, Bytes>(ErrnoStream(raw))
            .await
            .expect_err("handshake against an always-failing stream must error")
    }

    #[tokio::test]
    async fn h2_to_io_preserves_raw_errno() {
        let err = handshake_errno_error().await;
        assert!(err.is_io(), "handshake failure must carry io: {err}");
        let io = h2_to_io(err);
        assert_eq!(io.raw_os_error(), Some(105));
    }

    #[tokio::test]
    async fn h2_to_transport_maps_io_to_io_variant() {
        let err = handshake_errno_error().await;
        match h2_to_transport(err, TransportError::H2) {
            TransportError::Io(io) => assert_eq!(io.raw_os_error(), Some(105)),
            other => panic!("io-bearing h2 error must surface as Io, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn h2_to_transport_keeps_tag_for_protocol_errors() {
        // A non-io h2 error keeps its per-layer tag instead of
        // masquerading as Io (`From<Reason>` makes a reset-kind error).
        let err = h2::Error::from(h2::Reason::INTERNAL_ERROR);
        assert!(!err.is_io());
        match h2_to_transport(err, TransportError::H2) {
            TransportError::H2(_) => {}
            other => panic!("protocol error must keep the layer tag, got {other:?}"),
        }
        let io = h2_to_io(h2::Error::from(h2::Reason::REFUSED_STREAM));
        assert_eq!(io.raw_os_error(), None);
    }

    #[tokio::test]
    async fn client_builder_advertises_64k_max_frame_size_and_4m_window() {
        let settings = initial_settings(client_builder()).await;
        assert!(settings.contains(&(0x2, 0)), "got {settings:?}");
        assert!(
            settings.contains(&(0x4, INITIAL_STREAM_WINDOW)),
            "got {settings:?}"
        );
        assert!(
            settings.contains(&(0x5, INITIAL_MAX_FRAME_SIZE)),
            "got {settings:?}"
        );
    }

    #[tokio::test]
    async fn h2_read_coalesces_multiple_frames_and_preserves_prefix_before_reset() {
        use std::future::poll_fn;
        use tokio::io::AsyncReadExt as _;

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (hdr_ack_tx, hdr_ack_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut srv = h2::server::Builder::new()
                .initial_window_size(INITIAL_STREAM_WINDOW)
                .initial_connection_window_size(INITIAL_CONNECTION_WINDOW)
                .handshake(server_io)
                .await
                .unwrap();
            let (_req, mut respond) = srv.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .unwrap();
            poll_fn(|cx| {
                let _ = srv.poll_closed(cx);
                Poll::Ready(())
            })
            .await;
            hdr_ack_rx.await.unwrap();

            send.send_data(Bytes::from(vec![0x11; 16 * 1024]), false)
                .unwrap();
            send.send_data(Bytes::from(vec![0x22; 16 * 1024]), false)
                .unwrap();
            send.send_data(Bytes::from(vec![0x33; 16 * 1024]), false)
                .unwrap();
            poll_fn(|cx| {
                let _ = srv.poll_closed(cx);
                Poll::Ready(())
            })
            .await;
            send.send_reset(h2::Reason::INTERNAL_ERROR);
            poll_fn(|cx| {
                let _ = srv.poll_closed(cx);
                Poll::Ready(())
            })
            .await;
            let _ = ready_tx.send(());
            let _ = poll_fn(|cx| srv.poll_closed(cx)).await;
        });

        let (mut h2_client, cli_conn) = client_builder().handshake(client_io).await.unwrap();
        let cli_driver = tokio::spawn(async move {
            let _ = cli_conn.await;
        });
        let req = http::Request::builder()
            .method("GET")
            .uri("https://example.com/stream")
            .body(())
            .unwrap();
        let (response, send_stream) = h2_client.send_request(req, true).unwrap();
        drop(h2_client);

        let mut recv_state = RecvState::new(response);
        poll_fn(|cx| recv_state.poll_ready(cx)).await.unwrap();
        let _ = hdr_ack_tx.send(());
        ready_rx.await.unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        let mut stream = H2Stream::new(send_stream, recv_state).with_conn_driver(cli_driver);
        let mut out = vec![0u8; 64 * 1024];
        let n = stream.read(&mut out).await.unwrap();
        assert_eq!(n, 48 * 1024);
        assert!(out[..16 * 1024].iter().all(|&b| b == 0x11));
        assert!(out[16 * 1024..32 * 1024].iter().all(|&b| b == 0x22));
        assert!(out[32 * 1024..48 * 1024].iter().all(|&b| b == 0x33));

        let err = stream.read(&mut out).await.unwrap_err();
        assert!(err.to_string().contains("internal error"), "got {err}");
        server.abort();
    }

    #[tokio::test]
    async fn h2_into_split_and_poll_write_bytes_stream_full_duplex_without_phase_chop() {
        use std::future::poll_fn;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut srv = h2::server::Builder::new()
                .max_frame_size(INITIAL_MAX_FRAME_SIZE)
                .initial_window_size(INITIAL_STREAM_WINDOW)
                .initial_connection_window_size(INITIAL_CONNECTION_WINDOW)
                .handshake(server_io)
                .await
                .unwrap();
            let (req, mut respond) = srv.accept().await.unwrap().unwrap();
            let drv = tokio::spawn(async move { while srv.accept().await.is_some() {} });
            let mut send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .unwrap();
            let _ = srv_ready_tx.send(());
            drain_rx.await.unwrap();

            let mut body = req.into_body();
            let mut uploaded = Vec::with_capacity(512 * 1024);
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                body.flow_control().release_capacity(chunk.len()).unwrap();
                uploaded.extend_from_slice(&chunk);
            }
            send.reserve_capacity(256 * 1024);
            for tag in 0..4u8 {
                send.send_data(Bytes::from(vec![0xA0 + tag; 64 * 1024]), tag == 3)
                    .unwrap();
            }
            drop(send);
            let _ = drv.await;
            uploaded
        });

        let (mut h2_client, cli_conn) = client_builder().handshake(client_io).await.unwrap();
        let cli_driver = tokio::spawn(async move {
            let _ = cli_conn.await;
        });
        let req = http::Request::builder()
            .method("POST")
            .uri("https://example.com/tunnel")
            .body(())
            .unwrap();
        let (response, send_stream) = h2_client.send_request(req, false).unwrap();
        drop(h2_client);
        srv_ready_rx.await.unwrap();

        let mut recv_state = RecvState::new(response);
        poll_fn(|cx| recv_state.poll_ready(cx)).await.unwrap();

        let stream = H2Stream::new(send_stream, recv_state).with_conn_driver(cli_driver);
        let (mut r, mut w) = stream.into_split();
        assert!(w.supports_write_bytes());

        // Queue 8 x 64 KiB = 512 KiB before the server drains a single byte;
        // every 64 KiB slab must be accepted whole without the old 400 KiB
        // default buffer cap chopping slab #7 into 16 KiB + 48 KiB.
        let mut expected_up = Vec::with_capacity(512 * 1024);
        for idx in 0..8u8 {
            let chunk = vec![0x40 + idx; WRITE_STASH_CAP];
            expected_up.extend_from_slice(&chunk);
            let mut slab = Some(BytesMut::from(&chunk[..]));
            poll_fn(|cx| Pin::new(&mut *w).poll_write_bytes(cx, &mut slab))
                .await
                .unwrap();
            assert!(
                slab.is_none(),
                "64 KiB slab #{idx} was partially chopped across poll_write_bytes"
            );
        }
        let _ = drain_tx.send(());
        w.shutdown().await.unwrap();
        drop(w);

        let mut down = Vec::new();
        r.read_to_end(&mut down).await.unwrap();
        drop(r);
        assert_eq!(down.len(), 256 * 1024);
        assert_eq!(server.await.unwrap(), expected_up);
    }

    #[tokio::test]
    async fn h2_poll_write_bytes_partial_grant_consumes_window_and_releases_excess_reservation() {
        use std::future::poll_fn;

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut srv = h2::server::Builder::new()
                .initial_window_size(32 * 1024)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (req1, mut resp1) = srv.accept().await.unwrap().unwrap();
            let (req2, mut resp2) = srv.accept().await.unwrap().unwrap();
            let _ = resp1
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    true,
                )
                .unwrap();
            let _ = resp2
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    true,
                )
                .unwrap();
            poll_fn(|cx| {
                let _ = srv.poll_closed(cx);
                Poll::Ready(())
            })
            .await;
            let _ = srv_ready_tx.send(());
            release_rx.await.unwrap();

            let drv = tokio::spawn(async move { while srv.accept().await.is_some() {} });
            let mut b1 = req1.into_body();
            let mut b2 = req2.into_body();
            let mut out1 = Vec::new();
            let mut out2 = Vec::new();
            while let Some(chunk) = b1.data().await {
                let chunk = chunk.unwrap();
                b1.flow_control().release_capacity(chunk.len()).unwrap();
                out1.extend_from_slice(&chunk);
            }
            while let Some(chunk) = b2.data().await {
                let chunk = chunk.unwrap();
                b2.flow_control().release_capacity(chunk.len()).unwrap();
                out2.extend_from_slice(&chunk);
            }
            let _ = drv.await;
            (out1, out2)
        });

        let (mut h2_client, cli_conn) = h2::client::Builder::new()
            .initial_window_size(16 * 1024)
            .handshake(client_io)
            .await
            .unwrap();
        let cli_driver = tokio::spawn(async move {
            let _ = cli_conn.await;
        });
        let mk_req = |p: &str| {
            let uri = build_h2_uri("https", "example.com", p, "test").unwrap();
            http::Request::builder()
                .method("POST")
                .uri(uri)
                .body(())
                .unwrap()
        };
        let (r1, mut s1) = h2_client.send_request(mk_req("/s1"), false).unwrap();
        let (r2, s2) = h2_client.send_request(mk_req("/s2"), false).unwrap();
        drop(h2_client);
        srv_ready_rx.await.unwrap();

        // Pre-consume 16 KiB of stream 1's 32 KiB stream window so only 16 KiB
        // remains on stream 1 when it submits a 64 KiB `poll_write_bytes` slab.
        s1.reserve_capacity(16 * 1024);
        let cap1 = poll_fn(|cx| s1.poll_capacity(cx)).await.unwrap().unwrap();
        assert_eq!(cap1, 16 * 1024);
        s1.send_data(Bytes::from(vec![0x11; 16 * 1024]), false)
            .unwrap();

        let mut stream1 = H2Stream::new(s1, RecvState::new(r1));
        let mut stream2 = H2Stream::new(s2, RecvState::new(r2)).with_conn_driver(cli_driver);

        // Stream 1 submits 64 KiB; only 16 KiB of stream window remains, so
        // `poll_write_bytes` must accept 16 KiB (leaving 48 KiB) and release its
        // excess 48 KiB reservation after `send_data` so stream 2 can immediately
        // claim the remaining 32 KiB - 1 B of the 65,535 B connection window.
        let mut slab1 = Some(BytesMut::from(&vec![0x22; 64 * 1024][..]));
        poll_fn(|cx| stream1.poll_write_bytes(cx, &mut slab1))
            .await
            .unwrap();
        assert_eq!(slab1.as_ref().map(BytesMut::len), Some(48 * 1024));

        let mut slab2 = Some(BytesMut::from(&vec![0x33; 16 * 1024][..]));
        poll_fn(|cx| stream2.poll_write_bytes(cx, &mut slab2))
            .await
            .unwrap();
        assert!(
            slab2.is_none(),
            "stream 2 must obtain unpinned connection window"
        );

        let _ = release_tx.send(());
        while slab1.is_some() {
            poll_fn(|cx| stream1.poll_write_bytes(cx, &mut slab1))
                .await
                .unwrap();
        }
        while slab2.is_some() {
            poll_fn(|cx| stream2.poll_write_bytes(cx, &mut slab2))
                .await
                .unwrap();
        }
        tokio::io::AsyncWriteExt::shutdown(&mut stream1)
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::shutdown(&mut stream2)
            .await
            .unwrap();
        drop(stream1);
        drop(stream2);

        let (got1, got2) = server.await.unwrap();
        assert_eq!(got1.len(), 80 * 1024);
        assert!(got1[..16 * 1024].iter().all(|&b| b == 0x11));
        assert!(got1[16 * 1024..].iter().all(|&b| b == 0x22));
        assert_eq!(got2, vec![0x33; 16 * 1024]);
    }

    #[tokio::test]
    async fn h2_read_coalesced_data_plus_remote_no_error_reset_retires_recv_cleanly() {
        use std::future::poll_fn;
        use tokio::io::AsyncReadExt as _;

        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let (hdr_ack_tx, hdr_ack_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut srv = h2::server::Builder::new()
                .handshake(server_io)
                .await
                .unwrap();
            let (_req, mut respond) = srv.accept().await.unwrap().unwrap();
            let mut send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .unwrap();
            poll_fn(|cx| {
                let _ = srv.poll_closed(cx);
                Poll::Ready(())
            })
            .await;
            hdr_ack_rx.await.unwrap();

            send.send_data(Bytes::from(vec![0x5A; 8 * 1024]), false)
                .unwrap();
            poll_fn(|cx| {
                let _ = srv.poll_closed(cx);
                Poll::Ready(())
            })
            .await;
            send.send_reset(h2::Reason::NO_ERROR);
            poll_fn(|cx| {
                let _ = srv.poll_closed(cx);
                Poll::Ready(())
            })
            .await;
            let _ = ready_tx.send(());
            while srv.accept().await.is_some() {}
        });

        let (mut h2_client, mut cli_conn) = client_builder().handshake(client_io).await.unwrap();
        let uri = build_h2_uri("https", "example.com", "/no-error-eof", "test").unwrap();
        let req = http::Request::builder()
            .method("GET")
            .uri(uri)
            .body(())
            .unwrap();
        let (response, send_stream) = h2_client.send_request(req, true).unwrap();
        drop(h2_client);

        let mut recv_state = RecvState::new(response);
        loop {
            let _ = poll_fn(|cx| Poll::Ready(Pin::new(&mut cli_conn).poll(cx))).await;
            let r = poll_fn(|cx| Poll::Ready(recv_state.poll_ready(cx))).await;
            if let Poll::Ready(res) = r {
                res.unwrap();
                break;
            }
            tokio::task::yield_now().await;
        }
        let _ = hdr_ack_tx.send(());
        ready_rx.await.unwrap();
        for _ in 0..4 {
            let _ = poll_fn(|cx| Poll::Ready(Pin::new(&mut cli_conn).poll(cx))).await;
            tokio::task::yield_now().await;
        }
        let cli_driver = tokio::spawn(async move {
            let _ = cli_conn.await;
        });

        let mut stream = H2Stream::new(send_stream, recv_state)
            .with_conn_driver(cli_driver)
            .with_remote_no_error_eof();
        let mut buf = vec![0u8; 16 * 1024];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 8 * 1024);
        assert!(buf[..n].iter().all(|&b| b == 0x5A));
        assert!(
            stream.read.recv.is_none(),
            "EOF via RST_STREAM(NO_ERROR) must retire recv immediately"
        );
        let eof = stream.read(&mut buf).await.unwrap();
        assert_eq!(eof, 0);
        server.abort();
    }
}
