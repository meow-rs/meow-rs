//! WebSocket transport layer.
//!
//! [`WsLayer`] wraps an established byte-stream (TCP or TLS) with a WebSocket
//! upgrade handshake, producing a new [`Stream`] that frames bytes as
//! binary WebSocket messages.
//!
//! # Early data
//!
//! When `max_early_data > 0`, the first `min(write_len, max_early_data)` bytes
//! of the first caller write are base64url-encoded (no padding) and sent in the
//! HTTP upgrade request as the value of `early_data_header_name` (defaults to
//! `"Sec-WebSocket-Protocol"`).  This matches upstream
//! `transport/vmess/websocket.go` byte-for-byte.
//!
//! The upgrade is *deferred* until the early-data buffer is full **or** the
//! caller flushes / reads.  `max_early_data = 0` (default) does the upgrade
//! eagerly inside [`Transport::connect`].

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use futures_util::{Sink, Stream as FuturesStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::WebSocketStream;
use tracing::warn;

use crate::{Result, Stream, Transport, TransportError};

/// Surface `tungstenite::Error::Io` as the original `io::Error` — its
/// `raw_os_error` feeds `DialFailureTracker`'s local-resource
/// classification; wrapping it in `io::Error::other` would erase the
/// errno (issue #680).
fn tung_to_io(e: tokio_tungstenite::tungstenite::Error) -> io::Error {
    match e {
        tokio_tungstenite::tungstenite::Error::Io(io) => io,
        e => io::Error::other(e),
    }
}

/// Hard ceiling on tungstenite's per-connection write buffer. `start_send`
/// fails with `WriteBufferFull` — fatal for the stream — once a frame would
/// push the buffer past it, so every frame `poll_write` queues must fit.
const WS_MAX_WRITE_BUFFER: usize = 64 * 1024;

/// Largest payload `poll_write` accepts per call. Mux writers coalesce many
/// frames into one caller slice that can exceed [`WS_MAX_WRITE_BUFFER`];
/// `AsyncWrite` permits partial progress, so each masked frame stays well
/// below the ceiling with room for its header and a queued pong.
const WS_WRITE_CHUNK: usize = 16 * 1024;

const _: () = assert!(
    WS_WRITE_CHUNK * 2 <= WS_MAX_WRITE_BUFFER,
    "a write chunk plus control frames must fit tungstenite's write buffer"
);

/// Footprint-bounded WebSocket config (tungstenite defaults to a 128 KiB
/// write buffer per connection and 64 MiB max message, which inflates RSS at
/// high concurrency). 4 KiB matches `RELAY_BUF_SIZE`: the common relay write
/// is a single relay-buf chunk, and larger caller slices are split into
/// [`WS_WRITE_CHUNK`]-sized frames by `poll_write`.
fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .write_buffer_size(4 * 1024)
        .max_write_buffer_size(WS_MAX_WRITE_BUFFER)
        .max_message_size(Some(4 * 1024 * 1024))
        .max_frame_size(Some(1024 * 1024))
        .accept_unmasked_frames(false)
}

// ─── Public types ────────────────────────────────────────────────────────────

/// Early-data ceiling: 2048 bytes is the conventional value (the Xray /
/// sing-box default; upstream mihomo itself leaves `max-early-data`
/// unbounded — we cap deliberately). The deferred-upgrade buffer holds up
/// to this many caller bytes before the handshake completes — enforced at
/// config parse *and* at connect time (issue #648).
pub const MAX_WS_EARLY_DATA: usize = 2048;

/// Configuration for the WebSocket transport layer.
#[derive(Debug, Clone)]
pub struct WsConfig {
    /// HTTP request path for the WebSocket upgrade.  Defaults to `"/"`.
    pub path: String,
    /// Value for the `Host` header.  If also present in
    /// [`extra_headers`](WsConfig::extra_headers), `host_header` wins
    /// (with a `warn!`).
    pub host_header: Option<String>,
    /// Additional HTTP headers sent in the upgrade request.
    /// `Host` entries here are silently dropped if `host_header` is also set
    /// (after logging a warning).
    pub extra_headers: Vec<(String, String)>,
    /// Maximum bytes to send as early data in the upgrade request header.
    /// `0` (default) disables early data — the safe default.
    /// Clamped to [`MAX_WS_EARLY_DATA`]: `meow-config` clamps at parse
    /// time and this crate clamps again at connect time (issue #648).
    pub max_early_data: usize,
    /// HTTP header name for the early data value.
    /// Defaults to `"Sec-WebSocket-Protocol"` (upstream convention).
    pub early_data_header_name: Option<String>,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            path: "/".into(),
            host_header: None,
            extra_headers: Vec::new(),
            max_early_data: 0,
            early_data_header_name: None,
        }
    }
}

// ─── WsLayer ─────────────────────────────────────────────────────────────────

/// Transport layer that upgrades an inner stream to WebSocket.
///
/// Wrap a TCP or TLS stream with [`Transport::connect`] to obtain a new stream
/// that frames bytes as WebSocket binary messages.
pub struct WsLayer {
    config: WsConfig,
    half_close_on_shutdown: bool,
}

#[inline(never)]
fn invalid_ws_config(detail: &str) -> TransportError {
    TransportError::Config(format!("ws: invalid request config: {detail}"))
}

fn is_reserved_ws_header(name: &str) -> bool {
    [
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
        "content-length",
        "transfer-encoding",
    ]
    .iter()
    .any(|h| name.eq_ignore_ascii_case(h))
}

impl WsLayer {
    pub fn new(config: WsConfig) -> Result<Self> {
        // F1: require host_header (ADR-0001 §1 — transport never infers values).
        if config.host_header.is_none() {
            return Err(TransportError::Config(
                "ws: host_header must be set; \
                 fall back to the proxy server address in the config layer"
                    .into(),
            ));
        }

        if !config.path.starts_with('/')
            || config.path.starts_with("//")
            || config
                .path
                .bytes()
                .any(|b| b <= b' ' || b == 0x7f || b == b'#')
        {
            return Err(invalid_ws_config("invalid origin-form path"));
        }

        if config
            .extra_headers
            .iter()
            .any(|(k, _)| is_reserved_ws_header(k))
        {
            return Err(invalid_ws_config("reserved WebSocket/framing header"));
        }

        let host = config
            .host_header
            .as_deref()
            .expect("host_header checked above");
        let uri = format!("ws://{}{}", host, config.path);
        let early_header = config
            .early_data_header_name
            .as_deref()
            .unwrap_or("Sec-WebSocket-Protocol");
        if early_header.eq_ignore_ascii_case("host")
            || (is_reserved_ws_header(early_header)
                && !early_header.eq_ignore_ascii_case("sec-websocket-protocol"))
            || (config.max_early_data > 0
                && config
                    .extra_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case(early_header)))
        {
            return Err(invalid_ws_config("invalid early-data header"));
        }
        let early_value = if config.max_early_data > 0 {
            "ZWFybHk"
        } else {
            ""
        };

        // F2: validate the actual request shape at construction time.
        build_request(&uri, host, &config.extra_headers, early_header, early_value)
            .map_err(|e| TransportError::Config(format!("ws: invalid request config: {e}")))?;

        let host_in_extra = config
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host"));
        if host_in_extra {
            warn!(
                "ws: both host_header and extra_headers[\"Host\"] are set; \
                 host_header wins (extra Host entry dropped)"
            );
        }
        Ok(Self {
            config,
            half_close_on_shutdown: false,
        })
    }

    /// Keep the read half alive across `poll_shutdown` by flushing without emitting an RFC 6455
    /// Close frame (for byte-stream tunnels like raw Shadowsocks-over-WS that rely on half-close).
    pub fn with_half_close_on_shutdown(mut self, enabled: bool) -> Self {
        self.half_close_on_shutdown = enabled;
        self
    }
}

#[async_trait]
impl Transport for WsLayer {
    async fn connect(&self, mut inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        crate::enable_bulk_read(&mut *inner);
        // Invariant: host_header is Some — enforced by WsLayer::new.
        let host = self
            .config
            .host_header
            .as_deref()
            .expect("host_header validated at WsLayer::new")
            .to_owned();
        let uri = format!("ws://{}{}", host, self.config.path);

        // Strip any Host from extra_headers; we add it explicitly.
        let extra: Vec<(String, String)> = self
            .config
            .extra_headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
            .cloned()
            .collect();

        // Clamp the early-data cap here too — the early bytes are buffered
        // then base64'd into a single header, so an unclamped programmatic
        // config would write an unbounded header (issue #648).
        let max_early_data = self.config.max_early_data.min(MAX_WS_EARLY_DATA);
        if self.config.max_early_data > MAX_WS_EARLY_DATA {
            warn!(
                "ws max-early-data {} exceeds the {MAX_WS_EARLY_DATA}-byte ceiling; clamped",
                self.config.max_early_data
            );
        }
        let early_header = self
            .config
            .early_data_header_name
            .clone()
            .unwrap_or_else(|| "Sec-WebSocket-Protocol".into());

        if max_early_data == 0 {
            // Eager path — no early data. Same bound as the deferred
            // task: a peer that never answers the upgrade must not wait
            // here forever either (issue #669).
            let request = build_request(&uri, &host, &extra, "", "")
                .map_err(|e| TransportError::Config(e.to_string()))?;
            let (ws, _) = tokio::time::timeout(
                UPGRADE_TIMEOUT,
                tokio_tungstenite::client_async_with_config(request, inner, Some(ws_config())),
            )
            .await
            .map_err(|_| {
                TransportError::WebSocket(format!("ws upgrade timed out after {UPGRADE_TIMEOUT:?}"))
            })?
            .map_err(|e| match e {
                tokio_tungstenite::tungstenite::Error::Io(io) => TransportError::Io(io),
                e => TransportError::WebSocket(e.to_string()),
            })?;
            Ok(Box::new(WsStream::connected(
                ws,
                self.half_close_on_shutdown,
            )))
        } else {
            // Deferred path — accumulate early data on first writes.
            Ok(Box::new(WsStream::pending(
                inner,
                uri,
                host,
                extra,
                max_early_data,
                early_header,
                self.half_close_on_shutdown,
            )))
        }
    }
}

// ─── Request builder ─────────────────────────────────────────────────────────

fn build_request(
    uri: &str,
    host: &str,
    extra_headers: &[(String, String)],
    early_data_header: &str,
    early_data_value: &str,
) -> std::result::Result<
    tokio_tungstenite::tungstenite::http::Request<()>,
    tokio_tungstenite::tungstenite::http::Error,
> {
    // Required WebSocket upgrade headers (RFC 6455).
    let mut builder = tokio_tungstenite::tungstenite::http::Request::builder()
        .method("GET")
        .uri(uri)
        .header("Host", host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        );

    for (k, v) in extra_headers {
        builder = builder.header(k.as_str(), v.as_str());
    }

    if !early_data_value.is_empty() {
        builder = builder.header(early_data_header, early_data_value);
    }

    builder.body(())
}

// ─── WsStream ────────────────────────────────────────────────────────────────

type BoxStream = Box<dyn Stream>;

/// Bounds the deferred-upgrade handshake task. A peer that accepts the
/// TCP connection but never answers the HTTP upgrade would otherwise
/// hold the inner stream's fd forever; the timeout also covers the
/// upgraded-side wait while the caller is still alive (issue #669).
/// Matches `reality_tls::REALITY_HANDSHAKE_TIMEOUT`.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);

/// Shared completion state of the spawned upgrade task. Polling a
/// `JoinHandle` directly cannot serve a split stream: tokio retains only
/// the last registered join waker, but with early data the whole request
/// head can be accepted before the upgrade finishes, so both split halves
/// park on the upgrade — waking only the last one leaves the other asleep
/// while the peer waits for bytes only it can send. Re-driving the other
/// waiters from the observing poll would still depend on the join-woken
/// half staying alive to re-poll; a half cancelled inside the upgrade
/// window (select timeouts, relay teardown) would re-strand the survivor.
/// So completion itself is the broadcast: the task stores its result here
/// and wakes every subscriber, and the mutex ordering makes registration
/// race-free — a poller either registers before the store (and is woken)
/// or observes the stored result. This costs one uncontended lock per poll
/// during the upgrade phase only; the connected hot path never sees it.
#[derive(Default)]
struct UpgradeShared {
    inner: std::sync::Mutex<UpgradeSharedInner>,
}

#[derive(Default)]
struct UpgradeSharedInner {
    /// `Some` once the task has finished. The first observer takes the
    /// result out; a later poller after a failure still terminates on the
    /// stable resolved error rather than hanging.
    result: Option<io::Result<WebSocketStream<BoxStream>>>,
    resolved: bool,
    waiters: Vec<Waker>,
}

impl UpgradeShared {
    fn complete(&self, result: io::Result<WebSocketStream<BoxStream>>) {
        let waiters = {
            let mut inner = self.inner.lock().expect("upgrade shared state");
            if inner.resolved {
                // Only the panic guard can complete twice — the real
                // outcome is already stored and must win.
                return;
            }
            inner.result = Some(result);
            inner.resolved = true;
            std::mem::take(&mut inner.waiters)
        };
        for w in waiters {
            w.wake();
        }
    }

    /// `Poll::Ready` with the stored outcome once the upgrade resolves,
    /// `Poll::Pending` otherwise. Terminal outcomes are consumed exactly
    /// once: the half that transitions the stream to connected takes the
    /// `Ok`, and after a failure the first observer takes the real error
    /// while later pollers receive the stable resolved error.
    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<WebSocketStream<BoxStream>>> {
        let mut inner = self.inner.lock().expect("upgrade shared state");
        if inner.resolved {
            return Poll::Ready(
                inner
                    .result
                    .take()
                    .unwrap_or_else(|| Err(io::Error::other("ws upgrade task already resolved"))),
            );
        }
        if !inner.waiters.iter().any(|w| w.will_wake(cx.waker())) {
            inner.waiters.push(cx.waker().clone());
        }
        Poll::Pending
    }
}

/// Guard around the spawned upgrade task. Aborting on drop releases the
/// inner stream (and its fd) as soon as the caller abandons the upgrade —
/// a oneshot `Receiver` drop did not cancel the task, so a hung peer
/// could pin the fd indefinitely (issue #669). A `JoinHandle` keeps
/// `WsStream: Sync` without boxing the non-Sync handshake future.
struct UpgradeTask {
    /// Never polled — held purely so `Drop` can abort the handshake task.
    handle: tokio::task::JoinHandle<()>,
    shared: Arc<UpgradeShared>,
}

impl Future for UpgradeTask {
    type Output = io::Result<WebSocketStream<BoxStream>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.shared.poll_ready(cx)
    }
}

impl Drop for UpgradeTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct PendingState {
    inner: Option<BoxStream>,
    uri: String,
    host: String,
    extra_headers: Vec<(String, String)>,
    early_buf: Vec<u8>,
    max_early_data: usize,
    early_header_name: String,
}

struct ConnectedState {
    ws: WebSocketStream<BoxStream>,
    /// Payload of the last Binary frame, held as received (`Bytes`) and
    /// drained by `poll_read` — no copy into an intermediate Vec.
    read_buf: Bytes,
    read_pos: usize,
    /// A sink flush has accepted bytes/control frames but not finished
    /// handing them to the transport. Reads must keep driving it: unlike
    /// ping/close replies, tungstenite does not flush queued data frames
    /// from its read path.
    flush_pending: bool,
    /// Most recent write/flush/close waiter. A read-driven flush may occupy
    /// the transport's single writable slot, so a terminal read-driven
    /// outcome must hand progress back to this waiter, and an incomplete
    /// one must register for both halves (see `drive_flush_from_read`).
    parked_write_waker: Option<Waker>,
    /// Terminal write error latched while inbound plaintext is still
    /// deliverable. Everything already received — the `read_buf` remainder
    /// and complete frames tungstenite pre-read past it — is delivered in
    /// order first; this surfaces once inbound produces no further
    /// plaintext without blocking (frame-decoding terminal outcomes
    /// included). Surfacing consumes it, but a persistent outbound failure
    /// is re-observed on the next flush drive, keeping the read side
    /// terminal instead of silently clean.
    pending_read_flush_error: Option<io::Error>,
    /// Local write half closed via `poll_shutdown` without emitting RFC 6455 Close (half-close safe).
    write_closed: bool,
}

enum WsInner {
    Pending(Box<PendingState>),
    /// Upgrade in progress; aborting the guard on drop releases the fd.
    Upgrading(UpgradeTask),
    Connected(Box<ConnectedState>),
}

struct WsStream {
    inner: WsInner,
    half_close_on_shutdown: bool,
}

impl WsStream {
    fn connected(ws: WebSocketStream<BoxStream>, half_close_on_shutdown: bool) -> Self {
        Self {
            inner: WsInner::Connected(Box::new(ConnectedState {
                ws,
                read_buf: Bytes::new(),
                read_pos: 0,
                flush_pending: false,
                parked_write_waker: None,
                pending_read_flush_error: None,
                write_closed: false,
            })),
            half_close_on_shutdown,
        }
    }

    fn pending(
        inner: BoxStream,
        uri: String,
        host: String,
        extra_headers: Vec<(String, String)>,
        max_early_data: usize,
        early_header_name: String,
        half_close_on_shutdown: bool,
    ) -> Self {
        Self {
            inner: WsInner::Pending(Box::new(PendingState {
                inner: Some(inner),
                uri,
                host,
                extra_headers,
                early_buf: Vec::new(),
                max_early_data,
                early_header_name,
            })),
            half_close_on_shutdown,
        }
    }
}

/// Transition `state` → `WsInner::Upgrading` by spawning the handshake task.
fn begin_upgrade(state: &mut PendingState) -> UpgradeTask {
    let inner = state.inner.take().expect("inner stream taken only once");
    let early_value = if state.early_buf.is_empty() {
        String::new()
    } else {
        URL_SAFE_NO_PAD.encode(&state.early_buf)
    };
    let request = build_request(
        &state.uri,
        &state.host,
        &state.extra_headers,
        &state.early_header_name,
        &early_value,
    )
    .expect("WsConfig produces a valid HTTP upgrade request");

    let shared = Arc::new(UpgradeShared::default());
    let task_shared = Arc::clone(&shared);
    // A task that ends without storing a result must not strand the
    // waiters. The guard covers both ways that happens — a panic inside
    // the handshake (it completes the shared state while unwinding) and
    // the task future being dropped before completion: abort, or runtime
    // teardown dropping the task *before its first poll*. The second case
    // is why the guard is constructed here and moved in as a capture —
    // built inside the future's body it would only exist once the task
    // was first polled, and a never-polled drop would publish nothing.
    // The resolved-check inside `complete` discards the guard's error
    // when the real outcome was already stored.
    struct CompletionGuard(Arc<UpgradeShared>);
    impl Drop for CompletionGuard {
        fn drop(&mut self) {
            self.0.complete(Err(io::Error::other(
                "ws upgrade task ended before completing",
            )));
        }
    }
    let guard = CompletionGuard(task_shared);
    let handle = tokio::spawn(async move {
        let result = match tokio::time::timeout(
            UPGRADE_TIMEOUT,
            tokio_tungstenite::client_async_with_config(request, inner, Some(ws_config())),
        )
        .await
        {
            Ok(Ok((ws, _))) => Ok(ws),
            Ok(Err(e)) => Err(tung_to_io(e)),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("ws upgrade timed out after {UPGRADE_TIMEOUT:?}"),
            )),
        };
        guard.0.complete(result);
    });
    UpgradeTask { handle, shared }
}

// ─── Poll helpers ─────────────────────────────────────────────────────────────

/// Poll the upgrade shared state; on success, replace `inner` with a
/// `Connected` state.  Returns `Poll::Pending` while the handshake is in
/// progress, or `Poll::Ready(Err(_))` on failure.
///
/// Returns `Poll::Ready(Ok(()))` when `inner` has been replaced with
/// `WsInner::Connected`.
fn poll_upgrade(inner: &mut WsInner, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let WsInner::Upgrading(task) = inner else {
        unreachable!("poll_upgrade called outside Upgrading state")
    };
    match Pin::new(task).poll(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(Ok(ws)) => {
            *inner = WsInner::Connected(Box::new(ConnectedState {
                ws,
                read_buf: Bytes::new(),
                read_pos: 0,
                flush_pending: false,
                parked_write_waker: None,
                pending_read_flush_error: None,
                write_closed: false,
            }));
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
    }
}

fn park_write_waker(state: &mut ConnectedState, cx: &Context<'_>) {
    if !state
        .parked_write_waker
        .as_ref()
        .is_some_and(|w| w.will_wake(cx.waker()))
    {
        state.parked_write_waker = Some(cx.waker().clone());
    }
}

/// Release a write-side waiter after a write-side completion. If it is the
/// caller's own waker, the poll returning `Ready` is already the release.
fn wake_parked_write_waker_write_side(state: &mut ConnectedState, cx: &Context<'_>) {
    if let Some(w) = state.parked_write_waker.take() {
        if !w.will_wake(cx.waker()) {
            w.wake();
        }
    }
}

/// Release a write-side waiter after a read-driven terminal outcome. This is
/// unconditional even when both halves share one task waker: a join/select
/// future may have polled the writer earlier in the same outer poll, so the
/// state change still needs one fresh task notification.
fn wake_parked_write_waker_read_side(state: &mut ConnectedState) {
    if let Some(w) = state.parked_write_waker.take() {
        w.wake();
    }
}

struct FanoutWake {
    read: Waker,
    write: Waker,
}

impl FanoutWake {
    fn wake_pair(read: &Waker, write: &Waker) {
        write.wake_by_ref();
        if !write.will_wake(read) {
            read.wake_by_ref();
        }
    }
}

impl Wake for FanoutWake {
    fn wake(self: Arc<Self>) {
        Self::wake_pair(&self.read, &self.write);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        Self::wake_pair(&self.read, &self.write);
    }
}

/// Snapshot the reader and parked writer into one waker for the flush
/// registration. `None` when no distinct writer can be stranded, keeping
/// the ordinary read-only flush drive allocation-free.
fn flush_fanout_waker(state: &ConnectedState, cx: &Context<'_>) -> Option<Waker> {
    let write = state.parked_write_waker.as_ref()?;
    if write.will_wake(cx.waker()) {
        return None;
    }
    Some(Waker::from(Arc::new(FanoutWake {
        read: cx.waker().clone(),
        write: write.clone(),
    })))
}

/// Poll the websocket sink flush while maintaining `flush_pending`.
/// `Pending` is non-terminal for reads: they may continue consuming inbound
/// bytes, but the flag keeps later read polls driving the queued tail.
/// Waiter release is the caller's responsibility: read-side and write-side
/// completions have different self-wake rules.
fn poll_connected_flush(state: &mut ConnectedState, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match Pin::new(&mut state.ws).poll_flush(cx) {
        Poll::Ready(Ok(())) => {
            state.flush_pending = false;
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Err(e)) => Poll::Ready(Err(tung_to_io(e))),
        Poll::Pending => {
            state.flush_pending = true;
            Poll::Pending
        }
    }
}

/// Write-side sink flush: completion releases a parked writer under
/// write-side self-wake rules. Errors need no handoff — the write half is
/// single-consumer, so the erroring poll already reaches the only waiter.
fn poll_write_side_flush(state: &mut ConnectedState, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let r = poll_connected_flush(state, cx);
    if matches!(r, Poll::Ready(Ok(()))) {
        wake_parked_write_waker_write_side(state, cx);
    }
    r
}

/// Drive the queued data-frame tail from a read poll — the write-then-read
/// caller's only flush driver. A parked writer changes the context used for
/// the flush itself: the transport's writable slot is single-waker (behind
/// tokio-tungstenite's proxy pair), so a read-driven `Pending` would
/// otherwise strand the writer if the reader went silent. Fan-out
/// registration makes a later writability notification reach both halves
/// without actively waking anyone now. Actively waking on `Pending` is not
/// a substitute: layering proxies can make two wakers for one outer task
/// compare unequal, manufacturing a no-progress reschedule loop (the SS
/// codec layers the same way — see `meow-proxy`'s `shadowsocks_fast`).
/// Completion and error remain explicit handoffs because synchronous
/// terminal outcomes need not leave any registration or later notification.
///
/// The substituted context is plain waker composition, not a pinning or
/// ownership transfer: `poll_flush` only ever clones the waker it is given
/// (into tungstenite's proxy slots and the transport's writable slot), so
/// the fan-out context crossing the concrete `WebSocketStream<BoxStream>`
/// boundary — and the `dyn Stream` one behind it — is as sound as the proxy
/// wakers tokio-tungstenite already substitutes on every poll.
fn drive_flush_from_read(state: &mut ConnectedState, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let r = if let Some(fanout) = flush_fanout_waker(state, cx) {
        let mut fanout_cx = Context::from_waker(&fanout);
        poll_connected_flush(state, &mut fanout_cx)
    } else {
        poll_connected_flush(state, cx)
    };
    if matches!(r, Poll::Ready(Ok(())) | Poll::Ready(Err(_))) {
        wake_parked_write_waker_read_side(state);
    }
    r
}

// ─── AsyncRead ───────────────────────────────────────────────────────────────

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.inner {
                WsInner::Pending(state) => {
                    // A read forces the upgrade to start (with whatever
                    // early data has been buffered so far).
                    let task = begin_upgrade(state);
                    self.inner = WsInner::Upgrading(task);
                }
                WsInner::Upgrading(_) => {
                    match poll_upgrade(&mut self.inner, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => { /* now Connected, loop */ }
                    }
                }
                WsInner::Connected(state) => {
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }

                    // A write reported accepted may still own a partial data
                    // frame inside tungstenite. Keep driving it while plaintext
                    // is delivered, but latch a terminal error instead of
                    // surfacing it yet: inbound plaintext already received is
                    // causally independent of the outbound failure, so the
                    // error waits behind everything the peer successfully sent —
                    // not just the frame already drained into `read_buf`, but
                    // frames tungstenite pre-read past it. A `Pending` attempt
                    // leaves fan-out registered in the writable slot — it must
                    // not actively wake anyone, or layering proxies turn it
                    // into a no-progress reschedule loop.
                    if state.flush_pending && state.pending_read_flush_error.is_none() {
                        match drive_flush_from_read(state, cx) {
                            Poll::Ready(Ok(())) | Poll::Pending => {}
                            Poll::Ready(Err(e)) => {
                                state.pending_read_flush_error = Some(e);
                            }
                        }
                    }

                    // Drain leftover bytes from the previous frame.
                    if state.read_pos < state.read_buf.len() {
                        let rem = &state.read_buf[state.read_pos..];
                        let n = rem.len().min(buf.remaining());
                        buf.put_slice(&rem[..n]);
                        state.read_pos += n;
                        if state.read_pos == state.read_buf.len() {
                            state.read_buf.clear();
                            state.read_pos = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }

                    // Poll the next WebSocket message — even while a flush
                    // error is latched. Unless a control-frame reply is
                    // queued, tungstenite decodes complete frames purely from
                    // its input buffer without touching the socket or the
                    // write side, so the dead outbound half cannot intercept
                    // them; a frame surfacing this way was fully received and
                    // validated before the failure, inside its frame-integrity
                    // boundary, and is as trustworthy as the bytes already
                    // drained. Only a frame whose completion never arrived is
                    // correctly lost with the connection.
                    let msg = match Pin::new(&mut state.ws).poll_next(cx) {
                        Poll::Ready(x) => x,
                        Poll::Pending => {
                            // Nothing more can be pulled without blocking.
                            // Parking here would wait for inbound bytes a
                            // peer with a dead write side typically never
                            // sends — the connection is terminating, so the
                            // latched error surfaces instead.
                            if let Some(e) = state.pending_read_flush_error.take() {
                                return Poll::Ready(Err(e));
                            }
                            return Poll::Pending;
                        }
                    };
                    match msg {
                        Some(Ok(Message::Binary(data))) => {
                            state.read_buf = data;
                            state.read_pos = 0;
                            // loop to drain
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {
                            // Tungstenite queues the matching pong and flushes
                            // it on subsequent reads, including after write
                            // backpressure. A manual pong replaces that reply
                            // and can leave it buffered on a read-only tunnel.
                            // Control frames carry no byte-stream payload.
                        }
                        terminal => {
                            // EOF, inbound error, close, or a protocol-violating
                            // text frame: inbound cannot produce further
                            // plaintext. The latched write error was observed
                            // first in causal order and surfaces first; the
                            // inbound terminal condition remains observable
                            // afterwards (tungstenite is fused or re-errors).
                            if let Some(e) = state.pending_read_flush_error.take() {
                                return Poll::Ready(Err(e));
                            }
                            match terminal {
                                None | Some(Ok(Message::Close(_))) => {
                                    return Poll::Ready(Ok(())); // EOF
                                }
                                Some(Err(e)) => return Poll::Ready(Err(tung_to_io(e))),
                                Some(Ok(Message::Text(_))) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "ws: unexpected text frame",
                                    )));
                                }
                                _ => unreachable!("binary/control frames matched above"),
                            }
                        }
                    }
                }
            }
        }
    }
}

// ─── AsyncWrite ──────────────────────────────────────────────────────────────

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match &mut self.inner {
                WsInner::Pending(state) => {
                    let remaining = state.max_early_data - state.early_buf.len();
                    let take = remaining.min(buf.len());
                    state.early_buf.extend_from_slice(&buf[..take]);

                    if state.early_buf.len() >= state.max_early_data {
                        // Buffer full — start the upgrade.
                        let task = begin_upgrade(state);
                        self.inner = WsInner::Upgrading(task);
                        // Return the bytes consumed so far; any overflow
                        // will be written in the next poll_write call.
                        return Poll::Ready(Ok(take));
                    }
                    // Buffer not yet full; report bytes accepted.
                    return Poll::Ready(Ok(take));
                }
                WsInner::Upgrading(_) => {
                    match poll_upgrade(&mut self.inner, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => { /* now Connected, loop */ }
                    }
                }
                WsInner::Connected(state) => {
                    if state.write_closed {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "ws: write after shutdown",
                        )));
                    }
                    // Drain the previously accepted frame before queuing
                    // another. Sink readiness alone can accept small frames
                    // while the socket is blocked, filling the bounded buffer.
                    match poll_write_side_flush(state, cx) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {
                            park_write_waker(state, cx);
                            return Poll::Pending;
                        }
                    }
                    match Pin::new(&mut state.ws).poll_ready(cx) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(tung_to_io(e)));
                        }
                        Poll::Pending => {
                            park_write_waker(state, cx);
                            return Poll::Pending;
                        }
                    }
                    // ADR-0008 HP-3: one `Bytes::copy_from_slice` per
                    // WS-relayed chunk. With tokio-tungstenite >=0.26 the
                    // `Bytes` payload is uniquely owned, so tungstenite masks
                    // it in place (`try_into_mut`) instead of re-copying the
                    // frame — one allocation per chunk, down from the 0.24
                    // `Vec<u8>` copy + internal re-copy.
                    // Partial write: see `WS_WRITE_CHUNK` for why a caller
                    // slice is capped below tungstenite's write-buffer ceiling.
                    let accepted = buf.len().min(WS_WRITE_CHUNK);
                    if let Err(e) = Pin::new(&mut state.ws)
                        .start_send(Message::Binary(Bytes::copy_from_slice(&buf[..accepted])))
                    {
                        return Poll::Ready(Err(tung_to_io(e)));
                    }
                    // Drive the queued frame onto the wire. tokio-tungstenite's
                    // Sink buffers messages internally — without an explicit
                    // poll_flush here, a lone write (SS sends one address+payload
                    // packet then awaits a read) sits in the sink forever and
                    // both sides deadlock.
                    match poll_write_side_flush(state, cx) {
                        Poll::Ready(Ok(())) | Poll::Pending => {}
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                    return Poll::Ready(Ok(accepted));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.inner {
                WsInner::Pending(state) => {
                    // Flush forces the upgrade (with buffered early data).
                    let task = begin_upgrade(state);
                    self.inner = WsInner::Upgrading(task);
                }
                WsInner::Upgrading(_) => {
                    match poll_upgrade(&mut self.inner, cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => { /* now Connected, loop */ }
                    }
                }
                WsInner::Connected(state) => {
                    let r = poll_write_side_flush(state, cx);
                    if r.is_pending() {
                        park_write_waker(state, cx);
                    }
                    return r;
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let half_close = self.half_close_on_shutdown;
        loop {
            match &mut self.inner {
                WsInner::Pending(state) => {
                    let task = begin_upgrade(state);
                    self.inner = WsInner::Upgrading(task);
                }
                WsInner::Upgrading(_) => match poll_upgrade(&mut self.inner, cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                },
                WsInner::Connected(state) => {
                    if half_close {
                        match poll_write_side_flush(state, cx) {
                            Poll::Ready(Ok(())) => {
                                state.write_closed = true;
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => {
                                park_write_waker(state, cx);
                                return Poll::Pending;
                            }
                        }
                    }
                    match Pin::new(&mut state.ws).poll_close(cx) {
                        Poll::Ready(Ok(())) => {
                            state.flush_pending = false;
                            state.write_closed = true;
                            wake_parked_write_waker_write_side(state, cx);
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(tung_to_io(e))),
                        Poll::Pending => {
                            state.flush_pending = true;
                            park_write_waker(state, cx);
                            return Poll::Pending;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> WsConfig {
        WsConfig {
            path: "/".into(),
            host_header: Some("example.com".into()),
            extra_headers: Vec::new(),
            max_early_data: 0,
            early_data_header_name: None,
        }
    }

    fn assert_invalid_config(config: WsConfig, expected: &str) {
        let Err(err) = WsLayer::new(config) else {
            panic!("invalid websocket config unexpectedly succeeded");
        };
        match err {
            TransportError::Config(msg) => {
                assert!(
                    msg.contains(expected),
                    "expected config error containing {expected:?}, got: {msg}"
                );
            }
            other => panic!("expected TransportError::Config, got: {other:?}"),
        }
    }

    #[test]
    fn ws_new_rejects_crlf_in_path_before_deferred_upgrade() {
        let mut config = valid_config();
        config.path = "/ok\r\nX-Injected: yes".into();
        config.max_early_data = 1;

        assert_invalid_config(config, "invalid request config");
    }

    #[test]
    fn ws_new_rejects_crlf_in_host_header() {
        let mut config = valid_config();
        config.host_header = Some("good.example\r\nX-Injected: yes".into());

        assert_invalid_config(config, "invalid request config");
    }

    #[test]
    fn ws_new_rejects_invalid_early_data_header_name() {
        let mut config = valid_config();
        config.max_early_data = 1;
        config.early_data_header_name = Some("Bad Header".into());

        assert_invalid_config(config, "invalid request config");
    }

    /// Count transport write registrations while preserving the real
    /// duplex single-writable-slot behavior.
    struct ProbeDuplex {
        inner: tokio::io::DuplexStream,
        write_pends: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AsyncRead for ProbeDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ProbeDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let r = Pin::new(&mut self.inner).poll_write(cx, buf);
            if r.is_pending() {
                self.write_pends
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            r
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct ScriptedIoState {
        inbound: Vec<u8>,
        inbound_pos: usize,
        write_budget: usize,
        error_after_inbound: bool,
        manual_error: Option<io::ErrorKind>,
        sticky_error: Option<io::ErrorKind>,
        write_errors: usize,
    }

    /// In-memory transport for connected-state reads: writes accept a three-byte
    /// prefix then stall; reads supply one unmasked server Binary frame.
    struct ScriptedIo {
        state: std::sync::Arc<std::sync::Mutex<ScriptedIoState>>,
    }

    impl AsyncRead for ScriptedIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut state = self.state.lock().expect("scripted io state");
            if state.inbound_pos == state.inbound.len() {
                return Poll::Pending;
            }
            let n = (state.inbound.len() - state.inbound_pos).min(buf.remaining());
            if n == 0 {
                return Poll::Pending;
            }
            let pos = state.inbound_pos;
            buf.put_slice(&state.inbound[pos..pos + n]);
            state.inbound_pos += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptedIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut state = self.state.lock().expect("scripted io state");
            if let Some(kind) = state.sticky_error {
                state.write_errors += 1;
                return Poll::Ready(Err(io::Error::new(kind, "scripted persistent write error")));
            }
            let error = state.manual_error.or(state
                .error_after_inbound
                .then_some(io::ErrorKind::BrokenPipe)
                .filter(|_| state.inbound_pos == state.inbound.len()));
            if let Some(kind) = error {
                state.manual_error = None;
                state.error_after_inbound = false;
                state.write_errors += 1;
                return Poll::Ready(Err(io::Error::new(kind, "scripted write error")));
            }
            if state.write_budget == 0 {
                return Poll::Pending;
            }
            let n = buf.len().min(state.write_budget);
            state.write_budget -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn scripted_connected_ws(
        payload: &[u8],
        error_after_inbound: bool,
    ) -> (WsStream, std::sync::Arc<std::sync::Mutex<ScriptedIoState>>) {
        scripted_connected_ws_frames(&[payload], error_after_inbound).await
    }

    /// One unmasked server Binary frame per payload, concatenated in order —
    /// a single socket read can land several complete frames inside
    /// tungstenite's input buffer at once.
    async fn scripted_connected_ws_frames(
        payloads: &[&[u8]],
        error_after_inbound: bool,
    ) -> (WsStream, std::sync::Arc<std::sync::Mutex<ScriptedIoState>>) {
        let mut inbound = Vec::new();
        for payload in payloads {
            assert!(payload.len() < 126, "test frames use the short form");
            inbound.extend_from_slice(&[0x82, payload.len() as u8]);
            inbound.extend_from_slice(payload);
        }
        let state = std::sync::Arc::new(std::sync::Mutex::new(ScriptedIoState {
            inbound,
            inbound_pos: 0,
            write_budget: 3,
            error_after_inbound,
            manual_error: None,
            sticky_error: None,
            write_errors: 0,
        }));
        let inner: BoxStream = Box::new(ScriptedIo {
            state: std::sync::Arc::clone(&state),
        });
        let ws = WebSocketStream::from_raw_socket(
            inner,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            Some(ws_config()),
        )
        .await;
        (WsStream::connected(ws, false), state)
    }

    /// A write error observed while part of an accepted inbound frame is still
    /// undelivered must not truncate that plaintext. The terminal error waits
    /// until the complete frame suffix reaches the caller.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_error_waits_for_buffered_frame_suffix() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut stream, state) = scripted_connected_ws(b"abcdef", false).await;
        stream
            .write_all(&[0x42; 64])
            .await
            .expect("caller write is accepted before the wire tail drains");

        let mut first = [0u8; 2];
        stream
            .read_exact(&mut first)
            .await
            .expect("first frame slice");
        assert_eq!(&first, b"ab");

        state.lock().expect("scripted io state").manual_error = Some(io::ErrorKind::BrokenPipe);
        let mut second = [0u8; 2];
        stream
            .read_exact(&mut second)
            .await
            .expect("the first suffix slice must precede the flush error");
        assert_eq!(&second, b"cd");

        let mut third = [0u8; 2];
        stream
            .read_exact(&mut third)
            .await
            .expect("the final suffix slice must still precede the saved error");
        assert_eq!(&third, b"ef");

        let mut empty = [];
        std::future::poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut empty);
            Pin::new(&mut stream).poll_read(cx, &mut rb)
        })
        .await
        .expect("zero-capacity reads are a no-op");

        let mut scratch = [0u8; 1];
        let err = stream
            .read(&mut scratch)
            .await
            .expect_err("the deferred write error surfaces after the frame suffix");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(scratch, [0]);
        assert_eq!(
            state.lock().expect("scripted io state").write_errors,
            1,
            "deferral must not reobserve or multiply the one-shot write error"
        );
    }

    /// Control case: with no buffered plaintext, the same write error remains
    /// immediate instead of being hidden behind a later stream poll.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_error_without_buffered_payload_is_immediate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut stream, state) = scripted_connected_ws(b"abcdef", false).await;
        stream
            .write_all(&[0x42; 64])
            .await
            .expect("caller write is accepted before the wire tail drains");

        let mut all = [0u8; 6];
        stream
            .read_exact(&mut all)
            .await
            .expect("consume the complete inbound frame");
        assert_eq!(&all, b"abcdef");

        state.lock().expect("scripted io state").manual_error = Some(io::ErrorKind::BrokenPipe);
        let mut scratch = [0u8; 1];
        let err = stream
            .read(&mut scratch)
            .await
            .expect_err("an unbuffered flush error is immediate");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(scratch, [0]);
    }

    /// Same-poll window: the read-driven flush pends once, `poll_next` then
    /// supplies the final byte of a Binary frame, and the next flush attempt
    /// errors before the loop revisits the newly filled `read_buf`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_error_after_frame_enqueue_waits_for_payload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut stream, state) = scripted_connected_ws(b"abcdef", true).await;
        stream
            .write_all(&[0x42; 64])
            .await
            .expect("caller write is accepted before the wire tail drains");

        for expected in [b"ab", b"cd", b"ef"] {
            let mut buf = [0u8; 2];
            stream
                .read_exact(&mut buf)
                .await
                .expect("frame bytes must be delivered before the flush error");
            assert_eq!(&buf, expected);
        }

        let mut scratch = [0u8; 1];
        let err = stream
            .read(&mut scratch)
            .await
            .expect_err("the deferred write error surfaces after the whole frame");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(scratch, [0]);
        assert_eq!(
            state.lock().expect("scripted io state").write_errors,
            1,
            "same-poll deferral must observe the write error once"
        );
    }

    /// Two complete Binary frames land inside tungstenite's input buffer in
    /// a single socket read. A persistent outbound error observed after the
    /// first frame drains must not truncate the second: inbound plaintext
    /// already received and validated is causally independent of the
    /// outbound failure, so both frames are delivered in order and the
    /// error surfaces only once no further inbound plaintext is available
    /// without blocking.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_error_waits_for_every_preread_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut stream, state) = scripted_connected_ws_frames(&[b"abc", b"def"], false).await;
        stream
            .write_all(&[0x42; 64])
            .await
            .expect("caller write is accepted before the wire tail drains");

        // The first frame drains completely; both frames entered
        // tungstenite's input buffer with the same socket read.
        let mut first = [0u8; 3];
        stream
            .read_exact(&mut first)
            .await
            .expect("first preread frame");
        assert_eq!(&first, b"abc");

        // The outbound write side now fails on every attempt.
        state.lock().expect("scripted io state").sticky_error = Some(io::ErrorKind::BrokenPipe);

        // The second frame never touches the socket or the write side:
        // tungstenite decodes it purely from its input buffer.
        let mut second = [0u8; 3];
        stream
            .read_exact(&mut second)
            .await
            .expect("the second preread frame must precede the flush error");
        assert_eq!(&second, b"def");

        let mut scratch = [0u8; 1];
        let err = stream
            .read(&mut scratch)
            .await
            .expect_err("the deferred write error surfaces after both preread frames");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(scratch, [0]);
    }

    /// Combined ordering: the error is observed while the first frame is
    /// only half drained. The latch must hold across the remainder of that
    /// frame, across the second pre-read frame behind it, and surface only
    /// once both are delivered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_error_latched_mid_frame_waits_for_preread_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut stream, state) = scripted_connected_ws_frames(&[b"abc", b"def"], false).await;
        stream
            .write_all(&[0x42; 64])
            .await
            .expect("caller write is accepted before the wire tail drains");

        let mut first = [0u8; 2];
        stream
            .read_exact(&mut first)
            .await
            .expect("first frame prefix");
        assert_eq!(&first, b"ab");

        state.lock().expect("scripted io state").sticky_error = Some(io::ErrorKind::BrokenPipe);

        let mut rest = [0u8; 4];
        stream
            .read_exact(&mut rest)
            .await
            .expect("the frame suffix and the preread frame must precede the flush error");
        assert_eq!(&rest, b"cdef");

        let mut scratch = [0u8; 1];
        let err = stream
            .read(&mut scratch)
            .await
            .expect_err("the deferred write error surfaces after both frames");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    /// Control case: once inbound is empty, a persistent outbound error is
    /// terminal rather than a one-shot — the read side must not fall silent
    /// or report a clean EOF after the first surface while the failure
    /// persists.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn flush_error_surfaces_again_while_outbound_keeps_failing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut stream, state) = scripted_connected_ws_frames(&[b"ab"], false).await;
        stream
            .write_all(&[0x42; 64])
            .await
            .expect("caller write is accepted before the wire tail drains");

        let mut all = [0u8; 2];
        stream
            .read_exact(&mut all)
            .await
            .expect("consume the complete inbound frame");
        assert_eq!(&all, b"ab");

        state.lock().expect("scripted io state").sticky_error = Some(io::ErrorKind::BrokenPipe);

        let mut scratch = [0u8; 1];
        for _ in 0..2 {
            let err = stream
                .read(&mut scratch)
                .await
                .expect_err("a persistent write error keeps surfacing once inbound is empty");
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        }
    }

    /// A single caller write is reported accepted even when socket
    /// backpressure leaves part of its binary frame inside tungstenite.
    /// The write-then-read handshake shape must still put that tail on
    /// the wire: the peer starts reading only after the write has been
    /// accepted, then answers only once the complete frame arrives.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_drives_pending_binary_frame_tail() {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_tungstenite::tungstenite::Message;

        let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
        let peer_payload = payload.clone();
        let (client_io, peer_io) = tokio::io::duplex(8);
        let (start_tx, start_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(peer_io)
                .await
                .expect("peer accepts upgrade");
            start_rx.await.expect("client write must be accepted first");
            let msg = ws
                .next()
                .await
                .expect("peer must receive the complete frame")
                .expect("valid websocket frame");
            assert_eq!(msg, Message::Binary(peer_payload.into()));
            ws.send(Message::Binary(b"ok".to_vec().into()))
                .await
                .expect("peer sends reply");
        });

        let mut stream = WsLayer::new(valid_config())
            .expect("WsLayer::new")
            .connect(Box::new(client_io))
            .await
            .expect("client upgrades");
        stream
            .write_all(&payload)
            .await
            .expect("first frame is synchronously accepted");
        start_tx
            .send(())
            .expect("peer is waiting for the write to be accepted");

        let mut reply = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut reply))
            .await
            .expect("read-only wait hung: data-frame tail never left the client")
            .expect("client reads reply");
        assert_eq!(&reply, b"ok");
        peer.await.expect("peer task");
    }

    /// A waker counting its own fires — stands in for a second task in the
    /// split-across-tasks interleavings (vmess/mux layering splits the chained
    /// stream with `tokio::io::split`).
    struct CountWake(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for CountWake {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        fn wake_by_ref(self: &std::sync::Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn counting_cx() -> (std::sync::Arc<CountWake>, Waker) {
        let count = std::sync::Arc::new(CountWake(std::sync::atomic::AtomicUsize::new(0)));
        let waker = Waker::from(std::sync::Arc::clone(&count));
        (count, waker)
    }

    /// Write-gated, read-idle inner for handoff tests: the write side accepts
    /// at most `budget` bytes (test-refilled) then parks, capturing the waker
    /// the flush attempt registered; the read side pends forever so no inbound
    /// frame can interfere with the flush-drive assertions.
    struct GatedIoState {
        sink: Vec<u8>,
        budget: usize,
        write_waker: Option<Waker>,
    }

    struct GatedWriteIo {
        state: std::sync::Arc<std::sync::Mutex<GatedIoState>>,
    }

    impl AsyncRead for GatedWriteIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for GatedWriteIo {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut state = self.state.lock().expect("gated io state");
            if state.budget == 0 {
                state.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = buf.len().min(state.budget);
            state.sink.extend_from_slice(&buf[..n]);
            state.budget -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn gated_connected_ws(
        budget: usize,
    ) -> (WsStream, std::sync::Arc<std::sync::Mutex<GatedIoState>>) {
        let state = std::sync::Arc::new(std::sync::Mutex::new(GatedIoState {
            sink: Vec::new(),
            budget,
            write_waker: None,
        }));
        let inner: BoxStream = Box::new(GatedWriteIo {
            state: std::sync::Arc::clone(&state),
        });
        let ws = WebSocketStream::from_raw_socket(
            inner,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            Some(ws_config()),
        )
        .await;
        (WsStream::connected(ws, false), state)
    }

    /// Split-task fan-out: a read-driven flush must not actively wake the
    /// writer merely because it pended — with layering proxies in between,
    /// two wakers for one outer task compare unequal and the active handoff
    /// manufactures a no-progress reschedule loop. The waker the read poll
    /// leaves in the inner writable slot must instead reach both halves when
    /// the transport later fires it. Flush completion remains a terminal
    /// handoff because a synchronous completion need not produce any later
    /// readiness event.
    #[tokio::test]
    async fn read_flush_registers_fanout_and_completion_releases_writer() {
        let (mut stream, state) = gated_connected_ws(0).await;
        let payload = [0x42u8; 16];

        let (count_a, waker_a) = counting_cx();
        let mut cx_a = Context::from_waker(&waker_a);
        let (count_b, waker_b) = counting_cx();
        let mut cx_b = Context::from_waker(&waker_b);

        // Task A: the write is reported accepted while the wire is stalled,
        // leaving the frame tail inside tungstenite.
        let written = Pin::new(&mut stream).poll_write(&mut cx_a, &payload);
        assert!(matches!(written, Poll::Ready(Ok(16))), "{written:?}");
        assert!(
            state.lock().expect("gated io state").sink.is_empty(),
            "budget 0: nothing may reach the wire yet"
        );

        // Task A: an explicit flush pends and parks the writer.
        let flushed = Pin::new(&mut stream).poll_flush(&mut cx_a);
        assert!(flushed.is_pending(), "{flushed:?}");
        count_a.0.store(0, std::sync::atomic::Ordering::SeqCst);

        // Task B reads: the read-driven flush pends again. That pending
        // attempt must register fan-out, not actively wake either task.
        let mut scratch = [0u8; 64];
        {
            let mut rb = ReadBuf::new(&mut scratch);
            let r = Pin::new(&mut stream).poll_read(&mut cx_b, &mut rb);
            assert!(r.is_pending(), "no inbound frame: {r:?}");
        }
        assert_eq!(
            count_a.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a pending read-driven flush must not actively wake the writer"
        );
        assert_eq!(
            count_b.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a pending read-driven flush must not self-wake the reader"
        );

        // The registration left in the writable slot is the event-driven
        // handoff: firing it must reach the parked writer through the
        // tokio-tungstenite proxy waker chain, and the reader too.
        let registered = state
            .lock()
            .expect("gated io state")
            .write_waker
            .clone()
            .expect("blocked read-driven flush must register a writable waker");
        registered.wake_by_ref();
        assert_eq!(
            count_a.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "writable registration must reach the parked writer exactly once"
        );
        assert!(
            count_b.0.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "writable registration must also reach the reader"
        );

        count_a.0.store(0, std::sync::atomic::Ordering::SeqCst);
        count_b.0.store(0, std::sync::atomic::Ordering::SeqCst);

        // A synchronous completion inside B's read poll generates no future
        // readiness event, so completion remains the terminal writer handoff.
        state.lock().expect("gated io state").budget = 1 << 20;
        {
            let mut rb = ReadBuf::new(&mut scratch);
            let r = Pin::new(&mut stream).poll_read(&mut cx_b, &mut rb);
            assert!(r.is_pending(), "no inbound frame: {r:?}");
        }
        assert_eq!(
            count_a.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "flush completion in a read must wake the parked write task"
        );
        assert_eq!(
            count_b.0.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the completing reader runs already — no read-side self-wake"
        );
        assert!(
            !state.lock().expect("gated io state").sink.is_empty(),
            "the opened gate must have let the queued frame onto the wire"
        );
    }

    /// A join/select-shaped task can poll its writer first, then complete the
    /// flush from its reader in the same outer poll. Even when both halves
    /// use the same task waker, the writer still needs one terminal re-poll.
    #[tokio::test]
    async fn synchronous_read_flush_completion_wakes_same_task_parked_writer() {
        let (mut stream, state) = gated_connected_ws(0).await;
        let payload = [0x42u8; 16];
        let (count, waker) = counting_cx();
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &payload),
            Poll::Ready(Ok(16))
        ));
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        count.0.store(0, std::sync::atomic::Ordering::SeqCst);
        state.lock().expect("gated io state").budget = 1 << 20;

        let mut scratch = [0u8; 64];
        let mut rb = ReadBuf::new(&mut scratch);
        assert!(Pin::new(&mut stream)
            .poll_read(&mut cx, &mut rb)
            .is_pending());
        assert_eq!(
            count.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "same-task writer polled earlier in the outer poll still needs release"
        );
    }

    /// Split cross-task shape: a writer parked in explicit `flush` can be
    /// overwritten in the transport's single writable slot by the read-driven
    /// flush. If that read task then goes silent, the parked writer must still
    /// be re-driven when the peer opens capacity.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_read_flush_stall_rekeys_writable_slot_to_parked_writer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
        let (client_io, peer_io) = tokio::io::duplex(8);
        let write_pends = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe = ProbeDuplex {
            inner: client_io,
            write_pends: std::sync::Arc::clone(&write_pends),
        };
        let (start_tx, start_rx) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(peer_io)
                .await
                .expect("peer accepts upgrade");
            start_rx.await.expect("client read probe must finish first");
            let mut buf = [0u8; 17];
            loop {
                if ws
                    .get_mut()
                    .read(&mut buf)
                    .await
                    .expect("peer drains websocket bytes")
                    == 0
                {
                    break;
                }
            }
        });

        let mut stream = WsLayer::new(valid_config())
            .expect("WsLayer::new")
            .connect(Box::new(probe))
            .await
            .expect("client upgrades");
        stream
            .write_all(&payload)
            .await
            .expect("first frame is synchronously accepted");
        write_pends.store(0, std::sync::atomic::Ordering::SeqCst);
        let (mut rd, mut wr) = tokio::io::split(stream);

        let (flush_tx, flush_rx) = tokio::sync::oneshot::channel();
        let writer = tokio::spawn(async move {
            wr.flush().await.expect("writer flush");
            let _ = flush_tx.send(());
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while write_pends.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("writer never parked in flush");

        let (polled_tx, polled_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut scratch = [0u8; 1];
            {
                let mut read = Box::pin(rd.read(&mut scratch));
                let waker = futures_util::task::noop_waker_ref();
                let mut cx = Context::from_waker(waker);
                assert!(
                    std::future::Future::poll(read.as_mut(), &mut cx).is_pending(),
                    "no inbound websocket frame: the probe read must park"
                );
            }
            let _ = polled_tx.send(());
            let _ = release_rx.await;
            drop(rd);
        });
        polled_rx.await.expect("read probe never polled");

        start_tx.send(()).expect("peer is waiting to drain");
        tokio::time::timeout(Duration::from_secs(2), flush_rx)
            .await
            .expect("parked split websocket writer stayed asleep")
            .expect("flush completion signal");
        writer.await.expect("writer task");
        let _ = release_tx.send(());
        reader.await.expect("reader task");
        peer.abort();
    }

    /// Early-data upgrade split-wake shape: once the whole caller write fit
    /// in the early-data header, both split halves end up parked on the same
    /// upgrade, but a `JoinHandle` keeps only the last registered waker.
    /// Completion itself must broadcast to every parked half — waking only
    /// the reader would leave it waiting for the response while the writer,
    /// which alone can send the request body the peer is waiting for, stays
    /// asleep forever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upgrade_completion_wakes_every_parked_half() {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, peer_io) = tokio::io::duplex(4096);
        let inner: BoxStream = Box::new(client_io);
        let mut stream = WsStream::pending(
            inner,
            "ws://example.com/".into(),
            "example.com".into(),
            Vec::new(),
            2048,
            "Sec-WebSocket-Protocol".into(),
            false,
        );

        let (count_w, waker_w) = counting_cx();
        let mut cx_w = Context::from_waker(&waker_w);
        let (count_r, waker_r) = counting_cx();
        let mut cx_r = Context::from_waker(&waker_r);

        // The whole first write fits the early-data buffer: the caller is
        // done before the upgrade even starts (the VMess header shape).
        let written = Pin::new(&mut stream).poll_write(&mut cx_w, b"hello");
        assert!(matches!(written, Poll::Ready(Ok(5))), "{written:?}");
        assert!(
            matches!(stream.inner, WsInner::Pending(_)),
            "a fully buffered write must not start the upgrade"
        );

        // The writer half parks on the upgrade first, the reader half
        // second — the ordering that evicts the writer from the join waker.
        assert!(Pin::new(&mut stream).poll_flush(&mut cx_w).is_pending());
        assert!(matches!(stream.inner, WsInner::Upgrading(_)));
        {
            let mut scratch = [0u8; 8];
            let mut rb = ReadBuf::new(&mut scratch);
            assert!(Pin::new(&mut stream)
                .poll_read(&mut cx_r, &mut rb)
                .is_pending());
        }

        // Only now answer the upgrade: both halves are already parked. The
        // server echoes the subprotocol header — RFC 6455 selection, which
        // tungstenite enforces on the client; early-data deployments rely on
        // it to carry the header-mangled payload.
        let server = tokio::spawn(async move {
            use tokio_tungstenite::tungstenite::handshake::server::{Callback, Request, Response};
            struct EchoProtocol;
            impl Callback for EchoProtocol {
                fn on_request(
                    self,
                    request: &Request,
                    mut response: Response,
                ) -> std::result::Result<
                    Response,
                    tokio_tungstenite::tungstenite::http::Response<Option<String>>,
                > {
                    if let Some(proto) = request.headers().get("sec-websocket-protocol") {
                        response.headers_mut().insert(
                            tokio_tungstenite::tungstenite::http::header::SEC_WEBSOCKET_PROTOCOL,
                            proto.clone(),
                        );
                    }
                    Ok(response)
                }
            }
            let mut ws = tokio_tungstenite::accept_hdr_async(peer_io, EchoProtocol)
                .await
                .expect("peer accepts upgrade");
            while let Some(Ok(msg)) = ws.next().await {
                if msg.is_binary() {
                    ws.send(msg).await.expect("peer echoes");
                }
            }
        });

        // Upgrade completion itself is the broadcast: both parked halves
        // must be woken with no observing poll at all — a JoinHandle would
        // fire only the last registered one and strand the writer.
        tokio::time::timeout(Duration::from_secs(5), async {
            while count_r.0.load(std::sync::atomic::Ordering::SeqCst) == 0
                || count_w.0.load(std::sync::atomic::Ordering::SeqCst) == 0
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("upgrade completion must wake both parked halves");
        assert_eq!(
            count_w.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the writer half is woken exactly once by the completion broadcast"
        );
        assert_eq!(
            count_r.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the reader half is woken exactly once by the completion broadcast"
        );

        // The first half to re-poll consumes the outcome and finishes the
        // connected transition; the read itself still pends because the
        // peer has nothing to echo yet.
        {
            let mut scratch = [0u8; 8];
            let mut rb = ReadBuf::new(&mut scratch);
            assert!(Pin::new(&mut stream)
                .poll_read(&mut cx_r, &mut rb)
                .is_pending());
        }
        assert!(
            matches!(stream.inner, WsInner::Connected(_)),
            "the observing poll must finish the upgrade transition"
        );

        // The woken writer can now put the body on the wire; the echo
        // roundtrip proves both halves make progress after the upgrade.
        tokio::time::timeout(Duration::from_secs(5), async {
            stream.write_all(b"body").await.expect("write body");
            stream.flush().await.expect("flush body");
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await.expect("read echo");
            assert_eq!(&reply, b"body");
        })
        .await
        .expect("post-upgrade echo roundtrip hung");
        server.abort();
    }

    /// Lifetime regression: the deferred upgrade task is spawned lazily —
    /// the first flush/read poll spawns it onto the *current* runtime. If
    /// that runtime shuts down before the task's first poll (the spawning
    /// poll itself only ever entered the runtime context, never drove its
    /// scheduler), tokio drops the task future without ever running it.
    /// The completion outcome must still be published: the dropped task
    /// owns the handshake, the 10-second timeout inside it is gone with
    /// the task, and no other driver exists — a surviving half polled on
    /// a second runtime would otherwise register its waker into shared
    /// state nothing will ever resolve and park forever. (Baseline shape:
    /// a `JoinHandle` poll resolves with a cancellation error.)
    #[test]
    fn upgrade_task_dropped_before_first_poll_publishes_terminal_error() {
        let rt_a = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime a");

        // Public deferred entry: positive early-data cap defers the
        // upgrade out of `connect` — connecting itself spawns nothing.
        let mut stream = rt_a.block_on(async {
            let (client_io, _peer) = tokio::io::duplex(4096);
            let config = WsConfig {
                max_early_data: 2048,
                ..valid_config()
            };
            WsLayer::new(config)
                .expect("ws layer config")
                .connect(Box::new(client_io))
                .await
                .expect("deferred connect spawns nothing")
        });

        // Enter runtime A's context (without driving its scheduler) and
        // poll once: the upgrade task is spawned onto A, but A never gets
        // a chance to poll it even once.
        {
            let _enter = rt_a.enter();
            let (_count, waker) = counting_cx();
            let mut cx = Context::from_waker(&waker);
            assert!(
                Pin::new(&mut stream).poll_flush(&mut cx).is_pending(),
                "the upgrade must park the first flush"
            );
        }

        // A shuts down with the upgrade task never polled: tokio drops
        // the task future unread. The completion guard must still publish
        // a terminal outcome for the surviving half.
        drop(rt_a);

        // A later poll on a second runtime observes the terminal error
        // instead of parking forever. Deterministic: the guard's drop is
        // synchronous inside runtime teardown, so the outcome is already
        // published before this poll — a `Pending` here is the bug itself,
        // not a race.
        let rt_b = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime b");
        rt_b.block_on(async {
            let (_count, waker) = counting_cx();
            let mut cx = Context::from_waker(&waker);
            match Pin::new(&mut stream).poll_flush(&mut cx) {
                Poll::Ready(Err(e)) => {
                    assert!(
                        e.to_string().contains("ws upgrade"),
                        "terminal error should name the upgrade task: {e}"
                    );
                }
                other => {
                    panic!("cancelled-before-poll upgrade must resolve terminally, got {other:?}")
                }
            }
        });
    }
}

#[cfg(test)]
mod io_preserve_tests {
    use super::*;

    #[test]
    fn tung_to_io_preserves_raw_errno() {
        // 105 = ENOBUFS on Linux; opaque elsewhere — the assert is
        // round-trip preservation, not the platform meaning.
        let e = tokio_tungstenite::tungstenite::Error::Io(io::Error::from_raw_os_error(105));
        let io = tung_to_io(e);
        assert_eq!(io.raw_os_error(), Some(105));
    }

    /// An inner stream that fails every op with a raw errno (issue #680).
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

    #[tokio::test]
    async fn eager_connect_surfaces_io_errno() {
        let layer = WsLayer::new(WsConfig {
            path: "/".into(),
            host_header: Some("example.com".into()),
            extra_headers: Vec::new(),
            max_early_data: 0,
            early_data_header_name: None,
        })
        .expect("config");
        let Err(err) = layer.connect(Box::new(ErrnoStream(105))).await else {
            panic!("upgrade on an always-failing stream must error");
        };
        match err {
            TransportError::Io(io) => assert_eq!(io.raw_os_error(), Some(105)),
            other => panic!("io-bearing upgrade failure must surface as Io, got {other:?}"),
        }
    }

    #[test]
    fn tung_to_io_keeps_non_io_errors_wrapped() {
        let io = tung_to_io(tokio_tungstenite::tungstenite::Error::ConnectionClosed);
        assert_eq!(io.raw_os_error(), None);
        assert_eq!(io.kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn ws_poll_shutdown_flushes_without_close_frame_and_preserves_inbound_reply() {
        use futures_util::{SinkExt, StreamExt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let first = ws.next().await.unwrap().unwrap();
            assert_eq!(first, Message::Binary(Bytes::from_static(b"req")));
            // Peer must NOT receive a Close frame on client half-close; send reply after brief delay.
            tokio::time::sleep(Duration::from_millis(30)).await;
            ws.send(Message::Binary(Bytes::from_static(b"reply")))
                .await
                .unwrap();
            ws.close(None).await.unwrap();
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let layer = WsLayer::new(WsConfig {
            path: "/".into(),
            host_header: Some("example.com".into()),
            ..WsConfig::default()
        })
        .unwrap()
        .with_half_close_on_shutdown(true);
        let mut stream = layer.connect(Box::new(tcp)).await.unwrap();
        stream.write_all(b"req").await.unwrap();
        stream.shutdown().await.unwrap();
        // Post-shutdown writes must fail with BrokenPipe.
        let err = stream.write(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        // In-flight reply must still arrive cleanly.
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"reply");
        server.await.unwrap();
    }

    #[test]
    fn ws_new_rejects_reserved_headers_and_non_origin_paths() {
        for bad_path in ["", "relative", "@evil.com/ws", "//evil.com/ws", "/ws#frag"] {
            let err = WsLayer::new(WsConfig {
                path: bad_path.into(),
                host_header: Some("example.com".into()),
                extra_headers: Vec::new(),
                max_early_data: 0,
                early_data_header_name: None,
            })
            .err()
            .unwrap_or_else(|| panic!("{bad_path} must fail"));
            assert!(
                matches!(err, TransportError::Config(_)),
                "{bad_path}: {err:?}"
            );
        }
        for reserved in [
            "Connection",
            "Upgrade",
            "Sec-WebSocket-Key",
            "Sec-WebSocket-Version",
            "Sec-WebSocket-Extensions",
            "Sec-WebSocket-Protocol",
            "Content-Length",
            "Transfer-Encoding",
        ] {
            let err = WsLayer::new(WsConfig {
                path: "/ws".into(),
                host_header: Some("example.com".into()),
                extra_headers: vec![(reserved.into(), "v".into())],
                max_early_data: 0,
                early_data_header_name: None,
            })
            .err()
            .unwrap_or_else(|| panic!("{reserved} must fail"));
            assert!(
                matches!(err, TransportError::Config(_)),
                "{reserved}: {err:?}"
            );
        }
        for bad_ed in [
            "Host",
            "Content-Length",
            "Transfer-Encoding",
            "Sec-WebSocket-Key",
        ] {
            let err = WsLayer::new(WsConfig {
                path: "/ws".into(),
                host_header: Some("example.com".into()),
                extra_headers: Vec::new(),
                max_early_data: 64,
                early_data_header_name: Some(bad_ed.into()),
            })
            .err()
            .unwrap_or_else(|| panic!("{bad_ed} must fail"));
            assert!(
                matches!(err, TransportError::Config(_)),
                "{bad_ed}: {err:?}"
            );
        }
    }
}
