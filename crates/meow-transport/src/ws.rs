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
use std::task::{Context, Poll, Waker};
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
}

impl WsLayer {
    /// Create a `WsLayer` from the given configuration.
    ///
    /// Returns `Err` if:
    /// - `host_header` is `None` — normalization (fallback to the proxy's
    ///   `server:` address) is the caller's responsibility; `meow-transport`
    ///   does not infer values from context it cannot see (ADR-0001 §1).
    /// - any key/value in `extra_headers` is not a valid HTTP header name/value —
    ///   caught here at construction time so the error surfaces as a config
    ///   error rather than a panic mid-connection.
    ///
    /// Logs a `warn!` if both `host_header` and a `Host` entry in
    /// `extra_headers` are set — the conflict is detectable at construction
    /// time and warning once here avoids per-connection spam.
    pub fn new(config: WsConfig) -> Result<Self> {
        // F1: require host_header (ADR-0001 §1 — transport never infers values).
        if config.host_header.is_none() {
            return Err(TransportError::Config(
                "ws: host_header must be set; \
                 fall back to the proxy server address in the config layer"
                    .into(),
            ));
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
        let early_value = if config.max_early_data > 0 {
            "ZWFybHk"
        } else {
            ""
        };

        // F2: validate the actual request shape at construction time.
        // build_request can fail on InvalidUri, InvalidHeaderName, or
        // InvalidHeaderValue; catching it here means begin_upgrade cannot panic
        // on deferred early-data connections.
        build_request(&uri, host, &config.extra_headers, early_header, early_value)
            .map_err(|e| TransportError::Config(format!("ws: invalid request config: {e}")))?;

        let host_in_extra = config
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("host"));
        if host_in_extra && config.host_header.is_some() {
            warn!(
                "ws: both host_header and extra_headers[\"Host\"] are set; \
                 host_header wins (extra Host entry dropped)"
            );
        }
        Ok(Self { config })
    }
}

#[async_trait]
impl Transport for WsLayer {
    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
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
            Ok(Box::new(WsStream::connected(ws)))
        } else {
            // Deferred path — accumulate early data on first writes.
            Ok(Box::new(WsStream::pending(
                inner,
                uri,
                host,
                extra,
                max_early_data,
                early_header,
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

/// Guard around the spawned upgrade task. Aborting on drop releases the
/// inner stream (and its fd) as soon as the caller abandons the upgrade —
/// a oneshot `Receiver` drop did not cancel the task, so a hung peer
/// could pin the fd indefinitely (issue #669). A `JoinHandle` keeps
/// `WsStream: Sync` without boxing the non-Sync handshake future.
struct UpgradeTask {
    handle: tokio::task::JoinHandle<io::Result<WebSocketStream<BoxStream>>>,
    /// Set once the handle resolves — a `JoinHandle` panics when polled
    /// after completion, but a caller that retries after a failed
    /// upgrade polls us again; return a stable terminal error instead.
    done: bool,
}

impl Future for UpgradeTask {
    type Output = io::Result<WebSocketStream<BoxStream>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.done {
            return Poll::Ready(Err(io::Error::other("ws upgrade task already resolved")));
        }
        match Pin::new(&mut self.handle).poll(cx) {
            Poll::Ready(result) => {
                self.done = true;
                // JoinError is only reachable if the task panicked
                // (aborts happen on drop, when nothing polls the guard).
                Poll::Ready(result.unwrap_or_else(|e| Err(io::Error::other(e))))
            }
            Poll::Pending => Poll::Pending,
        }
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
    /// the transport's single writable slot, so both completion and an
    /// incomplete read-driven attempt must hand progress back to this waiter.
    parked_write_waker: Option<Waker>,
    /// Terminal write error observed while inbound plaintext was buffered.
    /// The plaintext is delivered first; this is surfaced once it is empty.
    pending_read_flush_error: Option<io::Error>,
}

enum WsInner {
    Pending(Box<PendingState>),
    /// Upgrade in progress; aborting the guard on drop releases the fd.
    Upgrading(UpgradeTask),
    Connected(Box<ConnectedState>),
}

struct WsStream {
    inner: WsInner,
}

impl WsStream {
    fn connected(ws: WebSocketStream<BoxStream>) -> Self {
        Self {
            inner: WsInner::Connected(Box::new(ConnectedState {
                ws,
                read_buf: Bytes::new(),
                read_pos: 0,
                flush_pending: false,
                parked_write_waker: None,
                pending_read_flush_error: None,
            })),
        }
    }

    fn pending(
        inner: BoxStream,
        uri: String,
        host: String,
        extra_headers: Vec<(String, String)>,
        max_early_data: usize,
        early_header_name: String,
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

    let handle = tokio::spawn(async move {
        match tokio::time::timeout(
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
        }
    });
    UpgradeTask {
        handle,
        done: false,
    }
}

// ─── Poll helpers ─────────────────────────────────────────────────────────────

/// Poll the upgrade channel; on success, replace `inner` with a `Connected`
/// state.  Returns `Poll::Pending` while the handshake is in progress, or
/// `Poll::Ready(Err(_))` on failure.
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

fn wake_parked_write_waker(state: &mut ConnectedState, cx: &Context<'_>) {
    if let Some(w) = state.parked_write_waker.take() {
        if !w.will_wake(cx.waker()) {
            w.wake();
        }
    }
}

/// Poll the websocket sink flush while maintaining `flush_pending`.
/// `Pending` is non-terminal for reads: they may continue consuming inbound
/// bytes, but the flag keeps later read polls driving the queued tail.
fn poll_connected_flush(state: &mut ConnectedState, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match Pin::new(&mut state.ws).poll_flush(cx) {
        Poll::Ready(Ok(())) => {
            state.flush_pending = false;
            wake_parked_write_waker(state, cx);
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Err(e)) => Poll::Ready(Err(tung_to_io(e))),
        Poll::Pending => {
            state.flush_pending = true;
            Poll::Pending
        }
    }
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

                    let has_buffered = state.read_pos < state.read_buf.len();
                    if !has_buffered {
                        if let Some(e) = state.pending_read_flush_error.take() {
                            return Poll::Ready(Err(e));
                        }
                    }

                    // A write reported accepted may still own a partial data
                    // frame inside tungstenite. Keep driving it while plaintext
                    // is delivered, but latch an error behind already-received
                    // bytes instead of truncating them.
                    if state.flush_pending && state.pending_read_flush_error.is_none() {
                        match poll_connected_flush(state, cx) {
                            Poll::Ready(Ok(())) => {}
                            Poll::Pending => wake_parked_write_waker(state, cx),
                            Poll::Ready(Err(e)) => {
                                wake_parked_write_waker(state, cx);
                                if has_buffered {
                                    state.pending_read_flush_error = Some(e);
                                } else {
                                    return Poll::Ready(Err(e));
                                }
                            }
                        }
                    }

                    // Drain leftover bytes from the previous frame.
                    if has_buffered {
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

                    // Poll next WebSocket message.
                    let msg = match Pin::new(&mut state.ws).poll_next(cx) {
                        Poll::Ready(x) => x,
                        Poll::Pending => return Poll::Pending,
                    };
                    match msg {
                        None => return Poll::Ready(Ok(())), // EOF
                        Some(Err(e)) => return Poll::Ready(Err(tung_to_io(e))),
                        Some(Ok(Message::Binary(data))) => {
                            state.read_buf = data;
                            state.read_pos = 0;
                            // loop to drain
                        }
                        Some(Ok(Message::Close(_))) => {
                            return Poll::Ready(Ok(())); // EOF
                        }
                        Some(Ok(Message::Text(_))) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "ws: unexpected text frame",
                            )));
                        }
                        Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {
                            // Tungstenite queues the matching pong and flushes
                            // it on subsequent reads, including after write
                            // backpressure. A manual pong replaces that reply
                            // and can leave it buffered on a read-only tunnel.
                            // Control frames carry no byte-stream payload.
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
                    // Drain the previously accepted frame before queuing
                    // another. Sink readiness alone can accept small frames
                    // while the socket is blocked, filling the bounded buffer.
                    match poll_connected_flush(state, cx) {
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
                    match poll_connected_flush(state, cx) {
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
                    let r = poll_connected_flush(state, cx);
                    if r.is_pending() {
                        park_write_waker(state, cx);
                    }
                    return r;
                }
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
                WsInner::Connected(state) => match Pin::new(&mut state.ws).poll_close(cx) {
                    Poll::Ready(Ok(())) => {
                        state.flush_pending = false;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(tung_to_io(e))),
                    Poll::Pending => {
                        state.flush_pending = true;
                        park_write_waker(state, cx);
                        return Poll::Pending;
                    }
                },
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
        assert!(payload.len() < 126, "test frames use the short form");
        let mut inbound = vec![0x82, payload.len() as u8];
        inbound.extend_from_slice(payload);
        let state = std::sync::Arc::new(std::sync::Mutex::new(ScriptedIoState {
            inbound,
            inbound_pos: 0,
            write_budget: 3,
            error_after_inbound,
            manual_error: None,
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
        (WsStream::connected(ws), state)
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
}
