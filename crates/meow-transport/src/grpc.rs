//! gRPC (gun) transport layer.
//!
//! Implements the "gun" protocol used by VLESS/VMess over gRPC:
//! a minimal gRPC-over-HTTP/2 framing that wraps each payload in a single
//! proto field-1 length-delimited bytes message, then applies the standard
//! gRPC 5-byte length-prefix framing.
//!
//! # Wire format
//!
//! For each write of `payload` bytes:
//! ```text
//! gRPC frame header (5 bytes):
//!   byte[0]     = 0x00          — no compression (always; compressed=true rejected)
//!   bytes[1..5] = BE32(inner_len) — big-endian length of the inner protobuf message
//! Inner protobuf message (inner_len bytes):
//!   0x0A              — proto field 1, wire type 2 (length-delimited bytes)
//!   uleb128(payload_len) — varint-encoded byte count of payload
//!   payload           — the raw application-layer bytes
//! ```
//!
//! upstream: transport/gun/gun.go (xray-core)
//! No tonic, no prost — framing is hand-rolled per ADR-0001 §3.
//!
//! # HTTP/2 request headers
//!
//! `:method: POST`
//! `:path: /{service_name}/Tun`  (NOT `/Send` or `/Recv` — upstream uses `Tun`)
//! `content-type: application/grpc`
//! `te: trailers`

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::h2_common::{RecvState, SharedH2, SharedH2Slot, StreamLease};
use crate::{Result, Stream, Transport, TransportError};

// ─── Public types ─────────────────────────────────────────────────────────────

/// Configuration for the gRPC (gun) transport layer.
#[derive(Debug, Clone)]
pub struct GrpcConfig {
    /// gRPC service name — used to build the `:path` pseudo-header as
    /// `/{service_name}/Tun`.
    ///
    /// upstream: `grpc-service-name` YAML key; default `"GunService"`.
    pub service_name: String,

    /// HTTP/2 `:authority` pseudo-header value (i.e. the virtual host).
    ///
    /// Upstream hard-codes `"localhost"` when no explicit authority is configured.
    /// We expose it as a configurable field so VLESS / VMess adapters can pass the
    /// outbound server name here instead of leaving it as "localhost".
    ///
    /// task #70: pre-VLESS hardening — must be set before gRPC-over-VLESS lands.
    pub authority: String,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            service_name: "GunService".into(),
            authority: "localhost".into(),
        }
    }
}

// ─── GrpcLayer ────────────────────────────────────────────────────────────────

/// Transport layer that wraps an inner stream with gRPC (gun) framing over HTTP/2.
pub struct GrpcLayer {
    config: GrpcConfig,
    /// The last h2 connection `connect_shared` opened: later tunnels open
    /// a new stream on it (`reuse`) instead of a new TCP + TLS/REALITY
    /// session, as mihomo/Xray gRPC clients do. A plain `connect` (relay
    /// chains, probes) never populates it. Each REALITY handshake makes
    /// the server fetch `dest`, so per-tunnel connections cost a dest
    /// round trip every time.
    session: SharedH2Slot,
}

impl GrpcLayer {
    /// Create a `GrpcLayer` from the given configuration.
    pub fn new(config: GrpcConfig) -> Self {
        Self {
            config,
            session: SharedH2Slot::default(),
        }
    }

    fn request(&self) -> Result<http::Request<()>> {
        if self
            .config
            .service_name
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || matches!(b, b'?' | b'#'))
        {
            return Err(TransportError::Config(format!(
                "grpc: invalid request config: invalid service_name {:?}",
                self.config.service_name
            )));
        }
        let path = format!("/{}/Tun", self.config.service_name);
        let uri = crate::h2_common::build_h2_uri("http", &self.config.authority, &path, "grpc")?;
        // Invalid service names or authorities are configuration errors, not
        // transport-handshake failures.
        http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|e| TransportError::Config(format!("grpc: invalid request config: {e}")))
    }

    /// Open one tunnel stream on `session`.
    async fn open(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let request = self.request()?;
        // `end_of_stream = false` — we will stream data.
        let (response_future, send_stream, lease) = session
            .send_request(request, wait, false, TransportError::Grpc)
            .await?;
        // Do NOT await the response here: upstream's `Tun` handler reads the
        // client's first hunk before it writes anything, and grpc-go only
        // flushes response headers on the first `SendMsg`. Awaiting would
        // deadlock the tunnel (issue #377). The response is resolved on the
        // first read instead — see `h2_common::RecvState`.
        Ok(Box::new(GunStream::new(
            send_stream,
            RecvState::new(response_future),
            lease,
        )))
    }
}

#[async_trait]
impl Transport for GrpcLayer {
    async fn reuse(&self) -> Option<Box<dyn Stream>> {
        let session = self.session.live().await?;
        match self.open(&session, false).await {
            Ok(stream) => Some(stream),
            Err(_) => {
                // Closed or saturated: the caller dials a fresh connection,
                // which then becomes the shared one.
                self.session.forget(&session);
                None
            }
        }
    }

    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        self.dial(inner, false).await
    }

    async fn connect_shared(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        // Single-flight on a slot miss: without the gate two concurrent
        // misses each dial and `set` last-writer-wins, orphaning a conn.
        // The second caller re-checks `reuse` behind the gate and opens a
        // stream on the winner's connection instead (`MuxClient::offer`
        // holds its pool lock across the dial the same way). Held across
        // the dial, so it is a tokio Mutex; plain `connect` never takes it.
        let _gate = self.session.dial.lock().await;
        if let Some(stream) = self.reuse().await {
            return Ok(stream);
        }
        self.dial(inner, true).await
    }

    fn reset(&self) {
        self.session.clear();
    }
}

impl GrpcLayer {
    /// Open the h2 connection and its first stream; `share` keeps the
    /// connection for [`Transport::reuse`].
    async fn dial(&self, mut inner: Box<dyn Stream>, share: bool) -> Result<Box<dyn Stream>> {
        crate::enable_bulk_read(&mut *inner);
        // Validate the request before opening the h2 connection.
        self.request()?;

        // A `reset` landing mid-dial invalidates the connection being set
        // up — its socket may predate a new outbound binding (issue #695)
        // — so `set` discards it when the generation captured here has
        // moved on (`MuxClient::offer_new_locked` drops a straddling
        // session the same way).
        let generation = self.session.generation();

        // Perform the HTTP/2 client handshake over the inner stream, with
        // the proxy-sized receive windows (see `h2_common::client_builder`).
        // Bounded: `connect_shared` callers hold the slot's dial gate, so
        // the handshake needs its own ceiling independent of the caller's
        // dial deadline.
        let (h2, conn) = tokio::time::timeout(
            crate::h2_common::OPEN_TIMEOUT,
            crate::h2_common::client_builder().handshake::<_, Bytes>(inner),
        )
        .await
        .map_err(|_| TransportError::Grpc("timed out in h2 handshake".into()))?
        .map_err(|e| crate::h2_common::h2_to_transport(e, TransportError::Grpc))?;

        // The driver task processes h2 control frames; its last owner bounds
        // the shutdown flush (issue #669).
        let session = SharedH2::spawn(h2, conn);
        // A failed first stream drops `session`, whose driver aborts
        // (issue #669); only a working connection is offered for reuse.
        let stream = self.open(&session, true).await?;
        if share {
            if let Some(generation) = generation {
                self.session.set(session, generation);
            }
        }
        Ok(stream)
    }
}

// ─── Gun framing (pure functions) ────────────────────────────────────────────

/// Encode `payload` into a gun gRPC frame.
///
/// Wire format: `[0x00][BE32(inner_len)][0x0A][uleb128(payload.len())][payload]`
///
/// upstream: `transport/gun/gun.go` — `WriteBytes` / `sendData`
pub fn encode_gun_frame(payload: &[u8]) -> Vec<u8> {
    let varint = encode_varint(payload.len() as u64);
    // inner = [0x0A] + varint(payload_len) + payload
    let inner_len = 1 + varint.len() + payload.len();
    let mut buf = Vec::with_capacity(5 + inner_len);
    // gRPC 5-byte frame header
    buf.push(0x00); // no compression
    let n = inner_len as u32;
    buf.push((n >> 24) as u8);
    buf.push((n >> 16) as u8);
    buf.push((n >> 8) as u8);
    buf.push(n as u8);
    // inner protobuf message
    buf.push(0x0A); // field 1, wire type 2 (length-delimited bytes)
    buf.extend_from_slice(&varint);
    buf.extend_from_slice(payload);
    buf
}

/// Decode a complete gun gRPC frame, returning the payload bytes slice.
///
/// `frame` must be a slice containing exactly one complete frame
/// (5-byte header + inner).  Returns `Err` if malformed.
///
/// upstream: `transport/gun/gun.go` — `ReadBytes` / `recvData`
pub fn decode_gun_frame(frame: &[u8]) -> std::result::Result<&[u8], TransportError> {
    if frame.len() < 5 {
        return Err(TransportError::Grpc(
            "frame too short for 5-byte header".into(),
        ));
    }
    if frame[0] != 0x00 {
        return Err(TransportError::Grpc(format!(
            "grpc: compressed messages not supported (compression flag = {:#04x})",
            frame[0]
        )));
    }
    let inner_len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    if frame.len() < 5 + inner_len {
        return Err(TransportError::Grpc(format!(
            "grpc: frame body truncated (need {} bytes, have {})",
            5 + inner_len,
            frame.len()
        )));
    }
    let inner = &frame[5..5 + inner_len];
    if inner.is_empty() || inner[0] != 0x0A {
        return Err(TransportError::Grpc(format!(
            "grpc: expected proto field tag 0x0A at inner[0], got {:#04x}",
            inner.first().copied().unwrap_or(0)
        )));
    }
    let (payload_len, varint_consumed) =
        decode_varint(&inner[1..]).map_err(TransportError::Grpc)?;
    let payload_start = 1 + varint_consumed;
    let payload_len: usize = payload_len.try_into().map_err(|_| {
        TransportError::Grpc(format!(
            "grpc: payload length {payload_len} does not fit in usize"
        ))
    })?;
    let payload_end = payload_start.checked_add(payload_len).ok_or_else(|| {
        TransportError::Grpc(format!(
            "grpc: payload length overflow (start {payload_start}, len {payload_len})"
        ))
    })?;
    if inner.len() < payload_end {
        return Err(TransportError::Grpc(format!(
            "grpc: payload truncated in inner (need {} bytes, have {})",
            payload_end,
            inner.len()
        )));
    }
    Ok(&inner[payload_start..payload_end])
}

/// Return `true` if `encoded` is exactly the gun-frame encoding of `payload`.
///
/// Used by [`GunStream::poll_write`] to verify that the buffer handed to a
/// retry after `Pending` is the same one that was encoded into
/// `pending_write` (the `AsyncWrite` contract).  Decodes the stashed frame
/// and compares payload slices instead of re-encoding, so the check is
/// allocation-free on the hot path (ADR-0008).  `encoded` always comes from
/// [`encode_gun_frame`], so the decode cannot fail in practice; a decode
/// failure conservatively reports a mismatch.
fn gun_frame_matches(encoded: &[u8], payload: &[u8]) -> bool {
    decode_gun_frame(encoded).is_ok_and(|p| p == payload)
}

/// Encode `n` as an unsigned LEB-128 (protobuf varint).
fn encode_varint(mut n: u64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4);
    loop {
        let mut byte = (n & 0x7F) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80; // more bytes follow
        }
        buf.push(byte);
        if n == 0 {
            break;
        }
    }
    buf
}

/// Decode an unsigned LEB-128 varint from `src`.
/// Returns `(value, bytes_consumed)` or `Err` on overflow / truncation.
fn decode_varint(src: &[u8]) -> std::result::Result<(u64, usize), String> {
    let mut value: u64 = 0;
    let mut shift: u32 = 0;
    for (i, &byte) in src.iter().enumerate() {
        if shift >= 64 {
            return Err("grpc varint overflow".into());
        }
        value |= ((byte & 0x7F) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err("grpc varint truncated".into())
}

// ─── GunStream ────────────────────────────────────────────────────────────────

/// Maximum accepted gun-frame inner length (16 MiB).
///
/// `inner_len` arrives on the wire as an attacker-controlled BE32 (up to
/// ~4 GiB) and [`GunStream::poll_read`] buffers a frame in `pending_frame`
/// until it is complete. Without this cap a malicious/compromised upstream can
/// declare a giant frame and trickle bytes to drive unbounded heap growth — a
/// memory-exhaustion DoS (h2 flow-control does not bound it because every chunk
/// eagerly releases receive-window capacity). 16 MiB sits far above any
/// realistic relay frame while bounding worst-case in-flight buffering per
/// connection. Mirrors the WebSocket `max_frame_size` cap in `ws.rs`.
const MAX_GUN_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Incremental reserve/shrink threshold for `GunStream::pending_frame`.
const GUN_FRAME_RESERVE_STEP: usize = 64 * 1024;
/// Per-poll payload cap matching `h2_common::WRITE_STASH_CAP` so large writes
/// obey h2 flow-control backpressure instead of queuing unbounded frames.
const MAX_GUN_WRITE_CHUNK: usize = 64 * 1024;

struct PendingGunWrite {
    encoded: Bytes,
    payload_len: usize,
}

/// A bidirectional gRPC-framed stream over a single h2 request/response pair.
struct GunStream {
    send: h2::SendStream<Bytes>,
    /// Response body, resolved on the first read (see [`RecvState`]).
    recv: RecvState,
    /// Decoded payload bytes from the most-recently parsed gun frame.
    read_buf: Bytes,
    /// Raw h2 DATA bytes accumulating across multiple `poll_data` calls until
    /// a complete gun frame (5-byte header + inner) is assembled.
    pending_frame: Vec<u8>,
    /// Pre-encoded gun frame stashed while we wait for send capacity.
    /// `sent` tracks bytes already handed to `send_data` across partial
    /// flow-control grants while `encoded` retains the full frame so
    /// [`gun_frame_matches`] can verify retries.
    pending_write: Option<PendingGunWrite>,
    /// h2 conn driver lease. The conn owns the inner stream's fd: dropping
    /// this stream's send/recv refs makes the driver self-terminate, but
    /// only if its closing flush can make progress — the lease keeps the
    /// driver alive until Drop's bounded drain (issue #669). Received
    /// bytes are reported through it so the connection's liveness is
    /// proven by the peer, not by submissions (see `SharedH2::alive`).
    conn_driver: StreamLease,
}

impl GunStream {
    fn new(send: h2::SendStream<Bytes>, recv: RecvState, conn_driver: StreamLease) -> Self {
        Self {
            send,
            recv,
            read_buf: Bytes::new(),
            pending_frame: Vec::new(),
            pending_write: None,
            conn_driver,
        }
    }
}

impl AsyncRead for GunStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();

        loop {
            // ── Drain any decoded payload from the current frame ──────────────
            if !this.read_buf.is_empty() {
                let n = this.read_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_buf[..n]);
                let _ = this.read_buf.split_to(n);
                return Poll::Ready(Ok(()));
            }

            // ── Check if pending_frame contains a complete gun frame ───────────
            if this.pending_frame.len() >= 5 {
                let inner_len = u32::from_be_bytes([
                    this.pending_frame[1],
                    this.pending_frame[2],
                    this.pending_frame[3],
                    this.pending_frame[4],
                ]) as usize;
                // Reject oversize frames up front (DoS guard). Checked on
                // `inner_len` itself — not `5 + inner_len` — to avoid usize
                // overflow on 32-bit targets where `5 + u32::MAX` would wrap.
                if inner_len > MAX_GUN_FRAME_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "grpc: frame inner_len {inner_len} exceeds cap {MAX_GUN_FRAME_LEN}"
                        ),
                    )));
                }
                let frame_len = 5 + inner_len;

                if this.pending_frame.len() >= frame_len {
                    // Drain exactly one frame.
                    let frame: Vec<u8> = this.pending_frame.drain(..frame_len).collect();
                    if this.pending_frame.is_empty()
                        && this.pending_frame.capacity() > GUN_FRAME_RESERVE_STEP
                    {
                        this.pending_frame = Vec::new();
                    }
                    match decode_gun_frame(&frame) {
                        Ok(payload) => {
                            this.read_buf = Bytes::copy_from_slice(payload);
                            continue; // loop → drain read_buf
                        }
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    }
                }

                // Cap speculative pre-allocation so a peer declaring a 16 MiB
                // frame cannot force an immediate 16 MiB heap commit from 5 bytes.
                let needed = (frame_len - this.pending_frame.len()).min(GUN_FRAME_RESERVE_STEP);
                this.pending_frame.reserve(needed);
            }

            // ── Need more bytes from the h2 DATA stream ───────────────────────
            // Resolving the response is part of the read path, not of
            // `connect()`; see `h2_common::RecvState`.
            let awaiting_headers = this.recv.stream().is_none();
            match this.recv.poll_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    // Response headers just arrived — the conn proved
                    // itself (stamping on every resolved poll would mask
                    // a conn that went silent afterwards).
                    if awaiting_headers {
                        this.conn_driver.note_recv();
                    }
                }
            }
            let recv = this.recv.stream().expect("poll_ready resolved Ok");
            match recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    if !this.pending_frame.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "grpc: truncated gun frame at EOF",
                        )));
                    }
                    return Poll::Ready(Ok(())); // clean EOF
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(crate::h2_common::h2_to_io(e)));
                }
                Poll::Ready(Some(Ok(bytes))) => {
                    // Release flow-control window back to the sender.
                    let _ = recv.flow_control().release_capacity(bytes.len());
                    this.conn_driver.note_recv();
                    this.pending_frame.extend_from_slice(&bytes);
                    // loop → re-check pending_frame for a complete frame
                }
            }
        }
    }
}

impl AsyncWrite for GunStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Mirror H2Stream: an empty write is a no-op reported as `Ok(0)`,
        // checked *before* the changed-buffer guard so `write(&[])` while a
        // frame is stashed does not trip `InvalidInput` (it is a distinct
        // logical write, not a retry).  It also avoids sending a useless
        // zero-payload gun frame.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();

        // Encode up to MAX_GUN_WRITE_CHUNK bytes once per logical write and
        // validate retries after Pending against the original stashed frame.
        if let Some(pending) = &this.pending_write {
            if buf.len() < pending.payload_len
                || !gun_frame_matches(&pending.encoded, &buf[..pending.payload_len])
            {
                this.pending_write = None;
                this.send.reserve_capacity(0);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "grpc: write buffer changed after Pending; \
                     AsyncWrite requires retrying with the same buffer",
                )));
            }
        } else {
            let chunk_len = buf.len().min(MAX_GUN_WRITE_CHUNK);
            let encoded = Bytes::from(encode_gun_frame(&buf[..chunk_len]));
            this.send.reserve_capacity(encoded.len());
            this.pending_write = Some(PendingGunWrite {
                encoded,
                payload_len: chunk_len,
            });
        }

        // Wait for h2 send-window capacity before submitting the capped frame.
        loop {
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "grpc: h2 send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(e))) => {
                    this.pending_write = None;
                    return Poll::Ready(Err(crate::h2_common::h2_to_io(e)));
                }
                Poll::Ready(Some(Ok(0))) => {
                    let pending = this.pending_write.as_ref().expect("set above");
                    this.send.reserve_capacity(pending.encoded.len());
                    continue;
                }
                Poll::Ready(Some(Ok(_capacity))) => {
                    let pending = this.pending_write.take().expect("set above");
                    this.send
                        .send_data(pending.encoded, false)
                        .map_err(crate::h2_common::h2_to_io)?;
                    return Poll::Ready(Ok(pending.payload_len));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // h2 DATA frames are pushed into the h2 connection immediately on
        // send_data; there is no write-side buffer to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Flush any frame stashed by a cancelled write before signalling EOS.
        let frame = this
            .pending_write
            .take()
            .map(|p| p.encoded)
            .unwrap_or_default();
        // DATA (possibly empty) + EOS signals end of the request stream.
        this.send
            .send_data(frame, true)
            .map_err(crate::h2_common::h2_to_io)?;
        Poll::Ready(Ok(()))
    }
}

impl Unpin for GunStream {}
