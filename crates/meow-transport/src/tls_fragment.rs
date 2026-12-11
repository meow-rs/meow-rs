//! TLS ClientHello and TLS record fragmentation transport layer (`tls-fragment` feature).
//!
//! Splits the initial TLS ClientHello flight across multiple TCP writes
//! ([`FragmentMode::TcpSegment`]) or multiple valid TLS plaintext records
//! ([`FragmentMode::TlsRecord`]) to disrupt stateless DPI SNI inspection.
//!
//! # Hot-path guarantee (ADR-0008)
//!
//! Fragmentation inspects only the first non-empty write of a connection.
//! Once the ClientHello flight has been sent (or immediately if the first
//! write is not a TLS ClientHello), [`TlsFragmentStream`] transitions to
//! permanent passthrough mode, drops its temporary plan buffer, and forwards all
//! subsequent `poll_write` / `poll_read` calls directly to the inner stream
//! with zero heap allocations and zero extra copies.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use rand::Rng as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{Result, Stream, Transport, TransportError};

/// Maximum single fragment size in bytes (RFC 8446 §5.1 TLSPlaintext limit).
pub const MAX_FRAGMENT_LENGTH: usize = 16 * 1024;

/// Maximum per-chunk inter-write sleep in milliseconds.
/// Bounds remotely-supplied subscription configs so a malicious provider node
/// cannot stall every dial indefinitely (issue #648 posture).
pub const MAX_FRAGMENT_INTERVAL_MS: u64 = 5_000;

/// Default minimum chunk length in bytes.
pub const DEFAULT_LENGTH_MIN: usize = 10;
/// Default maximum chunk length in bytes.
pub const DEFAULT_LENGTH_MAX: usize = 50;
/// Default minimum inter-chunk delay in milliseconds for TCP segmentation.
pub const DEFAULT_INTERVAL_MIN_MS: u64 = 5;
/// Default maximum inter-chunk delay in milliseconds for TCP segmentation.
pub const DEFAULT_INTERVAL_MAX_MS: u64 = 20;

/// TLS record content type: Handshake (RFC 8446 §5.1).
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
/// TLS handshake message type: ClientHello.
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
/// TLS record header length in bytes.
const TLS_RECORD_HEADER_LEN: usize = 5;
/// TLS extension type: server_name (RFC 6066 §3).
const TLS_EXT_SERVER_NAME: u16 = 0x0000;

/// How the initial TLS ClientHello is fragmented on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentMode {
    /// Split the ClientHello bytes across multiple TCP `write()` calls with
    /// optional inter-write jitter delay. Preserves the original TLS record
    /// bytes intact.
    TcpSegment,
    /// Re-frame the ClientHello handshake payload into multiple valid TLS
    /// plaintext records (`0x16 0x03 0x01 <len> <slice>`) and send each
    /// record in its own write (with optional inter-write jitter delay).
    /// Remains effective even when an intermediary coalesces TCP segments.
    TlsRecord,
}

/// Configuration for [`TlsFragmentStream`] / [`TlsFragmentLayer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFragmentConfig {
    /// Fragmentation strategy.
    pub mode: FragmentMode,
    /// Minimum chunk length in bytes (`>= 1`, `<= length_max`, `<= MAX_FRAGMENT_LENGTH`).
    pub length_min: usize,
    /// Maximum chunk length in bytes (`>= length_min`, `<= MAX_FRAGMENT_LENGTH`).
    pub length_max: usize,
    /// Minimum delay inserted between consecutive fragments.
    pub interval_min: Duration,
    /// Maximum delay inserted between consecutive fragments (`<= MAX_FRAGMENT_INTERVAL_MS`).
    pub interval_max: Duration,
}

impl TlsFragmentConfig {
    /// Default TCP-segment fragmentation (`10-50` bytes, `5-20` ms).
    #[must_use]
    pub fn default_tcp() -> Self {
        Self {
            mode: FragmentMode::TcpSegment,
            length_min: DEFAULT_LENGTH_MIN,
            length_max: DEFAULT_LENGTH_MAX,
            interval_min: Duration::from_millis(DEFAULT_INTERVAL_MIN_MS),
            interval_max: Duration::from_millis(DEFAULT_INTERVAL_MAX_MS),
        }
    }

    /// Default TLS-record fragmentation (`10-50` bytes, `0` ms delay).
    #[must_use]
    pub fn default_record() -> Self {
        Self {
            mode: FragmentMode::TlsRecord,
            length_min: DEFAULT_LENGTH_MIN,
            length_max: DEFAULT_LENGTH_MAX,
            interval_min: Duration::ZERO,
            interval_max: Duration::ZERO,
        }
    }

    /// Validate bounds. Enforced both by config parsers and by
    /// [`TlsFragmentLayer::new`] so programmatic callers cannot bypass caps.
    pub fn validate(&self) -> Result<()> {
        if self.length_min == 0 {
            return Err(TransportError::Config(
                "tls-fragment length minimum must be >= 1".into(),
            ));
        }
        if self.length_min > self.length_max {
            return Err(TransportError::Config(format!(
                "tls-fragment length min ({}) exceeds max ({})",
                self.length_min, self.length_max
            )));
        }
        if self.length_max > MAX_FRAGMENT_LENGTH {
            return Err(TransportError::Config(format!(
                "tls-fragment length max ({}) exceeds {MAX_FRAGMENT_LENGTH}-byte TLS record cap",
                self.length_max
            )));
        }
        if self.interval_min > self.interval_max {
            return Err(TransportError::Config(format!(
                "tls-fragment interval min ({}ms) exceeds max ({}ms)",
                self.interval_min.as_millis(),
                self.interval_max.as_millis()
            )));
        }
        if self.interval_max > Duration::from_millis(MAX_FRAGMENT_INTERVAL_MS) {
            return Err(TransportError::Config(format!(
                "tls-fragment interval max ({}ms) exceeds {MAX_FRAGMENT_INTERVAL_MS}ms cap",
                self.interval_max.as_millis()
            )));
        }
        Ok(())
    }

    fn sample_length(&self, rng: &mut impl rand::Rng) -> usize {
        if self.length_min == self.length_max {
            self.length_min
        } else {
            rng.random_range(self.length_min..=self.length_max)
        }
    }

    fn sample_interval(&self) -> Duration {
        let min_ms = u64::try_from(self.interval_min.as_millis()).unwrap_or(u64::MAX);
        let max_ms = u64::try_from(self.interval_max.as_millis()).unwrap_or(u64::MAX);
        if max_ms == 0 {
            return Duration::ZERO;
        }
        if min_ms >= max_ms {
            return Duration::from_millis(min_ms);
        }
        let mut rng = rand::rng();
        Duration::from_millis(rng.random_range(min_ms..=max_ms))
    }
}

/// Composable [`Transport`] layer that wraps an inner stream in
/// [`TlsFragmentStream`]. Place it immediately before [`crate::tls::TlsLayer`]
/// in a transport chain.
#[derive(Debug, Clone)]
pub struct TlsFragmentLayer {
    config: TlsFragmentConfig,
}

impl TlsFragmentLayer {
    /// Construct a validated [`TlsFragmentLayer`].
    pub fn new(config: TlsFragmentConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Return the validated configuration.
    #[must_use]
    pub fn config(&self) -> &TlsFragmentConfig {
        &self.config
    }
}

#[async_trait]
impl Transport for TlsFragmentLayer {
    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        Ok(Box::new(TlsFragmentStream::new(inner, self.config.clone())))
    }
}

/// Stream wrapper that fragments the initial TLS ClientHello write and then
/// switches permanently to zero-allocation passthrough.
pub struct TlsFragmentStream<S> {
    inner: S,
    state: State,
}

struct PendingPlan {
    /// Contiguous wire bytes to emit (either raw ClientHello bytes for
    /// `TcpSegment`, or re-framed TLS plaintext records for `TlsRecord`).
    data: Vec<u8>,
    /// Cumulative end offsets in `data` for each write chunk.
    chunk_ends: Vec<usize>,
    /// Index of the current chunk in `chunk_ends`.
    chunk_idx: usize,
    /// Current byte offset in `data`.
    offset: usize,
    /// Original `buf.len()` to report once all chunks have been written.
    orig_len: usize,
    /// Inter-chunk jitter timer. Wrapped in `std::sync::Mutex` so
    /// `TlsFragmentStream` satisfies `Stream: Sync` (ADR-0001) without
    /// `unsafe`; never contended and dropped as soon as passthrough begins.
    sleep: Mutex<Option<Pin<Box<tokio::time::Sleep>>>>,
    config: TlsFragmentConfig,
}

enum State {
    Initial(TlsFragmentConfig),
    Sending(Box<PendingPlan>),
    Passthrough,
}

impl<S> TlsFragmentStream<S> {
    /// Wrap `inner` with TLS ClientHello fragmentation.
    #[must_use]
    pub fn new(inner: S, config: TlsFragmentConfig) -> Self {
        Self {
            inner,
            state: State::Initial(config),
        }
    }

    /// Borrow the underlying stream.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Mutably borrow the underlying stream.
    #[must_use]
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Unwrap and return the underlying stream.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsFragmentStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> TlsFragmentStream<S> {
    /// Drive a pending fragmentation plan to completion. Returns
    /// `Poll::Ready(Ok(orig_len))` once all chunks are written and transitions
    /// `self.state` to `State::Passthrough`.
    fn poll_send_plan(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        loop {
            let State::Sending(plan) = &mut self.state else {
                unreachable!("poll_send_plan called outside State::Sending");
            };

            // Wait out any active inter-chunk delay before emitting the next chunk.
            {
                let mut guard = plan
                    .sleep
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(timer) = guard.as_mut() {
                    match timer.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => *guard = None,
                    }
                }
            }

            if plan.chunk_idx >= plan.chunk_ends.len() {
                let orig_len = plan.orig_len;
                self.state = State::Passthrough;
                return Poll::Ready(Ok(orig_len));
            }

            let chunk_end = plan.chunk_ends[plan.chunk_idx];
            while plan.offset < chunk_end {
                let slice = &plan.data[plan.offset..chunk_end];
                match Pin::new(&mut self.inner).poll_write(cx, slice) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        self.state = State::Passthrough;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        self.state = State::Passthrough;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "tls-fragment inner write returned 0 bytes",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        plan.offset += n;
                    }
                }
            }

            plan.chunk_idx += 1;
            if plan.chunk_idx >= plan.chunk_ends.len() {
                let orig_len = plan.orig_len;
                self.state = State::Passthrough;
                return Poll::Ready(Ok(orig_len));
            }

            let delay = plan.config.sample_interval();
            if !delay.is_zero() {
                let mut guard = plan
                    .sleep
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(Box::pin(tokio::time::sleep(delay)));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsFragmentStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match &this.state {
            State::Passthrough => Pin::new(&mut this.inner).poll_write(cx, buf),
            State::Sending(_) => this.poll_send_plan(cx),
            State::Initial(_) => {
                if buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let State::Initial(config) = std::mem::replace(&mut this.state, State::Passthrough)
                else {
                    unreachable!("matched State::Initial");
                };
                if let Some((data, chunk_ends)) = build_fragment_plan(buf, &config) {
                    this.state = State::Sending(Box::new(PendingPlan {
                        data,
                        chunk_ends,
                        chunk_idx: 0,
                        offset: 0,
                        orig_len: buf.len(),
                        sleep: Mutex::new(None),
                        config,
                    }));
                    this.poll_send_plan(cx)
                } else {
                    // Non-TLS or unsuitable first write: zero-alloc passthrough.
                    Pin::new(&mut this.inner).poll_write(cx, buf)
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if matches!(this.state, State::Sending(_)) {
            match this.poll_send_plan(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if matches!(this.state, State::Sending(_)) {
            match this.poll_send_plan(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Detect whether `buf` begins with a TLS ClientHello record (`0x16 0x03 0x00..=0x04`
/// with handshake type `0x01`).
fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() > TLS_RECORD_HEADER_LEN
        && buf[0] == TLS_CONTENT_TYPE_HANDSHAKE
        && buf[1] == 0x03
        && buf[2] <= 0x04
        && buf[TLS_RECORD_HEADER_LEN] == TLS_HANDSHAKE_CLIENT_HELLO
}

/// Locate the ASCII SNI hostname byte span `(start, end)` inside a TLS
/// ClientHello record `buf`, relative to `buf[0]`. Returns `None` if the
/// ClientHello is truncated, malformed, or carries no `server_name` extension.
fn find_sni_hostname_span(buf: &[u8]) -> Option<(usize, usize)> {
    if !is_tls_client_hello(buf) {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let record_end = TLS_RECORD_HEADER_LEN
        .checked_add(record_len)?
        .min(buf.len());
    // Handshake header: type(1) + length(3) + legacy_version(2) + random(32) = 38 bytes.
    let mut pos = TLS_RECORD_HEADER_LEN + 1 + 3 + 2 + 32;
    if pos >= record_end {
        return None;
    }
    // Session ID: 1-byte length + bytes
    let session_id_len = usize::from(*buf.get(pos)?);
    pos = pos.checked_add(1 + session_id_len)?;
    if pos + 2 > record_end {
        return None;
    }
    // Cipher suites: 2-byte length + bytes
    let ciphers_len = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    pos = pos.checked_add(2 + ciphers_len)?;
    if pos >= record_end {
        return None;
    }
    // Compression methods: 1-byte length + bytes
    let comp_len = usize::from(*buf.get(pos)?);
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > record_end {
        return None;
    }
    // Extensions: 2-byte total length
    let exts_len = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    pos += 2;
    let exts_end = pos.checked_add(exts_len)?.min(record_end);
    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
        pos += 4;
        let ext_end = pos.checked_add(ext_len)?;
        if ext_end > exts_end {
            return None;
        }
        if ext_type == TLS_EXT_SERVER_NAME {
            // ServerNameList: 2-byte list len, then entries of (name_type: u8, name_len: u16, name)
            if pos + 2 > ext_end {
                return None;
            }
            let list_len = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
            let mut cursor = pos + 2;
            let list_end = cursor.checked_add(list_len)?.min(ext_end);
            while cursor + 3 <= list_end {
                let name_type = buf[cursor];
                let name_len = usize::from(u16::from_be_bytes([buf[cursor + 1], buf[cursor + 2]]));
                cursor += 3;
                let name_end = cursor.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0 && name_len > 0 {
                    return Some((cursor, name_end));
                }
                cursor = name_end;
            }
            return None;
        }
        pos = ext_end;
    }
    None
}

/// Partition `0..total_len` into chunk end offsets, guaranteeing a split point
/// inside `forced_split` (e.g., midpoint of the SNI hostname) when present and
/// splitting each sub-range into random chunks within `[length_min, length_max]`.
fn compute_boundaries(
    total_len: usize,
    forced_split: Option<usize>,
    config: &TlsFragmentConfig,
) -> Vec<usize> {
    let mut rng = rand::rng();
    let mut ends = Vec::new();

    let mut push_range = |mut start: usize, end: usize| {
        while start < end {
            let step = config.sample_length(&mut rng).max(1);
            let next = start.saturating_add(step).min(end);
            ends.push(next);
            start = next;
        }
    };

    if let Some(split) = forced_split.filter(|&s| s > 0 && s < total_len) {
        push_range(0, split);
        push_range(split, total_len);
    } else {
        push_range(0, total_len);
    }
    ends
}

/// Build `(wire_bytes, chunk_ends)` for `buf` under `config`, or `None` if
/// `buf` is not a TLS ClientHello (so the caller takes the direct passthrough
/// path with zero allocation).
fn build_fragment_plan(buf: &[u8], config: &TlsFragmentConfig) -> Option<(Vec<u8>, Vec<usize>)> {
    if !is_tls_client_hello(buf) {
        return None;
    }
    let sni_span = find_sni_hostname_span(buf);

    match config.mode {
        FragmentMode::TcpSegment => {
            if buf.len() <= 1 {
                return None;
            }
            let forced_split = sni_span
                .filter(|(start, end)| end - start >= 2)
                .map(|(start, end)| start + (end - start) / 2);
            let ends = compute_boundaries(buf.len(), forced_split, config);
            if ends.len() <= 1 {
                return None;
            }
            Some((buf.to_vec(), ends))
        }
        FragmentMode::TlsRecord => {
            let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            let record_end = TLS_RECORD_HEADER_LEN.checked_add(record_len)?;
            // Only re-frame when the complete ClientHello record is present in
            // this write; otherwise leave bytes untouched to avoid corrupting
            // a partial record write.
            if record_len <= 1 || record_end > buf.len() {
                return None;
            }
            let payload = &buf[TLS_RECORD_HEADER_LEN..record_end];
            let forced_split = sni_span
                .filter(|&(start, end)| {
                    start >= TLS_RECORD_HEADER_LEN && end <= record_end && end - start >= 2
                })
                .map(|(start, end)| (start - TLS_RECORD_HEADER_LEN) + (end - start) / 2);

            let payload_ends = compute_boundaries(payload.len(), forced_split, config);
            if payload_ends.len() <= 1 {
                return None;
            }

            let trailing = &buf[record_end..];
            let extra_headers = payload_ends.len() * TLS_RECORD_HEADER_LEN;
            let mut wire = Vec::with_capacity(payload.len() + extra_headers + trailing.len());
            let mut chunk_ends =
                Vec::with_capacity(payload_ends.len() + usize::from(!trailing.is_empty()));

            let mut prev = 0;
            for end in payload_ends {
                let slice = &payload[prev..end];
                let slice_len = u16::try_from(slice.len()).ok()?;
                // RFC 8446 §5.1: legacy_record_version = 0x0301 for initial ClientHello records.
                wire.push(TLS_CONTENT_TYPE_HANDSHAKE);
                wire.push(0x03);
                wire.push(0x01);
                wire.extend_from_slice(&slice_len.to_be_bytes());
                wire.extend_from_slice(slice);
                chunk_ends.push(wire.len());
                prev = end;
            }
            if !trailing.is_empty() {
                wire.extend_from_slice(trailing);
                chunk_ends.push(wire.len());
            }
            Some((wire, chunk_ends))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio::io::AsyncWriteExt as _;

    /// Recording sink that captures every individual `poll_write` slice so tests
    /// can assert exact chunk boundaries and TLS record framing on the wire.
    struct ChunkRecorder {
        writes: Arc<StdMutex<Vec<Vec<u8>>>>,
    }

    impl ChunkRecorder {
        fn new() -> (Self, Arc<StdMutex<Vec<Vec<u8>>>>) {
            let writes = Arc::new(StdMutex::new(Vec::new()));
            (
                Self {
                    writes: Arc::clone(&writes),
                },
                writes,
            )
        }
    }

    impl AsyncRead for ChunkRecorder {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ChunkRecorder {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.lock().unwrap().push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Build a syntactically valid TLS ClientHello carrying `sni` in extension 0x0000.
    fn synthetic_client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + name.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);

        let mut exts = Vec::new();
        exts.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        body.extend_from_slice(&[0xAB; 32]); // random
        body.push(0x00); // session_id_len = 0
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(TLS_CONTENT_TYPE_HANDSHAKE);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn find_sni_locates_exact_hostname_bytes() {
        let hello = synthetic_client_hello("blocked.example.com");
        let (start, end) = find_sni_hostname_span(&hello).expect("must locate SNI");
        assert_eq!(&hello[start..end], b"blocked.example.com");
    }

    #[test]
    fn config_validation_rejects_bad_bounds() {
        let mut cfg = TlsFragmentConfig::default_tcp();
        cfg.length_min = 0;
        assert!(cfg.validate().is_err());

        cfg = TlsFragmentConfig::default_tcp();
        cfg.length_min = 100;
        cfg.length_max = 50;
        assert!(cfg.validate().is_err());

        cfg = TlsFragmentConfig::default_tcp();
        cfg.length_max = MAX_FRAGMENT_LENGTH + 1;
        assert!(cfg.validate().is_err());

        cfg = TlsFragmentConfig::default_tcp();
        cfg.interval_min = Duration::from_millis(50);
        cfg.interval_max = Duration::from_millis(10);
        assert!(cfg.validate().is_err());

        cfg = TlsFragmentConfig::default_tcp();
        cfg.interval_max = Duration::from_millis(MAX_FRAGMENT_INTERVAL_MS + 1);
        assert!(cfg.validate().is_err());
    }

    #[tokio::test]
    async fn tcp_segment_mode_splits_sni_and_switches_to_passthrough() {
        let hello = synthetic_client_hello("youtube.com");
        let (sink, writes) = ChunkRecorder::new();
        let cfg = TlsFragmentConfig {
            mode: FragmentMode::TcpSegment,
            length_min: 10,
            length_max: 25,
            interval_min: Duration::ZERO,
            interval_max: Duration::ZERO,
        };
        let mut stream = TlsFragmentStream::new(sink, cfg);
        stream.write_all(&hello).await.unwrap();
        stream.write_all(b"second-flight-verbatim").await.unwrap();

        let captured = writes.lock().unwrap().clone();
        assert!(
            captured.len() >= 3,
            "expected fragmented hello + passthrough"
        );
        let last = captured.last().unwrap();
        assert_eq!(last.as_slice(), b"second-flight-verbatim");

        let hello_chunks = &captured[..captured.len() - 1];
        assert!(hello_chunks.len() >= 2);
        // No single TCP chunk may contain the complete SNI hostname.
        assert!(
            hello_chunks.iter().all(|chunk| !chunk
                .windows(b"youtube.com".len())
                .any(|w| w == b"youtube.com")),
            "SNI must be split across TCP chunks"
        );
        // Concatenating all hello chunks reproduces the original bytes verbatim.
        let reassembled: Vec<u8> = hello_chunks.iter().flatten().copied().collect();
        assert_eq!(reassembled, hello);
    }

    #[tokio::test]
    async fn tls_record_mode_reframes_into_valid_tls_records_splitting_sni() {
        let hello = synthetic_client_hello("discord.com");
        let (sink, writes) = ChunkRecorder::new();
        let cfg = TlsFragmentConfig {
            mode: FragmentMode::TlsRecord,
            length_min: 12,
            length_max: 30,
            interval_min: Duration::ZERO,
            interval_max: Duration::ZERO,
        };
        let mut stream = TlsFragmentStream::new(sink, cfg);
        stream.write_all(&hello).await.unwrap();

        let captured = writes.lock().unwrap().clone();
        assert!(captured.len() >= 2, "expected multiple TLS records");
        let mut reassembled_payload = Vec::new();
        for rec in &captured {
            assert!(rec.len() > TLS_RECORD_HEADER_LEN);
            assert_eq!(rec[0], TLS_CONTENT_TYPE_HANDSHAKE);
            assert_eq!(rec[1], 0x03);
            assert_eq!(rec[2], 0x01);
            let len = usize::from(u16::from_be_bytes([rec[3], rec[4]]));
            assert_eq!(len, rec.len() - TLS_RECORD_HEADER_LEN);
            assert!(
                !rec.windows(b"discord.com".len())
                    .any(|w| w == b"discord.com"),
                "SNI must be split across TLS records"
            );
            reassembled_payload.extend_from_slice(&rec[TLS_RECORD_HEADER_LEN..]);
        }
        assert_eq!(reassembled_payload, &hello[TLS_RECORD_HEADER_LEN..]);
    }

    #[tokio::test]
    async fn non_tls_first_write_passes_through_untouched() {
        let (sink, writes) = ChunkRecorder::new();
        let mut stream = TlsFragmentStream::new(sink, TlsFragmentConfig::default_tcp());
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let captured = writes.lock().unwrap().clone();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0], b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
    }

    #[test]
    fn stream_is_send_sync_unpin() {
        fn assert_stream<T: Stream>() {}
        assert_stream::<TlsFragmentStream<tokio::io::DuplexStream>>();
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn real_boringssl_tls13_handshake_succeeds_over_tcp_and_record_fragmentation() {
        use crate::tls::{TlsConfig, TlsLayer};
        use tokio::io::AsyncReadExt as _;

        // Generate a self-signed cert for `fragment.example.test`.
        let cert = rcgen::generate_simple_self_signed(vec!["fragment.example.test".to_string()])
            .expect("generate self-signed cert");
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        for mode in [FragmentMode::TcpSegment, FragmentMode::TlsRecord] {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = acceptor.clone();
            let server_task = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_io).await.expect("server TLS accept");
                let mut buf = [0u8; 16];
                tls.read_exact(&mut buf).await.expect("server read");
                assert_eq!(&buf, b"hello-fragmented");
                tls.write_all(b"server-ack-ok!!!")
                    .await
                    .expect("server write");
                tls.flush().await.expect("server flush");
            });

            let frag_cfg = TlsFragmentConfig {
                mode,
                length_min: 10,
                length_max: 25,
                interval_min: Duration::from_millis(1),
                interval_max: Duration::from_millis(2),
            };
            let frag_layer = TlsFragmentLayer::new(frag_cfg).unwrap();
            let fragmented = frag_layer.connect(Box::new(client_io)).await.unwrap();

            let mut tls_cfg = TlsConfig::new("fragment.example.test");
            tls_cfg.skip_cert_verify = true;
            let tls_layer = TlsLayer::new(&tls_cfg).unwrap();
            let mut client_tls = tls_layer
                .connect(fragmented)
                .await
                .expect("client TLS connect");

            client_tls.write_all(b"hello-fragmented").await.unwrap();
            client_tls.flush().await.unwrap();
            let mut reply = [0u8; 16];
            client_tls.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"server-ack-ok!!!");
            server_task.await.unwrap();
        }
    }
}
