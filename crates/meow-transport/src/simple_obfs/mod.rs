//! SIP004 simple-obfs — HTTP / TLS traffic obfuscation for shadowsocks.
//!
//! A stream-wrapper codec that frames an inner byte stream as fake HTTP/1.1 or
//! fake TLS so a passive observer sees plain web traffic instead of raw
//! shadowsocks. Port of mihomo's `transport/simple-obfs` Go package.
//!
//! # Layout
//!
//! * `client` — outbound (proxy-client) wrappers. Used by the SS and Snell
//!   adapters in `meow-proxy` when the YAML config sets `plugin: obfs`.
//! * `server` — inbound (proxy-server) wrappers, the counterpart that strips
//!   the fake HTTP request / fake TLS ClientHello. Used by the shadowsocks
//!   *listener*.
//!
//! Both halves share the same fake-TLS record, HTTP header stripping, and
//! synchronous-write-buffer machinery so client and peer framing cannot drift.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Wake, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub mod client;
pub mod server;

pub(super) const TLS_CHUNK_SIZE: usize = 1 << 14; // 16 KiB
pub(super) const TLS_FIRST_RESPONSE_DISCARD: usize = 105;
const MAX_HTTP_HEADER: usize = 16 * 1024;
const EMPTY_TLS_FRAME_BUDGET: usize = 64;

/// Fan-out waker combining a reader waker and a parked writer waker so a
/// read-driven write drain never clobbers the inner single-waker write slot
/// under split-task concurrent I/O.
struct ObfsFanoutWake {
    read: Waker,
    write: Waker,
}

impl ObfsFanoutWake {
    fn wake_pair(read: &Waker, write: &Waker) {
        write.wake_by_ref();
        if !write.will_wake(read) {
            read.wake_by_ref();
        }
    }
}

impl Wake for ObfsFanoutWake {
    fn wake(self: Arc<Self>) {
        Self::wake_pair(&self.read, &self.write);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        Self::wake_pair(&self.read, &self.write);
    }
}

/// Reusable synchronous-acceptance outbound staging buffer shared by all four
/// simple-obfs codecs.
///
/// Write contract: callers drain any prior buffered bytes *before* staging new
/// input (so `Poll::Pending` consumes zero caller bytes and cancel-and-retry
/// with a different buffer or intervening `poll_flush` is always safe). Once
/// framed bytes are staged, `poll_write` drains opportunistically and returns
/// `Poll::Ready(Ok(taken))`; `poll_read` also drives any remaining staged tail
/// with a fan-out waker so write-then-read callers without explicit `flush()`
/// never stall and split writers are never stranded.
pub(super) struct ObfsWriteBuf {
    pub(super) buf: Vec<u8>,
    off: usize,
    parked_write_waker: Option<Waker>,
    label: &'static str,
}

impl ObfsWriteBuf {
    pub(super) fn new(label: &'static str) -> Self {
        Self {
            buf: Vec::new(),
            off: 0,
            parked_write_waker: None,
            label,
        }
    }

    pub(super) fn has_pending(&self) -> bool {
        self.off < self.buf.len()
    }

    /// Clear contents while retaining heap capacity for steady-state reuse.
    pub(super) fn clear_for_stage(&mut self) {
        self.buf.clear();
        self.off = 0;
    }

    fn poll_drain_inner<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.off < self.buf.len() {
            let n = ready!(Pin::new(&mut *inner).poll_write(cx, &self.buf[self.off..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("{}: write zero", self.label),
                )));
            }
            self.off += n;
        }
        self.buf.clear();
        self.off = 0;
        Poll::Ready(Ok(()))
    }

    /// Drain staged bytes from a write-side poll (`poll_write`, `poll_flush`,
    /// `poll_shutdown`), parking `cx`'s waker on `Pending`.
    pub(super) fn poll_drain_write_side<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.poll_drain_inner(inner, cx) {
            Poll::Ready(res) => {
                if let Some(w) = self.parked_write_waker.take() {
                    if !w.will_wake(cx.waker()) {
                        w.wake();
                    }
                }
                Poll::Ready(res)
            }
            Poll::Pending => {
                self.parked_write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Opportunistically drain staged bytes from `poll_read` without losing a
    /// distinct parked writer's waker. Errors are left for the write side to
    /// surface (the remaining tail stays queued).
    pub(super) fn drive_drain_from_read<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) {
        if !self.has_pending() {
            return;
        }
        let fanout = self.parked_write_waker.as_ref().and_then(|w| {
            if w.will_wake(cx.waker()) {
                None
            } else {
                Some(Waker::from(Arc::new(ObfsFanoutWake {
                    read: cx.waker().clone(),
                    write: w.clone(),
                })))
            }
        });
        let res = if let Some(fanout) = fanout {
            let mut fanout_cx = Context::from_waker(&fanout);
            self.poll_drain_inner(inner, &mut fanout_cx)
        } else {
            self.poll_drain_inner(inner, cx)
        };
        if matches!(res, Poll::Ready(Ok(())) | Poll::Ready(Err(_))) {
            if let Some(w) = self.parked_write_waker.take() {
                w.wake();
            }
        }
    }
}

/// Incremental HTTP header stripper (`...\r\n\r\n`) with O(N) scanning,
/// exact `MAX_HTTP_HEADER` enforcement, leftover body delivery, and
/// header-only-packet continuation (never returning a false EOF).
pub(super) struct HeaderStripper {
    active: bool,
    scratch: Vec<u8>,
    leftover: Vec<u8>,
    leftover_off: usize,
    eof_msg: &'static str,
    limit_msg: &'static str,
}

impl HeaderStripper {
    pub(super) fn new(eof_msg: &'static str, limit_msg: &'static str) -> Self {
        Self {
            active: true,
            scratch: Vec::new(),
            leftover: Vec::new(),
            leftover_off: 0,
            eof_msg,
            limit_msg,
        }
    }

    pub(super) fn poll_read<S: AsyncRead + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.leftover_off < self.leftover.len() {
            let avail = &self.leftover[self.leftover_off..];
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            self.leftover_off += take;
            if self.leftover_off >= self.leftover.len() {
                self.leftover.clear();
                self.leftover_off = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if self.active {
            loop {
                let mut tmp = [0u8; 1024];
                let mut rb = ReadBuf::new(&mut tmp);
                ready!(Pin::new(&mut *inner).poll_read(cx, &mut rb))?;
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        self.eof_msg,
                    )));
                }
                let scan_from = self.scratch.len().saturating_sub(3);
                self.scratch.extend_from_slice(&tmp[..n]);
                if let Some(rel) = find_double_crlf(&self.scratch[scan_from..]) {
                    let idx = scan_from + rel;
                    if idx > MAX_HTTP_HEADER {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            self.limit_msg,
                        )));
                    }
                    self.active = false;
                    let body = &self.scratch[idx + 4..];
                    if body.is_empty() {
                        // Header-only TCP segment: continue reading instead of
                        // returning 0 bytes (which AsyncRead treats as EOF).
                        self.scratch.clear();
                        self.scratch.shrink_to_fit();
                        return Pin::new(&mut *inner).poll_read(cx, buf);
                    }
                    let take = body.len().min(buf.remaining());
                    buf.put_slice(&body[..take]);
                    if take < body.len() {
                        self.leftover.extend_from_slice(&body[take..]);
                        self.leftover_off = 0;
                    }
                    self.scratch.clear();
                    self.scratch.shrink_to_fit();
                    return Poll::Ready(Ok(()));
                }
                if self.scratch.len() > MAX_HTTP_HEADER + 3 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        self.limit_msg,
                    )));
                }
            }
        }

        Pin::new(&mut *inner).poll_read(cx, buf)
    }
}

pub(super) fn find_double_crlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Shared TLS simple-obfs application-data record reader (`0x17 0x03 0x03
/// <len:u16> <payload>`), reading each 5-byte record header in a single
/// `poll_read`, bounding empty-frame loops per poll, and surfacing mid-frame
/// truncation as `UnexpectedEof`.
pub(super) struct TlsAppDataReader {
    phase: TlsAppReadPhase,
    hdr_buf: [u8; 5],
    hdr_pos: usize,
    label: &'static str,
}

#[derive(Debug, Clone, Copy)]
enum TlsAppReadPhase {
    /// Client-side opening prefix discard (105 bytes).
    DiscardPrefix(usize),
    /// Client-side opening 2-byte length immediately after the 105-byte prefix.
    FirstLength,
    /// Subsequent 5-byte TLS application-data record header.
    RecordHeader,
    /// Reading `n` payload bytes directly into the caller's `ReadBuf`.
    Payload(usize),
}

impl TlsAppDataReader {
    pub(super) fn new_after_prefix(label: &'static str) -> Self {
        Self {
            phase: TlsAppReadPhase::DiscardPrefix(TLS_FIRST_RESPONSE_DISCARD),
            hdr_buf: [0u8; 5],
            hdr_pos: 0,
            label,
        }
    }

    pub(super) fn new_at_record_header(label: &'static str) -> Self {
        Self {
            phase: TlsAppReadPhase::RecordHeader,
            hdr_buf: [0u8; 5],
            hdr_pos: 0,
            label,
        }
    }

    pub(super) fn poll_read<S: AsyncRead + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut empty_frames = 0usize;
        loop {
            match self.phase {
                TlsAppReadPhase::DiscardPrefix(0) => {
                    self.phase = TlsAppReadPhase::FirstLength;
                    self.hdr_pos = 0;
                }
                TlsAppReadPhase::DiscardPrefix(remaining) => {
                    let mut tmp = [0u8; 256];
                    let take = remaining.min(tmp.len());
                    let mut rb = ReadBuf::new(&mut tmp[..take]);
                    ready!(Pin::new(&mut *inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("{}: EOF inside opening TLS prefix", self.label),
                        )));
                    }
                    self.phase = TlsAppReadPhase::DiscardPrefix(remaining - n);
                }
                TlsAppReadPhase::FirstLength => {
                    while self.hdr_pos < 2 {
                        let need = 2 - self.hdr_pos;
                        let mut tmp = [0u8; 2];
                        let mut rb = ReadBuf::new(&mut tmp[..need]);
                        ready!(Pin::new(&mut *inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!("{}: EOF inside opening frame length", self.label),
                            )));
                        }
                        self.hdr_buf[self.hdr_pos..self.hdr_pos + n].copy_from_slice(&tmp[..n]);
                        self.hdr_pos += n;
                    }
                    let length = u16::from_be_bytes([self.hdr_buf[0], self.hdr_buf[1]]) as usize;
                    self.hdr_pos = 0;
                    if length == 0 {
                        empty_frames += 1;
                        if empty_frames >= EMPTY_TLS_FRAME_BUDGET {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        self.phase = TlsAppReadPhase::RecordHeader;
                    } else {
                        self.phase = TlsAppReadPhase::Payload(length);
                    }
                }
                TlsAppReadPhase::RecordHeader => {
                    while self.hdr_pos < 5 {
                        let need = 5 - self.hdr_pos;
                        let mut tmp = [0u8; 5];
                        let mut rb = ReadBuf::new(&mut tmp[..need]);
                        ready!(Pin::new(&mut *inner).poll_read(cx, &mut rb))?;
                        let n = rb.filled().len();
                        if n == 0 {
                            if self.hdr_pos == 0 {
                                // Clean EOF at a record boundary.
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!("{}: EOF mid-record header", self.label),
                            )));
                        }
                        self.hdr_buf[self.hdr_pos..self.hdr_pos + n].copy_from_slice(&tmp[..n]);
                        self.hdr_pos += n;
                    }
                    if self.hdr_buf[0] != 0x17 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "{}: unexpected TLS record type {:#04x}",
                                self.label, self.hdr_buf[0]
                            ),
                        )));
                    }
                    let length = u16::from_be_bytes([self.hdr_buf[3], self.hdr_buf[4]]) as usize;
                    self.hdr_pos = 0;
                    if length == 0 {
                        empty_frames += 1;
                        if empty_frames >= EMPTY_TLS_FRAME_BUDGET {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        continue;
                    }
                    self.phase = TlsAppReadPhase::Payload(length);
                }
                TlsAppReadPhase::Payload(0) => {
                    self.phase = TlsAppReadPhase::RecordHeader;
                    self.hdr_pos = 0;
                }
                TlsAppReadPhase::Payload(remaining) => {
                    let space = buf.remaining().min(remaining);
                    if space == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let added = {
                        let unfilled = buf.initialize_unfilled();
                        let mut rb = ReadBuf::new(&mut unfilled[..space]);
                        ready!(Pin::new(&mut *inner).poll_read(cx, &mut rb))?;
                        rb.filled().len()
                    };
                    if added == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("{}: EOF mid-record payload", self.label),
                        )));
                    }
                    buf.advance(added);
                    let left = remaining - added;
                    self.phase = if left == 0 {
                        TlsAppReadPhase::RecordHeader
                    } else {
                        TlsAppReadPhase::Payload(left)
                    };
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}
