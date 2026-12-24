use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Wake, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub mod client;
pub mod server;

pub(super) const TLS_CHUNK_SIZE: usize = 1 << 14;
pub(super) const TLS_FIRST_RESPONSE_DISCARD: usize = 105;
const MAX_HTTP_HEADER: usize = 16 * 1024;
const MAX_EMPTY_TLS_RECORDS: u8 = 32;

/// Wakes both reader and parked writer so read-driven drains do not clobber a split writer's waker.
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

/// Outbound staging buffer: drains prior bytes before staging so `Pending` consumes zero input.
/// `poll_read` also drains pending tail via a fan-out waker so write-then-read without `flush` cannot stall.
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

    /// Opportunistic drain right before `poll_write` returns `Ready(Ok(take))`: never parks `parked_write_waker`.
    pub(super) fn poll_drain_opportunistic<S: AsyncWrite + Unpin>(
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
            Poll::Pending => Poll::Pending,
        }
    }

    /// Opportunistically drains from `poll_read`; leaves I/O errors for the write side to surface.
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
                        // Header-only segment: continue reading instead of returning 0 bytes (false EOF).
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

/// Reads TLS simple-obfs app-data records (`0x17 0x03 0x03 <len:u16> <payload>`).
pub(super) struct TlsAppDataReader {
    phase: TlsAppReadPhase,
    hdr_buf: [u8; 5],
    hdr_pos: usize,
    empty_frames: u8,
    label: &'static str,
}

#[derive(Debug, Clone, Copy)]
enum TlsAppReadPhase {
    DiscardPrefix(usize),
    FirstLength,
    RecordHeader,
    Payload(usize),
}

impl TlsAppDataReader {
    pub(super) fn new_after_prefix(label: &'static str) -> Self {
        Self {
            phase: TlsAppReadPhase::DiscardPrefix(TLS_FIRST_RESPONSE_DISCARD),
            hdr_buf: [0u8; 5],
            hdr_pos: 0,
            empty_frames: 0,
            label,
        }
    }

    pub(super) fn new_at_record_header(label: &'static str) -> Self {
        Self {
            phase: TlsAppReadPhase::RecordHeader,
            hdr_buf: [0u8; 5],
            hdr_pos: 0,
            empty_frames: 0,
            label,
        }
    }

    pub(super) fn poll_read<S: AsyncRead + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
                        self.empty_frames = self.empty_frames.saturating_add(1);
                        self.phase = TlsAppReadPhase::RecordHeader;
                    } else {
                        self.empty_frames = 0;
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
                        self.empty_frames = self.empty_frames.saturating_add(1);
                        if self.empty_frames > MAX_EMPTY_TLS_RECORDS {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("{}: too many consecutive empty TLS records", self.label),
                            )));
                        }
                        continue;
                    }
                    self.empty_frames = 0;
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
