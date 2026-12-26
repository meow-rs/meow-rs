//! VLESS TCP (`VlessConn`) and UDP-over-TCP (`VlessPacketConn`) connections.
//!
//! The VLESS response header is always consumed lazily on the first read (servers
//! only emit it after dialing the destination). `VlessConn::new_deferred` also
//! defers the request header to coalesce with the first payload write.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Wake, Waker};

use bytes::{Bytes, BytesMut};
use meow_common::{MeowError, ProxyConn, ProxyPacketConn, Result};
use meow_transport::Stream;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(feature = "mux")]
use super::header::encode_mux_request;
use super::header::{encode_request, Cmd, VlessAddr};

/// VLESS TCP connection whose response header is consumed lazily on the first
/// `poll_read` (xray/sing-box only send it after dialing the destination).
/// A coalesced (request header + first payload) write that returned `Pending`
/// from `inner`, kept so any later read/flush/shutdown poll can retry the
/// exact same bytes — strict transports like `H2Stream`/`SendHalf` reject a
/// changed buffer after `Pending`. `prewritten` records payload bytes that a
/// read/flush settle already handed to `inner`, so a later retry of the same
/// caller buffer is acknowledged instead of duplicating bytes on the wire.
#[derive(Default)]
pub(crate) struct DeferredWrite {
    pending: Option<Bytes>,
    header_len: usize,
    prewritten: Option<Bytes>,
    /// Waker of the task that parked `pending`. A read/flush poll may settle
    /// the parked buffer on its behalf, so it must wake that task too.
    pending_waker: Option<Waker>,
    poisoned: bool,
}

const DEFERRED_POISONED: &str = "vless: connection unusable after deferred write buffer changed";

/// Wake both the parked writer and the task currently retrying the buffer —
/// the inner transport keeps only one waker per poll.
struct BothWakers {
    parked: Waker,
    current: Waker,
}

impl Wake for BothWakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.parked.wake_by_ref();
        self.current.wake_by_ref();
    }
}

pub struct VlessConn {
    pub(crate) inner: Box<dyn Stream>,
    pub(crate) response_pending: bool,
    /// Cancel-safe response-header progress: a `Pending` between the two header
    /// bytes must retain the first byte instead of shifting the stream.
    pub(crate) response_buf: [u8; 2],
    pub(crate) response_pos: usize,
    pub(crate) response_addon: Vec<u8>,
    /// Pre-encoded request header deferred to the first write (coalesces plain
    /// TCP requests with the first payload, and lets Vision pad the request into
    /// its first record).
    pub(crate) header_pending: Option<Bytes>,
    /// Set once the deferred header reaches `inner` and cleared on flush so
    /// server-first protocols flush the request before waiting to read.
    pub(crate) header_needs_flush: bool,
    pub(crate) deferred_write: DeferredWrite,
}

impl VlessConn {
    #[cfg(any(feature = "mux", test))]
    pub async fn new(
        mut stream: Box<dyn Stream>,
        uuid_bytes: &[u8; 16],
        flow: Option<&str>,
        cmd: Cmd,
        dst_port: u16,
        addr: &VlessAddr,
    ) -> Result<Self> {
        let mut buf = BytesMut::with_capacity(64);
        encode_request(&mut buf, uuid_bytes, flow, cmd, dst_port, addr);
        tracing::debug!("VLESS: writing {} byte request header", buf.len());
        stream.write_all(&buf).await.map_err(MeowError::Io)?;
        stream.flush().await.map_err(MeowError::Io)?;
        tracing::debug!("VLESS: request header sent, response will be read lazily");

        Ok(Self {
            inner: stream,
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: None,
            header_needs_flush: false,
            deferred_write: Default::default(),
        })
    }

    /// Like [`Self::new`], but defers the request header to the first
    /// write so it coalesces with the first payload (and for Vision, rides
    /// inside the first Vision-padded record). Server-first protocols flush
    /// the deferred header automatically on the first `poll_read` /
    /// `poll_flush` / `poll_shutdown`.
    pub async fn new_deferred(
        stream: Box<dyn Stream>,
        uuid_bytes: &[u8; 16],
        flow: Option<&str>,
        cmd: Cmd,
        dst_port: u16,
        addr: &VlessAddr,
    ) -> Result<Self> {
        let mut buf = BytesMut::with_capacity(64);
        encode_request(&mut buf, uuid_bytes, flow, cmd, dst_port, addr);
        Ok(Self {
            inner: stream,
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: Some(buf.freeze()),
            header_needs_flush: false,
            deferred_write: Default::default(),
        })
    }

    /// Establish a VLESS Mux.Cool session connection: the request header
    /// carries `Cmd::Mux` (0x03) and no address — the per-stream targets
    /// ride Mux.Cool frames.  The response header is consumed lazily on the
    /// first read, exactly like `Self::new`: the server still answers
    /// `[version][addon_length]` before the first mux frame.
    ///
    /// Used by the Mux.Cool session dialer
    /// (`VlessAdapter::with_mux` with `protocol: muxcool`).
    #[cfg(feature = "mux")]
    pub async fn new_mux(
        mut stream: Box<dyn Stream>,
        uuid_bytes: &[u8; 16],
        flow: Option<&str>,
    ) -> Result<Self> {
        let mut buf = BytesMut::with_capacity(40);
        encode_mux_request(&mut buf, uuid_bytes, flow);
        stream.write_all(&buf).await.map_err(MeowError::Io)?;
        stream.flush().await.map_err(MeowError::Io)?;
        Ok(Self {
            inner: stream,
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: None,
            header_needs_flush: false,
            deferred_write: Default::default(),
        })
    }

    /// Deferred variant of `Self::new_mux` for Vision: the Mux request
    /// header rides inside the first Vision record together with the first
    /// Mux.Cool frame (xray expects the request inside the first record).
    #[cfg(all(feature = "mux", feature = "vless-vision"))]
    pub async fn new_mux_deferred(
        stream: Box<dyn Stream>,
        uuid_bytes: &[u8; 16],
        flow: Option<&str>,
    ) -> Result<Self> {
        let mut buf = BytesMut::with_capacity(40);
        encode_mux_request(&mut buf, uuid_bytes, flow);
        Ok(Self {
            inner: stream,
            response_pending: true,
            response_buf: [0; 2],
            response_pos: 0,
            response_addon: Vec::new(),
            header_pending: Some(buf.freeze()),
            header_needs_flush: false,
            deferred_write: Default::default(),
        })
    }

    fn check_deferred_poisoned(&self) -> io::Result<()> {
        if self.deferred_write.poisoned {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                DEFERRED_POISONED,
            ));
        }
        Ok(())
    }

    fn poison_deferred(&mut self) -> io::Error {
        self.deferred_write.pending = None;
        self.deferred_write.header_len = 0;
        self.deferred_write.prewritten = None;
        self.deferred_write.pending_waker = None;
        self.deferred_write.poisoned = true;
        self.header_pending = None;
        io::Error::new(io::ErrorKind::InvalidInput, DEFERRED_POISONED)
    }

    /// Write a deferred request header before the caller's first payload.
    /// Header-only progress may continue inside one poll; payload progress is
    /// reported immediately so `AsyncWrite` never returns `Pending` or
    /// `Ok(0)` after consuming caller bytes.
    fn poll_write_deferred(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        const STACK_COALESCE_CAP: usize = 4096 + 512;
        if let Err(error) = self.check_deferred_poisoned() {
            return Poll::Ready(Err(error));
        }
        loop {
            if self.header_pending.is_none() {
                if self.deferred_write.prewritten.is_some() {
                    return self.consume_prewritten(buf);
                }
                return Pin::new(&mut *self.inner).poll_write(cx, buf);
            }
            // A coalesced header+payload write is parked in `inner`; only its
            // exact payload buffer may retry it.
            if let Some(pending) = self.deferred_write.pending.clone() {
                let header_len = self.deferred_write.header_len;
                if buf.is_empty() || &pending[header_len..] != buf {
                    return Poll::Ready(Err(self.poison_deferred()));
                }
                let written = match self.poll_coalesced_write(cx, false) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(written)) => written,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                };
                let payload_written = written.saturating_sub(header_len);
                if payload_written > 0 {
                    return Poll::Ready(Ok(payload_written));
                }
                // Partial header only: loop and send the remainder with the
                // caller payload.
                continue;
            }
            let header = self.header_pending.take().expect("checked above");
            let header_len = header.len();
            let mut parked: Option<Bytes> = None;
            let write_poll = if buf.is_empty() {
                Pin::new(&mut *self.inner).poll_write(cx, &header)
            } else if self.inner.is_write_vectored() {
                let slices = [io::IoSlice::new(&header), io::IoSlice::new(buf)];
                Pin::new(&mut *self.inner).poll_write_vectored(cx, &slices)
            } else if header_len + buf.len() <= STACK_COALESCE_CAP {
                let mut stack = [0u8; STACK_COALESCE_CAP];
                let total = header_len + buf.len();
                stack[..header_len].copy_from_slice(&header);
                stack[header_len..total].copy_from_slice(buf);
                let poll = Pin::new(&mut *self.inner).poll_write(cx, &stack[..total]);
                if matches!(&poll, Poll::Pending) {
                    parked = Some(Bytes::copy_from_slice(&stack[..total]));
                }
                poll
            } else {
                let mut combined = BytesMut::with_capacity(header_len + buf.len());
                combined.extend_from_slice(&header);
                combined.extend_from_slice(buf);
                let poll = Pin::new(&mut *self.inner).poll_write(cx, &combined);
                if matches!(&poll, Poll::Pending) {
                    parked = Some(combined.freeze());
                }
                poll
            };
            match write_poll {
                Poll::Pending => {
                    self.header_pending = Some(header);
                    if let Some(buffer) = parked {
                        self.deferred_write.pending = Some(buffer);
                        self.deferred_write.header_len = header_len;
                        self.deferred_write.pending_waker = Some(cx.waker().clone());
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => {
                    self.header_pending = Some(header);
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.header_pending = Some(header);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless: failed to write deferred request header",
                    )));
                }
                Poll::Ready(Ok(written)) if written < header_len => {
                    self.header_pending = Some(header.slice(written..));
                }
                Poll::Ready(Ok(written)) => {
                    self.header_needs_flush = true;
                    let payload_written = written - header_len;
                    if payload_written > 0 || buf.is_empty() {
                        return Poll::Ready(Ok(payload_written));
                    }
                }
            }
        }
    }

    /// Acknowledge payload bytes a read/flush settle already sent for a
    /// coalesced write, then return the remaining caller progress.
    fn consume_prewritten(&mut self, buf: &[u8]) -> Poll<io::Result<usize>> {
        let Some(prewritten) = self.deferred_write.prewritten.clone() else {
            return Poll::Ready(Ok(0));
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !buf.starts_with(prewritten.as_ref()) {
            return Poll::Ready(Err(self.poison_deferred()));
        }
        let written = prewritten.len();
        self.deferred_write.prewritten = None;
        Poll::Ready(Ok(written))
    }

    /// Retry the exact buffer a coalesced write parked in `inner` with.
    fn poll_coalesced_write(
        &mut self,
        cx: &mut Context<'_>,
        track_prewritten: bool,
    ) -> Poll<io::Result<usize>> {
        let Some(pending) = self.deferred_write.pending.clone() else {
            return Poll::Ready(Ok(0));
        };
        let header_len = self.deferred_write.header_len;
        let total = pending.len();
        let combined = if track_prewritten {
            self.deferred_write
                .pending_waker
                .clone()
                .filter(|parked| !parked.will_wake(cx.waker()))
                .map(|parked| {
                    Waker::from(Arc::new(BothWakers {
                        parked,
                        current: cx.waker().clone(),
                    }))
                })
        } else {
            None
        };
        let result = match &combined {
            Some(waker) => {
                let mut ctx = Context::from_waker(waker);
                Pin::new(&mut *self.inner).poll_write(&mut ctx, &pending)
            }
            None => Pin::new(&mut *self.inner).poll_write(cx, &pending),
        };
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.deferred_write.pending = None;
                self.deferred_write.header_len = 0;
                self.wake_parked_writer(track_prewritten);
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(0)) => {
                self.deferred_write.pending = None;
                self.deferred_write.header_len = 0;
                self.wake_parked_writer(track_prewritten);
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "vless: failed to write deferred request header",
                )))
            }
            Poll::Ready(Ok(written)) if written < header_len => {
                self.deferred_write.pending = None;
                self.deferred_write.header_len = 0;
                let header = self.header_pending.take().unwrap_or_default();
                self.header_pending = Some(header.slice(written..));
                self.wake_parked_writer(track_prewritten);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Ok(written)) => {
                self.deferred_write.pending = None;
                self.deferred_write.header_len = 0;
                self.header_pending = None;
                self.header_needs_flush = true;
                let payload_written = written.min(total).saturating_sub(header_len);
                if track_prewritten && payload_written > 0 {
                    self.deferred_write.prewritten =
                        Some(pending.slice(header_len..header_len + payload_written));
                }
                self.wake_parked_writer(track_prewritten);
                Poll::Ready(Ok(written))
            }
        }
    }

    fn wake_parked_writer(&mut self, from_other_op: bool) {
        if let Some(waker) = self.deferred_write.pending_waker.take() {
            if from_other_op {
                waker.wake();
            }
        }
    }

    fn poll_write_vectored_deferred(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.check_deferred_poisoned() {
            return Poll::Ready(Err(error));
        }
        if !self.inner.is_write_vectored() {
            let first = bufs
                .iter()
                .find(|b| !b.is_empty())
                .map_or(&[][..], |b| &**b);
            return self.poll_write_deferred(cx, first);
        }
        if self.deferred_write.pending.is_some() {
            let first = bufs
                .iter()
                .find(|b| !b.is_empty())
                .map_or(&[][..], |b| &**b);
            return self.poll_write_deferred(cx, first);
        }
        loop {
            if self.header_pending.is_none() {
                if self.deferred_write.prewritten.is_some() {
                    let first = bufs
                        .iter()
                        .find(|b| !b.is_empty())
                        .map_or(&[][..], |b| &**b);
                    return self.consume_prewritten(first);
                }
                return Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
            }
            let Some(header) = self.header_pending.take() else {
                return Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
            };
            let header_len = header.len();
            let mut slices = [io::IoSlice::new(&[]); 8];
            slices[0] = io::IoSlice::new(&header);
            let mut count = 1;
            for slice in bufs {
                if slice.is_empty() {
                    continue;
                }
                slices[count] = io::IoSlice::new(slice);
                count += 1;
                if count == slices.len() {
                    break;
                }
            }
            let write_poll = if count == 1 {
                Pin::new(&mut *self.inner).poll_write(cx, &header)
            } else {
                Pin::new(&mut *self.inner).poll_write_vectored(cx, &slices[..count])
            };
            match write_poll {
                Poll::Pending => {
                    self.header_pending = Some(header);
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => {
                    self.header_pending = Some(header);
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.header_pending = Some(header);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless: failed to write deferred request header",
                    )));
                }
                Poll::Ready(Ok(written)) if written < header_len => {
                    self.header_pending = Some(header.slice(written..));
                }
                Poll::Ready(Ok(written)) => {
                    self.header_needs_flush = true;
                    let payload_written = written - header_len;
                    if payload_written > 0 || count == 1 {
                        return Poll::Ready(Ok(payload_written));
                    }
                }
            }
        }
    }

    /// Ensure a deferred request is sent and flushed before reading or
    /// shutting down.  This is the server-first path used by SMTP, IMAP,
    /// MySQL and similar protocols that do not write application data first.
    fn poll_flush_deferred_header(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.check_deferred_poisoned() {
            return Poll::Ready(Err(error));
        }
        loop {
            if self.deferred_write.pending.is_some() {
                let result = ready!(self.poll_coalesced_write(cx, true));
                if let Err(error) = result {
                    return Poll::Ready(Err(error));
                }
                continue;
            }
            if self.header_pending.is_none() {
                break;
            }
            let written = ready!(self.poll_write_deferred(cx, &[]))?;
            debug_assert_eq!(written, 0);
        }
        if self.header_needs_flush {
            ready!(Pin::new(&mut *self.inner).poll_flush(cx))?;
            self.header_needs_flush = false;
        }
        Poll::Ready(Ok(()))
    }

    // Called only from the Vision wrapper (vless-vision feature).
    #[cfg_attr(not(feature = "vless-vision"), allow(dead_code))]
    pub(crate) fn supports_raw_passthrough(&mut self) -> bool {
        meow_transport::supports_raw_passthrough(&mut *self.inner)
    }

    #[cfg_attr(not(feature = "vless-vision"), allow(dead_code))]
    pub(crate) fn enable_raw_read_passthrough(&mut self) -> bool {
        meow_transport::enable_raw_read_passthrough(&mut *self.inner)
    }

    #[cfg_attr(not(feature = "vless-vision"), allow(dead_code))]
    pub(crate) fn enable_raw_write_passthrough(&mut self) -> bool {
        meow_transport::enable_raw_write_passthrough(&mut *self.inner)
    }
    /// True once both VLESS framing headers are completely done and the
    /// underlying transport is a bare `TcpStream` suitable for kernel splice
    /// or owned-TCP relay handoff. Once true, this never transitions back.
    fn is_passthrough_tcp(&self) -> bool {
        !self.response_pending
            && self.header_pending.is_none()
            && !self.header_needs_flush
            && self.deferred_write.pending.is_none()
            && self.deferred_write.prewritten.is_none()
            && !self.deferred_write.poisoned
            && (*self.inner).as_any().is::<tokio::net::TcpStream>()
    }
}

impl AsyncRead for VlessConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_flush_deferred_header(cx))?;
        if this.response_pending {
            if this.response_pos == 0 && buf.remaining() >= 2 {
                let unfilled = buf.initialize_unfilled();
                let mut sub = ReadBuf::new(unfilled);
                match Pin::new(&mut *this.inner).poll_read(cx, &mut sub) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = sub.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vless: server closed before response header",
                            )));
                        }
                        if n == 1 {
                            this.response_buf[0] = unfilled[0];
                            this.response_pos = 1;
                        } else {
                            let version = unfilled[0];
                            let addon_length = unfilled[1] as usize;
                            if version != 0x00 {
                                this.response_buf = [version, unfilled[1]];
                                this.response_pos = 2;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "vless: version mismatch: expected 0x00, got {version:#04x}"
                                    ),
                                )));
                            }
                            let header_total = 2 + addon_length;
                            if n >= header_total {
                                let payload_len = n - header_total;
                                this.response_pending = false;
                                tracing::debug!("VLESS: response header consumed lazily");
                                if payload_len > 0 {
                                    unfilled.copy_within(header_total..n, 0);
                                    buf.advance(payload_len);
                                    return Poll::Ready(Ok(()));
                                }
                                // Header arrived alone; read payload now rather than
                                // returning a spurious 0-byte EOF to the caller.
                                return Pin::new(&mut self.inner).poll_read(cx, buf);
                            }
                            // Partial addon bytes landed in this read; preserve
                            // them and finish discarding in the incremental loop.
                            this.response_buf = [version, unfilled[1]];
                            this.response_addon = vec![0u8; addon_length];
                            let have = n - 2;
                            this.response_addon[..have].copy_from_slice(&unfilled[2..n]);
                            this.response_pos = n;
                        }
                    }
                }
            }
            while this.response_pos < 2 {
                let pos = this.response_pos;
                let mut tmp = ReadBuf::new(&mut this.response_buf[pos..]);
                match Pin::new(&mut *this.inner).poll_read(cx, &mut tmp) {
                    Poll::Ready(Ok(())) => {
                        let n = tmp.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vless: server closed before response header",
                            )));
                        }
                        this.response_pos += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let version = this.response_buf[0];
            let addon_length = this.response_buf[1] as usize;
            if version != 0x00 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("vless: version mismatch: expected 0x00, got {version:#04x}"),
                )));
            }
            // Discard addon bytes if any — also cancel-safe: progress
            // counts against the persistent response_pos, and the scratch
            // buffer survives Pending.
            if addon_length > 0 {
                if this.response_addon.len() != addon_length {
                    this.response_addon = vec![0u8; addon_length];
                }
                while this.response_pos - 2 < addon_length {
                    let pos = this.response_pos - 2;
                    let mut tmp = ReadBuf::new(&mut this.response_addon[pos..]);
                    match Pin::new(&mut *this.inner).poll_read(cx, &mut tmp) {
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vless: EOF during addon discard",
                                )));
                            }
                            this.response_pos += n;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
            this.response_pending = false;
            this.response_addon = Vec::new();
            tracing::debug!("VLESS: response header consumed lazily");
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VlessConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.get_mut().poll_write_deferred(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bufs.iter().all(|buf| buf.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        if this.header_pending.is_some()
            || this.deferred_write.pending.is_some()
            || this.deferred_write.prewritten.is_some()
            || this.deferred_write.poisoned
        {
            return this.poll_write_vectored_deferred(cx, bufs);
        }
        Pin::new(&mut *this.inner).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_deferred_header(cx))?;
        Pin::new(&mut *this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_deferred_header(cx))?;
        Pin::new(&mut *this.inner).poll_shutdown(cx)
    }
}

impl Unpin for VlessConn {}

impl ProxyConn for VlessConn {
    fn tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        self.is_passthrough_tcp()
            .then(|| {
                (*self.inner)
                    .as_any()
                    .downcast_ref::<tokio::net::TcpStream>()
            })
            .flatten()
    }

    fn has_owned_tcp_stream(&self) -> bool {
        self.is_passthrough_tcp()
    }

    fn into_tcp_stream(self: Box<Self>) -> Option<Box<tokio::net::TcpStream>> {
        if !self.is_passthrough_tcp() {
            return None;
        }
        <dyn Stream>::into_any(self.inner)
            .downcast::<tokio::net::TcpStream>()
            .ok()
    }

    fn can_split(&self) -> bool {
        !self.response_pending
            && self.header_pending.is_none()
            && !self.header_needs_flush
            && self.deferred_write.pending.is_none()
            && self.deferred_write.prewritten.is_none()
            && !self.deferred_write.poisoned
            && meow_transport::can_split_stream(&*self.inner)
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        if !self.can_split() {
            return None;
        }
        let (r, w) = meow_transport::try_split_stream(self.inner).ok()?;
        Some((Box::new(r), Box::new(w)))
    }
}

/// A VLESS UDP connection over TCP.
///
/// Each datagram is framed as `u16_be(length) + data`.  The VLESS request
/// header (cmd=0x02) is sent on construction; the response header is
/// consumed **lazily** on the first read — xray/sing-vmess only write it
/// together with the first reply datagram, so eager consumption during
/// construction would deadlock (server waits for the first datagram before
/// answering, client waits for the answer before sending it).
///
/// The stream is split into independent read/write halves, each behind its
/// own `Mutex`, so a `read_packet` parked waiting for a server datagram never
/// blocks `write_packet` on the same connection (issue #278). The tunnel
/// drives the two directions from separate tasks; with a single stream-wide
/// lock any flow needing interleaved sends while a recv is pending (QUIC,
/// WireGuard, games) stalled after the first packet.
///
/// The read side cannot desync: `VlessUdpReader` owns its progress. The
/// write side can — a `write_packet` future dropped mid-`write_all` has a
/// frame prefix on the wire and the peer parses the next frame's header as
/// payload — so an incomplete write poisons the conn and every later op
/// fails fast (issue #514).
struct VlessUdpWriter {
    stream: tokio::io::WriteHalf<Box<dyn Stream>>,
    frame: Vec<u8>,
}

pub struct VlessPacketConn {
    reader: tokio::sync::Mutex<VlessUdpReader>,
    writer: tokio::sync::Mutex<VlessUdpWriter>,
    poisoned: std::sync::atomic::AtomicBool,
    delegated: bool,
}

/// Cancel-safe UDP reader.  The response header, the per-datagram length
/// prefix and the payload all persist their read progress across dropped
/// `read_packet` futures — a lost half-read would desynchronise the
/// UDP-over-TCP framing forever (callers may still cancel a read by
/// dropping the future, e.g. task abort).
struct VlessUdpReader {
    stream: tokio::io::ReadHalf<Box<dyn Stream>>,
    /// VLESS response header `[version][addon_length]`; `hdr_pos < 2`
    /// means the response phase is still active.
    hdr: [u8; 2],
    hdr_pos: usize,
    header_done: bool,
    len: [u8; 2],
    len_pos: usize,
    /// Datagram payload (or the response addon bytes mid-discard).
    payload: Vec<u8>,
    payload_pos: usize,
    /// The request's fixed destination, reported as every datagram's
    /// source — connection-oriented UDP-over-TCP has no per-datagram
    /// source addr, and the bound target IS the peer (`UdpTarget::
    /// src_matches` consumers rely on it; same convention as the VMess
    /// and mux packet conns).
    bound: std::net::SocketAddr,
}

impl VlessUdpReader {
    fn new(stream: tokio::io::ReadHalf<Box<dyn Stream>>, bound: std::net::SocketAddr) -> Self {
        Self {
            stream,
            hdr: [0; 2],
            hdr_pos: 0,
            header_done: false,
            len: [0; 2],
            len_pos: 0,
            payload: Vec::new(),
            payload_pos: 0,
            bound,
        }
    }

    /// Reset the per-datagram state for the next packet (the response
    /// header is read exactly once and stays consumed).
    fn reset_datagram(&mut self) {
        self.len_pos = 0;
        self.payload.clear();
        self.payload_pos = 0;
    }

    async fn read_packet(&mut self, buf: &mut [u8]) -> Result<(usize, std::net::SocketAddr)> {
        use tokio::io::AsyncReadExt;
        // Phase 1: response header [version][addon_length], consumed
        // lazily on the first read (it rides with the first reply
        // datagram).  Progress persists so a cancelled read resumes
        // instead of shifting the stream by the lost bytes.
        if !self.header_done {
            while self.hdr_pos < self.hdr.len() {
                let n = self
                    .stream
                    .read(&mut self.hdr[self.hdr_pos..])
                    .await
                    .map_err(MeowError::Io)?;
                if n == 0 {
                    return Err(MeowError::Proxy(
                        "vless: server closed after header — check UUID and server config".into(),
                    ));
                }
                self.hdr_pos += n;
            }
            let version = self.hdr[0];
            let addon_length = self.hdr[1] as usize;
            if version != 0x00 {
                // upstream: closes silently. NOT silent — we surface the reason.
                tracing::warn!(
                    version = %format!("{:#04x}", version),
                    "vless: response version mismatch (expected 0x00) — \
                     check UUID and whether a TLS layer is required"
                );
                return Err(MeowError::Proxy(format!(
                    "vless: version mismatch: expected 0x00, got {version:#04x}"
                )));
            }
            if addon_length > 0 {
                // Discard the addon bytes (UDP sends none; keep the same
                // tolerance as the TCP path) with persistent progress.
                // Only reset when the size changes: a cancelled
                // `read_packet` future re-enters here with `header_done`
                // still false, and resetting `payload_pos` to 0 would
                // re-read `addon_length` bytes, eating the head of the
                // first datagram and desyncing the UDP framing.
                if self.payload.len() != addon_length {
                    self.payload.resize(addon_length, 0);
                    self.payload_pos = 0;
                }
                while self.payload_pos < self.payload.len() {
                    let n = self
                        .stream
                        .read(&mut self.payload[self.payload_pos..])
                        .await
                        .map_err(MeowError::Io)?;
                    if n == 0 {
                        return Err(MeowError::Proxy(
                            "vless: server closed mid response-header addon".into(),
                        ));
                    }
                    self.payload_pos += n;
                }
                self.payload.clear();
                self.payload_pos = 0;
            }
            self.header_done = true;
        }
        while self.len_pos < self.len.len() {
            let n = self
                .stream
                .read(&mut self.len[self.len_pos..])
                .await
                .map_err(MeowError::Io)?;
            if n == 0 {
                return Err(MeowError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "vless: EOF while reading UDP packet length",
                )));
            }
            self.len_pos += n;
        }
        // Phase 3: payload (sized once per datagram; partial progress
        // survives cancellation).
        if self.payload.is_empty() && self.payload_pos == 0 {
            self.payload
                .resize(u16::from_be_bytes(self.len) as usize, 0);
        }
        while self.payload_pos < self.payload.len() {
            let n = self
                .stream
                .read(&mut self.payload[self.payload_pos..])
                .await
                .map_err(MeowError::Io)?;
            if n == 0 {
                return Err(MeowError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "vless: EOF while reading UDP packet payload",
                )));
            }
            self.payload_pos += n;
        }
        let packet_len = self.payload.len();
        if packet_len > buf.len() {
            // The oversized payload was fully drained into the internal
            // buffer, so the stream framing stays aligned for the next
            // read — surface the error only after the drain, and as the
            // matchable variant so the caller can drop just this packet
            // instead of retiring the conn.
            self.reset_datagram();
            return Err(MeowError::UdpPacketTooLarge {
                packet_len,
                buffer_len: buf.len(),
            });
        }
        buf[..packet_len].copy_from_slice(&self.payload);
        self.reset_datagram();
        Ok((packet_len, self.bound))
    }
}

impl VlessPacketConn {
    pub async fn new(
        mut stream: Box<dyn Stream>,
        uuid_bytes: &[u8; 16],
        dst_port: u16,
        addr: &VlessAddr,
    ) -> Result<Self> {
        let mut buf = BytesMut::new();
        encode_request(&mut buf, uuid_bytes, None, Cmd::Udp, dst_port, addr);
        stream.write_all(&buf).await.map_err(MeowError::Io)?;
        stream.flush().await.map_err(MeowError::Io)?;

        // The wire identity reads report: the request's fixed target. A
        // domain carries no locally-known IP — report the port on the
        // unspecified address, the only half a name-bound demux can check
        // (VMess does the same; issue #974).
        let bound = match addr {
            VlessAddr::Ipv4(octets) => {
                std::net::SocketAddr::new(std::net::Ipv4Addr::from(*octets).into(), dst_port)
            }
            VlessAddr::Ipv6(octets) => {
                std::net::SocketAddr::new(std::net::Ipv6Addr::from(*octets).into(), dst_port)
            }
            VlessAddr::Domain(_) => std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                dst_port,
            ),
        };
        let delegated = matches!(addr, VlessAddr::Domain(_));
        let (reader, writer) = tokio::io::split(stream);
        Ok(Self {
            reader: tokio::sync::Mutex::new(VlessUdpReader::new(reader, bound)),
            writer: tokio::sync::Mutex::new(VlessUdpWriter {
                stream: writer,
                frame: Vec::new(),
            }),
            poisoned: std::sync::atomic::AtomicBool::new(false),
            delegated,
        })
    }
}

#[async_trait::async_trait]
impl ProxyPacketConn for VlessPacketConn {
    fn udp_target_is_delegated(&self) -> bool {
        self.delegated
    }

    async fn write_packet(&self, buf: &[u8], _addr: &std::net::SocketAddr) -> Result<usize> {
        crate::check_not_desynced(&self.poisoned)?;
        // A `buf.len() > u16::MAX` cast would wrap the length field and
        // permanently desync the stream framing — reject like the trojan,
        // mux, anytls and snell datagram writers already do.
        if buf.len() > u16::MAX as usize {
            return Err(MeowError::Proxy(format!(
                "vless udp: datagram {}B exceeds u16 frame limit",
                buf.len()
            )));
        }
        let mut writer_guard = self.writer.lock().await;
        // Re-check after the lock: a write parked behind one cancelled
        // mid-frame must not append after the torn frame.
        crate::check_not_desynced(&self.poisoned)?;
        let VlessUdpWriter {
            stream: writer,
            frame,
        } = &mut *writer_guard;
        frame.clear();
        frame.extend_from_slice(&(buf.len() as u16).to_be_bytes());
        frame.extend_from_slice(buf);
        let mut guard = crate::PoisonOnIncomplete::new(&self.poisoned);
        writer.write_all(frame).await.map_err(MeowError::Io)?;
        // Fully buffered once `write_all` returns; a cancelled `flush`
        // cannot tear framing, so it runs unguarded.
        guard.complete = true;
        writer.flush().await.map_err(MeowError::Io)?;
        Ok(buf.len())
    }

    /// Read a UDP packet: consume `u16_be(len)` then `len` bytes.  The
    /// VLESS response header is consumed lazily on the first read (it rides
    /// with the first reply datagram).  All progress is persistent, so a
    /// cancelled future resumes from where it stopped.
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, std::net::SocketAddr)> {
        // No post-lock re-check needed: this reader never loses bytes, so
        // the poison can only come from the write side — and a conn with a
        // torn uplink is dead regardless of what the peer still sends.
        crate::check_not_desynced(&self.poisoned)?;
        let mut reader = self.reader.lock().await;
        reader.read_packet(buf).await
    }

    fn local_addr(&self) -> Result<std::net::SocketAddr> {
        Err(MeowError::NotSupported(
            "VlessPacketConn has no local UDP addr (UDP-over-TCP)".into(),
        ))
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    struct ChunkedStream {
        inner: tokio::io::DuplexStream,
        max_write: usize,
    }

    impl AsyncRead for ChunkedStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for ChunkedStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let count = buf.len().min(this.max_write);
            Pin::new(&mut this.inner).poll_write(cx, &buf[..count])
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    /// Test UUID: b831381d-6324-4d53-ad4f-8cda48b30811
    const TEST_UUID: [u8; 16] = [
        0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08,
        0x11,
    ];

    /// Spawn a minimal VLESS mock server:
    /// 1. Reads (and ignores) `header_len` bytes (the request header).
    /// 2. Sends [0x00, 0x00] (valid response header).
    /// 3. Echoes all subsequent bytes.
    ///
    /// Returns `(server_stream, header_bytes_rx)` — `header_bytes_rx` yields
    /// the raw request-header bytes the server received.
    async fn spawn_mock(
        header_len: usize,
        server_side: Box<dyn Stream>,
    ) -> tokio::sync::oneshot::Receiver<Vec<u8>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut s = server_side;
            let mut req_hdr = vec![0u8; header_len];
            s.read_exact(&mut req_hdr).await.unwrap();
            let _ = tx.send(req_hdr);
            // Send valid response header.
            s.write_all(&[0x00, 0x00]).await.unwrap();
            // Echo payload.
            let mut buf = [0u8; 4096];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        rx
    }

    // ─── F1: request header written on connect ────────────────────────────────

    #[tokio::test]
    async fn vless_conn_writes_request_header_on_connect() {
        // The minimum VLESS header for IPv4 is:
        // version(1) + uuid(16) + addon_length(1) + cmd(1) + port(2) + addr_type(1) + ipv4(4) = 26
        let (client, server) = duplex(1024);
        let hdr_rx = spawn_mock(26, Box::new(server)).await;

        let conn = VlessConn::new(
            Box::new(client),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .expect("VlessConn::new");

        let hdr = hdr_rx.await.expect("header bytes");
        drop(conn);

        // version must be 0x00
        assert_eq!(hdr[0], 0x00, "version byte must be 0x00");
        // uuid must match
        assert_eq!(&hdr[1..17], &TEST_UUID, "uuid must match");
    }

    #[tokio::test]
    async fn deferred_header_handles_one_byte_partial_writes() {
        let (client, mut server) = duplex(1024);
        tokio::spawn(async move {
            let mut request = vec![0u8; 26 + 4];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[26..], b"ping");
            server.write_all(&[0x00, 0x00, b'!']).await.unwrap();
        });

        let mut conn = VlessConn::new_deferred(
            Box::new(ChunkedStream {
                inner: client,
                max_write: 1,
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap();
        conn.write_all(b"ping").await.unwrap();
        let mut response = [0u8; 1];
        conn.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [b'!']);
    }

    #[tokio::test]
    async fn deferred_header_is_flushed_before_server_first_read() {
        let (client, mut server) = duplex(1024);
        tokio::spawn(async move {
            let mut request = vec![0u8; 26];
            server.read_exact(&mut request).await.unwrap();
            server.write_all(&[0x00, 0x00]).await.unwrap();
            server.write_all(b"banner").await.unwrap();
        });

        let mut conn = VlessConn::new_deferred(
            Box::new(client),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            25,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap();
        let mut banner = [0u8; 6];
        conn.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
    }

    /// Inner writer that parks the first write and enforces the AsyncWrite
    /// retry-same-buffer contract (like `H2Stream`/`SendHalf`).
    struct StrictPendingStream {
        inner: tokio::io::DuplexStream,
        pending: Option<Vec<u8>>,
    }

    impl AsyncRead for StrictPendingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for StrictPendingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if let Some(pending) = &this.pending {
                if pending.as_slice() != buf {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "h2: write buffer changed after Pending; \
                         AsyncWrite requires retrying with the same buffer",
                    )));
                }
                this.pending = None;
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            this.pending = Some(buf.to_vec());
            // Emulate a transport whose capacity becomes ready shortly after
            // parking: the caller is woken to retry.
            cx.waker().wake_by_ref();
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    async fn new_strict_deferred_conn(client: tokio::io::DuplexStream) -> VlessConn {
        VlessConn::new_deferred(
            Box::new(StrictPendingStream {
                inner: client,
                pending: None,
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap()
    }

    /// A read poll while a coalesced (header + payload) write is parked in a
    /// strict inner transport settles that exact buffer instead of retrying
    /// the header alone — `H2Stream`/`SendHalf` reject a changed buffer after
    /// `Pending`. Retrying the user buffer afterwards must not duplicate the
    /// payload on the wire. Matches the relay ordering seen against Xray
    /// 26.11 with XHTTP stream-up.
    #[tokio::test]
    async fn deferred_header_pending_write_survives_read_poll() {
        use std::future::poll_fn;

        let (client, mut server) = duplex(4096);
        let (check_tx, check_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26 + 4];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[26..], b"ping");
            server.write_all(&[0x00, 0x00, b'!']).await.unwrap();
            let _ = check_rx.await;
            let mut extra = [0u8; 1];
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                server.read(&mut extra),
            )
            .await;
            assert!(
                res.is_err(),
                "settle + retry must not resend payload: {res:?}"
            );
        });

        let mut conn = new_strict_deferred_conn(client).await;

        // First write coalesces header + payload; the strict inner parks it.
        let first = poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut conn).poll_write(cx, b"ping") {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await;
        assert!(
            first.is_none(),
            "strict inner must park the coalesced write: {first:?}"
        );

        // A read poll settles the parked exact buffer, then reads the reply.
        let mut response = [0u8; 1];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            conn.read_exact(&mut response),
        )
        .await
        .expect("read must not hang on parked coalesced write")
        .unwrap();
        assert_eq!(response, [b'!']);

        // Retrying the same user buffer is acknowledged (already sent) and
        // must not duplicate bytes.
        let retry = poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_write(cx, b"ping"))).await;
        assert!(
            matches!(retry, Poll::Ready(Ok(4))),
            "retry must acknowledge pre-written payload: {retry:?}"
        );
        let _ = check_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn deferred_header_buffer_change_poisons_connection() {
        use std::future::poll_fn;
        use std::time::Duration;

        let (client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 1];
            let res = tokio::time::timeout(Duration::from_millis(100), server.read(&mut buf)).await;
            assert!(
                res.is_err(),
                "poisoned conn must not send abandoned header/payload: {res:?}"
            );
        });

        let mut conn = new_strict_deferred_conn(client).await;
        let first = poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut conn).poll_write(cx, b"ping") {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await;
        assert!(first.is_none(), "strict inner must park the write");

        let changed = poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut conn).poll_write(cx, b"pong") {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await;
        assert!(
            matches!(&changed, Some(Err(error)) if error.kind() == io::ErrorKind::InvalidInput),
            "changed buffer must be rejected: {changed:?}"
        );
        assert!(conn.deferred_write.pending.is_none());
        assert!(conn.header_pending.is_none());
        assert!(conn.deferred_write.poisoned);

        let write = poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_write(cx, b"ping"))).await;
        assert!(
            matches!(write, Poll::Ready(Err(_))),
            "write must stay poisoned: {write:?}"
        );
        let flush = poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_flush(cx))).await;
        assert!(
            matches!(flush, Poll::Ready(Err(_))),
            "flush must stay poisoned: {flush:?}"
        );
        let shutdown = poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_shutdown(cx))).await;
        assert!(
            matches!(shutdown, Poll::Ready(Err(_))),
            "shutdown must stay poisoned: {shutdown:?}"
        );
        let mut byte = [0u8; 1];
        let read = poll_fn(|cx| {
            let mut buf = ReadBuf::new(&mut byte);
            Poll::Ready(Pin::new(&mut conn).poll_read(cx, &mut buf))
        })
        .await;
        assert!(
            matches!(read, Poll::Ready(Err(_))),
            "read must stay poisoned: {read:?}"
        );
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn deferred_parked_writer_woken_when_read_settles_pending() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Mutex;
        use std::time::Duration;

        struct Flag(AtomicBool);
        impl Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        #[derive(Default)]
        struct Shared {
            commit: AtomicBool,
            stored: Mutex<Option<Waker>>,
        }

        struct ParkedStream {
            inner: tokio::io::DuplexStream,
            parked: Option<Vec<u8>>,
            shared: Arc<Shared>,
        }

        impl AsyncRead for ParkedStream {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for ParkedStream {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                let Some(parked) = &this.parked else {
                    this.parked = Some(buf.to_vec());
                    return Poll::Pending;
                };
                if parked.as_slice() != buf {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "changed buffer",
                    )));
                }
                if !this.shared.commit.load(Ordering::SeqCst) {
                    *this.shared.stored.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let parked = this.parked.take().unwrap();
                Pin::new(&mut this.inner).poll_write(cx, &parked)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_flush(cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
            }
        }

        let (client, mut server) = duplex(4096);
        let shared = Arc::new(Shared::default());
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26 + 4];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[26..], b"ping");
            let mut extra = [0u8; 1];
            let res =
                tokio::time::timeout(Duration::from_millis(100), server.read(&mut extra)).await;
            assert!(
                res.is_err(),
                "read settle + retry must not duplicate payload: {res:?}"
            );
        });

        let mut conn = VlessConn::new_deferred(
            Box::new(ParkedStream {
                inner: client,
                parked: None,
                shared: Arc::clone(&shared),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap();

        let writer_flag = Arc::new(Flag(AtomicBool::new(false)));
        let reader_flag = Arc::new(Flag(AtomicBool::new(false)));
        let writer_waker = Waker::from(Arc::clone(&writer_flag));
        let reader_waker = Waker::from(Arc::clone(&reader_flag));
        let mut writer_cx = Context::from_waker(&writer_waker);
        let mut reader_cx = Context::from_waker(&reader_waker);

        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut writer_cx, b"ping"),
            Poll::Pending
        ));
        let mut byte = [0u8; 1];
        {
            let mut read_buf = ReadBuf::new(&mut byte);
            assert!(matches!(
                Pin::new(&mut conn).poll_read(&mut reader_cx, &mut read_buf),
                Poll::Pending
            ));
        }
        // The read retry replaced the inner waker with a combined one that
        // must still wake the parked writer.
        let combined = shared.stored.lock().unwrap().take().unwrap();
        assert!(!writer_flag.0.load(Ordering::SeqCst));
        assert!(!reader_flag.0.load(Ordering::SeqCst));
        combined.wake();
        assert!(writer_flag.0.load(Ordering::SeqCst));
        assert!(reader_flag.0.load(Ordering::SeqCst));

        writer_flag.0.store(false, Ordering::SeqCst);
        shared.commit.store(true, Ordering::SeqCst);
        {
            let mut read_buf = ReadBuf::new(&mut byte);
            assert!(matches!(
                Pin::new(&mut conn).poll_read(&mut reader_cx, &mut read_buf),
                Poll::Pending
            ));
        }
        assert!(
            writer_flag.0.load(Ordering::SeqCst),
            "read settling the parked write must wake the parked writer"
        );
        assert_eq!(
            conn.deferred_write.prewritten.as_deref(),
            Some(&b"ping"[..])
        );
        let retry = Pin::new(&mut conn).poll_write(&mut writer_cx, b"ping");
        assert!(
            matches!(retry, Poll::Ready(Ok(4))),
            "retry must acknowledge pre-written payload: {retry:?}"
        );
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn deferred_empty_write_does_not_poison_parked_write() {
        use std::future::poll_fn;

        let (client, _server) = duplex(4096);
        let mut conn = new_strict_deferred_conn(client).await;
        let first = poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut conn).poll_write(cx, b"ping") {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await;
        assert!(first.is_none());
        let empty = poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_write(cx, b""))).await;
        assert!(
            matches!(empty, Poll::Ready(Ok(0))),
            "empty write: {empty:?}"
        );
        assert!(conn.deferred_write.pending.is_some());
        assert!(!conn.deferred_write.poisoned);
        let vectored_empty = poll_fn(|cx| {
            Poll::Ready(Pin::new(&mut conn).poll_write_vectored(cx, &[io::IoSlice::new(b"")]))
        })
        .await;
        assert!(matches!(vectored_empty, Poll::Ready(Ok(0))));
        assert!(conn.deferred_write.pending.is_some());
    }

    #[tokio::test]
    async fn deferred_poison_blocks_vectored_write_bypass() {
        use std::future::poll_fn;

        struct PermissivePending {
            inner: tokio::io::DuplexStream,
            parked: bool,
        }

        impl AsyncRead for PermissivePending {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for PermissivePending {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                if !this.parked {
                    this.parked = true;
                    return Poll::Pending;
                }
                Pin::new(&mut this.inner).poll_write(cx, buf)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_flush(cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
            }
        }

        let (client, _server) = duplex(4096);
        let mut conn = VlessConn::new_deferred(
            Box::new(PermissivePending {
                inner: client,
                parked: false,
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap();
        let first = poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut conn).poll_write(cx, b"ping") {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await;
        assert!(first.is_none());
        let changed = poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut conn).poll_write(cx, b"pong") {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await;
        assert!(matches!(&changed, Some(Err(e)) if e.kind() == io::ErrorKind::InvalidInput));
        assert!(conn.deferred_write.poisoned);
        let vectored = poll_fn(|cx| {
            Poll::Ready(Pin::new(&mut conn).poll_write_vectored(cx, &[io::IoSlice::new(b"pong")]))
        })
        .await;
        assert!(
            matches!(vectored, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::InvalidInput),
            "vectored write must not bypass poison: {vectored:?}"
        );
    }

    #[tokio::test]
    async fn deferred_prewritten_mismatch_poisons_connection() {
        use std::future::poll_fn;

        let (client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26 + 4];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[26..], b"ping");
            server.write_all(&[0x00, 0x00, b'!']).await.unwrap();
            let mut extra = [0u8; 1];
            let res = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                server.read(&mut extra),
            )
            .await;
            assert!(
                res.is_err(),
                "poisoned conn must not send more bytes: {res:?}"
            );
        });
        let mut conn = new_strict_deferred_conn(client).await;
        let first = poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut conn).poll_write(cx, b"ping") {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await;
        assert!(first.is_none());
        let mut response = [0u8; 1];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            conn.read_exact(&mut response),
        )
        .await
        .expect("read timeout")
        .unwrap();
        assert_eq!(response, [b'!']);
        assert_eq!(
            conn.deferred_write.prewritten.as_deref(),
            Some(&b"ping"[..])
        );
        let changed = poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_write(cx, b"pong"))).await;
        assert!(
            matches!(changed, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::InvalidInput)
        );
        assert!(conn.deferred_write.poisoned);
        let again = poll_fn(|cx| Poll::Ready(Pin::new(&mut conn).poll_write(cx, b"ping"))).await;
        assert!(matches!(again, Poll::Ready(Err(_))));
        server_task.await.unwrap();
    }

    /// Server-first protocol: `poll_read` flushes the deferred header alone;
    /// when that header-only write parks in `inner`, subsequent read polls
    /// must retry it instead of deadlocking.
    #[tokio::test]
    async fn deferred_header_only_pending_retries_on_read() {
        let (client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            let mut request = [0u8; 26];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(request[0], 0x00);
            assert_eq!(&request[1..17], &TEST_UUID);
            server.write_all(&[0x00, 0x00, b'!']).await.unwrap();
        });

        let mut conn = new_strict_deferred_conn(client).await;
        let mut response = [0u8; 1];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            conn.read_exact(&mut response),
        )
        .await
        .expect("server-first read must retry a parked header-only write")
        .unwrap();
        assert_eq!(response, [b'!']);
        server_task.await.unwrap();
    }

    /// A cancelled coalesced write followed by `shutdown` settles the parked
    /// header+payload buffer instead of hanging forever.
    #[tokio::test]
    async fn deferred_header_pending_write_settles_on_shutdown() {
        use std::future::poll_fn;

        let (client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26 + 4];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[26..], b"ping");
            let mut eof = [0u8; 1];
            let n = server.read(&mut eof).await.unwrap();
            assert_eq!(n, 0, "shutdown must close the inner write half");
        });

        let mut conn = new_strict_deferred_conn(client).await;
        let first = poll_fn(|cx| {
            Poll::Ready(match Pin::new(&mut conn).poll_write(cx, b"ping") {
                Poll::Pending => None,
                Poll::Ready(result) => Some(result),
            })
        })
        .await;
        assert!(first.is_none());
        tokio::time::timeout(std::time::Duration::from_secs(2), conn.shutdown())
            .await
            .expect("shutdown must settle the parked write")
            .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn deferred_header_survives_interrupted_write_retry() {
        struct InterruptOnceStream {
            inner: tokio::io::DuplexStream,
            interrupted: bool,
        }

        impl AsyncRead for InterruptOnceStream {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for InterruptOnceStream {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                if !this.interrupted {
                    this.interrupted = true;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
                }
                Pin::new(&mut this.inner).poll_write(cx, buf)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_flush(cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
            }
        }

        let (client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            let mut req = [0u8; 26 + 4];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(req[0], 0x00);
            assert_eq!(&req[1..17], &TEST_UUID);
            assert_eq!(&req[26..], b"ping");
        });

        let mut conn = VlessConn::new_deferred(
            Box::new(InterruptOnceStream {
                inner: client,
                interrupted: false,
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap();
        conn.write_all(b"ping").await.unwrap();
        server_task.await.unwrap();
    }

    // ─── F2: payload round-trip ───────────────────────────────────────────────

    #[tokio::test]
    async fn vless_conn_tcp_payload_round_trips() {
        use tokio::io::AsyncReadExt;
        let (client, server) = duplex(4096);
        spawn_mock(26, Box::new(server)).await;

        let mut conn = VlessConn::new(
            Box::new(client),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .expect("VlessConn::new");

        let payload = vec![0xAB; 1024];
        conn.write_all(&payload).await.unwrap();

        let mut received = vec![0u8; 1024];
        conn.read_exact(&mut received).await.unwrap();
        assert_eq!(received, payload, "round-trip payload must match");
    }

    // ─── F3: response header discarded ───────────────────────────────────────

    #[tokio::test]
    async fn vless_conn_reads_and_discards_response_header() {
        use tokio::io::AsyncReadExt;
        let (client, server) = duplex(1024);
        // The mock sends [0x00, 0x00] then a distinguishable byte pattern.
        tokio::spawn(async move {
            let mut s = server;
            // Consume the request header.
            let mut hdr = vec![0u8; 26];
            s.read_exact(&mut hdr).await.unwrap();
            // Send response header + payload.
            s.write_all(&[0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF])
                .await
                .unwrap();
        });

        let mut conn = VlessConn::new(
            Box::new(client),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .expect("VlessConn::new");

        // First read must yield payload bytes (0xDE 0xAD 0xBE 0xEF), not response header.
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(
            buf,
            [0xDE, 0xAD, 0xBE, 0xEF],
            "response header must be discarded"
        );
    }

    // ─── F4: nonzero addon_length in response ─────────────────────────────────

    /// Mock sends [0x00, 0x03, 0xAA, 0xBB, 0xCC] (version=0, addon=3 bytes).
    /// VlessConn must discard the 3 addon bytes and expose only subsequent payload.
    #[tokio::test]
    async fn vless_conn_response_with_nonzero_addon_length() {
        use tokio::io::AsyncReadExt;
        let (client, server) = duplex(1024);
        tokio::spawn(async move {
            let mut s = server;
            let mut hdr = vec![0u8; 26];
            s.read_exact(&mut hdr).await.unwrap();
            // Response: version=0, addon_length=3, 3 addon bytes, then payload.
            s.write_all(&[0x00, 0x03, 0xAA, 0xBB, 0xCC, 0x42])
                .await
                .unwrap();
        });

        let mut conn = VlessConn::new(
            Box::new(client),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .expect("VlessConn::new");

        let mut buf = [0u8; 1];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(
            buf[0], 0x42,
            "addon bytes must be discarded; next byte is payload 0x42"
        );
    }

    // ─── F5: version mismatch → ConnError ────────────────────────────────────

    #[tokio::test]
    async fn vless_conn_version_mismatch_tears_down() {
        let (client, server) = duplex(1024);
        tokio::spawn(async move {
            let mut s = server;
            let mut hdr = vec![0u8; 26];
            let _ = s.read_exact(&mut hdr).await;
            s.write_all(&[0x01, 0x00]).await.unwrap();
        });

        // VlessConn::new succeeds (response is read lazily).
        let mut conn = VlessConn::new(
            Box::new(client),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .expect("new succeeds with lazy response");

        // First read triggers lazy response consumption and must error.
        let mut buf = [0u8; 1];
        let result = tokio::io::AsyncReadExt::read(&mut conn, &mut buf).await;
        assert!(result.is_err(), "version mismatch must return Err on read");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("version") || msg.contains("mismatch"),
            "error must mention version mismatch, got: {msg}"
        );
    }

    // ─── F6: server EOF after header ─────────────────────────────────────────

    #[tokio::test]
    async fn vless_conn_server_eof_after_header() {
        let (client, server) = duplex(1024);
        tokio::spawn(async move {
            let mut s = server;
            let mut hdr = vec![0u8; 26];
            let _ = s.read_exact(&mut hdr).await;
            // Close immediately (no response).
            drop(s);
        });

        // VlessConn::new succeeds (response is read lazily).
        let mut conn = VlessConn::new(
            Box::new(client),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .expect("new succeeds with lazy response");

        // First read triggers lazy response consumption and must error on EOF.
        let mut buf = [0u8; 1];
        let result = tokio::io::AsyncReadExt::read(&mut conn, &mut buf).await;
        assert!(result.is_err(), "EOF after header must return Err on read");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("closed")
                || msg.contains("eof")
                || msg.contains("EOF")
                || msg.contains("server")
                || msg.contains("Eof"),
            "error must give diagnostic, got: {msg}"
        );
    }

    // ─── Issue #278: parked read must not starve writes ───────────────────────

    /// Regression for issue #278: with the whole stream behind one async
    /// mutex, a `read_packet` parked waiting for a server datagram held the
    /// lock and every `write_packet` deadlocked, stalling any flow that
    /// interleaves sends with a pending recv (QUIC, WireGuard, games).
    #[tokio::test]
    async fn vless_packet_conn_write_proceeds_while_read_parked() {
        use std::sync::Arc;
        use std::time::Duration;
        use tokio::time::timeout;

        let (client, server) = duplex(4096);
        // Mock server: consume the request header, ack, then echo one framed
        // datagram once it arrives.
        tokio::spawn(async move {
            let mut s = server;
            let mut hdr = vec![0u8; 26];
            s.read_exact(&mut hdr).await.unwrap();
            s.write_all(&[0x00, 0x00]).await.unwrap();
            let mut len = [0u8; 2];
            s.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            let mut payload = vec![0u8; n];
            s.read_exact(&mut payload).await.unwrap();
            s.write_all(&len).await.unwrap();
            s.write_all(&payload).await.unwrap();
        });

        let conn = Arc::new(
            VlessPacketConn::new(
                Box::new(client),
                &TEST_UUID,
                53,
                &VlessAddr::Ipv4([8, 8, 8, 8]),
            )
            .await
            .expect("VlessPacketConn::new"),
        );

        // Park a reader while no server datagram is available.
        let reader_conn = Arc::clone(&conn);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            reader_conn
                .read_packet(&mut buf)
                .await
                .map(|(n, _)| buf[..n].to_vec())
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Old design: deadlocked here (reader held the stream lock).
        let dst = "8.8.8.8:53".parse().unwrap();
        timeout(Duration::from_secs(5), conn.write_packet(b"ping", &dst))
            .await
            .expect("write_packet must not deadlock while a read is parked")
            .expect("write_packet");

        let echoed = timeout(Duration::from_secs(5), reader)
            .await
            .expect("parked reader timed out")
            .expect("reader task")
            .expect("read_packet");
        assert_eq!(echoed, b"ping");
    }

    // ─── F8b: lazy response header (xray/sing-vmess semantics) ───────────────

    /// The server answers the VLESS response header only together with the
    /// first reply datagram.  `VlessPacketConn::new` must return without
    /// waiting for it (eager consumption deadlocks: the server waits for the
    /// first datagram before answering, the client waits for the answer
    /// before sending that datagram).
    #[tokio::test]
    async fn vless_packet_conn_handles_lazy_response_header() {
        use tokio::io::AsyncWriteExt;

        let (client, server) = duplex(4096);
        tokio::spawn(async move {
            let mut s = server;
            let mut hdr = vec![0u8; 26];
            s.read_exact(&mut hdr).await.unwrap();
            // NO response header yet — wait for the first datagram frame.
            let mut len = [0u8; 2];
            s.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            let mut payload = vec![0u8; n];
            s.read_exact(&mut payload).await.unwrap();
            // First server write = response header + echoed datagram frame.
            s.write_all(&[0x00, 0x00]).await.unwrap();
            s.write_all(&len).await.unwrap();
            s.write_all(&payload).await.unwrap();
        });

        let conn = VlessPacketConn::new(
            Box::new(client),
            &TEST_UUID,
            53,
            &VlessAddr::Ipv4([8, 8, 8, 8]),
        )
        .await
        .expect("VlessPacketConn::new");

        let dst = "8.8.8.8:53".parse().unwrap();
        conn.write_packet(b"ping", &dst).await.unwrap();
        let mut buf = [0u8; 8];
        let (n, _src) = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
    }

    // ─── F7: UDP cmd byte is 0x02 ─────────────────────────────────────────────

    /// Guards against copy-paste of the TCP path without flipping the cmd byte.
    #[tokio::test]
    async fn vless_packet_conn_cmd_byte_is_0x02() {
        let (client, server) = duplex(1024);
        let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        tokio::spawn(async move {
            let mut s = server;
            // Capture first 26 bytes (UDP header = same size as basic IPv4 TCP header).
            let mut hdr = vec![0u8; 26];
            s.read_exact(&mut hdr).await.unwrap();
            let _ = tx.send(hdr);
            s.write_all(&[0x00, 0x00]).await.unwrap();
            // Drain.
            let mut buf = [0u8; 64];
            while s.read(&mut buf).await.unwrap_or(0) > 0 {}
        });

        let _conn = VlessPacketConn::new(
            Box::new(client),
            &TEST_UUID,
            53,
            &VlessAddr::Ipv4([8, 8, 8, 8]),
        )
        .await
        .expect("VlessPacketConn::new");

        let hdr = rx.await.expect("header");
        // cmd byte at offset 18 (version=1 + uuid=16 + addon_length=1)
        assert_eq!(hdr[18], 0x02, "UDP cmd must be 0x02, not 0x01");
    }

    // ─── bound-source reporting (issue #974) ──────────────────────────────

    /// A bound UDP-over-TCP conn reports every datagram as coming from the
    /// request's fixed target: literal destinations report their real
    /// `ip:port`, domain destinations the port on the unspecified address
    /// — the wire identity `UdpTarget::src_matches` consumers (the NTP
    /// exchange among them) check.
    #[tokio::test]
    async fn vless_packet_conn_reports_bound_destination_as_source() {
        use tokio::io::AsyncWriteExt;

        for (addr, expected) in [
            (
                VlessAddr::Ipv4([8, 8, 8, 8]),
                "8.8.8.8:123".parse::<std::net::SocketAddr>().unwrap(),
            ),
            (
                VlessAddr::domain("ntp.test").unwrap(),
                "0.0.0.0:123".parse::<std::net::SocketAddr>().unwrap(),
            ),
        ] {
            let (client, server) = duplex(1024);
            tokio::spawn(async move {
                let mut s = server;
                // Request header, then answer one datagram: response
                // header + [len][payload].
                let hdr_len = 26;
                let mut hdr = vec![0u8; hdr_len];
                tokio::io::AsyncReadExt::read_exact(&mut s, &mut hdr)
                    .await
                    .unwrap();
                s.write_all(&[0x00, 0x00, 0x00, 0x01, b'x']).await.unwrap();
            });
            let conn = VlessPacketConn::new(Box::new(client), &TEST_UUID, 123, &addr)
                .await
                .expect("VlessPacketConn::new");
            let mut buf = [0u8; 16];
            let (n, src) = conn.read_packet(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"x");
            assert_eq!(src, expected);
        }
    }

    // ─── F8: Mux request (CommandMux=0x03) omits port/address ─────────────────

    /// The Mux.Cool session request is exactly
    /// `version(1) + uuid(16) + addon_length(1) + cmd(1)` = 19 bytes — no
    /// port or address follow (xray encoding.go::EncodeRequestHeader skips
    /// them for `RequestCommandMux`; sing-vmess skips the parse likewise).
    #[cfg(feature = "mux")]
    #[tokio::test]
    async fn vless_mux_request_omits_port_and_address() {
        let (client, server) = duplex(1024);
        let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        tokio::spawn(async move {
            let mut s = server;
            let mut hdr = vec![0u8; 19];
            s.read_exact(&mut hdr).await.unwrap();
            let _ = tx.send(hdr);
            s.write_all(&[0x00, 0x00]).await.unwrap();
            // Drain anything further (there must be nothing after 19 bytes
            // until the client's first mux frame — covered by mux tests).
            let mut buf = [0u8; 64];
            while s.read(&mut buf).await.unwrap_or(0) > 0 {}
        });

        let _conn = VlessConn::new_mux(Box::new(client), &TEST_UUID, None)
            .await
            .expect("VlessConn::new_mux");

        let hdr = rx.await.expect("header");
        assert_eq!(hdr.len(), 19, "mux request must be exactly 19 bytes");
        assert_eq!(hdr[0], 0x00, "version must be 0x00");
        assert_eq!(&hdr[1..17], &TEST_UUID, "uuid must match");
        assert_eq!(hdr[17], 0x00, "no flow addon");
        assert_eq!(hdr[18], 0x03, "command must be CommandMux (0x03)");
    }

    // ─── F6: UDP reader cancellation safety ─────────────────────────────────

    /// A read cancelled halfway through the response header must resume
    /// instead of shifting the stream: the next read sees the full
    /// datagram.
    #[tokio::test]
    async fn udp_read_survives_cancellation_mid_response() {
        let (client, mut server) = duplex(1024);
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26];
            server.read_exact(&mut request).await.unwrap();
            server.write_all(&[0x00]).await.unwrap(); // first header byte only
            let _ = go_rx.await;
            server
                .write_all(&[0x00, 0x00, 0x04, b'p', b'o', b'n', b'g'])
                .await
                .unwrap();
        });
        let conn = VlessPacketConn::new(
            Box::new(client),
            &TEST_UUID,
            53,
            &VlessAddr::Ipv4([8, 8, 8, 8]),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 16];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                conn.read_packet(&mut buf)
            )
            .await
            .is_err(),
            "the read must wait for the second response byte"
        );
        go_tx.send(()).unwrap();
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            conn.read_packet(&mut buf),
        )
        .await
        .expect("the resumed read must complete")
        .unwrap();
        assert_eq!(&buf[..n], b"pong");
        server_task.await.unwrap();
    }

    /// A read cancelled halfway through a datagram payload must resume
    /// the same datagram.
    #[tokio::test]
    async fn udp_read_survives_cancellation_mid_payload() {
        let (client, mut server) = duplex(1024);
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26];
            server.read_exact(&mut request).await.unwrap();
            // Full response + length prefix + half the payload.
            server
                .write_all(&[0x00, 0x00, 0x00, 0x04, b'p', b'o'])
                .await
                .unwrap();
            let _ = go_rx.await;
            server.write_all(b"ng").await.unwrap();
        });
        let conn = VlessPacketConn::new(
            Box::new(client),
            &TEST_UUID,
            53,
            &VlessAddr::Ipv4([8, 8, 8, 8]),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 16];
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                conn.read_packet(&mut buf)
            )
            .await
            .is_err(),
            "the read must wait for the rest of the payload"
        );
        go_tx.send(()).unwrap();
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            conn.read_packet(&mut buf),
        )
        .await
        .expect("the resumed read must complete")
        .unwrap();
        assert_eq!(&buf[..n], b"pong");
        server_task.await.unwrap();
    }

    /// Response version mismatch → hard error naming the problem (the
    /// shared decode_response behavior, now owned by the UDP reader).
    #[tokio::test]
    async fn udp_response_version_mismatch_errors() {
        let (client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26];
            server.read_exact(&mut request).await.unwrap();
            server.write_all(&[0x01, 0x00]).await.unwrap();
        });
        let conn = VlessPacketConn::new(
            Box::new(client),
            &TEST_UUID,
            53,
            &VlessAddr::Ipv4([8, 8, 8, 8]),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 16];
        let err = conn.read_packet(&mut buf).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("version mismatch"),
            "error must mention the version mismatch, got: {msg}"
        );
        server_task.await.unwrap();
    }

    /// Non-zero addon_length: the addon bytes are discarded and the next
    /// datagram reads aligned.
    #[tokio::test]
    async fn udp_response_addon_is_discarded() {
        let (client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26];
            server.read_exact(&mut request).await.unwrap();
            server
                .write_all(&[0x00, 0x02, 0xAA, 0xBB, 0x00, 0x04, b'p', b'o', b'n', b'g'])
                .await
                .unwrap();
        });
        let conn = VlessPacketConn::new(
            Box::new(client),
            &TEST_UUID,
            53,
            &VlessAddr::Ipv4([8, 8, 8, 8]),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = conn.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
        server_task.await.unwrap();
    }

    /// A response truncated mid-header must error cleanly, not panic.
    #[tokio::test]
    async fn udp_truncated_response_errors() {
        let (client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; 26];
            server.read_exact(&mut request).await.unwrap();
            server.write_all(&[0x00]).await.unwrap();
            drop(server);
        });
        let conn = VlessPacketConn::new(
            Box::new(client),
            &TEST_UUID,
            53,
            &VlessAddr::Ipv4([8, 8, 8, 8]),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 16];
        assert!(conn.read_packet(&mut buf).await.is_err());
        server_task.await.unwrap();
    }

    /// Issue #514 review: the resumable reader makes cancelled READS safe,
    /// but a `write_packet` future dropped mid-`write_all` has already put
    /// a frame prefix on the wire — the peer parses the next frame's header
    /// as payload. The write path poisons the conn so every later op fails
    /// fast instead of feeding a desynced stream.
    #[tokio::test]
    async fn udp_cancelled_write_poisons_conn() {
        let (client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            // Consume the request header, then never read again so the
            // next datagram write pends mid-frame.
            let mut request = vec![0u8; 26];
            server.read_exact(&mut request).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let conn = VlessPacketConn::new(
            Box::new(client),
            &TEST_UUID,
            53,
            &VlessAddr::Ipv4([8, 8, 8, 8]),
        )
        .await
        .unwrap();
        let dst: std::net::SocketAddr = "9.9.9.9:53".parse().unwrap();

        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            conn.write_packet(&[0xAA; 4096], &dst),
        )
        .await;
        assert!(cancelled.is_err(), "write must have timed out mid-frame");

        let err = conn.write_packet(b"x", &dst).await.unwrap_err();
        assert!(
            err.to_string().contains("desynced"),
            "write after a cancelled write must fail fast, got {err:?}"
        );
        let mut buf = [0u8; 64];
        let err = conn.read_packet(&mut buf).await.unwrap_err();
        assert!(
            err.to_string().contains("desynced"),
            "read on a write-poisoned conn must fail fast, got {err:?}"
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn tcp_deferred_header_uses_single_vectored_write() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        };

        struct VectoredSpy {
            written: Arc<Mutex<Vec<u8>>>,
            vectored_calls: Arc<AtomicUsize>,
            max_per_call: usize,
        }

        impl AsyncRead for VectoredSpy {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for VectoredSpy {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let take = buf.len().min(self.max_per_call);
                self.written.lock().unwrap().extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[io::IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.vectored_calls.fetch_add(1, Ordering::Relaxed);
                let mut rem = self.max_per_call;
                let mut total = 0;
                let mut out = self.written.lock().unwrap();
                for slice in bufs {
                    if rem == 0 {
                        break;
                    }
                    let take = slice.len().min(rem);
                    out.extend_from_slice(&slice[..take]);
                    total += take;
                    rem -= take;
                }
                Poll::Ready(Ok(total))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let written = Arc::new(Mutex::new(Vec::new()));
        let vectored_calls = Arc::new(AtomicUsize::new(0));
        let spy = VectoredSpy {
            written: Arc::clone(&written),
            vectored_calls: Arc::clone(&vectored_calls),
            max_per_call: 4096,
        };
        let mut conn = VlessConn::new_deferred(
            Box::new(spy),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap();
        let n = conn.write(b"hello").await.unwrap();
        assert_eq!(n, 5);
        assert_eq!(vectored_calls.load(Ordering::Relaxed), 1);
        let wire = written.lock().unwrap().clone();
        assert_eq!(&wire[wire.len() - 5..], b"hello");

        let written_multi = Arc::new(Mutex::new(Vec::new()));
        let vectored_calls_multi = Arc::new(AtomicUsize::new(0));
        let spy_multi = VectoredSpy {
            written: Arc::clone(&written_multi),
            vectored_calls: Arc::clone(&vectored_calls_multi),
            max_per_call: 4096,
        };
        let mut conn_multi = VlessConn::new_deferred(
            Box::new(spy_multi),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap();
        assert!(conn_multi.is_write_vectored());
        let slices = [
            io::IoSlice::new(b"he"),
            io::IoSlice::new(b""),
            io::IoSlice::new(b"llo"),
        ];
        let n_multi = conn_multi.write_vectored(&slices).await.unwrap();
        assert_eq!(n_multi, 5);
        assert_eq!(vectored_calls_multi.load(Ordering::Relaxed), 1);
        let wire_multi = written_multi.lock().unwrap().clone();
        assert_eq!(wire_multi.len(), 26 + 5);
        assert_eq!(&wire_multi[26..], b"hello");

        let written2 = Arc::new(Mutex::new(Vec::new()));
        let vectored_calls2 = Arc::new(AtomicUsize::new(0));
        let spy2 = VectoredSpy {
            written: Arc::clone(&written2),
            vectored_calls: Arc::clone(&vectored_calls2),
            max_per_call: 10,
        };
        let mut conn2 = VlessConn::new_deferred(
            Box::new(spy2),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Ipv4([1, 2, 3, 4]),
        )
        .await
        .unwrap();
        let n2 = conn2.write(b"world").await.unwrap();
        assert_eq!(n2, 4);
        assert_eq!(vectored_calls2.load(Ordering::Relaxed), 3);
        let wire2 = written2.lock().unwrap().clone();
        assert_eq!(&wire2[wire2.len() - 4..], b"worl");
    }

    #[tokio::test]
    async fn tcp_response_fast_path_reads_header_and_payload_in_one_call() {
        use std::collections::VecDeque;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };

        struct ChunkedReader {
            chunks: VecDeque<Vec<u8>>,
            read_calls: Arc<AtomicUsize>,
        }

        impl AsyncRead for ChunkedReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.read_calls.fetch_add(1, Ordering::Relaxed);
                if let Some(mut chunk) = self.chunks.pop_front() {
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.chunks.push_front(chunk.split_off(take));
                    }
                }
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for ChunkedReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let mut conn = VlessConn::new_deferred(
            Box::new(ChunkedReader {
                chunks: VecDeque::from([b"\x00\x00pong".to_vec()]),
                read_calls: Arc::clone(&calls),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([127, 0, 0, 1]),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 32];
        let n = conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        let calls2 = Arc::new(AtomicUsize::new(0));
        let mut conn2 = VlessConn::new_deferred(
            Box::new(ChunkedReader {
                chunks: VecDeque::from([vec![0x00, 0x03, 0xAA], vec![0xBB, 0xCC], b"ok!".to_vec()]),
                read_calls: Arc::clone(&calls2),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([127, 0, 0, 1]),
        )
        .await
        .unwrap();
        let mut buf2 = [0u8; 32];
        let n2 = conn2.read(&mut buf2).await.unwrap();
        assert_eq!(&buf2[..n2], b"ok!");

        let calls3 = Arc::new(AtomicUsize::new(0));
        let mut conn3 = VlessConn::new_deferred(
            Box::new(ChunkedReader {
                chunks: VecDeque::from([vec![0x00, 0x00], b"later".to_vec()]),
                read_calls: Arc::clone(&calls3),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([127, 0, 0, 1]),
        )
        .await
        .unwrap();
        let mut buf3 = [0u8; 32];
        let n3 = conn3.read(&mut buf3).await.unwrap();
        assert_eq!(&buf3[..n3], b"later");

        let mut conn4 = VlessConn::new_deferred(
            Box::new(ChunkedReader {
                chunks: VecDeque::from([vec![0x01, 0x00, b'x']]),
                read_calls: Arc::new(AtomicUsize::new(0)),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([127, 0, 0, 1]),
        )
        .await
        .unwrap();
        let mut buf4 = [0u8; 32];
        assert!(conn4.read(&mut buf4).await.is_err());
    }

    #[tokio::test]
    async fn tcp_conn_exposes_owned_tcp_stream_only_after_headers_complete() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 26 + 4];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[26..], b"ping");
            sock.write_all(b"\x00\x00pong").await.unwrap();
            let mut tail = [0u8; 4];
            sock.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"raw!");
            sock.write_all(b"done").await.unwrap();
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn = Box::new(
            VlessConn::new_deferred(
                Box::new(tcp),
                &TEST_UUID,
                None,
                Cmd::Tcp,
                80,
                &VlessAddr::Ipv4([127, 0, 0, 1]),
            )
            .await
            .unwrap(),
        );
        assert!(conn.tcp_stream().is_none());
        assert!(!conn.has_owned_tcp_stream());

        conn.write_all(b"ping").await.unwrap();
        assert!(conn.tcp_stream().is_none());
        assert!(!conn.has_owned_tcp_stream());

        let mut reply = [0u8; 4];
        conn.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");

        assert!(conn.tcp_stream().is_some());
        assert!(conn.has_owned_tcp_stream());

        let mut raw = *conn
            .into_tcp_stream()
            .expect("plain TCP VlessConn must unbox into TcpStream");
        raw.write_all(b"raw!").await.unwrap();
        let mut done = [0u8; 4];
        raw.read_exact(&mut done).await.unwrap();
        assert_eq!(&done, b"done");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fast_path_version_mismatch_is_sticky_across_repoll() {
        let (client, mut server) = duplex(64);
        let mut conn = VlessConn::new(
            Box::new(client),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            80,
            &VlessAddr::Ipv4([127, 0, 0, 1]),
        )
        .await
        .unwrap();

        let mut req = [0u8; 26];
        server.read_exact(&mut req).await.unwrap();
        // First response has bad version 0x01, followed by bytes that look like a valid header.
        server
            .write_all(&[0x01, 0x00, 0x00, 0x00, b'o', b'k'])
            .await
            .unwrap();

        let mut buf = [0u8; 8];
        let err1 = conn.read(&mut buf).await.unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::InvalidData);
        let err2 = conn.read(&mut buf).await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
    }
}
