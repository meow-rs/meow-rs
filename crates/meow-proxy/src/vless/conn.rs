//! VLESS TCP (`VlessConn`) and UDP-over-TCP (`VlessPacketConn`) connections.
//!
//! The VLESS response header is always consumed lazily on the first read (servers
//! only emit it after dialing the destination). `VlessConn::new_deferred` also
//! defers the request header to coalesce with the first payload write.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use meow_common::{MeowError, ProxyConn, ProxyPacketConn, Result};
use meow_transport::Stream;
use smallvec::SmallVec;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(feature = "mux")]
use super::header::encode_mux_request;
use super::header::{encode_request, Cmd, VlessAddr};

/// Waiters parked on a deferred header write. Shared with `inner` as a proxy
/// waker so a second poll (read/flush/write) cannot overwrite the original
/// writer's waker and strand it; resolving the pending write wakes all.
#[derive(Default)]
pub(crate) struct HeaderWaiters {
    wakers: std::sync::Mutex<SmallVec<[Waker; 4]>>,
}

impl HeaderWaiters {
    fn register(&self, waker: &Waker) -> bool {
        let mut wakers = self
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let had_waiters = !wakers.is_empty();
        if !wakers.iter().any(|w| w.will_wake(waker)) {
            wakers.push(waker.clone());
        }
        had_waiters
    }

    fn clear(&self) {
        let mut wakers = self
            .wakers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        wakers.clear();
    }

    fn wake_all(&self) {
        let wakers = {
            let mut wakers = self
                .wakers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }
}

impl std::task::Wake for HeaderWaiters {
    fn wake(self: Arc<Self>) {
        self.wake_all();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.wake_all();
    }
}

/// VLESS TCP connection whose response header is consumed lazily on the first
/// `poll_read` (xray/sing-box only send it after dialing the destination).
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
    /// A deferred write carrying the header and caller payload was handed to
    /// `inner` and returned `Pending`. `inner` may have stashed that combined
    /// buffer (h2/gRPC require the same buffer on retry), so a concurrent
    /// read/flush must not emit the header alone; only the write retry (or
    /// shutdown) may resolve it.
    pub(crate) header_write_pending: bool,
    /// Independent read/flush/write tasks parked on the deferred write;
    /// woken when the parked write resolves so no waiter is stranded.
    pub(crate) header_waiters: Option<Arc<HeaderWaiters>>,
    /// While `header_write_pending`: exact coalesced bytes still to deliver
    /// (remaining header + remaining payload). Partial writes slice this so a
    /// retry never drops the tail; `poll_shutdown` finishes it even when
    /// `inner` does not stash writes.
    pub(crate) pending_coalesced: Option<Bytes>,
    /// A header-only write (started by `poll_read`/`poll_flush` before any
    /// payload arrived) parked in `inner`. Stashing transports (gRPC/H2)
    /// require the exact same buffer on retry, so a later payload write must
    /// retry this header-only buffer first instead of coalescing and replacing
    /// it with a different `header + payload` buffer.
    pub(crate) header_only_pending: bool,
    /// Full caller payload buffer that was coalesced into the parked write.
    /// Kept across partial progress so a same-buffer retry (or a late retry
    /// after a concurrent read/shutdown completed the frame) gets the right
    /// count without duplicating bytes on the wire.
    pub(crate) pending_payload: Option<Bytes>,
    /// Payload bytes from `pending_payload` already accepted by `inner`
    /// (possibly by a concurrent read/flush/shutdown driving the parked frame).
    pub(crate) pending_payload_accepted: usize,
    /// Payload delivered by a non-writer poll (read/flush/shutdown) while the
    /// original writer was parked. A matching writer retry still returns
    /// `Ok(payload.len())` without sending the bytes twice.
    pub(crate) consumed_payload: Option<Bytes>,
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
            header_write_pending: false,
            header_waiters: None,
            pending_coalesced: None,
            header_only_pending: false,
            pending_payload: None,
            pending_payload_accepted: 0,
            consumed_payload: None,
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
            header_write_pending: false,
            header_waiters: None,
            pending_coalesced: None,
            header_only_pending: false,
            pending_payload: None,
            pending_payload_accepted: 0,
            consumed_payload: None,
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
            header_write_pending: false,
            header_waiters: None,
            pending_coalesced: None,
            header_only_pending: false,
            pending_payload: None,
            pending_payload_accepted: 0,
            consumed_payload: None,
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
            header_write_pending: false,
            header_waiters: None,
            pending_coalesced: None,
            header_only_pending: false,
            pending_payload: None,
            pending_payload_accepted: 0,
            consumed_payload: None,
        })
    }

    /// Register a task waiting on a deferred header write. The shared proxy
    /// waker handed to `inner` wakes every registered task, so a secondary
    /// poll cannot overwrite the writer's waker and strand it.
    fn park_header_waiter(&mut self, cx: &Context<'_>) -> bool {
        let list = self
            .header_waiters
            .get_or_insert_with(|| Arc::new(HeaderWaiters::default()));
        list.register(cx.waker())
    }

    fn clear_header_waiters(&self) {
        if let Some(list) = self.header_waiters.as_ref() {
            list.clear();
        }
    }

    fn proxy_waker(&mut self) -> Waker {
        let list = self
            .header_waiters
            .get_or_insert_with(|| Arc::new(HeaderWaiters::default()));
        Waker::from(Arc::clone(list))
    }

    // Single-task bidirectional callers (`meow_tunnel::relay`) drive both
    // `poll_write` and `poll_read` with the same task waker and suppress
    // re-polling a parked direction within that turn, so completion transitions
    // must wake every registered waiter including `cx.waker()`.
    fn wake_header_waiters(&self) {
        if let Some(list) = self.header_waiters.as_ref() {
            list.wake_all();
        }
    }

    /// Wake pending waiters and release the shared waker holder once the
    /// deferred request-header phase has fully completed (header written,
    /// flushed, and no parked write left).
    fn finish_deferred_header_waiters(&mut self) {
        let complete = self.header_pending.is_none()
            && !self.header_needs_flush
            && !self.header_write_pending
            && !self.header_only_pending;
        if complete {
            if let Some(list) = self.header_waiters.take() {
                list.wake_all();
            }
        }
    }

    fn park_deferred_write(&mut self, coalesced: Bytes, payload: Bytes, cx: &Context<'_>) {
        debug_assert!(!payload.is_empty());
        self.header_write_pending = true;
        self.header_only_pending = false;
        self.pending_coalesced = Some(coalesced);
        self.pending_payload = Some(payload);
        self.pending_payload_accepted = 0;
        self.park_header_waiter(cx);
    }

    fn clear_parked_state(&mut self) {
        self.header_write_pending = false;
        self.header_only_pending = false;
        self.pending_coalesced = None;
        self.pending_payload = None;
        self.pending_payload_accepted = 0;
    }

    fn finish_parked_for_writer(&mut self) {
        self.clear_parked_state();
        self.wake_header_waiters();
    }

    fn finish_parked_for_other(&mut self) {
        let accepted = self.pending_payload_accepted;
        let payload = self
            .pending_payload
            .take()
            .and_then(|p| (accepted > 0).then(|| p.slice(..accepted.min(p.len()))));
        self.clear_parked_state();
        self.consumed_payload = payload;
        self.wake_header_waiters();
    }

    fn parked_payload_matches(&self, buf: &[u8]) -> bool {
        self.pending_payload
            .as_ref()
            .is_some_and(|payload| buf.starts_with(payload.as_ref()))
    }

    fn parked_vector_matches(&self, bufs: &[io::IoSlice<'_>]) -> bool {
        self.pending_payload
            .as_ref()
            .is_some_and(|payload| Self::vectored_prefix_matches(bufs, payload))
    }

    fn take_consumed_scalar(&mut self, buf: &[u8]) -> Option<usize> {
        if buf.is_empty() {
            return None;
        }
        let consumed = self.consumed_payload.take()?;
        buf.starts_with(consumed.as_ref()).then_some(consumed.len())
    }

    fn take_consumed_vector(&mut self, bufs: &[io::IoSlice<'_>]) -> Option<usize> {
        let consumed = self.consumed_payload.take()?;
        if Self::vectored_prefix_matches(bufs, &consumed) {
            Some(consumed.len())
        } else {
            None
        }
    }

    /// Record `written` accepted bytes from the parked coalesced frame.
    /// Returns the payload bytes accepted by this call and whether the frame
    /// has been fully delivered.
    fn consume_parked_written(&mut self, written: usize) -> (usize, bool) {
        let Some(data) = self.pending_coalesced.clone() else {
            return (0, true);
        };
        let written = written.min(data.len());
        if written == 0 {
            return (0, false);
        }
        let header_rem = self.header_pending.as_ref().map_or(0, Bytes::len);
        let payload_part = written.saturating_sub(header_rem);
        if written < header_rem {
            self.header_pending = Some(
                self.header_pending
                    .as_ref()
                    .expect("header present while parked")
                    .slice(written..),
            );
        } else {
            self.header_pending = None;
            self.header_needs_flush = true;
        }
        self.pending_payload_accepted += payload_part;
        let rest = data.slice(written..);
        if rest.is_empty() {
            self.pending_coalesced = None;
            (payload_part, true)
        } else {
            self.pending_coalesced = Some(rest);
            (payload_part, false)
        }
    }

    fn vectored_prefix_matches(bufs: &[io::IoSlice<'_>], expected: &[u8]) -> bool {
        let mut offset = 0usize;
        for buf in bufs {
            if offset == expected.len() {
                break;
            }
            let n = (expected.len() - offset).min(buf.len());
            if buf[..n] != expected[offset..offset + n] {
                return false;
            }
            offset += n;
        }
        offset == expected.len()
    }

    /// Drive the parked coalesced frame on behalf of a reader, flusher,
    /// shutdown, or a new mismatched write. When `drain_full_parked` is false
    /// (`poll_read`), stop as soon as the VLESS request header has been
    /// accepted so a full-duplex peer cannot deadlock waiting for reads and
    /// `poll_read` never starts a fresh stashed payload write on h2/gRPC.
    fn poll_drive_parked(
        &mut self,
        cx: &mut Context<'_>,
        drain_full_parked: bool,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.header_write_pending {
                return Poll::Ready(Ok(()));
            }
            let data = self
                .pending_coalesced
                .clone()
                .expect("header_write_pending requires parked bytes");
            match Pin::new(&mut *self.inner).poll_write(cx, &data) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.wake_header_waiters();
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.wake_header_waiters();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless: failed to write deferred request header",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    let (_, done) = self.consume_parked_written(written);
                    if done || (!drain_full_parked && self.header_pending.is_none()) {
                        self.finish_parked_for_other();
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }

    /// Retry the parked frame for its original writer. Returns the total
    /// payload bytes accepted for this buffer (including bytes a concurrent
    /// poll delivered) as soon as any payload was accepted, or for a completed
    /// frame; header-only progress continues inside the loop.
    fn poll_parked_for_writer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        loop {
            if !self.header_write_pending {
                let total = self.pending_payload_accepted;
                self.finish_parked_for_writer();
                return Poll::Ready(Ok(total));
            }
            let data = self
                .pending_coalesced
                .clone()
                .expect("header_write_pending requires parked bytes");
            match Pin::new(&mut *self.inner).poll_write(cx, &data) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.wake_header_waiters();
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.wake_header_waiters();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless: failed to write deferred request header",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    let (payload_part, done) = self.consume_parked_written(written);
                    if payload_part > 0 || done {
                        let total = self.pending_payload_accepted;
                        // Any remaining tail is owned by the caller now: it
                        // received Ok(total) and will resubmit the suffix
                        // through the normal (already-written-header) path.
                        self.finish_parked_for_writer();
                        return Poll::Ready(Ok(total));
                    }
                }
            }
        }
    }

    /// Retry a parked bare-header write once with the shared proxy waker.
    fn poll_header_only_step(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let header = self
            .header_pending
            .clone()
            .expect("header_only_pending requires header bytes");
        let header_len = header.len();
        match Pin::new(&mut *self.inner).poll_write(cx, &header) {
            Poll::Pending => {
                self.header_only_pending = true;
                Poll::Pending
            }
            Poll::Ready(Err(error)) => {
                self.header_only_pending = false;
                self.wake_header_waiters();
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(0)) => {
                self.header_only_pending = false;
                self.wake_header_waiters();
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "vless: failed to write deferred request header",
                )))
            }
            Poll::Ready(Ok(written)) => {
                let written = written.min(header_len);
                self.header_only_pending = false;
                if written < header_len {
                    self.header_pending = Some(header.slice(written..));
                } else {
                    self.header_pending = None;
                    self.header_needs_flush = true;
                }
                self.wake_header_waiters();
                Poll::Ready(Ok(written))
            }
        }
    }

    /// Write directly to `inner` while `header_needs_flush` may still be true.
    /// Keeps the synchronous fast path allocation-free when no other waiter is
    /// parked, and registers/shares `header_waiters` whenever a concurrent
    /// `poll_flush_deferred_header` could otherwise overwrite `inner`'s write
    /// waker.
    fn poll_inner_write_guarded(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.header_needs_flush {
            return Pin::new(&mut *self.inner).poll_write(cx, buf);
        }
        if self.header_waiters.is_some() {
            let had_waiters = self.park_header_waiter(cx);
            let proxy = self.proxy_waker();
            let mut pcx = Context::from_waker(&proxy);
            let res = Pin::new(&mut *self.inner).poll_write(&mut pcx, buf);
            if res.is_ready() {
                if had_waiters {
                    self.wake_header_waiters();
                } else {
                    self.clear_header_waiters();
                }
            }
            return res;
        }
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if res.is_pending() {
            self.park_header_waiter(cx);
        }
        res
    }

    fn poll_inner_write_vectored_guarded(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if !self.header_needs_flush {
            return Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        }
        if self.header_waiters.is_some() {
            let had_waiters = self.park_header_waiter(cx);
            let proxy = self.proxy_waker();
            let mut pcx = Context::from_waker(&proxy);
            let res = Pin::new(&mut *self.inner).poll_write_vectored(&mut pcx, bufs);
            if res.is_ready() {
                if had_waiters {
                    self.wake_header_waiters();
                } else {
                    self.clear_header_waiters();
                }
            }
            return res;
        }
        let res = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if res.is_pending() {
            self.park_header_waiter(cx);
        }
        res
    }

    /// Write a deferred request header before the caller's first payload.
    /// Header-only progress may continue inside one poll; payload progress is
    /// reported immediately so `AsyncWrite` never returns `Pending` or
    /// `Ok(0)` after consuming caller bytes.
    fn poll_write_deferred(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        const STACK_COALESCE_CAP: usize = 4096 + 512;
        if !buf.is_empty() {
            if let Some(n) = self.take_consumed_scalar(buf) {
                return Poll::Ready(Ok(n));
            }
        }
        loop {
            if self.header_write_pending {
                self.park_header_waiter(cx);
                let proxy = self.proxy_waker();
                let mut pcx = Context::from_waker(&proxy);
                if !buf.is_empty() && self.parked_payload_matches(buf) {
                    match self.poll_parked_for_writer(&mut pcx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(n)) if n > 0 => {
                            return Poll::Ready(Ok(n));
                        }
                        Poll::Ready(Ok(_)) => continue,
                    }
                }
                match self.poll_drive_parked(&mut pcx, true) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        // A different write took over; the cancelled frame is
                        // already on the wire and no late retry is expected.
                        self.consumed_payload = None;
                        continue;
                    }
                }
            }
            if self.header_only_pending {
                self.park_header_waiter(cx);
                let proxy = self.proxy_waker();
                let mut pcx = Context::from_waker(&proxy);
                match self.poll_header_only_step(&mut pcx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(_)) => continue,
                }
            }
            if self.header_pending.is_none() {
                if buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                return self.poll_inner_write_guarded(cx, buf);
            }
            if buf.is_empty() {
                // First header-only attempt: stay allocation-free on the
                // synchronous fast path; register a waiter only if it parks.
                match self.poll_header_only_step(cx) {
                    Poll::Pending => {
                        self.park_header_waiter(cx);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(_)) => continue,
                }
            }

            let header = self.header_pending.take().expect("checked above");
            let header_len = header.len();
            let mut parked_joined = None;
            let write_poll = if self.inner.is_write_vectored() {
                let slices = [io::IoSlice::new(&header), io::IoSlice::new(buf)];
                Pin::new(&mut *self.inner).poll_write_vectored(cx, &slices)
            } else if header_len + buf.len() <= STACK_COALESCE_CAP {
                let mut stack = [0u8; STACK_COALESCE_CAP];
                let total = header_len + buf.len();
                stack[..header_len].copy_from_slice(&header);
                stack[header_len..total].copy_from_slice(buf);
                Pin::new(&mut *self.inner).poll_write(cx, &stack[..total])
            } else {
                let mut joined = BytesMut::with_capacity(header_len + buf.len());
                joined.extend_from_slice(&header);
                joined.extend_from_slice(buf);
                let joined = joined.freeze();
                let poll = Pin::new(&mut *self.inner).poll_write(cx, &joined);
                parked_joined = Some(joined);
                poll
            };
            match write_poll {
                Poll::Pending => {
                    let joined = parked_joined.unwrap_or_else(|| {
                        let mut joined = BytesMut::with_capacity(header_len + buf.len());
                        joined.extend_from_slice(&header);
                        joined.extend_from_slice(buf);
                        joined.freeze()
                    });
                    let payload = joined.slice(header_len..);
                    self.header_pending = Some(header);
                    self.park_deferred_write(joined, payload, cx);
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => {
                    self.header_pending = Some(header);
                    self.wake_header_waiters();
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.header_pending = Some(header);
                    self.wake_header_waiters();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless: failed to write deferred request header",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    let written = written.min(header_len + buf.len());
                    if written < header_len {
                        self.header_pending = Some(header.slice(written..));
                        self.wake_header_waiters();
                        continue;
                    }
                    self.header_needs_flush = true;
                    let payload_written = written - header_len;
                    self.wake_header_waiters();
                    if payload_written > 0 {
                        return Poll::Ready(Ok(payload_written));
                    }
                }
            }
        }
    }

    fn poll_write_vectored_deferred(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if !self.inner.is_write_vectored() {
            let first = bufs
                .iter()
                .find(|b| !b.is_empty())
                .map_or(&[][..], |b| &**b);
            return self.poll_write_deferred(cx, first);
        }
        if bufs.iter().all(|b| b.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        if let Some(n) = self.take_consumed_vector(bufs) {
            return Poll::Ready(Ok(n));
        }
        loop {
            if self.header_write_pending {
                self.park_header_waiter(cx);
                let proxy = self.proxy_waker();
                let mut pcx = Context::from_waker(&proxy);
                if self.parked_vector_matches(bufs) {
                    match self.poll_parked_for_writer(&mut pcx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(n)) if n > 0 => return Poll::Ready(Ok(n)),
                        Poll::Ready(Ok(_)) => continue,
                    }
                }
                match self.poll_drive_parked(&mut pcx, true) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {
                        self.consumed_payload = None;
                        continue;
                    }
                }
            }
            if self.header_only_pending {
                self.park_header_waiter(cx);
                let proxy = self.proxy_waker();
                let mut pcx = Context::from_waker(&proxy);
                match self.poll_header_only_step(&mut pcx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(_)) => continue,
                }
            }
            let Some(header) = self.header_pending.take() else {
                return self.poll_inner_write_vectored_guarded(cx, bufs);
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
            debug_assert!(count > 1, "empty bufs returned above");
            let write_poll = Pin::new(&mut *self.inner).poll_write_vectored(cx, &slices[..count]);
            match write_poll {
                Poll::Pending => {
                    let payload_len: usize = slices[1..count].iter().map(|s| s.len()).sum();
                    let mut joined = BytesMut::with_capacity(header_len + payload_len);
                    joined.extend_from_slice(&header);
                    for slice in &slices[1..count] {
                        joined.extend_from_slice(slice);
                    }
                    let joined = joined.freeze();
                    let payload = joined.slice(header_len..);
                    self.header_pending = Some(header);
                    self.park_deferred_write(joined, payload, cx);
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => {
                    self.header_pending = Some(header);
                    self.wake_header_waiters();
                    return Poll::Ready(Err(error));
                }
                Poll::Ready(Ok(0)) => {
                    self.header_pending = Some(header);
                    self.wake_header_waiters();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vless: failed to write deferred request header",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    let total: usize = slices[..count].iter().map(|s| s.len()).sum();
                    let written = written.min(total);
                    if written < header_len {
                        self.header_pending = Some(header.slice(written..));
                        self.wake_header_waiters();
                        continue;
                    }
                    self.header_needs_flush = true;
                    let payload_written = written - header_len;
                    self.wake_header_waiters();
                    if payload_written > 0 {
                        return Poll::Ready(Ok(payload_written));
                    }
                }
            }
        }
    }

    /// Ensure a deferred request is sent and flushed before reading,
    /// flushing or shutting down. Returns `Ok(true)` if this call flushed
    /// `inner`, `Ok(false)` if no flush was needed.
    fn poll_flush_deferred_header(
        &mut self,
        cx: &mut Context<'_>,
        drain_full_parked: bool,
    ) -> Poll<io::Result<bool>> {
        loop {
            if self.header_write_pending {
                self.park_header_waiter(cx);
                let proxy = self.proxy_waker();
                let mut pcx = Context::from_waker(&proxy);
                match self.poll_drive_parked(&mut pcx, drain_full_parked) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => continue,
                }
            }
            if self.header_only_pending || self.header_pending.is_some() {
                match self.poll_write_deferred(cx, &[]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(_)) => {}
                }
            }
            if !self.header_write_pending
                && !self.header_only_pending
                && self.header_pending.is_none()
            {
                break;
            }
        }
        let mut flushed = false;
        if self.header_needs_flush {
            let flush_poll = if self.header_waiters.is_some() {
                self.park_header_waiter(cx);
                let proxy = self.proxy_waker();
                let mut pcx = Context::from_waker(&proxy);
                Pin::new(&mut *self.inner).poll_flush(&mut pcx)
            } else {
                let res = Pin::new(&mut *self.inner).poll_flush(cx);
                if res.is_pending() {
                    self.park_header_waiter(cx);
                }
                res
            };
            match flush_poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    self.header_needs_flush = false;
                    flushed = true;
                    self.finish_deferred_header_waiters();
                }
                Poll::Ready(Err(error)) => {
                    self.wake_header_waiters();
                    return Poll::Ready(Err(error));
                }
            }
        }
        self.finish_deferred_header_waiters();
        Poll::Ready(Ok(flushed))
    }

    // Vision uses the immediate record layer. Never recurse into an
    // encrypted stream's underlying XHTTP, TLS or REALITY transport.
    #[cfg(all(feature = "vless-vision", feature = "vless-encryption"))]
    fn encrypted_stream(&mut self) -> Option<&mut super::encryption::EncryptedStream> {
        (*self.inner).as_any_mut().downcast_mut()
    }

    #[cfg(feature = "vless-vision")]
    pub(crate) fn supports_raw_passthrough(&mut self) -> bool {
        #[cfg(feature = "vless-encryption")]
        if let Some(stream) = self.encrypted_stream() {
            return stream.supports_vision_direct();
        }
        meow_transport::supports_raw_passthrough(&mut *self.inner)
    }

    #[cfg(feature = "vless-vision")]
    pub(crate) fn enable_raw_read_passthrough(&mut self) -> bool {
        #[cfg(feature = "vless-encryption")]
        if let Some(stream) = self.encrypted_stream() {
            return stream.enable_vision_direct_read();
        }
        meow_transport::enable_raw_read_passthrough(&mut *self.inner)
    }

    #[cfg(feature = "vless-vision")]
    pub(crate) fn enable_raw_write_passthrough(&mut self) -> bool {
        #[cfg(feature = "vless-encryption")]
        if let Some(stream) = self.encrypted_stream() {
            return stream.enable_vision_direct_write();
        }
        meow_transport::enable_raw_write_passthrough(&mut *self.inner)
    }
    /// True once both VLESS framing headers are completely done and the
    /// underlying transport is a bare `TcpStream` suitable for kernel splice
    /// or owned-TCP relay handoff. Once true, this never transitions back.
    fn is_passthrough_tcp(&self) -> bool {
        !self.response_pending
            && self.header_pending.is_none()
            && !self.header_needs_flush
            && !self.header_write_pending
            && !self.header_only_pending
            && self.pending_payload.is_none()
            && self.consumed_payload.is_none()
            && (*self.inner).as_any().is::<tokio::net::TcpStream>()
    }
}

impl AsyncRead for VlessConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        ready!(this.poll_flush_deferred_header(cx, false))?;
        poll_vless_response_read(
            &mut *this.inner,
            &mut this.response_pending,
            &mut this.response_buf,
            &mut this.response_pos,
            &mut this.response_addon,
            cx,
            buf,
        )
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
        if bufs.iter().all(|b| b.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if this.header_pending.is_some()
            || this.header_needs_flush
            || this.header_write_pending
            || this.header_only_pending
            || this.consumed_payload.is_some()
        {
            return this.poll_write_vectored_deferred(cx, bufs);
        }
        Pin::new(&mut *this.inner).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if ready!(this.poll_flush_deferred_header(cx, true))? {
            return Poll::Ready(Ok(()));
        }
        // Deferred header phase is complete (and `header_waiters` dropped);
        // flush the transport directly with the caller's waker.
        Pin::new(&mut *this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_deferred_header(cx, true))?;
        // The deferred header flush above already flushed the stream; delegate
        // shutdown directly instead of issuing a redundant flush on every poll.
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

    fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
        meow_transport::supports_write_bytes(&*self.inner)
            .then_some(self as &mut dyn meow_common::WriteBytes)
    }

    fn can_split(&self) -> bool {
        self.can_split_uplink_ready() && meow_transport::can_split_stream(&*self.inner)
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        if !self.can_split() {
            return None;
        }
        let response_pending = self.response_pending;
        let response_buf = self.response_buf;
        let response_pos = self.response_pos;
        let response_addon = self.response_addon;
        let (r, w) = meow_transport::try_split_stream(self.inner).ok()?;
        let read_half: Box<dyn meow_common::ConnReadHalf> = if response_pending {
            Box::new(VlessReadHalf {
                inner: r,
                response_pending,
                response_buf,
                response_pos,
                response_addon,
            })
        } else {
            Box::new(r)
        };
        Some((
            read_half,
            Box::new(crate::stream_conn::TransportWriteHalf(w)),
        ))
    }
}

impl VlessConn {
    fn can_split_uplink_ready(&self) -> bool {
        self.header_pending.is_none()
            && !self.header_needs_flush
            && !self.header_write_pending
            && !self.header_only_pending
            && self.pending_payload.is_none()
            && self.consumed_payload.is_none()
    }
}

impl meow_common::WriteBytes for VlessConn {
    fn poll_write_bytes(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        if !self.can_split_uplink_ready() {
            let Some(len) = bytes.as_ref().map(BytesMut::len) else {
                return Poll::Ready(Ok(()));
            };
            if len == 0 {
                *bytes = None;
                return Poll::Ready(Ok(()));
            }
            let n = {
                let slice = &bytes.as_ref().expect("checked Some")[..];
                ready!(self.as_mut().poll_write(cx, slice))?
            };
            if n == len {
                *bytes = None;
            } else {
                let _ = bytes.as_mut().expect("checked Some").split_to(n);
            }
            return Poll::Ready(Ok(()));
        }
        meow_transport::poll_write_bytes(&mut *self.inner, cx, bytes)
    }
}

fn poll_vless_response_read<R: AsyncRead + Unpin + ?Sized>(
    inner: &mut R,
    response_pending: &mut bool,
    response_buf: &mut [u8; 2],
    response_pos: &mut usize,
    response_addon: &mut Vec<u8>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    if *response_pending {
        if *response_pos == 0 && buf.remaining() >= 2 {
            let unfilled = buf.initialize_unfilled();
            let mut sub = ReadBuf::new(unfilled);
            match Pin::new(&mut *inner).poll_read(cx, &mut sub) {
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
                        response_buf[0] = unfilled[0];
                        *response_pos = 1;
                    } else {
                        let version = unfilled[0];
                        let addon_length = unfilled[1] as usize;
                        if version != 0x00 {
                            *response_buf = [version, unfilled[1]];
                            *response_pos = 2;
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
                            *response_pending = false;
                            tracing::debug!("VLESS: response header consumed lazily");
                            if payload_len > 0 {
                                unfilled.copy_within(header_total..n, 0);
                                buf.advance(payload_len);
                                return Poll::Ready(Ok(()));
                            }
                            return Pin::new(inner).poll_read(cx, buf);
                        }
                        *response_buf = [version, unfilled[1]];
                        *response_addon = vec![0u8; addon_length];
                        let have = n - 2;
                        response_addon[..have].copy_from_slice(&unfilled[2..n]);
                        *response_pos = n;
                    }
                }
            }
        }
        while *response_pos < 2 {
            let pos = *response_pos;
            let mut tmp = ReadBuf::new(&mut response_buf[pos..]);
            match Pin::new(&mut *inner).poll_read(cx, &mut tmp) {
                Poll::Ready(Ok(())) => {
                    let n = tmp.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vless: server closed before response header",
                        )));
                    }
                    *response_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let version = response_buf[0];
        let addon_length = response_buf[1] as usize;
        if version != 0x00 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vless: version mismatch: expected 0x00, got {version:#04x}"),
            )));
        }
        if addon_length > 0 {
            if response_addon.len() != addon_length {
                *response_addon = vec![0u8; addon_length];
            }
            while *response_pos - 2 < addon_length {
                let pos = *response_pos - 2;
                let mut tmp = ReadBuf::new(&mut response_addon[pos..]);
                match Pin::new(&mut *inner).poll_read(cx, &mut tmp) {
                    Poll::Ready(Ok(())) => {
                        let n = tmp.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vless: EOF during addon discard",
                            )));
                        }
                        *response_pos += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        *response_pending = false;
        *response_addon = Vec::new();
        tracing::debug!("VLESS: response header consumed lazily");
    }
    Pin::new(inner).poll_read(cx, buf)
}

struct VlessReadHalf {
    inner: Box<dyn AsyncRead + Unpin + Send>,
    response_pending: bool,
    response_buf: [u8; 2],
    response_pos: usize,
    response_addon: Vec<u8>,
}

impl AsyncRead for VlessReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        poll_vless_response_read(
            &mut *this.inner,
            &mut this.response_pending,
            &mut this.response_buf,
            &mut this.response_pos,
            &mut this.response_addon,
            cx,
            buf,
        )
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

    #[tokio::test]
    async fn deferred_write_retry_allows_read_to_resolve_parked_frame() {
        use std::sync::{Arc, Mutex};

        struct StrictPendingStream {
            stashed: Mutex<Option<Vec<u8>>>,
            writes: Arc<Mutex<Vec<Vec<u8>>>>,
        }

        impl AsyncRead for StrictPendingStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        impl AsyncWrite for StrictPendingStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                let mut stashed = this.stashed.lock().unwrap();
                if let Some(old) = stashed.as_ref() {
                    assert_eq!(old.as_slice(), buf, "retry must keep the coalesced buffer");
                    stashed.take();
                    this.writes.lock().unwrap().push(buf.to_vec());
                    return Poll::Ready(Ok(buf.len()));
                }
                stashed.replace(buf.to_vec());
                Poll::Pending
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let writes = Arc::new(Mutex::new(Vec::new()));
        let stream = StrictPendingStream {
            stashed: Mutex::new(None),
            writes: Arc::clone(&writes),
        };
        let mut conn = VlessConn::new_deferred(
            Box::new(stream),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Domain("example.com".into()),
        )
        .await
        .unwrap();
        let payload = b"tls-client-hello";
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            Poll::Pending
        ));
        // A concurrent read resolves the parked frame (it must not leave a
        // cancelled writer's bytes stranded) and then waits for a response.
        let mut read_buf = [0u8; 8];
        let mut rb = ReadBuf::new(&mut read_buf);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut cx, &mut rb),
            Poll::Pending
        ));
        {
            let writes = writes.lock().unwrap();
            assert_eq!(writes.len(), 1, "read must resolve the parked frame once");
            assert_eq!(&writes[0][writes[0].len() - payload.len()..], payload);
            assert!(
                writes[0].len() > payload.len(),
                "header coalesced with payload"
            );
        }
        // The original writer's retry returns Ok without resending bytes.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            Poll::Ready(Ok(n)) if n == payload.len()
        ));
        assert_eq!(writes.lock().unwrap().len(), 1);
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

    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Waker};
    use std::time::Duration;

    use tokio::io::ReadBuf;
    use tokio::time::timeout;

    // ─────────────────────────────────────────────────────────────────────────────
    // Shared scripted inner: stashes the first write (like H2Stream/GunStream),
    // returns Pending, and only accepts the retry when the bytes match verbatim.
    // ─────────────────────────────────────────────────────────────────────────────

    #[derive(Default)]
    struct StashState {
        stashed: Option<Vec<u8>>,
        wire: Vec<u8>,
        response: VecDeque<u8>,
        write_calls: usize,
        read_calls: usize,
        flush_calls: usize,
        shutdown_calls: usize,
    }

    struct StashInner {
        state: Arc<Mutex<StashState>>,
        flush_stash_on_shutdown: bool,
    }

    impl AsyncRead for StashInner {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let mut s = self.state.lock().unwrap();
            s.read_calls += 1;
            if s.response.is_empty() {
                return std::task::Poll::Pending;
            }
            let n = s.response.len().min(buf.remaining());
            let bytes: Vec<u8> = s.response.drain(..n).collect();
            buf.put_slice(&bytes);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for StashInner {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let mut s = self.state.lock().unwrap();
            s.write_calls += 1;
            if let Some(old) = s.stashed.as_ref() {
                assert_eq!(
                    old.as_slice(),
                    buf,
                    "retry must keep the same coalesced buffer"
                );
                let old = s.stashed.take().unwrap();
                s.wire.extend_from_slice(&old);
                return std::task::Poll::Ready(Ok(buf.len()));
            }
            s.stashed = Some(buf.to_vec());
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.state.lock().unwrap().flush_calls += 1;
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let mut s = self.state.lock().unwrap();
            s.shutdown_calls += 1;
            if self.flush_stash_on_shutdown {
                if let Some(stash) = s.stashed.take() {
                    s.wire.extend_from_slice(&stash);
                }
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn deferred_conn(
        state: Arc<Mutex<StashState>>,
        flush_stash_on_shutdown: bool,
    ) -> VlessConn {
        let addr = VlessAddr::Domain("example.com".into());
        VlessConn::new_deferred(
            Box::new(StashInner {
                state,
                flush_stash_on_shutdown,
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        )
        .await
        .unwrap()
    }

    fn expected_header_and_payload(payload: &[u8]) -> Vec<u8> {
        let addr = VlessAddr::Domain("example.com".into());
        let mut header = BytesMut::with_capacity(64);
        encode_request(&mut header, &TEST_UUID, None, Cmd::Tcp, 443, &addr);
        let mut expected = header.to_vec();
        expected.extend_from_slice(payload);
        expected
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // 1. Pending write blocks concurrent poll_flush / poll_read, empty write is a
    //    no-op, same-buffer retry sends header+payload exactly once, read works.
    // ─────────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn deferred_pending_write_allows_read_to_resolve_parked_frame_once() {
        let state = Arc::new(Mutex::new(StashState::default()));
        let mut conn = deferred_conn(Arc::clone(&state), false).await;
        let payload = b"first-payload";
        let expected = expected_header_and_payload(payload);

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            std::task::Poll::Pending
        ));
        {
            let s = state.lock().unwrap();
            assert_eq!(s.stashed.as_deref(), Some(expected.as_slice()));
            assert!(
                s.wire.is_empty(),
                "nothing reaches the wire before the retry"
            );
            assert_eq!(s.write_calls, 1);
        }

        // Empty write is a no-op: Ok(0), no inner call, pending stash untouched.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, &[]),
            std::task::Poll::Ready(Ok(0))
        ));
        assert_eq!(state.lock().unwrap().write_calls, 1);

        // A concurrent read drives the parked frame (so a cancelled writer
        // cannot strand it) but still waits for the response, returning Pending.
        let mut read_buf = [0u8; 8];
        let mut rb = ReadBuf::new(&mut read_buf);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut cx, &mut rb),
            std::task::Poll::Pending
        ));
        {
            let s = state.lock().unwrap();
            assert_eq!(s.wire, expected, "read resolved the parked frame once");
            assert_eq!(s.read_calls, 1, "read then reached the inner wait");
            assert!(s.stashed.is_none());
        }

        // Flush is no longer blocked: the frame was delivered and flushed.
        assert!(matches!(
            Pin::new(&mut conn).poll_flush(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        assert!(state.lock().unwrap().flush_calls >= 1);

        // Arm the response; retrying the original buffer must not resend the
        // payload a second time.
        state
            .lock()
            .unwrap()
            .response
            .extend([0x00, 0x00, b'p', b'o', b'n', b'g']);
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            std::task::Poll::Ready(Ok(n)) if n == payload.len()
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected,
            "header+payload must reach the wire exactly once"
        );

        let mut out = [0u8; 8];
        let mut rb = ReadBuf::new(&mut out);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut cx, &mut rb),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"pong");
    }

    #[tokio::test]
    async fn deferred_header_only_pending_is_not_replaced_by_coalesced_payload() {
        let state = Arc::new(Mutex::new(StashState::default()));
        let mut conn = deferred_conn(Arc::clone(&state), false).await;
        let header = expected_header_and_payload(b"");
        let payload = b"first-payload";
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Server-first read flushes the bare request header before any payload.
        // The stashing inner parks that exact 26-byte header write.
        let mut read_buf = [0u8; 4];
        let mut rb = ReadBuf::new(&mut read_buf);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut cx, &mut rb),
            std::task::Poll::Pending
        ));
        {
            let s = state.lock().unwrap();
            assert_eq!(s.stashed.as_deref(), Some(header.as_slice()));
            assert!(s.wire.is_empty());
        }

        // Payload arrives while the bare header is still parked in inner.
        // Coalescing header+payload here would hand inner a changed buffer
        // (GunStream/H2Stream reject that, resetting the tunnel). The parked
        // header-only write must be retried verbatim, then the payload is
        // written separately.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            std::task::Poll::Pending
        ));
        {
            let s = state.lock().unwrap();
            assert_eq!(
                s.wire.as_slice(),
                header.as_slice(),
                "header-only parked write must complete before payload"
            );
            assert_eq!(
                s.stashed.as_deref(),
                Some(payload.as_slice()),
                "payload must not replace the stashed header buffer"
            );
        }

        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            std::task::Poll::Ready(Ok(n)) if n == payload.len()
        ));
        {
            let s = state.lock().unwrap();
            let mut expected = header;
            expected.extend_from_slice(payload);
            assert_eq!(s.wire, expected);
            assert!(s.stashed.is_none());
        }

        state
            .lock()
            .unwrap()
            .response
            .extend([0x00, 0x00, b'o', b'k']);
        let mut out = [0u8; 4];
        let mut rb = ReadBuf::new(&mut out);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut cx, &mut rb),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"ok");
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // 2. Shutdown while header_write_pending with a stashing inner (GunStream /
    //    H2Stream behaviour): stash flushed once before EOS, no vless duplicate.
    // ─────────────────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn deferred_pending_shutdown_flushes_stashing_inner_once() {
        let state = Arc::new(Mutex::new(StashState::default()));
        let mut conn = deferred_conn(Arc::clone(&state), true).await;
        let payload = b"cancelled-write-payload";
        let expected = expected_header_and_payload(payload);

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            std::task::Poll::Pending
        ));

        assert!(matches!(
            Pin::new(&mut conn).poll_shutdown(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected,
            "shutdown must flush inner's stashed header+payload exactly once"
        );

        // Second shutdown must not resend anything.
        assert!(matches!(
            Pin::new(&mut conn).poll_shutdown(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(state.lock().unwrap().wire, expected);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // 3. Vectored deferred write pending path + same slices retry.
    // ─────────────────────────────────────────────────────────────────────────────

    #[derive(Default)]
    struct VectoredState {
        stashed: Option<Vec<u8>>,
        wire: Vec<u8>,
    }

    struct VectoredStashInner {
        state: Arc<Mutex<VectoredState>>,
    }

    impl AsyncRead for VectoredStashInner {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl AsyncWrite for VectoredStashInner {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.poll_write_vectored(cx, &[std::io::IoSlice::new(buf)])
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[std::io::IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let total: usize = bufs.iter().map(|b| b.len()).sum();
            let mut joined = Vec::with_capacity(total);
            for b in bufs {
                joined.extend_from_slice(b);
            }
            let mut s = self.state.lock().unwrap();
            if let Some(old) = s.stashed.as_ref() {
                assert_eq!(old.as_slice(), joined.as_slice());
                let old = s.stashed.take().unwrap();
                s.wire.extend_from_slice(&old);
                return std::task::Poll::Ready(Ok(total));
            }
            s.stashed = Some(joined);
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn deferred_pending_vector_write_retry_keeps_single_header() {
        let state = Arc::new(Mutex::new(VectoredState::default()));
        let addr = VlessAddr::Domain("example.com".into());
        let mut conn = VlessConn::new_deferred(
            Box::new(VectoredStashInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        )
        .await
        .unwrap();

        let expected = expected_header_and_payload(b"abcd");
        let slices = [std::io::IoSlice::new(b"ab"), std::io::IoSlice::new(b"cd")];
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        assert!(matches!(
            Pin::new(&mut conn).poll_write_vectored(&mut cx, &slices),
            std::task::Poll::Pending
        ));
        assert_eq!(
            state.lock().unwrap().stashed.as_deref(),
            Some(expected.as_slice())
        );

        // Read drives the parked frame to completion (cancelled-writer safe);
        // flush then succeeds and both waiters are woken.
        let mut read_buf = [0u8; 8];
        let mut rb = ReadBuf::new(&mut read_buf);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut cx, &mut rb),
            std::task::Poll::Pending
        ));
        assert_eq!(state.lock().unwrap().wire, expected);
        assert!(matches!(
            Pin::new(&mut conn).poll_flush(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));

        // Same-vectored retry consumes the accepted-payload marker without
        // writing a duplicate frame.
        assert!(matches!(
            Pin::new(&mut conn).poll_write_vectored(&mut cx, &slices),
            std::task::Poll::Ready(Ok(4))
        ));
        assert_eq!(state.lock().unwrap().wire, expected);
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // 4. Cross-task waker test: reader parked in a SEPARATE task must be woken when
    //    the pending write completes.
    // ─────────────────────────────────────────────────────────────────────────────

    #[derive(Default)]
    struct GateState {
        stashed: Option<Vec<u8>>,
        wire: Vec<u8>,
        response: VecDeque<u8>,
        allow_write: bool,
        write_waker: Option<Waker>,
        read_waker: Option<Waker>,
    }

    struct GateInner {
        state: Arc<Mutex<GateState>>,
    }

    impl AsyncRead for GateInner {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let mut s = self.state.lock().unwrap();
            if s.response.is_empty() {
                s.read_waker = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            let n = s.response.len().min(buf.remaining());
            let bytes: Vec<u8> = s.response.drain(..n).collect();
            buf.put_slice(&bytes);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for GateInner {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let mut s = self.state.lock().unwrap();
            if let Some(old) = s.stashed.as_ref() {
                assert_eq!(old.as_slice(), buf);
                if !s.allow_write {
                    s.write_waker = Some(cx.waker().clone());
                    return std::task::Poll::Pending;
                }
                let old = s.stashed.take().unwrap();
                s.wire.extend_from_slice(&old);
                return std::task::Poll::Ready(Ok(buf.len()));
            }
            s.stashed = Some(buf.to_vec());
            s.write_waker = Some(cx.waker().clone());
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct MarkPolled<F> {
        fut: Pin<Box<F>>,
        polled: Arc<AtomicBool>,
    }

    impl<F: Future> Future for MarkPolled<F> {
        type Output = F::Output;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> std::task::Poll<Self::Output> {
            let this = self.get_mut();
            let r = this.fut.as_mut().poll(cx);
            if r.is_pending() {
                this.polled.store(true, Ordering::SeqCst);
            }
            r
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_pending_write_does_not_strand_separate_reader_task() {
        let state = Arc::new(Mutex::new(GateState::default()));
        let addr = VlessAddr::Domain("example.com".into());
        let conn = VlessConn::new_deferred(
            Box::new(GateInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        )
        .await
        .unwrap();

        let payload = b"cross-task-payload";
        let expected = expected_header_and_payload(payload);
        let (mut read_half, mut write_half) = tokio::io::split(conn);

        // Task W: first write parks in GateInner (stash + Pending).
        let writer = tokio::spawn(async move {
            let n = write_half.write(payload).await.expect("write");
            assert_eq!(n, payload.len());
            write_half
        });

        // Wait until W has polled and VlessConn is in header_write_pending.
        timeout(Duration::from_secs(2), async {
            loop {
                if state.lock().unwrap().stashed.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("writer must park on its first poll");

        // Task R: poll read once (must return Pending) and then park.
        let reader_polled = Arc::new(AtomicBool::new(false));
        let reader = tokio::spawn({
            let reader_polled = Arc::clone(&reader_polled);
            async move {
                MarkPolled {
                    fut: Box::pin(async move {
                        let mut buf = [0u8; 8];
                        let n = read_half.read(&mut buf).await.expect("read");
                        buf[..n].to_vec()
                    }),
                    polled: reader_polled,
                }
                .await
            }
        });

        timeout(Duration::from_secs(2), async {
            loop {
                if reader_polled.load(Ordering::SeqCst) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader must poll once and park");

        // Network/peer side: open the write window AND queue the response.
        let write_waker = {
            let mut s = state.lock().unwrap();
            s.allow_write = true;
            s.response.extend([0x00, 0x00, b'p', b'o', b'n', b'g']);
            s.write_waker.take()
        };
        assert!(
            write_waker.is_some(),
            "writer waker must be registered in inner"
        );
        write_waker.unwrap().wake();

        timeout(Duration::from_secs(2), writer)
            .await
            .expect("writer must finish after capacity release")
            .expect("writer task");
        assert_eq!(state.lock().unwrap().wire, expected);

        // The reader must wake and complete once the parked frame resolves.
        let got = timeout(Duration::from_secs(1), reader)
            .await
            .expect("reader task must be woken after pending write resolves")
            .expect("reader task");
        assert_eq!(got, b"pong");
        let _ = state.lock().unwrap().read_waker.take();
    }

    // ─────────────────────────────────────────────────────────────────────────────
    // 5. Shutdown path with a non-stashing inner (TcpStream-like): must replay
    //    header+pending payload instead of dropping it.
    // ─────────────────────────────────────────────────────────────────────────────

    #[derive(Default)]
    struct PlainState {
        wire: Vec<u8>,
        blocked: bool,
        write_calls: usize,
        shutdown_calls: usize,
    }

    struct PlainPendingInner {
        state: Arc<Mutex<PlainState>>,
    }

    impl AsyncRead for PlainPendingInner {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl AsyncWrite for PlainPendingInner {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let mut s = self.state.lock().unwrap();
            s.write_calls += 1;
            if s.blocked {
                // Like TcpStream: Pending accepts zero bytes and keeps no stash.
                return std::task::Poll::Pending;
            }
            s.wire.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            // Like TcpStream::poll_shutdown: half-closes, writes nothing.
            self.state.lock().unwrap().shutdown_calls += 1;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn deferred_pending_shutdown_must_not_drop_payload_on_plain_inner() {
        let state = Arc::new(Mutex::new(PlainState {
            blocked: true,
            ..Default::default()
        }));
        let addr = VlessAddr::Domain("example.com".into());
        let mut conn = VlessConn::new_deferred(
            Box::new(PlainPendingInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        )
        .await
        .unwrap();

        let payload = b"first-payload";
        let expected = expected_header_and_payload(payload);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            std::task::Poll::Pending
        ));
        // Unblock the socket; there is no inner stash to flush.
        state.lock().unwrap().blocked = false;

        assert!(matches!(
            Pin::new(&mut conn).poll_shutdown(&mut cx),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected,
            "shutdown must not silently drop the first payload/header"
        );
        assert_eq!(state.lock().unwrap().shutdown_calls, 1);
    }
    #[tokio::test]
    async fn deferred_pending_write_after_cancel_replays_stashed_frame_once() {
        let state = Arc::new(Mutex::new(StashState::default()));
        let mut conn = deferred_conn(Arc::clone(&state), false).await;
        let payload1 = b"first-cancelled";
        let payload2 = b"second";
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Original writer parks the coalesced header+payload1 frame and is
        // then cancelled (never retried).
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload1),
            std::task::Poll::Pending
        ));

        // A new write must not hand the stashing inner a different buffer
        // (which would return InvalidInput and reset the tunnel). It replays
        // the exact parked frame once, then accepts payload2.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload2),
            std::task::Poll::Pending
        ));
        {
            let s = state.lock().unwrap();
            let expected = expected_header_and_payload(payload1);
            assert_eq!(s.wire, expected);
            assert_eq!(s.stashed.as_deref(), Some(payload2.as_slice()));
        }
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload2),
            std::task::Poll::Ready(Ok(n)) if n == payload2.len()
        ));
        let mut expected = expected_header_and_payload(payload1);
        expected.extend_from_slice(payload2);
        assert_eq!(state.lock().unwrap().wire, expected);
    }

    #[tokio::test]
    async fn zero_capacity_read_is_noop_and_keeps_deferred_header() {
        let state = Arc::new(Mutex::new(StashState::default()));
        let mut conn = deferred_conn(Arc::clone(&state), false).await;
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let mut empty = [];
        let mut rb = ReadBuf::new(&mut empty);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut cx, &mut rb),
            std::task::Poll::Ready(Ok(()))
        ));
        {
            let s = state.lock().unwrap();
            assert_eq!(s.read_calls, 0);
            assert_eq!(s.write_calls, 0, "empty read must not send the header");
        }

        let payload = b"x";
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            std::task::Poll::Pending
        ));
        assert_eq!(
            state.lock().unwrap().stashed.as_deref(),
            Some(expected_header_and_payload(payload).as_slice())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_pending_write_does_not_strand_parked_reader() {
        let state = Arc::new(Mutex::new(GateState::default()));
        let addr = VlessAddr::Domain("example.com".into());
        let conn = VlessConn::new_deferred(
            Box::new(GateInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        )
        .await
        .unwrap();
        let payload = b"cancelled-writer-payload";
        let expected = expected_header_and_payload(payload);
        let (mut read_half, mut write_half) = tokio::io::split(conn);

        let writer = tokio::spawn(async move {
            let _ = write_half.write(payload).await;
            write_half
        });
        timeout(Duration::from_secs(2), async {
            loop {
                if state.lock().unwrap().stashed.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("writer must park on its first poll");
        writer.abort();
        let _ = writer.await;

        let reader_polled = Arc::new(AtomicBool::new(false));
        let reader = tokio::spawn({
            let reader_polled = Arc::clone(&reader_polled);
            async move {
                MarkPolled {
                    fut: Box::pin(async move {
                        let mut buf = [0u8; 8];
                        let n = read_half.read(&mut buf).await.expect("read");
                        buf[..n].to_vec()
                    }),
                    polled: reader_polled,
                }
                .await
            }
        });
        timeout(Duration::from_secs(2), async {
            loop {
                if reader_polled.load(Ordering::SeqCst) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader must poll once and park");

        // Release the inner write and queue the response; the stored waker is
        // the shared proxy waker, so the parked reader itself retries and
        // completes the cancelled writer's frame.
        let write_waker = {
            let mut s = state.lock().unwrap();
            s.allow_write = true;
            s.response.extend([0x00, 0x00, b'p', b'o', b'n', b'g']);
            s.write_waker.take()
        };
        write_waker.expect("inner must hold the proxy waker").wake();

        let got = timeout(Duration::from_secs(2), reader)
            .await
            .expect("reader must not be stranded by the cancelled writer")
            .expect("reader task");
        assert_eq!(got, b"pong");
        assert_eq!(state.lock().unwrap().wire, expected);
    }

    #[derive(Default)]
    struct ShortWriteState {
        stashed: Option<Vec<u8>>,
        wire: Vec<u8>,
        first_seen: bool,
        partial_once: bool,
        partial_grant: usize,
    }

    struct ShortWriteInner {
        state: Arc<Mutex<ShortWriteState>>,
    }

    impl AsyncRead for ShortWriteInner {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for ShortWriteInner {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.state.lock().unwrap();
            if let Some(old) = s.stashed.take() {
                assert_eq!(old.as_slice(), buf, "retry must keep parked bytes");
                if !s.partial_once {
                    s.partial_once = true;
                    let allowed = s.partial_grant.min(old.len());
                    s.wire.extend_from_slice(&old[..allowed]);
                    return Poll::Ready(Ok(allowed));
                }
                s.wire.extend_from_slice(&old);
                return Poll::Ready(Ok(old.len()));
            }
            if !s.first_seen {
                s.first_seen = true;
                s.stashed = Some(buf.to_vec());
                return Poll::Pending;
            }
            s.wire.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn partial_parked_write_then_different_buffer_preserves_payload_tail() {
        let header = expected_header_and_payload(b"");
        let header_len = header.len();
        let state = Arc::new(Mutex::new(ShortWriteState {
            partial_grant: header_len + 3,
            ..Default::default()
        }));
        let addr = VlessAddr::Domain("example.com".into());
        let mut conn = VlessConn::new_deferred(
            Box::new(ShortWriteInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        )
        .await
        .unwrap();
        let payload1 = b"first-cancelled-payload";
        let payload2 = b"second";
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload1),
            Poll::Pending
        ));
        // Different buffer drives the parked frame through its partial write
        // tail before payload2 is emitted.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload2),
            Poll::Ready(Ok(n)) if n == payload2.len()
        ));
        let mut expected = expected_header_and_payload(payload1);
        expected.extend_from_slice(payload2);
        assert_eq!(state.lock().unwrap().wire, expected);
    }

    #[derive(Default)]
    struct ShutdownStubState {
        stashed: Option<Vec<u8>>,
        wire: Vec<u8>,
        first_seen: bool,
        partial_once: bool,
        partial_grant: usize,
        error_once: bool,
        park_after_partial: bool,
    }

    struct ShutdownStubInner {
        state: Arc<Mutex<ShutdownStubState>>,
    }

    impl AsyncRead for ShutdownStubInner {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for ShutdownStubInner {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.state.lock().unwrap();
            if let Some(old) = s.stashed.take() {
                assert_eq!(old.as_slice(), buf, "retry must keep parked bytes");
                if !s.partial_once {
                    s.partial_once = true;
                    let allowed = s.partial_grant.min(old.len());
                    s.wire.extend_from_slice(&old[..allowed]);
                    return Poll::Ready(Ok(allowed));
                }
                s.wire.extend_from_slice(&old);
                return Poll::Ready(Ok(old.len()));
            }
            if !s.first_seen {
                s.first_seen = true;
                s.stashed = Some(buf.to_vec());
                return Poll::Pending;
            }
            if s.error_once {
                s.error_once = false;
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
            }
            if s.park_after_partial {
                s.park_after_partial = false;
                s.stashed = Some(buf.to_vec());
                return Poll::Pending;
            }
            s.wire.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn shutdown_error_preserves_parked_tail_for_retry() {
        let header = expected_header_and_payload(b"");
        let header_len = header.len();
        let state = Arc::new(Mutex::new(ShutdownStubState {
            partial_grant: header_len + 3,
            error_once: true,
            ..Default::default()
        }));
        let addr = VlessAddr::Domain("example.com".into());
        let mut conn = VlessConn::new_deferred(
            Box::new(ShutdownStubInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        )
        .await
        .unwrap();
        let payload = b"shutdown-retry-payload";
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut conn).poll_shutdown(&mut cx),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted
        ));
        assert!(matches!(
            Pin::new(&mut conn).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected_header_and_payload(payload)
        );
    }

    #[tokio::test]
    async fn vectored_write_after_partial_shutdown_drives_parked_tail() {
        let header = expected_header_and_payload(b"");
        let header_len = header.len();
        let state = Arc::new(Mutex::new(ShutdownStubState {
            partial_grant: header_len + 3,
            park_after_partial: true,
            ..Default::default()
        }));
        let addr = VlessAddr::Domain("example.com".into());
        let mut conn = VlessConn::new_deferred(
            Box::new(ShutdownStubInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        )
        .await
        .unwrap();
        let payload1 = b"payload-under-shutdown";
        let payload2 = b"next-vectored";
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload1),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut conn).poll_shutdown(&mut cx),
            Poll::Pending
        ));
        let slices = [io::IoSlice::new(payload2)];
        assert!(matches!(
            Pin::new(&mut conn).poll_write_vectored(&mut cx, &slices),
            Poll::Ready(Ok(n)) if n == payload2.len()
        ));
        let mut expected = expected_header_and_payload(payload1);
        expected.extend_from_slice(payload2);
        assert_eq!(
            state.lock().unwrap().wire,
            expected,
            "tail replayed before new bytes"
        );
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

    #[tokio::test]
    async fn deferred_scalar_growing_buffer_retry_prefix_matches_without_duplication() {
        let state = Arc::new(Mutex::new(StashState::default()));
        let mut conn = deferred_conn(Arc::clone(&state), false).await;
        let payload1 = b"first-";
        let payload2 = b"suffix";
        let mut grown = payload1.to_vec();
        grown.extend_from_slice(payload2);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload1),
            Poll::Pending
        ));
        // Caller appends to its buffer before retrying: the parked payload is
        // a prefix, so the retry must complete the parked frame and report
        // only the parked payload bytes as written.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, &grown),
            Poll::Ready(Ok(n)) if n == payload1.len()
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected_header_and_payload(payload1)
        );
        // Remaining suffix goes through the normal post-header path.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload2),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload2),
            Poll::Ready(Ok(n)) if n == payload2.len()
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected_header_and_payload(&grown)
        );
    }

    #[tokio::test]
    async fn deferred_vectored_retry_with_more_than_seven_slices_is_prefix_matched() {
        let state = Arc::new(Mutex::new(VectoredState::default()));
        let mut conn = VlessConn::new_deferred(
            Box::new(VectoredStashInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Domain("example.com".into()),
        )
        .await
        .unwrap();
        let parts: [&[u8]; 8] = [b"aa", b"bb", b"cc", b"dd", b"ee", b"ff", b"gg", b"hh"];
        let slices: Vec<io::IoSlice<'_>> =
            parts.iter().map(|part| io::IoSlice::new(part)).collect();
        let first_seven: Vec<u8> = parts[..7].concat();
        let all: Vec<u8> = parts.concat();
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        assert!(matches!(
            Pin::new(&mut conn).poll_write_vectored(&mut cx, &slices),
            Poll::Pending
        ));
        assert_eq!(
            state.lock().unwrap().stashed.as_deref(),
            Some(expected_header_and_payload(&first_seven).as_slice())
        );
        // The same buffer list with 8 non-empty slices still starts with the
        // 7-slice parked payload, so it must be treated as a retry rather
        // than a different write that duplicates s1..s7.
        assert!(matches!(
            Pin::new(&mut conn).poll_write_vectored(&mut cx, &slices),
            Poll::Ready(Ok(n)) if n == first_seven.len()
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected_header_and_payload(&first_seven)
        );
        let remaining = [io::IoSlice::new(parts[7])];
        assert!(matches!(
            Pin::new(&mut conn).poll_write_vectored(&mut cx, &remaining),
            Poll::Pending
        ));
        assert!(matches!(
            Pin::new(&mut conn).poll_write_vectored(&mut cx, &remaining),
            Poll::Ready(Ok(n)) if n == parts[7].len()
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected_header_and_payload(&all)
        );
    }

    #[derive(Default)]
    struct HeaderOnlyWakeState {
        write_calls: usize,
        wire: Vec<u8>,
        response: VecDeque<u8>,
        allow_header: bool,
    }

    struct HeaderOnlyWakeInner {
        state: Arc<Mutex<HeaderOnlyWakeState>>,
    }

    impl AsyncRead for HeaderOnlyWakeInner {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut s = self.state.lock().unwrap();
            if s.response.is_empty() {
                return Poll::Pending;
            }
            let n = s.response.len().min(buf.remaining());
            let bytes: Vec<u8> = s.response.drain(..n).collect();
            buf.put_slice(&bytes);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for HeaderOnlyWakeInner {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.state.lock().unwrap();
            s.write_calls += 1;
            if !s.allow_header {
                return Poll::Pending;
            }
            s.wire.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn header_only_pending_completed_by_writer_wakes_parked_reader() {
        let state = Arc::new(Mutex::new(HeaderOnlyWakeState {
            response: [0x00, 0x00, b'o', b'k'].into(),
            ..Default::default()
        }));
        let conn = VlessConn::new_deferred(
            Box::new(HeaderOnlyWakeInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Domain("example.com".into()),
        )
        .await
        .unwrap();
        let (mut read_half, mut write_half) = tokio::io::split(conn);
        let reader_polled = Arc::new(AtomicBool::new(false));
        let reader = tokio::spawn({
            let reader_polled = Arc::clone(&reader_polled);
            async move {
                MarkPolled {
                    fut: Box::pin(async move {
                        let mut buf = [0u8; 2];
                        read_half.read_exact(&mut buf).await.expect("read");
                        buf
                    }),
                    polled: reader_polled,
                }
                .await
            }
        });
        timeout(Duration::from_secs(2), async {
            loop {
                if reader_polled.load(Ordering::SeqCst) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reader must poll once and park on the deferred header");

        // Release the header write: the writer completes the parked
        // header-only write and then sends its payload; the parked reader must
        // be woken so it can consume the response.
        state.lock().unwrap().allow_header = true;
        let payload = b"hello";
        let n = write_half.write(payload).await.unwrap();
        assert_eq!(n, payload.len());
        let got = timeout(Duration::from_secs(2), reader)
            .await
            .expect("parked reader must be woken when header-only completes")
            .unwrap();
        assert_eq!(&got, b"ok");
        assert_eq!(
            state.lock().unwrap().wire,
            expected_header_and_payload(payload)
        );
    }

    #[derive(Default)]
    struct ImmediateState {
        wire: Vec<u8>,
        flush_calls: usize,
        shutdown_calls: usize,
    }

    struct ImmediateInner {
        state: Arc<Mutex<ImmediateState>>,
    }

    impl AsyncRead for ImmediateInner {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for ImmediateInner {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.state.lock().unwrap().wire.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.state.lock().unwrap().flush_calls += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.state.lock().unwrap().shutdown_calls += 1;
            Poll::Ready(Ok(()))
        }
    }

    struct CountingWake {
        woke: AtomicBool,
    }

    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.woke.store(true, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.woke.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn completed_deferred_phase_drops_waiters_and_delegates_flush_shutdown() {
        let state = Arc::new(Mutex::new(ImmediateState::default()));
        let mut conn = VlessConn::new_deferred(
            Box::new(ImmediateInner {
                state: Arc::clone(&state),
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Domain("example.com".into()),
        )
        .await
        .unwrap();
        let counting = Arc::new(CountingWake {
            woke: AtomicBool::new(false),
        });
        let waker = Waker::from(Arc::clone(&counting));
        let mut cx = Context::from_waker(&waker);

        let payload = b"fast-path";
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            Poll::Ready(Ok(n)) if n == payload.len()
        ));
        assert!(
            conn.header_waiters.is_none(),
            "synchronous first write must not allocate HeaderWaiters"
        );
        assert!(!counting.woke.load(Ordering::SeqCst));

        assert!(matches!(
            Pin::new(&mut conn).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(conn.header_waiters.is_none());
        assert!(!counting.woke.load(Ordering::SeqCst));
        let flushes_after_first = state.lock().unwrap().flush_calls;
        assert_eq!(
            flushes_after_first, 1,
            "first poll_flush must flush inner once, not twice"
        );

        // Once the deferred header phase is complete, flush delegates directly
        // with the caller's waker (no proxy waker allocation/registration).
        assert!(matches!(
            Pin::new(&mut conn).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(state.lock().unwrap().flush_calls, flushes_after_first + 1);
        assert!(conn.header_waiters.is_none());
        assert!(!counting.woke.load(Ordering::SeqCst));

        // Shutdown delegates straight to inner.poll_shutdown after the
        // deferred header phase; no redundant inner.poll_flush.
        let flushes_before_shutdown = state.lock().unwrap().flush_calls;
        assert!(matches!(
            Pin::new(&mut conn).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(state.lock().unwrap().flush_calls, flushes_before_shutdown);
        assert_eq!(state.lock().unwrap().shutdown_calls, 1);
    }

    #[tokio::test]
    async fn writer_parked_during_header_needs_flush_wakes_after_reader_flush() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Wake, Waker};

        struct FlagWake(AtomicBool);
        impl Wake for FlagWake {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        #[derive(Default)]
        struct SharedWriteWakerState {
            writes_allowed: usize,
            flush_pending: bool,
            write_waker: Option<Waker>,
            wire: Vec<u8>,
            response: Vec<u8>,
        }

        struct SharedWriteWakerInner(Arc<std::sync::Mutex<SharedWriteWakerState>>);

        impl AsyncRead for SharedWriteWakerInner {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let mut s = self.0.lock().unwrap();
                if s.response.is_empty() {
                    return Poll::Pending;
                }
                let n = buf.remaining().min(s.response.len());
                buf.put_slice(&s.response[..n]);
                s.response.drain(..n);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for SharedWriteWakerInner {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut s = self.0.lock().unwrap();
                if s.writes_allowed == 0 {
                    s.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                s.writes_allowed -= 1;
                s.wire.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let mut s = self.0.lock().unwrap();
                if s.flush_pending {
                    // Mimics BoringTlsStream::poll_flush overwriting the shared
                    // write-side socket waker when draining buffered ciphertext.
                    s.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let state = Arc::new(std::sync::Mutex::new(SharedWriteWakerState {
            writes_allowed: 1,
            flush_pending: true,
            write_waker: None,
            wire: Vec::new(),
            response: vec![0x00, 0x00, b'o', b'k'],
        }));
        let mut conn = VlessConn::new_deferred(
            Box::new(SharedWriteWakerInner(Arc::clone(&state))),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Domain("example.com".into()),
        )
        .await
        .unwrap();

        let writer_flag = Arc::new(FlagWake(AtomicBool::new(false)));
        let reader_flag = Arc::new(FlagWake(AtomicBool::new(false)));
        let writer_waker = Waker::from(Arc::clone(&writer_flag));
        let reader_waker = Waker::from(Arc::clone(&reader_flag));
        let mut wcx = Context::from_waker(&writer_waker);
        let mut rcx = Context::from_waker(&reader_waker);

        // First write succeeds synchronously and leaves `header_needs_flush = true`.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut wcx, b"first"),
            Poll::Ready(Ok(5))
        ));
        assert!(conn.header_needs_flush);
        assert!(conn.header_waiters.is_none());

        // Second write parks on inner's write readiness.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut wcx, b"second"),
            Poll::Pending
        ));

        // Reader polls while `header_needs_flush` is still set; inner.poll_flush
        // overwrites inner's single write waker and returns Pending.
        let mut read_buf = [0u8; 2];
        let mut rb = ReadBuf::new(&mut read_buf);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut rcx, &mut rb),
            Poll::Pending
        ));

        // Socket becomes writable and wakes its single stored waker. Both the
        // parked writer and parked reader must wake.
        let w = state.lock().unwrap().write_waker.take().expect("waker");
        w.wake();
        assert!(
            writer_flag.0.load(Ordering::SeqCst),
            "writer parked during header_needs_flush must not be stranded"
        );
        assert!(reader_flag.0.load(Ordering::SeqCst));

        // Complete flush + read + second write cleanly.
        {
            let mut s = state.lock().unwrap();
            s.flush_pending = false;
            s.writes_allowed = 1;
        }
        let mut rb = ReadBuf::new(&mut read_buf);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut rcx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"ok");
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut wcx, b"second"),
            Poll::Ready(Ok(6))
        ));
        assert_eq!(
            state.lock().unwrap().wire,
            expected_header_and_payload(b"firstsecond")
        );
    }

    #[tokio::test]
    async fn poll_read_stops_driving_parked_frame_once_header_is_sent() {
        use std::task::{Context, Waker};

        struct PartialThenBlockInner {
            budget: Vec<Option<usize>>,
            write_calls: usize,
            wire: Vec<u8>,
            response: Vec<u8>,
        }

        impl AsyncRead for PartialThenBlockInner {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.response.is_empty() {
                    return Poll::Pending;
                }
                let n = buf.remaining().min(self.response.len());
                buf.put_slice(&self.response[..n]);
                self.response.drain(..n);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for PartialThenBlockInner {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.write_calls += 1;
                let step = if self.budget.is_empty() {
                    None
                } else {
                    self.budget.remove(0)
                };
                match step {
                    None => Poll::Pending,
                    Some(cap) => {
                        let n = cap.min(buf.len());
                        self.wire.extend_from_slice(&buf[..n]);
                        Poll::Ready(Ok(n))
                    }
                }
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let header_len = expected_header_and_payload(&[]).len();
        let inner = PartialThenBlockInner {
            // 1st poll (writer): Pending -> parks header + 10 B payload.
            // 2nd poll (reader): accepts header + 4 B of payload.
            // 3rd poll (if reader looped): Pending (would deadlock full-duplex!).
            budget: vec![None, Some(header_len + 4), None],
            write_calls: 0,
            wire: Vec::new(),
            response: vec![0x00, 0x00, b'o', b'k'],
        };
        let mut conn = VlessConn::new_deferred(
            Box::new(inner),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Domain("example.com".into()),
        )
        .await
        .unwrap();

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let payload = b"0123456789";
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            Poll::Pending
        ));

        // Reader finishes the VLESS header (+ 4 payload bytes) in one inner
        // write, stops before pushing the remaining 6 payload bytes, and
        // immediately reads the peer's response without deadlocking.
        let mut read_buf = [0u8; 2];
        let mut rb = ReadBuf::new(&mut read_buf);
        assert!(matches!(
            Pin::new(&mut conn).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"ok");
        assert!(!conn.header_write_pending);
        assert_eq!(conn.consumed_payload.as_deref(), Some(&b"0123"[..]));

        // Writer retries its original buffer and learns 4 bytes were accepted,
        // then sends the remaining 6 bytes once inner unblocks.
        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, payload),
            Poll::Ready(Ok(4))
        ));
        assert!(conn.consumed_payload.is_none());

        let inner_ref = (*conn.inner)
            .as_any_mut()
            .downcast_mut::<PartialThenBlockInner>()
            .unwrap();
        assert_eq!(
            inner_ref.write_calls, 2,
            "poll_read must not issue a second inner.poll_write after header completion"
        );
        inner_ref.budget = vec![Some(6)];

        assert!(matches!(
            Pin::new(&mut conn).poll_write(&mut cx, &payload[4..]),
            Poll::Ready(Ok(6))
        ));
        let inner_ref = (*conn.inner)
            .as_any()
            .downcast_ref::<PartialThenBlockInner>()
            .unwrap();
        assert_eq!(inner_ref.wire, expected_header_and_payload(payload));
    }

    #[derive(Default)]
    struct WindowedRelayState {
        window: usize,
        stashed: Option<Vec<u8>>,
        wire: Vec<u8>,
        expected_total: usize,
        response: VecDeque<u8>,
        response_emitted: bool,
        send_waker: Option<Waker>,
        recv_waker: Option<Waker>,
        parked_writes: usize,
    }

    struct WindowedRelayInner {
        state: Arc<Mutex<WindowedRelayState>>,
        grant_on_first_read_drive: Option<usize>,
        read_drove_once: bool,
    }

    impl AsyncRead for WindowedRelayInner {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut s = self.state.lock().unwrap();
            if s.response.is_empty() {
                s.recv_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = s.response.len().min(buf.remaining());
            let bytes: Vec<u8> = s.response.drain(..n).collect();
            buf.put_slice(&bytes);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for WindowedRelayInner {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let mut s = this.state.lock().unwrap();
            if s.stashed.is_some() && !this.read_drove_once {
                if let Some(grant) = this.grant_on_first_read_drive.take() {
                    this.read_drove_once = true;
                    s.window += grant;
                }
            }
            if let Some(old) = s.stashed.as_ref() {
                assert_eq!(old.as_slice(), buf, "stashed retry must keep exact buffer");
                if s.window == 0 {
                    s.send_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let old = s.stashed.take().unwrap();
                let take = s.window.min(old.len());
                s.window -= take;
                s.wire.extend_from_slice(&old[..take]);
                if !s.response_emitted && s.wire.len() == s.expected_total {
                    s.response_emitted = true;
                    s.response.extend([0x00, 0x00, b'o', b'k']);
                    if let Some(w) = s.recv_waker.take() {
                        w.wake();
                    }
                }
                return Poll::Ready(Ok(take));
            }
            if s.window == 0 {
                s.stashed = Some(buf.to_vec());
                s.send_waker = Some(cx.waker().clone());
                s.parked_writes += 1;
                return Poll::Pending;
            }
            let take = s.window.min(buf.len());
            s.window -= take;
            s.wire.extend_from_slice(&buf[..take]);
            if !s.response_emitted && s.wire.len() == s.expected_total {
                s.response_emitted = true;
                s.response.extend([0x00, 0x00, b'o', b'k']);
                if let Some(w) = s.recv_waker.take() {
                    w.wake();
                }
            }
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Single-task alternating bidirectional loop matching `meow_tunnel::relay`'s
    /// `a_parked` / `b_parked` per-turn fairness state machine.
    async fn drive_single_task_bidirectional(
        mut client: tokio::io::DuplexStream,
        mut conn: VlessConn,
        expected_reply_len: usize,
    ) -> io::Result<Vec<u8>> {
        let mut up_buf = [0u8; 4096];
        let mut up_pos = 0usize;
        let mut up_cap = 0usize;
        let mut up_eof = false;
        let mut up_done = false;
        let mut reply = Vec::with_capacity(expected_reply_len);

        std::future::poll_fn(|cx| {
            let mut a_parked = false;
            let mut b_parked = false;
            loop {
                let mut progressed = false;
                if !up_done && !a_parked {
                    if up_pos == up_cap && !up_eof {
                        let mut rb = ReadBuf::new(&mut up_buf);
                        match Pin::new(&mut client).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    up_eof = true;
                                } else {
                                    up_pos = 0;
                                    up_cap = n;
                                }
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => a_parked = true,
                        }
                    }
                    if !a_parked {
                        while up_pos < up_cap {
                            match Pin::new(&mut conn).poll_write(cx, &up_buf[up_pos..up_cap]) {
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::WriteZero,
                                    )));
                                }
                                Poll::Ready(Ok(n)) => {
                                    up_pos += n;
                                    progressed = true;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => {
                                    a_parked = true;
                                    break;
                                }
                            }
                        }
                        if !a_parked && up_eof && up_pos == up_cap {
                            match Pin::new(&mut conn).poll_shutdown(cx) {
                                Poll::Ready(Ok(())) => up_done = true,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => a_parked = true,
                            }
                        }
                    }
                }
                if reply.len() < expected_reply_len && !b_parked {
                    let mut tmp = [0u8; 64];
                    let mut rb = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut conn).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let filled = rb.filled();
                            if filled.is_empty() {
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            reply.extend_from_slice(filled);
                            progressed = true;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => b_parked = true,
                    }
                }
                if up_done && reply.len() >= expected_reply_len {
                    return Poll::Ready(Ok(std::mem::take(&mut reply)));
                }
                if !progressed {
                    return Poll::Pending;
                }
            }
        })
        .await
    }

    #[tokio::test]
    async fn single_task_relay_short_write_then_tail_park_wakes_on_reader_flush() {
        let payload = vec![0x5Au8; 4096];
        let expected = expected_header_and_payload(&payload);
        let header_len = expected.len() - payload.len();

        let state = Arc::new(Mutex::new(WindowedRelayState {
            window: 0,
            expected_total: expected.len(),
            ..Default::default()
        }));
        let conn = VlessConn::new_deferred(
            Box::new(WindowedRelayInner {
                state: Arc::clone(&state),
                grant_on_first_read_drive: None,
                read_drove_once: false,
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Domain("example.com".into()),
        )
        .await
        .unwrap();

        let (mut client_tx, client_rx) = duplex(8192);
        client_tx.write_all(&payload).await.unwrap();
        client_tx.shutdown().await.unwrap();

        let driver_state = Arc::clone(&state);
        let unblocker = tokio::spawn(async move {
            // Wait for initial coalesced write (header + 4096 B) to park.
            loop {
                if driver_state.lock().unwrap().parked_writes >= 1 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            // Grant a partial window covering the header + 38 B payload so the
            // writer consumes 38 B, leaves `header_needs_flush = true`, and
            // immediately parks its 4058 B tail write in `poll_inner_write_guarded`
            // before the same-turn `poll_read` runs `poll_flush_deferred_header`.
            let w1 = {
                let mut s = driver_state.lock().unwrap();
                s.window = header_len + 38;
                s.send_waker.take().expect("initial write waker")
            };
            w1.wake();

            loop {
                if driver_state.lock().unwrap().parked_writes >= 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            // Yield once so the single-task poll turn finishes `b_to_a`'s
            // `poll_flush_deferred_header` (and any woken re-poll registers
            // the real task waker) before the remaining H2 window arrives.
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;

            let w2 = {
                let mut s = driver_state.lock().unwrap();
                s.window = 8192;
                s.send_waker.take().expect("tail write waker")
            };
            w2.wake();
        });

        let reply = timeout(
            Duration::from_secs(1),
            drive_single_task_bidirectional(client_rx, conn, 2),
        )
        .await
        .expect("single-task bidirectional relay must not lose waker after deferred-header flush")
        .unwrap();
        unblocker.await.unwrap();
        assert_eq!(reply, b"ok");
        assert_eq!(state.lock().unwrap().wire, expected);
    }

    #[tokio::test]
    async fn single_task_relay_reader_driving_partial_parked_frame_wakes_writer() {
        let payload = vec![0xA5u8; 4096];
        let expected = expected_header_and_payload(&payload);
        let header_len = expected.len() - payload.len();

        let state = Arc::new(Mutex::new(WindowedRelayState {
            window: 0,
            expected_total: expected.len(),
            ..Default::default()
        }));
        let conn = VlessConn::new_deferred(
            Box::new(WindowedRelayInner {
                state: Arc::clone(&state),
                // Grant header + 38 B right when `b_to_a` (`poll_read`) drives
                // the parked write in the same single-task poll turn where
                // `a_to_b` already set `a_parked = true`.
                grant_on_first_read_drive: Some(header_len + 38),
                read_drove_once: false,
            }),
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &VlessAddr::Domain("example.com".into()),
        )
        .await
        .unwrap();

        let (mut client_tx, client_rx) = duplex(8192);
        client_tx.write_all(&payload).await.unwrap();
        client_tx.shutdown().await.unwrap();

        let driver_state = Arc::clone(&state);
        let unblocker = tokio::spawn(async move {
            // Wait until `a_to_b` wakes from `finish_parked_for_other`,
            // consumes the 38-byte `consumed_payload`, and parks the 4058-byte
            // tail write (`parked_writes == 2`).
            loop {
                if driver_state.lock().unwrap().parked_writes >= 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let w = {
                let mut s = driver_state.lock().unwrap();
                s.window = 8192;
                s.send_waker.take().expect("tail write waker")
            };
            w.wake();
        });

        let reply = timeout(
            Duration::from_secs(1),
            drive_single_task_bidirectional(client_rx, conn, 2),
        )
        .await
        .expect("single-task relay must wake parked writer when poll_read resolves header")
        .unwrap();
        unblocker.await.unwrap();
        assert_eq!(reply, b"ok");
        assert_eq!(state.lock().unwrap().wire, expected);
    }

    #[cfg(feature = "mux")]
    #[tokio::test]
    async fn vless_into_split_with_pending_response_consumes_addon_while_streaming_write_bytes() {
        use meow_common::ProxyConn;
        use meow_transport::h2_common::{
            client_builder, H2Stream, RecvState, INITIAL_CONNECTION_WINDOW, INITIAL_MAX_FRAME_SIZE,
            INITIAL_STREAM_WINDOW,
        };

        let (client_io, server_io) = duplex(1024 * 1024);
        let addon = [0xAA, 0xBB, 0xCC];
        let down_payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
        let down_expected = down_payload.clone();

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
            let mut body = req.into_body();
            let mut uploaded = Vec::new();
            // Wait for the initial deferred VLESS request header + first 4 KiB chunk
            // before sending the VLESS response header with a 3-byte addon.
            let first = body.data().await.unwrap().unwrap();
            body.flow_control().release_capacity(first.len()).unwrap();
            uploaded.extend_from_slice(&first);

            let mut send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .unwrap();
            let mut resp_frame = Vec::with_capacity(2 + addon.len() + 4096);
            resp_frame.push(0x00);
            resp_frame.push(addon.len() as u8);
            resp_frame.extend_from_slice(&addon);
            resp_frame.extend_from_slice(&down_payload[..4096]);
            send.send_data(bytes::Bytes::from(resp_frame), false)
                .unwrap();
            send.send_data(bytes::Bytes::copy_from_slice(&down_payload[4096..]), true)
                .unwrap();

            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                body.flow_control().release_capacity(chunk.len()).unwrap();
                uploaded.extend_from_slice(&chunk);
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
            .uri("https://example.com/vless")
            .body(())
            .unwrap();
        let (response, send_stream) = h2_client.send_request(req, false).unwrap();
        drop(h2_client);
        let h2_stream =
            H2Stream::new(send_stream, RecvState::new(response)).with_conn_driver(cli_driver);

        let addr = VlessAddr::Domain("example.com".into());
        let mut expected_header_buf = BytesMut::new();
        encode_request(
            &mut expected_header_buf,
            &TEST_UUID,
            None,
            Cmd::Tcp,
            443,
            &addr,
        );
        let expected_header = expected_header_buf.to_vec();
        let mut conn = Box::new(
            VlessConn::new_deferred(Box::new(h2_stream), &TEST_UUID, None, Cmd::Tcp, 443, &addr)
                .await
                .unwrap(),
        );
        assert!(conn.write_bytes().is_some());
        assert!(
            !conn.can_split(),
            "unflushed deferred header must block split"
        );

        // Pre-split WriteBytes flushes the deferred VLESS header + first 4 KiB chunk.
        let first_up = vec![0x51u8; 4096];
        let mut first_slab = Some(BytesMut::from(&first_up[..]));
        std::future::poll_fn(|cx| {
            Pin::new(conn.write_bytes().unwrap()).poll_write_bytes(cx, &mut first_slab)
        })
        .await
        .unwrap();
        assert!(first_slab.is_none());
        conn.flush().await.unwrap();

        // Response has NOT been read yet (`response_pending == true`), yet `can_split()`
        // is now true so Phase-2 relay can split immediately without waiting on downlink.
        assert!(conn.response_pending);
        assert!(conn.can_split());
        let (mut r_half, mut w_half) = ProxyConn::into_split(conn).expect("must split");
        assert!(w_half.write_bytes().is_some());

        let rest_up: Vec<u8> = (0..128 * 1024).map(|i| ((i * 7) % 253) as u8).collect();
        let rest_up_expected = rest_up.clone();
        let writer = tokio::spawn(async move {
            for chunk in rest_up.chunks(64 * 1024) {
                let mut slab = Some(BytesMut::from(chunk));
                std::future::poll_fn(|cx| {
                    Pin::new(w_half.write_bytes().unwrap()).poll_write_bytes(cx, &mut slab)
                })
                .await
                .unwrap();
                assert!(slab.is_none());
            }
            w_half.shutdown().await.unwrap();
        });

        let mut got_down = Vec::new();
        r_half.read_to_end(&mut got_down).await.unwrap();
        drop(r_half);
        writer.await.unwrap();
        assert_eq!(got_down, down_expected);

        let got_up = server.await.unwrap();
        let mut expected_wire = expected_header;
        expected_wire.extend_from_slice(&first_up);
        expected_wire.extend_from_slice(&rest_up_expected);
        assert_eq!(got_up, expected_wire);
    }
}
