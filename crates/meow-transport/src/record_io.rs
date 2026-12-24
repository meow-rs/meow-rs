//! TLS-record I/O machinery shared by the record-framed SIP003
//! transports (`shadow_tls`, `restls`, `jls`) — incremental record assembly,
//! outbox draining, and VecDeque→ReadBuf serving. One copy keeps the
//! framing rules (header-then-payload reads, reads capped at the record
//! boundary, EOF-at-boundary vs mid-record, write-zero) identical across
//! transports.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// TLS record header size.
pub(crate) const RECORD_HDR: usize = 5;

/// Fan-out waker that notifies both the reader and a parked writer when a
/// read-driven opportunistic outbox drain becomes writable.
struct FanoutWake(Waker, Waker);

impl Wake for FanoutWake {
    fn wake(self: Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.wake_by_ref();
        self.1.wake_by_ref();
    }
}

/// Preserves a parked write-half waker when `poll_read` opportunistically
/// drives a pending outbox drain (e.g. under `tokio::io::split` /
/// `copy_bidirectional` / `smux`).
#[derive(Default)]
pub(crate) struct OutboxWaker {
    parked_write: Option<Waker>,
}

impl OutboxWaker {
    pub(crate) fn park_write(&mut self, cx: &Context<'_>) {
        match &mut self.parked_write {
            Some(w) if w.will_wake(cx.waker()) => {}
            slot => *slot = Some(cx.waker().clone()),
        }
    }

    pub(crate) fn wake_write(&mut self) {
        if let Some(w) = self.parked_write.take() {
            w.wake();
        }
    }

    pub(crate) fn on_write_ready(&mut self, cx: &Context<'_>) {
        if let Some(w) = self.parked_write.take() {
            if !w.will_wake(cx.waker()) {
                w.wake();
            }
        }
    }

    /// Drain `outbox` on behalf of `poll_write` / `poll_flush` / `poll_shutdown`.
    pub(crate) fn poll_drain_from_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut W,
        outbox: &mut VecDeque<u8>,
        cx: &mut Context<'_>,
        label: &'static str,
    ) -> Poll<io::Result<()>> {
        match poll_drain_outbox(inner, outbox, cx, label) {
            Poll::Ready(res) => {
                self.on_write_ready(cx);
                Poll::Ready(res)
            }
            Poll::Pending => {
                self.park_write(cx);
                Poll::Pending
            }
        }
    }

    /// Opportunistically drain `outbox` from `poll_read` without clobbering a
    /// distinct parked write waker on `inner`.
    pub(crate) fn poll_drain_from_read<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut W,
        outbox: &mut VecDeque<u8>,
        cx: &mut Context<'_>,
        label: &'static str,
    ) -> Poll<io::Result<()>> {
        if outbox.is_empty() {
            return Poll::Ready(Ok(()));
        }
        let res = match &self.parked_write {
            Some(w) if !w.will_wake(cx.waker()) => {
                let fanout = Waker::from(Arc::new(FanoutWake(cx.waker().clone(), w.clone())));
                let mut fanout_cx = Context::from_waker(&fanout);
                poll_drain_outbox(inner, outbox, &mut fanout_cx, label)
            }
            _ => poll_drain_outbox(inner, outbox, cx, label),
        };
        if matches!(res, Poll::Ready(_)) {
            self.wake_write();
        }
        res
    }
}

/// Incremental TLS-record assembler.
pub(crate) struct RecordAssembler {
    /// Bytes accumulated so far for the record under construction.
    pub(crate) rec: Vec<u8>,
    /// Byte count that completes the record: `RECORD_HDR` until the
    /// 5-byte header lands, then `RECORD_HDR + declared_len`. 0 = ready
    /// for a new record.
    want: usize,
}

impl RecordAssembler {
    pub(crate) fn new() -> Self {
        Self {
            rec: Vec::new(),
            want: 0,
        }
    }

    /// Read one complete record into `rec`.
    ///
    /// `inbox` bytes (handshake read-ahead) are consumed before touching
    /// `inner`.  `header_gate` runs once per record as soon as the header
    /// completes — *before* the payload is read — so a caller can reject
    /// a bad record type early, exactly like upstream.
    ///
    /// Returns `Some(())` with the record buffered in `rec`, `None` on
    /// clean EOF at a record boundary (only when `boundary_eof_ok`),
    /// otherwise `UnexpectedEof`.  `label` prefixes error text.
    pub(crate) fn poll_fill<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        mut inbox: Option<&mut VecDeque<u8>>,
        boundary_eof_ok: bool,
        header_gate: &mut dyn FnMut(&[u8; RECORD_HDR]) -> io::Result<()>,
        label: &'static str,
    ) -> Poll<io::Result<Option<()>>> {
        loop {
            if self.want == 0 {
                self.want = RECORD_HDR;
                self.rec.clear();
            }
            while self.rec.len() < self.want {
                if let Some(inbox) = inbox.as_deref_mut() {
                    if !inbox.is_empty() {
                        let take = (self.want - self.rec.len()).min(inbox.len());
                        let (a, b) = inbox.as_slices();
                        let from_a = take.min(a.len());
                        self.rec.extend_from_slice(&a[..from_a]);
                        if from_a < take {
                            self.rec.extend_from_slice(&b[..take - from_a]);
                        }
                        inbox.drain(..take);
                        continue;
                    }
                }
                // Cap the read at the record boundary — a bigger slice
                // would glue head bytes of the *next* record onto this
                // one and corrupt both parsing and the record MAC.
                // Read directly into `self.rec`'s spare capacity via
                // `ReadBuf::uninit` to avoid per-loop stack zeroing and copy.
                let need = (self.want - self.rec.len()).min(8192);
                self.rec.reserve(need);
                let cur = self.rec.len();
                let spare = self.rec.spare_capacity_mut();
                let mut rb = ReadBuf::uninit(&mut spare[..need]);
                match Pin::new(&mut *inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            if boundary_eof_ok && cur == 0 && self.want == RECORD_HDR {
                                return Poll::Ready(Ok(None));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                format!("{label}: EOF mid-record"),
                            )));
                        }
                        // SAFETY: `ReadBuf::filled()` guarantees the first `n`
                        // bytes of `spare[..need]` were initialized by `poll_read`.
                        unsafe {
                            self.rec.set_len(cur + n);
                        }
                    }
                }
            }
            if self.want == RECORD_HDR {
                let mut hdr = [0u8; RECORD_HDR];
                hdr.copy_from_slice(&self.rec);
                header_gate(&hdr)?;
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                self.want = RECORD_HDR + len;
                if self.rec.len() < self.want {
                    continue;
                }
                // len == 0 — the header was gated above; the record is
                // already complete.
            }
            self.want = 0;
            return Poll::Ready(Ok(Some(())));
        }
    }

    /// Serve the assembled record's payload (from `*rec_serve`) into
    /// `buf`; clears `rec` once fully consumed.  Returns false when no
    /// payload remains — the caller should assemble the next record.
    #[cfg(feature = "shadow-tls")]
    pub(crate) fn serve(&mut self, rec_serve: &mut usize, buf: &mut ReadBuf<'_>) -> bool {
        if *rec_serve == 0 {
            return false;
        }
        if *rec_serve >= self.rec.len() {
            // A zero-payload record left the cursor armed with nothing
            // to serve — disarm it, or bytes of the *next* record would
            // be served as payload as it assembles.
            *rec_serve = 0;
            return false;
        }
        let n = (self.rec.len() - *rec_serve).min(buf.remaining());
        buf.put_slice(&self.rec[*rec_serve..*rec_serve + n]);
        *rec_serve += n;
        if *rec_serve == self.rec.len() {
            self.rec.clear();
            *rec_serve = 0;
        }
        true
    }
}

/// Drain `outbox` into `inner` — partial writes, `WriteZero` and
/// `Pending` handled identically for every transport.  `label`
/// prefixes error text.
pub(crate) fn poll_drain_outbox<W: AsyncWrite + Unpin + ?Sized>(
    inner: &mut W,
    outbox: &mut VecDeque<u8>,
    cx: &mut Context<'_>,
    label: &'static str,
) -> Poll<io::Result<()>> {
    while !outbox.is_empty() {
        let slice = outbox.as_slices().0;
        match Pin::new(&mut *inner).poll_write(cx, slice) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("{label}: write zero"),
                )));
            }
            Poll::Ready(Ok(n)) => outbox.drain(..n),
        };
    }
    Poll::Ready(Ok(()))
}

/// Move up to `buf.remaining()` bytes off `pending` into the read buffer.
pub(crate) fn serve_pending(pending: &mut VecDeque<u8>, buf: &mut ReadBuf<'_>) {
    let n = pending.len().min(buf.remaining());
    let (a, b) = pending.as_slices();
    let from_a = n.min(a.len());
    buf.put_slice(&a[..from_a]);
    if from_a < n {
        buf.put_slice(&b[..n - from_a]);
    }
    pending.drain(..n);
}
