#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
use std::collections::VecDeque;
#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
use std::io;
#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
use std::pin::Pin;
use std::sync::Arc;
#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
use std::task::Poll;
use std::task::{Context, Wake, Waker};

#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
pub(crate) const RECORD_HDR: usize = 5;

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

/// Returns a fan-out waker combining `cx.waker()` and `other` when distinct (`None` if same task or absent).
pub(crate) fn fanout_waker_for(other: Option<&Waker>, cx: &Context<'_>) -> Option<Waker> {
    let other = other?;
    if other.will_wake(cx.waker()) {
        return None;
    }
    Some(Waker::from(Arc::new(FanoutWake(
        cx.waker().clone(),
        other.clone(),
    ))))
}

/// Preserves a parked write-half waker when `poll_read` opportunistically drains `outbox`.
#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
#[derive(Default)]
pub(crate) struct OutboxWaker {
    parked_write: Option<Waker>,
}

#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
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

    /// Drains `outbox` from `poll_read` without clobbering a distinct parked write waker on `inner`.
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
        let res = if let Some(fanout) = fanout_waker_for(self.parked_write.as_ref(), cx) {
            let mut fanout_cx = Context::from_waker(&fanout);
            poll_drain_outbox(inner, outbox, &mut fanout_cx, label)
        } else {
            poll_drain_outbox(inner, outbox, cx, label)
        };
        if matches!(res, Poll::Ready(_)) {
            self.wake_write();
        }
        res
    }
}

#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
pub(crate) struct RecordAssembler {
    pub(crate) rec: Vec<u8>,
    /// Target byte count (`RECORD_HDR`, then `RECORD_HDR + len`); `0` when idle.
    want: usize,
}

#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
impl RecordAssembler {
    pub(crate) fn new() -> Self {
        Self {
            rec: Vec::new(),
            want: 0,
        }
    }

    /// Reads one record into `rec` (draining `inbox` first); `header_gate` runs before payload so bad headers fail early. Returns `None` on boundary EOF if `boundary_eof_ok`.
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
                // Cap reads at `self.want` so bytes from the next record never bleed into this one.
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
                        // SAFETY: `ReadBuf::filled()` guarantees `poll_read` initialized the first `n` bytes of `spare[..need]`.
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
            }
            self.want = 0;
            return Poll::Ready(Ok(Some(())));
        }
    }

    #[cfg(feature = "shadow-tls")]
    pub(crate) fn serve(&mut self, rec_serve: &mut usize, buf: &mut ReadBuf<'_>) -> bool {
        if *rec_serve == 0 {
            return false;
        }
        if *rec_serve >= self.rec.len() {
            // Disarm cursor on zero-payload records so the next record's bytes aren't served as payload.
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

#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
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

#[cfg(any(feature = "shadow-tls", feature = "restls", feature = "jls"))]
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
