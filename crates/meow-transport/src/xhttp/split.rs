//! Split-mode (stream-up / packet-up) stream plumbing: a downlink
//! `H2Stream` paired with an upload half, plus failure propagation that wakes
//! a parked downlink reader when an upload fails.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

use super::packet::{PacketPipeClose, PacketUpload};
use crate::h2_common::{
    h2_to_io, poll_send_capacity, H2Stream, RecvState, StatusPolicy, StreamLease, WRITE_STASH_CAP,
};
use crate::Stream;

/// First upload failure seen by a split tunnel, plus shared half-close flags
/// so split read/write halves coordinate lock-free on the steady-state hot path.
pub struct FailureState {
    failed: AtomicBool,
    upload_shutdown_started: AtomicBool,
    packet_upload_closed: AtomicBool,
    inner: Mutex<FailureInner>,
}

struct FailureInner {
    error: Option<(io::ErrorKind, String)>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    worker_waker: Option<Waker>,
    packet_closer: Option<PacketPipeClose>,
}

impl FailureState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            failed: AtomicBool::new(false),
            upload_shutdown_started: AtomicBool::new(false),
            packet_upload_closed: AtomicBool::new(false),
            inner: Mutex::new(FailureInner {
                error: None,
                read_waker: None,
                write_waker: None,
                worker_waker: None,
                packet_closer: None,
            }),
        })
    }

    pub(super) fn set_packet_closer(&self, closer: PacketPipeClose) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.error.is_some() {
            drop(inner);
            closer.close();
        } else {
            inner.packet_closer = Some(closer);
        }
    }

    pub fn set(&self, error: &io::Error) {
        let (read_waker, write_waker, worker_waker, closer) = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.error.is_none() {
                inner.error = Some((error.kind(), error.to_string()));
                self.failed.store(true, Ordering::Release);
            }
            (
                inner.read_waker.take(),
                inner.write_waker.take(),
                inner.worker_waker.take(),
                inner.packet_closer.take(),
            )
        };
        if let Some(closer) = closer {
            closer.close();
        }
        if let Some(waker) = read_waker {
            waker.wake();
        }
        if let Some(waker) = write_waker {
            waker.wake();
        }
        if let Some(waker) = worker_waker {
            waker.wake();
        }
    }

    #[inline]
    pub fn error(&self) -> Option<io::Error> {
        if !self.failed.load(Ordering::Acquire) {
            return None;
        }
        self.inner.lock().ok().and_then(|inner| {
            inner
                .error
                .as_ref()
                .map(|(kind, message)| io::Error::new(*kind, message.clone()))
        })
    }

    #[inline]
    fn mark_upload_shutdown_started(&self) {
        self.upload_shutdown_started.store(true, Ordering::Release);
    }

    #[inline]
    fn is_upload_shutdown_started(&self) -> bool {
        self.upload_shutdown_started.load(Ordering::Acquire)
    }

    #[inline]
    fn mark_packet_upload_closed(&self) -> bool {
        !self.packet_upload_closed.swap(true, Ordering::AcqRel)
    }

    #[inline]
    fn is_packet_upload_closed(&self) -> bool {
        self.packet_upload_closed.load(Ordering::Acquire)
    }

    /// Resolves once [`Self::set`] has recorded a failure. Used by the
    /// packet-up worker so a detached response monitor can interrupt its
    /// data/interval wait.
    pub async fn wait_failed(&self) -> io::Error {
        std::future::poll_fn(|cx| self.poll_failed(cx)).await
    }

    fn poll_failed(&self, cx: &mut Context<'_>) -> Poll<io::Error> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((kind, message)) = &inner.error {
            return Poll::Ready(io::Error::new(*kind, message.clone()));
        }
        match &inner.worker_waker {
            Some(current) if current.will_wake(cx.waker()) => {}
            _ => inner.worker_waker = Some(cx.waker().clone()),
        }
        Poll::Pending
    }

    fn register_read(&self, waker: &Waker) -> Option<io::Error> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        if let Some((kind, message)) = &inner.error {
            return Some(io::Error::new(*kind, message.clone()));
        }
        match &inner.read_waker {
            Some(current) if current.will_wake(waker) => {}
            _ => inner.read_waker = Some(waker.clone()),
        }
        None
    }

    fn wake_read(&self) {
        let waker = self
            .inner
            .lock()
            .ok()
            .and_then(|mut inner| inner.read_waker.take());
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Register the task's waker for an upload half that returned `Pending`,
    /// so a peer rejection / downlink error wakes a writer parked on h2
    /// flow-control or pipe capacity.
    fn register_write(&self, waker: &Waker) -> Option<io::Error> {
        let Ok(mut inner) = self.inner.lock() else {
            return None;
        };
        if let Some((kind, message)) = &inner.error {
            return Some(io::Error::new(*kind, message.clone()));
        }
        match &inner.write_waker {
            Some(current) if current.will_wake(waker) => {}
            _ => inner.write_waker = Some(waker.clone()),
        }
        None
    }
}

/// Flow-controlled write half over a raw `h2::SendStream`: shared by the
/// stream-up POST and the packet-up per-POST uploads. No receive side — the
/// response future lives in its own monitor (or a `JoinSet` task).
pub(super) struct SendHalf {
    send: h2::SendStream<Bytes>,
    pending_write: Option<Bytes>,
    wb_reserved: usize,
    eos_sent: bool,
    /// Packet-up POST streams must never turn a failed/cancelled partial
    /// body into a clean END_STREAM; stream-up keeps best-effort half-close.
    abort_on_drop: bool,
}

impl SendHalf {
    pub(super) fn new(send: h2::SendStream<Bytes>) -> Self {
        Self {
            send,
            pending_write: None,
            wb_reserved: 0,
            eos_sent: false,
            abort_on_drop: false,
        }
    }

    /// POST stream whose Drop aborts with RST_STREAM if END_STREAM was not
    /// successfully sent (body write failure, sibling failure, timeout).
    pub(super) fn new_packet(send: h2::SendStream<Bytes>) -> Self {
        Self {
            send,
            pending_write: None,
            wb_reserved: 0,
            eos_sent: false,
            abort_on_drop: true,
        }
    }

    /// Finish the request stream, surfacing the send error (if any).
    fn close_result(&mut self) -> io::Result<()> {
        if self.eos_sent {
            return Ok(());
        }
        self.eos_sent = true;
        if self.wb_reserved > 0 {
            self.wb_reserved = 0;
            self.send.reserve_capacity(0);
        }
        let data = self.pending_write.take().unwrap_or_default();
        self.send.send_data(data, true).map_err(h2_to_io)
    }

    fn abort(&mut self) {
        if self.eos_sent {
            return;
        }
        self.eos_sent = true;
        self.wb_reserved = 0;
        self.pending_write = None;
        self.send.send_reset(h2::Reason::CANCEL);
    }

    fn best_effort_eos(&mut self) {
        let _ = self.close_result();
    }

    /// Close the upload half (used when the downlink fails).
    pub(super) fn close(&mut self) {
        self.best_effort_eos();
    }

    fn poll_drain_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_write.is_some() {
            match self.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2: send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(error))) => {
                    self.pending_write = None;
                    return Poll::Ready(Err(h2_to_io(error)));
                }
                Poll::Ready(Some(Ok(capacity))) => {
                    let mut data = self.pending_write.take().expect("checked Some");
                    let allowed = capacity.min(data.len());
                    if allowed == 0 {
                        self.pending_write = Some(data);
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    let chunk = data.split_to(allowed);
                    if !data.is_empty() {
                        self.pending_write = Some(data);
                    }
                    self.send.send_data(chunk, false).map_err(h2_to_io)?;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    pub(super) fn poll_write_bytes(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        if self.eos_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2: send stream closed",
            )));
        }
        if self.pending_write.is_some() {
            std::task::ready!(self.poll_drain_pending_write(cx))?;
        }
        let Some(len) = bytes.as_ref().map(BytesMut::len) else {
            return Poll::Ready(Ok(()));
        };
        if len == 0 {
            *bytes = None;
            return Poll::Ready(Ok(()));
        }
        let want = len.min(WRITE_STASH_CAP);
        if self.wb_reserved != want {
            self.send.reserve_capacity(want);
            self.wb_reserved = want;
        }
        match poll_send_capacity(&mut self.send, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.wb_reserved = 0;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2: send stream closed",
                )))
            }
            Poll::Ready(Some(Err(error))) => {
                self.wb_reserved = 0;
                Poll::Ready(Err(h2_to_io(error)))
            }
            Poll::Ready(Some(Ok(capacity))) => {
                let allowed = capacity.min(want);
                if allowed == 0 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.wb_reserved = 0;
                let chunk = if allowed == len {
                    bytes.take().expect("checked Some").freeze()
                } else {
                    self.send.reserve_capacity(0);
                    bytes
                        .as_mut()
                        .expect("checked Some")
                        .split_to(allowed)
                        .freeze()
                };
                self.send.send_data(chunk, false).map_err(h2_to_io)?;
                Poll::Ready(Ok(()))
            }
        }
    }

    /// Stream a packet-up POST body in `<= 64 KiB` frames and attach
    /// `END_STREAM` directly to the final `DATA` frame so the caller's backing
    /// `Vec<u8>` can be recycled immediately without waiting on `h2` queue drain.
    pub(super) fn poll_send_slice_eos(
        &mut self,
        cx: &mut Context<'_>,
        body: &[u8],
        offset: &mut usize,
    ) -> Poll<io::Result<()>> {
        if self.eos_sent {
            return Poll::Ready(Ok(()));
        }
        while *offset < body.len() {
            let rem = body.len() - *offset;
            let want = rem.min(WRITE_STASH_CAP);
            if self.wb_reserved != want {
                self.send.reserve_capacity(want);
                self.wb_reserved = want;
            }
            match poll_send_capacity(&mut self.send, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.wb_reserved = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "h2: send stream closed",
                    )));
                }
                Poll::Ready(Some(Err(error))) => {
                    self.wb_reserved = 0;
                    return Poll::Ready(Err(h2_to_io(error)));
                }
                Poll::Ready(Some(Ok(capacity))) => {
                    let allowed = capacity.min(want);
                    if allowed == 0 {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    self.wb_reserved = 0;
                    let chunk = Bytes::copy_from_slice(&body[*offset..*offset + allowed]);
                    *offset += allowed;
                    let is_eos = *offset == body.len();
                    if is_eos {
                        self.eos_sent = true;
                    }
                    self.send.send_data(chunk, is_eos).map_err(h2_to_io)?;
                }
            }
        }
        if !self.eos_sent {
            self.eos_sent = true;
            self.send.send_data(Bytes::new(), true).map_err(h2_to_io)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for SendHalf {
    fn drop(&mut self) {
        if self.abort_on_drop && !self.eos_sent {
            self.abort();
        } else {
            self.best_effort_eos();
        }
    }
}

impl AsyncWrite for SendHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.eos_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2: send stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(data) = &this.pending_write {
            if buf.len() < data.len() || &buf[..data.len()] != data.as_ref() {
                this.send.reserve_capacity(0);
                this.pending_write = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "h2: write buffer changed after Pending; \
                     AsyncWrite requires retrying with the same buffer",
                )));
            }
        } else {
            let stash_len = buf.len().min(WRITE_STASH_CAP);
            let data = Bytes::copy_from_slice(&buf[..stash_len]);
            this.wb_reserved = 0;
            this.send.reserve_capacity(data.len());
            this.pending_write = Some(data);
        }
        match poll_send_capacity(&mut this.send, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.pending_write = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2: send stream closed",
                )))
            }
            Poll::Ready(Some(Err(error))) => {
                this.pending_write = None;
                Poll::Ready(Err(h2_to_io(error)))
            }
            Poll::Ready(Some(Ok(capacity))) => {
                let data = this.pending_write.take().expect("set above");
                let allowed = capacity.min(data.len());
                if allowed == 0 {
                    debug_assert!(allowed > 0, "h2: zero capacity grant with pending data");
                    this.pending_write = Some(data);
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let chunk = data.slice(..allowed);
                if let Err(error) = this.send.send_data(chunk, false) {
                    return Poll::Ready(Err(h2_to_io(error)));
                }
                if allowed < data.len() {
                    this.send.reserve_capacity(0);
                }
                Poll::Ready(Ok(allowed))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.get_mut().close_result())
    }
}

const STREAM_UP_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Watch the status-only response of a stream-up POST. Xray/mihomo servers
/// may answer only once the upload ends, so this runs detached from the data
/// path; a rejection wakes a parked downlink reader via [`FailureState`].
async fn watch_upload_status(
    mut recv: RecvState,
    failure: Arc<FailureState>,
    lease: Arc<StreamLease>,
    done: tokio::sync::oneshot::Sender<()>,
) {
    let result = std::future::poll_fn(|cx| recv.poll_ready(cx)).await;
    if recv.response_seen() {
        lease.note_recv();
    }
    if let Err(error) = result {
        failure.set(&error);
        let _ = done.send(());
        return;
    }
    lease.note_recv();
    let _ = done.send(());
    if let Err(error) = recv.drain().await {
        failure.set(&error);
    }
}

pub(super) struct StreamUpUpload {
    send: SendHalf,
    monitor: Option<JoinHandle<()>>,
    lease: Arc<StreamLease>,
    failure: Arc<FailureState>,
    done: Option<tokio::sync::oneshot::Receiver<()>>,
    shutdown_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    shutdown_timed_out: bool,
}

impl StreamUpUpload {
    pub(super) fn new(
        send: h2::SendStream<Bytes>,
        response: h2::client::ResponseFuture,
        failure: Arc<FailureState>,
        lease: StreamLease,
    ) -> Self {
        let lease = Arc::new(lease);
        let recv =
            RecvState::with_status(response, StatusPolicy::Exact(http::StatusCode::OK), "xhttp");
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let monitor = tokio::spawn(watch_upload_status(
            recv,
            Arc::clone(&failure),
            Arc::clone(&lease),
            done_tx,
        ));
        Self {
            send: SendHalf::new(send),
            monitor: Some(monitor),
            lease,
            failure,
            done: Some(done_rx),
            shutdown_sleep: None,
            shutdown_timed_out: false,
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.send).poll_shutdown(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if self.shutdown_timed_out {
            return Poll::Ready(Ok(()));
        }
        let Some(done) = self.done.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(done).poll(cx) {
            Poll::Ready(result) => {
                self.done = None;
                if result.is_err() {
                    return Poll::Ready(Err(io::Error::other(
                        "xhttp stream-up: upload response monitor gone",
                    )));
                }
                match self.failure.error() {
                    Some(error) => Poll::Ready(Err(error)),
                    None => Poll::Ready(Ok(())),
                }
            }
            Poll::Pending => {
                let sleep = self.shutdown_sleep.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(STREAM_UP_SHUTDOWN_TIMEOUT))
                });
                if sleep.as_mut().poll(cx).is_ready() {
                    self.done = None;
                    self.shutdown_timed_out = true;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "xhttp stream-up: shutdown response timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl Drop for StreamUpUpload {
    fn drop(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            monitor.abort();
        }
        let _ = &self.lease;
    }
}

/// Matches Xray's `policy.SessionDefault().Timeouts.DownlinkOnly` (1 s).
const PACKET_UP_DOWNLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(1);

pub(super) enum Upload {
    StreamUp(StreamUpUpload),
    Packet(PacketUpload),
}

impl Upload {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Self::StreamUp(upload) => Pin::new(&mut upload.send).poll_write(cx, buf),
            Self::Packet(upload) => upload.poll_write(cx, buf),
        }
    }

    fn poll_write_bytes(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        match self {
            Self::StreamUp(upload) => upload.send.poll_write_bytes(cx, bytes),
            Self::Packet(upload) => upload.poll_write_bytes(cx, bytes),
        }
    }

    fn close_upload(&mut self) {
        match self {
            Self::StreamUp(upload) => upload.send.close(),
            Self::Packet(upload) => upload.close(),
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::StreamUp(upload) => Pin::new(&mut upload.send).poll_flush(cx),
            Self::Packet(upload) => upload.poll_flush(cx),
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::StreamUp(upload) => upload.poll_shutdown(cx),
            Self::Packet(upload) => upload.poll_shutdown(cx),
        }
    }
}

pub(crate) struct XhttpReadHalf {
    down: H2Stream,
    failure: Arc<FailureState>,
    downlink_eof: bool,
    downlink_idle: Option<Pin<Box<tokio::time::Sleep>>>,
    downlink_idle_armed: bool,
}

impl XhttpReadHalf {
    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> (Poll<io::Result<()>>, bool) {
        if buf.remaining() == 0 || self.downlink_eof {
            return (Poll::Ready(Ok(())), false);
        }
        if let Some(error) = self.failure.error() {
            return (Poll::Ready(Err(error)), false);
        }
        let filled_before = buf.filled().len();
        match Pin::new(&mut self.down).poll_read(cx, buf) {
            Poll::Pending => {
                if let Some(error) = self.failure.register_read(cx.waker()) {
                    return (Poll::Ready(Err(error)), false);
                }
                if self.failure.is_packet_upload_closed() {
                    let sleep = match &mut self.downlink_idle {
                        Some(sleep) => {
                            if !self.downlink_idle_armed {
                                sleep.as_mut().reset(
                                    tokio::time::Instant::now() + PACKET_UP_DOWNLINK_ONLY_TIMEOUT,
                                );
                                self.downlink_idle_armed = true;
                            }
                            sleep
                        }
                        slot @ None => {
                            self.downlink_idle_armed = true;
                            slot.insert(Box::pin(tokio::time::sleep(
                                PACKET_UP_DOWNLINK_ONLY_TIMEOUT,
                            )))
                        }
                    };
                    if sleep.as_mut().poll(cx).is_ready() {
                        self.downlink_idle = None;
                        self.downlink_idle_armed = false;
                        self.downlink_eof = true;
                        self.down.cancel();
                        return (Poll::Ready(Ok(())), false);
                    }
                }
                (Poll::Pending, false)
            }
            Poll::Ready(Err(error)) => {
                self.failure.set(&error);
                (Poll::Ready(Err(error)), true)
            }
            Poll::Ready(Ok(())) => {
                let mut close_upload = false;
                if buf.filled().len() == filled_before {
                    self.downlink_eof = true;
                    if !self.failure.is_upload_shutdown_started() {
                        let error =
                            io::Error::new(io::ErrorKind::BrokenPipe, "xhttp: downlink ended");
                        self.failure.set(&error);
                        close_upload = true;
                    }
                } else {
                    self.downlink_idle_armed = false;
                }
                (Poll::Ready(Ok(())), close_upload)
            }
        }
    }
}

impl AsyncRead for XhttpReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_read_inner(cx, buf).0
    }
}

pub(crate) struct XhttpWriteHalf {
    upload: Upload,
    failure: Arc<FailureState>,
}

impl XhttpWriteHalf {
    fn poll_write_bytes_inner(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        if let Some(error) = self.failure.error() {
            self.upload.close_upload();
            return Poll::Ready(Err(error));
        }
        match self.upload.poll_write_bytes(cx, bytes) {
            Poll::Pending => match self.failure.register_write(cx.waker()) {
                Some(error) => {
                    self.upload.close_upload();
                    Poll::Ready(Err(error))
                }
                None => Poll::Pending,
            },
            Poll::Ready(Err(error)) => {
                self.upload.close_upload();
                self.failure.set(&error);
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for XhttpWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.failure.error() {
            this.upload.close_upload();
            return Poll::Ready(Err(error));
        }
        match this.upload.poll_write(cx, buf) {
            Poll::Pending => match this.failure.register_write(cx.waker()) {
                Some(error) => {
                    this.upload.close_upload();
                    Poll::Ready(Err(error))
                }
                None => Poll::Pending,
            },
            Poll::Ready(Err(error)) => {
                this.upload.close_upload();
                this.failure.set(&error);
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.failure.error() {
            this.upload.close_upload();
            return Poll::Ready(Err(error));
        }
        match this.upload.poll_flush(cx) {
            Poll::Pending => match this.failure.register_write(cx.waker()) {
                Some(error) => {
                    this.upload.close_upload();
                    Poll::Ready(Err(error))
                }
                None => Poll::Pending,
            },
            Poll::Ready(Err(error)) => {
                this.upload.close_upload();
                this.failure.set(&error);
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.failure.error() {
            this.upload.close_upload();
            return Poll::Ready(Err(error));
        }
        this.failure.mark_upload_shutdown_started();
        match this.upload.poll_shutdown(cx) {
            Poll::Pending => match this.failure.register_write(cx.waker()) {
                Some(error) => {
                    this.upload.close_upload();
                    Poll::Ready(Err(error))
                }
                None => Poll::Pending,
            },
            Poll::Ready(Err(error)) => {
                this.upload.close_upload();
                this.failure.set(&error);
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                if matches!(this.upload, Upload::Packet(_))
                    && this.failure.mark_packet_upload_closed()
                {
                    this.failure.wake_read();
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl crate::SplitStreamWrite for XhttpWriteHalf {
    fn supports_write_bytes(&self) -> bool {
        true
    }

    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_write_bytes_inner(cx, bytes)
    }
}

/// Bidirectional XHTTP split-mode stream: downlink GET body on the read side,
/// upload half (streaming POST or packet-up POST queue) on the write side.
pub(crate) struct XhttpSplitStream {
    read: XhttpReadHalf,
    write: XhttpWriteHalf,
}

impl XhttpSplitStream {
    fn from_parts(down: H2Stream, upload: Upload, failure: Arc<FailureState>) -> Self {
        Self {
            read: XhttpReadHalf {
                down,
                failure: Arc::clone(&failure),
                downlink_eof: false,
                downlink_idle: None,
                downlink_idle_armed: false,
            },
            write: XhttpWriteHalf { upload, failure },
        }
    }

    pub(super) fn stream_up(
        down: H2Stream,
        send: h2::SendStream<Bytes>,
        response: h2::client::ResponseFuture,
        failure: Arc<FailureState>,
        post_lease: StreamLease,
    ) -> Self {
        let upload = Upload::StreamUp(StreamUpUpload::new(
            send,
            response,
            Arc::clone(&failure),
            post_lease,
        ));
        Self::from_parts(down, upload, failure)
    }

    pub(super) fn packet(down: H2Stream, upload: PacketUpload, failure: Arc<FailureState>) -> Self {
        Self::from_parts(down, Upload::Packet(upload), failure)
    }

    pub(crate) fn poll_write_bytes(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.write.poll_write_bytes_inner(cx, bytes)
    }

    pub(crate) fn into_split(self) -> crate::SplitStream {
        (Box::new(self.read), Box::new(self.write))
    }
}

/// Pair an externally driven downlink with the packet-up upload engine.
pub(super) fn packet_stream(
    down: H2Stream,
    upload: PacketUpload,
    failure: Arc<FailureState>,
) -> Box<dyn Stream> {
    Box::new(XhttpSplitStream::packet(down, upload, failure))
}

impl AsyncRead for XhttpSplitStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let (poll, close_upload) = this.read.poll_read_inner(cx, buf);
        if close_upload {
            this.write.upload.close_upload();
        }
        poll
    }
}

impl AsyncWrite for XhttpSplitStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    #[tokio::test]
    async fn send_half_rejects_writes_after_close_without_stashing() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let Ok(mut conn) = h2::server::handshake(server_io).await else {
                return;
            };
            while conn.accept().await.is_some() {}
        });
        let (client, conn) = h2::client::handshake(client_io)
            .await
            .expect("client handshake");
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut ready = client.ready().await.expect("client ready");
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.com/x")
            .body(())
            .expect("request");
        let (_response, send) = ready.send_request(request, false).expect("send request");
        let mut half = SendHalf::new(send);
        half.shutdown().await.expect("shutdown");

        let err = half
            .write(b"after-close")
            .await
            .expect_err("write after shutdown must fail immediately");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(half.pending_write.is_none());

        let empty_err = half
            .write(b"")
            .await
            .expect_err("empty write after shutdown must also fail");
        assert_eq!(empty_err.kind(), io::ErrorKind::BrokenPipe);

        server.abort();
        driver.abort();
    }

    #[tokio::test]
    async fn packet_up_half_close_reaps_idle_downlink_and_releases_lease() {
        use crate::xhttp::{XhttpConfig, XhttpLayer};
        use crate::Transport as _;
        use tokio::io::AsyncReadExt as _;

        const PAYLOAD_SIZE: usize = 300_000;

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .max_concurrent_streams(2)
                .handshake::<_, Bytes>(server_io)
                .await
                .expect("h2 server handshake");
            let mut sessions = std::collections::HashMap::<
                String,
                tokio::sync::mpsc::UnboundedSender<Bytes>,
            >::new();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let mut segs = path
                    .trim_start_matches("/x/")
                    .split('/')
                    .filter(|s| !s.is_empty());
                let sid = segs.next().unwrap_or("").to_string();
                let mut body = req.into_body();
                if method == http::Method::GET {
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
                    sessions.insert(sid, tx);
                    tokio::spawn(async move {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        loop {
                            tokio::select! {
                                _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => return,
                                item = rx.recv() => match item {
                                    Some(mut chunk) => {
                                        while !chunk.is_empty() {
                                            send.reserve_capacity(chunk.len());
                                            let Some(Ok(cap)) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
                                                return;
                                            };
                                            if cap == 0 {
                                                return;
                                            }
                                            let part = chunk.split_to(cap.min(chunk.len()));
                                            if send.send_data(part, false).is_err() {
                                                return;
                                            }
                                        }
                                    }
                                    None => std::future::pending::<()>().await,
                                }
                            }
                        }
                    });
                } else {
                    let tx = sessions.get(&sid).cloned();
                    tokio::spawn(async move {
                        let mut data = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            data.extend_from_slice(&chunk);
                        }
                        if let Some(tx) = tx {
                            let _ = tx.send(Bytes::from(data));
                        }
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let _ = respond.send_response(resp, true);
                    });
                }
            }
        });

        let layer = XhttpLayer::new(XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            mode: "packet-up".into(),
            sc_max_each_post_bytes: (64 * 1024, 64 * 1024),
            sc_min_posts_interval_ms: (1, 1),
            x_padding_bytes: None,
            ..Default::default()
        });
        let first = layer
            .connect_shared(Box::new(client_io))
            .await
            .expect("connect_shared");
        assert!(crate::can_split_stream(&*first));
        let (mut rd, mut wr) = crate::try_split_stream(first)
            .ok()
            .expect("split packet-up");
        assert!(wr.supports_write_bytes());
        tokio::task::yield_now().await;

        let payload: Vec<u8> = (0u8..=250).cycle().take(PAYLOAD_SIZE).collect();
        let mut pending = Some(BytesMut::from(payload.as_slice()));
        while pending.is_some() {
            std::future::poll_fn(|cx| Pin::new(&mut *wr).poll_write_bytes(cx, &mut pending))
                .await
                .expect("poll_write_bytes 300 KiB");
        }

        let started = std::time::Instant::now();
        let (shut_res, echoed) = tokio::join!(wr.shutdown(), async {
            let mut out = Vec::with_capacity(PAYLOAD_SIZE);
            rd.read_to_end(&mut out).await.expect("read_to_end");
            out
        });
        shut_res.expect("shutdown");
        drop(wr);

        let elapsed = started.elapsed();
        assert_eq!(echoed, payload);
        assert!(
            elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(4),
            "expected ~1s post-shutdown downlink idle close after into_split, got {elapsed:?}"
        );
        let mut extra = [0u8; 4];
        assert_eq!(rd.read(&mut extra).await.expect("idempotent EOF"), 0);
        drop(rd);

        let mut second = tokio::time::timeout(Duration::from_secs(1), layer.reuse())
            .await
            .expect("reuse timeout")
            .expect("immediate reuse after RST_STREAM(CANCEL) released lease");
        tokio::task::yield_now().await;
        second.write_all(b"hi").await.expect("second write");
        second.shutdown().await.expect("second shutdown");
        let mut pong = [0u8; 2];
        second.read_exact(&mut pong).await.expect("second echo");
        assert_eq!(&pong, b"hi");
        server.abort();
    }

    #[tokio::test]
    async fn packet_up_half_close_preserves_active_streaming_downlink() {
        use crate::xhttp::{XhttpConfig, XhttpLayer};
        use crate::Transport as _;
        use tokio::io::AsyncReadExt as _;

        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io)
                .await
                .expect("h2 handshake");
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let mut tx = Some(tx);
            let mut rx = Some(rx);
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                if req.method() == http::Method::GET {
                    let rx = rx.take().expect("one GET");
                    tokio::spawn(async move {
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        let _ = rx.await;
                        for idx in 0u8..5 {
                            tokio::time::sleep(Duration::from_millis(350)).await;
                            if send
                                .send_data(Bytes::from(vec![b'a' + idx; 512]), false)
                                .is_err()
                            {
                                return;
                            }
                        }
                        let _ = send.send_data(Bytes::new(), true);
                    });
                } else {
                    let tx = tx.take();
                    tokio::spawn(async move {
                        let mut body = req.into_body();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                        }
                        let resp = http::Response::builder().status(200).body(()).unwrap();
                        let _ = respond.send_response(resp, true);
                        if let Some(tx) = tx {
                            let _ = tx.send(());
                        }
                    });
                }
            }
        });

        let layer = XhttpLayer::new(XhttpConfig {
            path: "/x".into(),
            hosts: vec!["example.com".into()],
            mode: "packet-up".into(),
            sc_max_each_post_bytes: (1024, 1024),
            sc_min_posts_interval_ms: (1, 1),
            x_padding_bytes: None,
            ..Default::default()
        });
        let stream = layer.connect(Box::new(client_io)).await.expect("connect");
        let (mut rd, mut wr) = crate::try_split_stream(stream).ok().expect("split");
        wr.write_all(b"req").await.expect("write");
        wr.shutdown().await.expect("shutdown");

        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), rd.read_to_end(&mut received))
            .await
            .expect("streaming download timeout")
            .expect("read_to_end");
        assert_eq!(received.len(), 5 * 512);
        for idx in 0u8..5 {
            assert!(
                received[usize::from(idx) * 512..(usize::from(idx) + 1) * 512]
                    .iter()
                    .all(|&b| b == b'a' + idx)
            );
        }
        server.abort();
    }
}
