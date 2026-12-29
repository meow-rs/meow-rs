//! Split-mode (stream-up / packet-up) stream plumbing: a downlink
//! `H2Stream` paired with an upload half, plus failure propagation that wakes
//! a parked downlink reader when an upload fails.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

use super::packet::PacketUpload;
use crate::h2_common::{h2_to_io, H2Stream, RecvState, StatusPolicy, StreamLease, WRITE_STASH_CAP};
use crate::Stream;

/// First upload failure seen by a split tunnel. Wakes a parked downlink
/// reader so an upload rejection (non-200 POST, h2 reset) surfaces instead of
/// leaving `read()` parked until some unrelated timeout.
pub struct FailureState {
    inner: Mutex<FailureInner>,
}

struct FailureInner {
    error: Option<(io::ErrorKind, String)>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    worker_waker: Option<Waker>,
}

impl FailureState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(FailureInner {
                error: None,
                read_waker: None,
                write_waker: None,
                worker_waker: None,
            }),
        })
    }

    pub fn set(&self, error: &io::Error) {
        let (read_waker, write_waker, worker_waker) = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.error.is_none() {
                inner.error = Some((error.kind(), error.to_string()));
            }
            (
                inner.read_waker.take(),
                inner.write_waker.take(),
                inner.worker_waker.take(),
            )
        };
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

    pub fn error(&self) -> Option<io::Error> {
        self.inner.lock().ok().and_then(|inner| {
            inner
                .error
                .as_ref()
                .map(|(kind, message)| io::Error::new(*kind, message.clone()))
        })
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
        let data = self.pending_write.take().unwrap_or_default();
        self.send.send_data(data, true).map_err(h2_to_io)
    }

    fn abort(&mut self) {
        if self.eos_sent {
            return;
        }
        self.eos_sent = true;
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
            this.send.reserve_capacity(data.len());
            this.pending_write = Some(data);
        }
        match this.send.poll_capacity(cx) {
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
        // Dropping the unanswered lease marks the shared h2 connection
        // suspect so the next reuse check pings instead of trusting it.
        let _ = done.send(());
        return;
    }
    lease.note_recv();
    // The upload response body stays open for the session lifetime on real
    // Xray/mihomo servers (padding is streamed on it), so shutdown completes
    // once the status headers are accepted. Draining continues detached to
    // return flow-control capacity; later resets surface via `failure`.
    let _ = done.send(());
    if let Err(error) = recv.drain().await {
        failure.set(&error);
    }
}

pub(super) struct StreamUpUpload {
    send: SendHalf,
    monitor: Option<JoinHandle<()>>,
    /// Stream slot for the POST stream, held for the upload's whole life
    /// (the status response arrives before the body stream ends).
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

    /// Half-close the POST and wait (bounded) for the response status headers,
    /// so a rejection sent only after body EOF is surfaceable by `shutdown()`
    /// without gating half-close on the session-lifetime response body.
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
        // `lease` drops with the struct after the monitor is aborted.
        let _ = &self.lease;
    }
}

/// Read half of an XHTTP split stream.
pub(super) type XhttpReadHalf = Box<dyn AsyncRead + Send + Sync + Unpin>;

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

    /// Stop accepting uploads after a downlink failure so a packet worker
    /// exits and a stream-up POST is half-closed.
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

/// Bidirectional XHTTP split-mode stream: downlink GET body on the read side,
/// upload half (streaming POST or packet-up POST queue) on the write side.
pub(super) struct XhttpSplitStream {
    down: XhttpReadHalf,
    upload: Upload,
    failure: Arc<FailureState>,
    downlink_eof: bool,
    upload_shutdown_started: bool,
}

impl XhttpSplitStream {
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
        Self {
            down: Box::new(down),
            upload,
            failure,
            downlink_eof: false,
            upload_shutdown_started: false,
        }
    }

    pub(super) fn packet_boxed(
        down: XhttpReadHalf,
        upload: PacketUpload,
        failure: Arc<FailureState>,
    ) -> Self {
        Self {
            down,
            upload: Upload::Packet(upload),
            failure,
            downlink_eof: false,
            upload_shutdown_started: false,
        }
    }
}

/// Pair an externally driven downlink with the packet-up upload engine.
pub(super) fn packet_stream(
    down: XhttpReadHalf,
    upload: PacketUpload,
    failure: Arc<FailureState>,
) -> Box<dyn Stream> {
    Box::new(XhttpSplitStream::packet_boxed(down, upload, failure))
}

impl AsyncRead for XhttpSplitStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || this.downlink_eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = this.failure.error() {
            return Poll::Ready(Err(error));
        }
        let filled_before = buf.filled().len();
        match Pin::new(&mut *this.down).poll_read(cx, buf) {
            Poll::Pending => match this.failure.register_read(cx.waker()) {
                Some(error) => Poll::Ready(Err(error)),
                None => Poll::Pending,
            },
            Poll::Ready(Err(error)) => {
                this.upload.close_upload();
                this.failure.set(&error);
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                if buf.filled().len() == filled_before {
                    this.downlink_eof = true;
                    // Only fail the upload side when the GET session ended
                    // while our upload side was still open; after caller
                    // half-close (`poll_shutdown`), downlink EOF is expected
                    // and must not abort in-flight POST status completion.
                    if !this.upload_shutdown_started {
                        let error =
                            io::Error::new(io::ErrorKind::BrokenPipe, "xhttp: downlink ended");
                        this.upload.close_upload();
                        this.failure.set(&error);
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for XhttpSplitStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.failure.error() {
            return Poll::Ready(Err(error));
        }
        match this.upload.poll_write(cx, buf) {
            Poll::Pending => match this.failure.register_write(cx.waker()) {
                Some(error) => Poll::Ready(Err(error)),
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
            return Poll::Ready(Err(error));
        }
        match this.upload.poll_flush(cx) {
            Poll::Pending => match this.failure.register_write(cx.waker()) {
                Some(error) => Poll::Ready(Err(error)),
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
            return Poll::Ready(Err(error));
        }
        this.upload_shutdown_started = true;
        match this.upload.poll_shutdown(cx) {
            Poll::Pending => match this.failure.register_write(cx.waker()) {
                Some(error) => Poll::Ready(Err(error)),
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
}
