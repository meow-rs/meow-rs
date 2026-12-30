//! Split-mode (stream-up / packet-up) stream plumbing: a downlink
//! GET body paired with an upload half, plus failure propagation that wakes
//! a parked downlink reader when an upload fails.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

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

/// Matches Xray's `policy.SessionDefault().Timeouts.DownlinkOnly` (1 s).
/// Unlike `stream-one` / `stream-up` (where local `SHUT_WR` sends `END_STREAM`
/// on the upload `POST` so the server reaps an idle downlink), `packet-up` has
/// no upload-EOF wire frame, so the client enforces the post-half-close
/// downlink inactivity bound once all buffered `POST`s are acknowledged.
const PACKET_UP_DOWNLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(1);

/// A split-mode GET body. Cancellation must release its stream credit
/// promptly, even if the application keeps the other half alive.
pub trait XhttpDownlink: AsyncRead + Unpin + Send + Sync + 'static {
    fn cancel(&mut self);
}

impl XhttpDownlink for H2Stream {
    fn cancel(&mut self) {
        H2Stream::cancel(self);
    }
}

type ExternalUpload = Box<dyn AsyncWrite + Send + Sync + Unpin>;

pub(super) enum Upload {
    External(ExternalUpload),
    Closed,
    StreamUp(StreamUpUpload),
    Packet(PacketUpload),
}

impl Upload {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self {
            Self::StreamUp(upload) => Pin::new(&mut upload.send).poll_write(cx, buf),
            Self::Packet(upload) => upload.poll_write(cx, buf),
            Self::External(upload) => Pin::new(upload).poll_write(cx, buf),
            Self::Closed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    /// Stop accepting uploads after a downlink failure so a packet worker
    /// exits and a stream-up POST is half-closed.
    fn close_upload(&mut self) {
        match self {
            Self::StreamUp(upload) => upload.send.close(),
            Self::Packet(upload) => upload.close(),
            Self::External(_) | Self::Closed => *self = Self::Closed,
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::StreamUp(upload) => Pin::new(&mut upload.send).poll_flush(cx),
            Self::Packet(upload) => upload.poll_flush(cx),
            Self::External(upload) => Pin::new(upload).poll_flush(cx),
            Self::Closed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::StreamUp(upload) => upload.poll_shutdown(cx),
            Self::Packet(upload) => upload.poll_shutdown(cx),
            Self::External(upload) => Pin::new(upload).poll_shutdown(cx),
            Self::Closed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

/// Bidirectional XHTTP split-mode stream: downlink GET body on the read side,
/// upload half (streaming POST or packet-up POST queue) on the write side.
pub(super) struct XhttpSplitStream<D = H2Stream> {
    down: D,
    upload: Upload,
    failure: Arc<FailureState>,
    downlink_eof: bool,
    upload_shutdown_started: bool,
    packet_upload_closed: bool,
    downlink_idle: Option<Pin<Box<tokio::time::Sleep>>>,
    downlink_idle_armed: bool,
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
        Self::new(down, upload, failure)
    }
}

impl<D: XhttpDownlink> XhttpSplitStream<D> {
    fn new(down: D, upload: Upload, failure: Arc<FailureState>) -> Self {
        Self {
            down,
            upload,
            failure,
            downlink_eof: false,
            upload_shutdown_started: false,
            packet_upload_closed: false,
            downlink_idle: None,
            downlink_idle_armed: false,
        }
    }
}

/// Pair an external streaming POST with its GET, preserving the same
/// backpressure and error handling used by the built-in HTTP/2 transport.
pub fn split_stream(
    down: impl XhttpDownlink,
    upload: ExternalUpload,
    failure: Arc<FailureState>,
) -> Box<dyn Stream> {
    Box::new(XhttpSplitStream::new(
        down,
        Upload::External(upload),
        failure,
    ))
}

pub(super) fn packet_stream(
    down: impl XhttpDownlink,
    upload: PacketUpload,
    failure: Arc<FailureState>,
) -> Box<dyn Stream> {
    Box::new(XhttpSplitStream::new(down, Upload::Packet(upload), failure))
}

impl<D: XhttpDownlink> AsyncRead for XhttpSplitStream<D> {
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
        match Pin::new(&mut this.down).poll_read(cx, buf) {
            Poll::Pending => {
                if let Some(error) = this.failure.register_read(cx.waker()) {
                    return Poll::Ready(Err(error));
                }
                if this.packet_upload_closed {
                    let sleep = match &mut this.downlink_idle {
                        Some(sleep) => {
                            if !this.downlink_idle_armed {
                                sleep.as_mut().reset(
                                    tokio::time::Instant::now() + PACKET_UP_DOWNLINK_ONLY_TIMEOUT,
                                );
                                this.downlink_idle_armed = true;
                            }
                            sleep
                        }
                        slot @ None => {
                            this.downlink_idle_armed = true;
                            slot.insert(Box::pin(tokio::time::sleep(
                                PACKET_UP_DOWNLINK_ONLY_TIMEOUT,
                            )))
                        }
                    };
                    if sleep.as_mut().poll(cx).is_ready() {
                        this.downlink_idle = None;
                        this.downlink_idle_armed = false;
                        this.downlink_eof = true;
                        this.down.cancel();
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Pending
            }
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
                } else {
                    this.downlink_idle_armed = false;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<D: XhttpDownlink> AsyncWrite for XhttpSplitStream<D> {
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
            Poll::Ready(Ok(())) => {
                if matches!(this.upload, Upload::Packet(_)) && !this.packet_upload_closed {
                    this.packet_upload_closed = true;
                    this.failure.wake_read();
                }
                Poll::Ready(Ok(()))
            }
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
                                    // Keep GET open on echo silence (no server EOF), matching Xray packet-up.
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
        let mut first = layer
            .connect_shared(Box::new(client_io))
            .await
            .expect("connect_shared");
        // Ensure GET stream reaches server before first POST chunk.
        tokio::task::yield_now().await;
        let payload: Vec<u8> = (0u8..=250).cycle().take(PAYLOAD_SIZE).collect();
        first.write_all(&payload).await.expect("write 300 KiB");

        let started = std::time::Instant::now();
        let echoed = tokio::time::timeout(Duration::from_secs(5), async {
            let mut shut_done = false;
            let mut read_done = false;
            let mut out = Vec::with_capacity(PAYLOAD_SIZE);
            let mut scratch = [0u8; 16 * 1024];
            std::future::poll_fn(|cx| {
                let mut read_parked = false;
                while !read_done && !read_parked {
                    let mut rb = ReadBuf::new(&mut scratch);
                    match Pin::new(&mut *first).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let filled = rb.filled();
                            if filled.is_empty() {
                                read_done = true;
                            } else {
                                out.extend_from_slice(filled);
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => read_parked = true,
                    }
                }
                if !shut_done {
                    match Pin::new(&mut *first).poll_shutdown(cx) {
                        Poll::Ready(Ok(())) => shut_done = true,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {}
                    }
                }
                if shut_done && read_done {
                    Poll::Ready(Ok(std::mem::take(&mut out)))
                } else {
                    Poll::Pending
                }
            })
            .await
        })
        .await
        .expect("half-close timeout")
        .expect("half-close read");

        let elapsed = started.elapsed();
        assert_eq!(echoed, payload);
        assert!(
            elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(4),
            "expected ~1s post-shutdown downlink idle close, got {elapsed:?}"
        );
        let mut extra = [0u8; 4];
        assert_eq!(first.read(&mut extra).await.expect("idempotent EOF"), 0);
        drop(first);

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
        let (mut rd, mut wr) = tokio::io::split(stream);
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
