//! Stream wrappers for XHTTP over HTTP/3: status-gated downlink readers,
//! the `stream-up` POST writer that waits for the response status on
//! shutdown, and the packet-up POST sender.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use http::StatusCode;
use meow_transport::xhttp::{FailureState, XhttpPacketResponse, XhttpPacketSender};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::http3_client::driver::{Cmd, Shared};
use crate::http3_client::stream::H3Stream;

pub(super) const STREAM_UP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a downlink GET / stream-one response may wait for headers, same
/// as H2's `DOWNLINK_RESPONSE_TIMEOUT`.
pub(super) const DOWNLINK_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded retries for a packet-up POST stream slot when the shared QUIC
/// connection temporarily has no peer stream credit.
const PACKET_OPEN_ATTEMPTS: usize = 4;

pub(super) struct H3Connection {
    pub(super) cmd_tx: tokio::sync::mpsc::Sender<Cmd>,
    pub(super) shared: Arc<Shared>,
}

/// One completion shared by a response monitor and the stream halves.
pub(super) struct StatusWatch {
    inner: Mutex<StatusInner>,
}

struct StatusInner {
    outcome: Option<Result<(), (io::ErrorKind, String)>>,
    wakers: [Option<Waker>; 2],
}

impl StatusWatch {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(StatusInner {
                outcome: None,
                wakers: [None, None],
            }),
        })
    }

    fn set(&self, outcome: Result<(), (io::ErrorKind, String)>) {
        let wakers = {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.outcome.is_none() {
                inner.outcome = Some(outcome);
            }
            std::mem::take(&mut inner.wakers)
        };
        for waker in wakers.into_iter().flatten() {
            waker.wake();
        }
    }

    fn poll_result(&self, cx: &mut Context<'_>, write: bool) -> Poll<io::Result<()>> {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(outcome) = &inner.outcome {
            return Poll::Ready(match outcome {
                Ok(()) => Ok(()),
                Err((kind, message)) => Err(io::Error::new(*kind, message.clone())),
            });
        }
        // A split reader and writer may be polled by different tasks.
        // Keep just their latest wakers, including after cancelled I/O.
        let slot = &mut inner.wakers[usize::from(write)];
        if !slot
            .as_ref()
            .is_some_and(|waker| waker.will_wake(cx.waker()))
        {
            *slot = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

async fn status_outcome(
    status_rx: oneshot::Receiver<io::Result<StatusCode>>,
) -> Result<(), (io::ErrorKind, String)> {
    match status_rx.await {
        Ok(Ok(StatusCode::OK)) => Ok(()),
        Ok(Ok(status)) => Err((
            io::ErrorKind::Other,
            format!("xhttp: unexpected response status {status}"),
        )),
        Ok(Err(error)) => Err((error.kind(), error.to_string())),
        Err(_) => Err((
            io::ErrorKind::ConnectionAborted,
            "HTTP/3 response status channel closed".to_string(),
        )),
    }
}

/// Gate the GET or stream-one response without blocking request writes.
fn spawn_status_monitor(
    status_rx: oneshot::Receiver<io::Result<StatusCode>>,
    timeout: Duration,
) -> (Arc<StatusWatch>, JoinHandle<()>) {
    let watch = StatusWatch::new();
    let watch_task = Arc::clone(&watch);
    let handle = tokio::spawn(async move {
        let outcome = tokio::time::timeout(timeout, status_outcome(status_rx))
            .await
            .unwrap_or_else(|_| {
                Err((
                    io::ErrorKind::TimedOut,
                    "xhttp h3: response timeout".to_string(),
                ))
            });
        watch_task.set(outcome);
    });
    (watch, handle)
}

/// A split-mode GET uses the same status gate as stream-one. Drop the
/// underlying QUIC stream on cancellation even if the caller retains its writer.
pub(super) struct H3GateRead(Option<H3CheckedStream>);

impl H3GateRead {
    pub(super) fn new(
        stream: H3Stream,
        status_rx: oneshot::Receiver<io::Result<StatusCode>>,
    ) -> Self {
        Self(Some(H3CheckedStream::new(stream, status_rx)))
    }
}

impl AsyncRead for H3GateRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut().0.as_mut() {
            Some(stream) => Pin::new(stream).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl meow_transport::xhttp::XhttpDownlink for H3GateRead {
    fn cancel(&mut self) {
        self.0.take();
    }
}

/// Full-duplex `stream-one` stream: reads wait for a 200 status; writes also
/// observe status rejection but may start before the response headers.
pub(super) struct H3CheckedStream {
    stream: H3Stream,
    status: Option<Arc<StatusWatch>>,
    monitor: Option<JoinHandle<()>>,
}

impl H3CheckedStream {
    pub(super) fn new(
        stream: H3Stream,
        status_rx: oneshot::Receiver<io::Result<StatusCode>>,
    ) -> Self {
        let (status, monitor) = spawn_status_monitor(status_rx, DOWNLINK_RESPONSE_TIMEOUT);
        Self {
            stream,
            status: Some(status),
            monitor: Some(monitor),
        }
    }

    fn poll_status(&mut self, cx: &mut Context<'_>, write: bool) -> Poll<io::Result<()>> {
        let Some(status) = self.status.as_ref() else {
            return Poll::Ready(Ok(()));
        };
        match status.poll_result(cx, write) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                self.status = None;
                self.monitor.take();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                // Keep the failed watch installed so every later poll of a
                // split read/write half observes the same terminal error.
                self.monitor.take();
                Poll::Ready(Err(error))
            }
        }
    }
}

impl AsyncRead for H3CheckedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match this.poll_status(cx, false) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for H3CheckedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Observe a rejection if it has arrived, but do not block writes on
        // pending response headers: the server may need request DATA first.
        match this.poll_status(cx, true) {
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending | Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

impl Drop for H3CheckedStream {
    fn drop(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            monitor.abort();
        }
    }
}

/// `stream-up` POST half: streams the body immediately and, on shutdown,
/// waits (bounded) for the response status so a rejection sent after request
/// EOF surfaces from `shutdown()`. After a 200 status the response body is
/// drained in the background so server padding cannot stall flow control.
pub(super) struct H3PostUpload {
    stream: WriteHalf<H3Stream>,
    status: Arc<StatusWatch>,
    monitor: Option<JoinHandle<()>>,
    shutdown_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    shutdown_timed_out: bool,
}

impl H3PostUpload {
    pub(super) fn new(
        stream: H3Stream,
        status_rx: oneshot::Receiver<io::Result<StatusCode>>,
        failure: Arc<FailureState>,
    ) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        let status = StatusWatch::new();
        let watch_task = Arc::clone(&status);
        let monitor = tokio::spawn(async move {
            let outcome = status_outcome(status_rx).await;
            if let Err((kind, message)) = &outcome {
                failure.set(&io::Error::new(*kind, message.clone()));
            }
            watch_task.set(outcome.clone());
            if outcome.is_ok() {
                drain_upload_response(read_half, failure).await;
            }
        });
        Self {
            stream: write_half,
            status,
            monitor: Some(monitor),
            shutdown_sleep: None,
            shutdown_timed_out: false,
        }
    }
}

async fn drain_upload_response(mut reader: ReadHalf<H3Stream>, failure: Arc<FailureState>) {
    let mut scratch = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut scratch).await {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) => {
                failure.set(&error);
                return;
            }
        }
    }
}

impl AsyncWrite for H3PostUpload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.stream).poll_shutdown(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if this.shutdown_timed_out {
            return Poll::Ready(Ok(()));
        }
        match this.status.poll_result(cx, true) {
            Poll::Ready(result) => {
                this.shutdown_timed_out = true;
                Poll::Ready(result)
            }
            Poll::Pending => {
                let sleep = this.shutdown_sleep.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(STREAM_UP_SHUTDOWN_TIMEOUT))
                });
                if sleep.as_mut().poll(cx).is_ready() {
                    this.shutdown_timed_out = true;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "xhttp h3 stream-up: shutdown response timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl Drop for H3PostUpload {
    fn drop(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            monitor.abort();
        }
    }
}

impl Unpin for H3PostUpload {}

/// Packet-up POST sender over one shared HTTP/3 connection.
pub(super) struct H3PacketSender {
    connection: Arc<H3Connection>,
    failure: Arc<FailureState>,
}

impl H3PacketSender {
    pub(super) fn new(connection: Arc<H3Connection>, failure: Arc<FailureState>) -> Self {
        Self {
            connection,
            failure,
        }
    }
}

#[async_trait::async_trait]
impl XhttpPacketSender for H3PacketSender {
    async fn send_packet(
        &self,
        request: http::Request<()>,
        body: &[u8],
    ) -> io::Result<XhttpPacketResponse> {
        if let Some(error) = self.failure.error() {
            return Err(error);
        }
        let headers = super::encode_h3_request(&request)?;
        let mut attempt = 0;
        let (mut stream, status_rx) = loop {
            attempt += 1;
            match super::open_streaming(&self.connection.cmd_tx, headers.clone(), false).await {
                Ok(opened) => break opened,
                Err(meow_transport::TransportError::Timeout(_))
                    if attempt < PACKET_OPEN_ATTEMPTS && self.failure.error().is_none() =>
                {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(50)) => {}
                        error = self.failure.wait_failed() => return Err(error),
                    }
                }
                Err(error) => return Err(io::Error::other(error.to_string())),
            }
        };
        // A packet POST has a finite body. Race early rejection against the
        // upload and hand the pending response to the bounded packet worker.
        // An early 200 must not mask a failed write or FIN.
        let mut status = Box::pin(status_outcome(status_rx));
        let mut accepted = false;
        let send = async {
            tokio::io::AsyncWriteExt::write_all(&mut stream, body).await?;
            tokio::io::AsyncWriteExt::shutdown(&mut stream).await
        };
        tokio::pin!(send);
        loop {
            tokio::select! {
                biased;
                result = &mut status, if !accepted => {
                    result.map_err(|(kind, message)| io::Error::new(kind, message))?;
                    accepted = true;
                }
                error = self.failure.wait_failed() => return Err(error),
                result = &mut send => {
                    result?;
                    break;
                }
            }
        }
        Ok(Box::pin(async move {
            if accepted {
                return Ok(());
            }
            tokio::time::timeout(DOWNLINK_RESPONSE_TIMEOUT, status)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "xhttp h3: POST response timeout")
                })?
                .map_err(|(kind, message)| io::Error::new(kind, message))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;

    #[tokio::test]
    async fn status_monitor_times_out_without_response_headers() {
        let (_tx, rx) = oneshot::channel::<io::Result<StatusCode>>();
        let (watch, handle) = spawn_status_monitor(rx, Duration::from_millis(20));
        let result = poll_fn(|cx| watch.poll_result(cx, false)).await;
        let error = result.expect_err("unanswered status must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn status_monitor_accepts_headers_before_deadline() {
        let (tx, rx) = oneshot::channel::<io::Result<StatusCode>>();
        let (watch, handle) = spawn_status_monitor(rx, Duration::from_secs(5));
        let pending = tokio::time::timeout(
            Duration::from_millis(20),
            poll_fn(|cx| watch.poll_result(cx, false)),
        )
        .await;
        assert!(pending.is_err(), "status should be pending");
        tx.send(Ok(StatusCode::OK)).unwrap();
        poll_fn(|cx| watch.poll_result(cx, false)).await.unwrap();
        handle.await.unwrap();
    }
}
