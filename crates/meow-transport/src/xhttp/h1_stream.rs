//! HTTP/1.1 XHTTP upload streams: chunked request writer, `stream-up` POST
//! half with status monitoring, and the persistent `packet-up` upload
//! connection.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::h1::{encode_request_head, BodyMode, H1Buf};
use super::packet::{XhttpPacketResponse, XhttpPacketSender};
use super::split::FailureState;
use crate::Stream;

const MAX_WRITE_CHUNK: usize = 64 * 1024;
const STREAM_UP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

// ─── Chunked upload writer ───────────────────────────────────────────────────

fn push_hex(out: &mut Vec<u8>, value: usize) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 2 * std::mem::size_of::<usize>()];
    let mut index = buf.len();
    let mut value = value;
    loop {
        index -= 1;
        buf[index] = DIGITS[value & 0xf];
        value >>= 4;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[index..]);
}

/// `AsyncWrite` that frames each write as one HTTP/1.1 chunk and emits the
/// terminating `0\r\n\r\n` on shutdown. The underlying half is flushed but
/// not shut down, so a response can still be read on the other half.
pub(super) struct H1ChunkedWriter<W> {
    pub(super) inner: W,
    pending: Vec<u8>,
    pending_pos: usize,
    pending_accept: usize,
    pending_data_start: usize,
    pending_terminal: bool,
    terminal_flushed: bool,
    shutdown_done: bool,
    poisoned: Option<(io::ErrorKind, String)>,
}

impl<W: AsyncWrite + Unpin> H1ChunkedWriter<W> {
    pub(super) fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            pending_pos: 0,
            pending_accept: 0,
            pending_data_start: 0,
            pending_terminal: false,
            terminal_flushed: false,
            shutdown_done: false,
            poisoned: None,
        }
    }

    fn poison(&mut self, error: io::Error) -> io::Error {
        self.pending.clear();
        self.pending_pos = 0;
        self.pending_accept = 0;
        self.pending_data_start = 0;
        if self.poisoned.is_none() {
            self.poisoned = Some((error.kind(), error.to_string()));
        }
        error
    }

    fn check_poison(&self) -> io::Result<()> {
        match &self.poisoned {
            Some((kind, message)) => Err(io::Error::new(*kind, message.clone())),
            None => Ok(()),
        }
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    let error = io::Error::new(
                        io::ErrorKind::WriteZero,
                        "xhttp h1: chunked write returned zero",
                    );
                    return Poll::Ready(Err(self.poison(error)));
                }
                Poll::Ready(Ok(written)) => {
                    self.pending_pos += written;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(self.poison(error))),
            }
        }
        // Flush the underlying stream (TLS buffers records until flushed, so
        // a chunk written without flush can sit in memory while the peer
        // waits for request DATA).
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.poison(error))),
            Poll::Ready(Ok(())) => {
                self.pending.clear();
                self.pending_pos = 0;
                self.pending_data_start = 0;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for H1ChunkedWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.check_poison() {
            return Poll::Ready(Err(error));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.shutdown_done || this.pending_terminal || this.terminal_flushed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !this.pending.is_empty() {
            if this.pending_accept > 0 {
                let start = this.pending_data_start;
                let expected = &this.pending[start..start + this.pending_accept];
                if buf.len() < this.pending_accept || &buf[..this.pending_accept] != expected {
                    let error = io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "xhttp h1: write buffer changed after Pending; \
                         AsyncWrite requires retrying with the same buffer",
                    );
                    return Poll::Ready(Err(this.poison(error)));
                }
            }
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let accepted = this.pending_accept;
                    this.pending_accept = 0;
                    return Poll::Ready(Ok(accepted));
                }
            }
        }
        let take = buf.len().min(MAX_WRITE_CHUNK);
        push_hex(&mut this.pending, take);
        this.pending.extend_from_slice(b"\r\n");
        this.pending_data_start = this.pending.len();
        this.pending.extend_from_slice(&buf[..take]);
        this.pending.extend_from_slice(b"\r\n");
        this.pending_pos = 0;
        this.pending_accept = take;
        match this.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                this.pending_accept = 0;
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                this.pending_accept = 0;
                Poll::Ready(Ok(take))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check_poison() {
            return Poll::Ready(Err(error));
        }
        if !this.pending.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    this.pending_accept = 0;
                    if this.pending_terminal {
                        this.pending_terminal = false;
                        this.terminal_flushed = true;
                    }
                }
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check_poison() {
            return Poll::Ready(Err(error));
        }
        if this.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if !this.pending.is_empty() && !this.pending_terminal {
            // A body frame left by a cancelled `poll_write`: finish it before
            // the terminal chunk so the peer never sees a truncated chunk.
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => this.pending_accept = 0,
            }
        }
        if !this.pending_terminal && !this.terminal_flushed {
            this.pending.extend_from_slice(b"0\r\n\r\n");
            this.pending_pos = 0;
            this.pending_accept = 0;
            this.pending_data_start = 0;
            this.pending_terminal = true;
        }
        if this.pending_terminal {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    this.pending_terminal = false;
                    this.terminal_flushed = true;
                }
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.shutdown_done = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(this.poison(error))),
        }
    }
}

// ─── stream-up upload ────────────────────────────────────────────────────────

async fn watch_h1_upload_status<R: AsyncRead + Unpin>(
    mut reader: H1Buf<R>,
    failure: Arc<FailureState>,
    done: oneshot::Sender<()>,
) {
    let head = match reader.expect_ok_head().await {
        Ok(head) => head,
        Err(error) => {
            failure.set(&error);
            let _ = done.send(());
            return;
        }
    };
    // Shutdown only waits for the response status; the body is drained for
    // the tunnel's lifetime afterwards (servers such as Xray stream periodic
    // padding on the upload response, and leaving it unread eventually
    // blocks the server's writer / exhausts flow control).
    let _ = done.send(());
    if let Err(error) = reader.drain_body(head.body).await {
        failure.set(&error);
    }
}

/// `stream-up` POST half: chunked request writer plus the monitor that reads
/// the response status (which servers may answer only after request EOF).
pub(super) struct H1StreamUpUpload {
    writer: H1ChunkedWriter<WriteHalf<Box<dyn Stream>>>,
    monitor: Option<JoinHandle<()>>,
    done: Option<oneshot::Receiver<()>>,
    failure: Arc<FailureState>,
    shutdown_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    shutdown_timed_out: bool,
}

impl H1StreamUpUpload {
    pub(super) async fn start(
        stream: Box<dyn Stream>,
        request_head: &[u8],
        failure: Arc<FailureState>,
    ) -> io::Result<Self> {
        let (reader, mut writer) = tokio::io::split(stream);
        writer.write_all(request_head).await?;
        writer.flush().await?;
        let (done_tx, done_rx) = oneshot::channel();
        let monitor = tokio::spawn(watch_h1_upload_status(
            H1Buf::new(reader),
            Arc::clone(&failure),
            done_tx,
        ));
        Ok(Self {
            writer: H1ChunkedWriter::new(writer),
            monitor: Some(monitor),
            done: Some(done_rx),
            failure,
            shutdown_sleep: None,
            shutdown_timed_out: false,
        })
    }
}

impl AsyncWrite for H1StreamUpUpload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.writer).poll_shutdown(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {}
        }
        if this.shutdown_timed_out {
            return Poll::Ready(Ok(()));
        }
        let Some(done) = this.done.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(done).poll(cx) {
            Poll::Ready(result) => {
                this.done = None;
                if result.is_err() {
                    return Poll::Ready(Err(io::Error::other(
                        "xhttp h1 stream-up: upload response monitor gone",
                    )));
                }
                match this.failure.error() {
                    Some(error) => Poll::Ready(Err(error)),
                    None => Poll::Ready(Ok(())),
                }
            }
            Poll::Pending => {
                let sleep = this.shutdown_sleep.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(STREAM_UP_SHUTDOWN_TIMEOUT))
                });
                if sleep.as_mut().poll(cx).is_ready() {
                    this.done = None;
                    this.shutdown_timed_out = true;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "xhttp h1 stream-up: shutdown response timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl Drop for H1StreamUpUpload {
    fn drop(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            monitor.abort();
        }
    }
}

impl Unpin for H1StreamUpUpload {}

// ─── packet-up upload connection ─────────────────────────────────────────────

struct H1UploadConn {
    writer: WriteHalf<Box<dyn Stream>>,
    reader: H1Buf<ReadHalf<Box<dyn Stream>>>,
}

/// Run one packet-up POST exchange: write the request while watching for an
/// early response (a rejection can arrive before the body is consumed), then
/// bound the response wait after the body is out. Returns the response's
/// `Connection: close` flag.
async fn exchange_packet_upload(
    conn: &mut H1UploadConn,
    head: &[u8],
    body: &[u8],
    request_written: &mut bool,
) -> io::Result<bool> {
    let H1UploadConn { writer, reader } = conn;
    let write = async {
        writer.write_all(head).await?;
        writer.write_all(body).await?;
        writer.flush().await?;
        Ok::<(), io::Error>(())
    };
    let read = async {
        let head = reader.expect_ok_head().await?;
        let close = head.connection_close;
        reader.drain_body(head.body).await?;
        if reader.has_buffered() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "xhttp h1 packet: unsolicited bytes after response",
            ));
        }
        Ok::<bool, io::Error>(close)
    };
    tokio::pin!(write);
    tokio::pin!(read);
    let mut write_done = false;
    let mut write_error: Option<io::Error> = None;
    let mut response: Option<bool> = None;
    let sleep = tokio::time::sleep(super::packet::POST_RESPONSE_TIMEOUT);
    tokio::pin!(sleep);
    let mut armed = false;
    loop {
        if write_done && response.is_some() {
            break;
        }
        tokio::select! {
            result = &mut write, if !write_done => {
                match result {
                    Ok(()) => *request_written = true,
                    Err(error) => write_error = Some(error),
                }
                write_done = true;
            }
            result = &mut read, if response.is_none() => {
                match result {
                    Ok(close) => response = Some(close),
                    Err(read_error) => {
                        // Prefer an application response error (for example a
                        // 403 status) over a racing body-write error so a
                        // rejected POST is never treated as a stale retry.
                        if matches!(
                            read_error.kind(),
                            io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                        ) {
                            return Err(write_error.unwrap_or(read_error));
                        }
                        return Err(read_error);
                    }
                }
            }
            () = &mut sleep, if write_done && response.is_none() => {
                if let Some(error) = write_error {
                    return Err(error);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "xhttp h1 packet: response timeout",
                ));
            }
        }
        if write_done && response.is_none() && !armed {
            armed = true;
            sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + super::packet::POST_RESPONSE_TIMEOUT);
        }
    }
    Ok(response.expect("response completed"))
}

/// Persistent keep-alive connection for `packet-up` POSTs over HTTP/1.1.
/// Requests are serialized — one request is written and its response read
/// before the next POST, matching Xray's HTTP/1.1 client and avoiding lost
/// in-flight POSTs when a server closes a keep-alive connection with
/// `Connection: close`.
pub(super) struct H1PacketSender {
    connector: super::XhttpConnector,
    internal: bool,
    failure: Arc<FailureState>,
    state: tokio::sync::Mutex<Option<H1UploadConn>>,
}

impl H1PacketSender {
    pub(super) fn new(
        connector: super::XhttpConnector,
        internal: bool,
        failure: Arc<FailureState>,
    ) -> Self {
        Self {
            connector,
            internal,
            failure,
            state: tokio::sync::Mutex::new(None),
        }
    }

    async fn dial_upload(&self) -> io::Result<H1UploadConn> {
        let stream = (self.connector)(self.internal)
            .await
            .map_err(|error| io::Error::other(format!("xhttp h1 upload connect: {error}")))?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(H1UploadConn {
            writer,
            reader: H1Buf::new(reader),
        })
    }
}

#[async_trait::async_trait]
impl XhttpPacketSender for H1PacketSender {
    async fn send_packet(
        &self,
        request: http::Request<()>,
        body: &[u8],
    ) -> io::Result<XhttpPacketResponse> {
        if let Some(error) = self.failure.error() {
            return Err(error);
        }
        let head = encode_request_head(&request, BodyMode::Fixed(body.len()), false)?;
        let mut state = self.state.lock().await;
        let mut retried = false;
        loop {
            if state.is_none() {
                *state = Some(self.dial_upload().await?);
            }
            let conn = state.as_mut().expect("connection initialized above");
            if conn.reader.idle_closed() {
                // The peer closed the idle keep-alive connection before this
                // request; redial once instead of writing into a dead socket.
                *state = None;
                if retried {
                    let error = io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "xhttp h1 upload connection closed idle",
                    );
                    self.failure.set(&error);
                    return Err(error);
                }
                retried = true;
                continue;
            }
            let conn = state.as_mut().expect("connection initialized above");
            let mut request_written = false;
            match exchange_packet_upload(conn, &head, body, &mut request_written).await {
                Ok(connection_close) => {
                    if connection_close {
                        *state = None;
                    }
                    return Ok(Box::pin(async { Ok(()) }));
                }
                Err(error) => {
                    let had_buffered = state
                        .as_ref()
                        .is_some_and(|conn| conn.reader.has_buffered());
                    *state = None;
                    let stale_close = !retried
                        && !had_buffered
                        && !request_written
                        && matches!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::BrokenPipe
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::WriteZero
                        );
                    if stale_close {
                        retried = true;
                        continue;
                    }
                    self.failure.set(&error);
                    return Err(error);
                }
            }
        }
    }
}
