//! XHTTP `packet-up` upload engine: a bounded byte pipe fed by
//! `poll_write` / `poll_write_bytes`, and a serial worker that drains it into
//! sequence-numbered POST requests (`GET <base>/{session}` downlink +
//! `POST <base>/{session}/{seq}`).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{ready, Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use tokio::io::AsyncWrite;
use tokio::sync::oneshot;
use tokio::task::{coop, JoinHandle, JoinSet};

use super::request::RequestFactory;
use super::split::{FailureState, SendHalf};
use super::{draw_range, XhttpConfig};
use crate::h2_common::{H2Stream, RecvState, SharedH2, StatusPolicy, UploadReservation};
use crate::{Stream, TransportError};

const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(15);
const WORKER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const PACKET_RESPONSE_CAP: usize = 64;
const INITIAL_HEADER_MAX_LEN: usize = 256;
const INITIAL_COALESCE_WINDOW: Duration = Duration::from_millis(1);

/// One in-flight packet-up request's response future. Resolves `Ok(())` once
/// the server answered `200 OK`, or the transport/status error.
pub type XhttpPacketResponse = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

#[async_trait::async_trait]
pub trait XhttpPacketSender: Send + Sync {
    /// Issue one `POST` carrying `body`; return the future that settles when
    /// its response is accepted (the body is written before this resolves).
    async fn send_packet(
        &self,
        request: http::Request<()>,
        body: &[u8],
    ) -> io::Result<XhttpPacketResponse>;
}

struct H2PacketSender {
    session: SharedH2,
    failure: Arc<FailureState>,
}

#[async_trait::async_trait]
impl XhttpPacketSender for H2PacketSender {
    async fn send_packet(
        &self,
        request: http::Request<()>,
        body: &[u8],
    ) -> io::Result<XhttpPacketResponse> {
        if let Some(error) = self.failure.error() {
            return Err(error);
        }
        let send_future =
            self.session
                .send_packet_request(request, true, false, TransportError::Xhttp);
        tokio::pin!(send_future);
        let (response, send, lease) = tokio::select! {
            result = &mut send_future => result
                .map_err(|error| io::Error::other(format!("xhttp packet send: {error}")))?,
            error = self.failure.wait_failed() => return Err(error),
        };
        let mut upload = SendHalf::new_packet(send);
        let mut recv =
            RecvState::with_status(response, StatusPolicy::Exact(http::StatusCode::OK), "xhttp");
        let mut response_done = false;
        let mut write_done = false;
        let mut write_error: Option<io::Error> = None;
        {
            let mut offset = 0usize;
            let write_all =
                std::future::poll_fn(|cx| upload.poll_send_slice_eos(cx, body, &mut offset));
            tokio::pin!(write_all);
            loop {
                tokio::select! {
                    result = write_all.as_mut(), if !write_done => {
                        if let Err(error) = result {
                            write_error = Some(error);
                        }
                        write_done = true;
                    }
                    result = std::future::poll_fn(|cx| recv.poll_ready(cx)), if !response_done => {
                        if recv.response_seen() {
                            lease.note_recv();
                        }
                        match result {
                            Ok(()) => response_done = true,
                            Err(error) => {
                                if recv.response_seen() {
                                    return Err(error);
                                }
                                return Err(write_error.unwrap_or(error));
                            }
                        }
                    }
                    error = self.failure.wait_failed() => return Err(error),
                }
                if write_done {
                    break;
                }
            }
        }
        if let Some(error) = write_error {
            let probe = std::future::poll_fn(|cx| recv.poll_ready(cx));
            tokio::pin!(probe);
            let status = tokio::select! {
                biased;
                result = &mut probe => Some(result),
                () = std::future::ready(()) => None,
            };
            if let Some(Err(error)) = status {
                if recv.response_seen() {
                    lease.note_recv();
                    return Err(error);
                }
            }
            if recv.response_seen() {
                lease.note_recv();
            }
            return Err(error);
        }
        if response_done {
            lease.note_recv();
            return Ok(Box::pin(async move {
                recv.drain().await?;
                drop(lease);
                Ok(())
            }));
        }
        Ok(Box::pin(async move {
            let result = std::future::poll_fn(|cx| recv.poll_ready(cx)).await;
            if recv.response_seen() {
                lease.note_recv();
            }
            if result.is_ok() {
                recv.drain().await?;
            }
            drop(lease);
            result
        }))
    }
}

fn lock(shared: &Mutex<PipeState>) -> MutexGuard<'_, PipeState> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn remember(slot: &mut Option<Waker>, waker: &Waker) {
    match slot {
        Some(current) if current.will_wake(waker) => {}
        _ => *slot = Some(waker.clone()),
    }
}

const IDLE_BUF_RETAIN: usize = 64 * 1024;

struct PipeState {
    buf: Vec<u8>,
    /// Emptied body buffer handed back immediately after queueing a POST so
    /// pipelined packet-up uploads alternate between at most two buffers
    /// instead of allocating fresh 1-2 MiB slabs while `h2` drains frames.
    spare: Option<Vec<u8>>,
    capacity: usize,
    writer_closed: bool,
    reader_closed: bool,
    error: Option<(io::ErrorKind, String)>,
    writer_waker: Option<Waker>,
    reader_waker: Option<Waker>,
    close_waker: Option<Waker>,
}

impl PipeState {
    fn take_error(&self) -> io::Result<()> {
        match &self.error {
            Some((kind, message)) => Err(io::Error::new(*kind, message.clone())),
            None => Ok(()),
        }
    }

    fn record_error(&mut self, error: &io::Error) {
        if self.error.is_none() {
            self.error = Some((error.kind(), error.to_string()));
        }
    }

    fn append(&mut self, slice: &[u8]) {
        let needed = self.buf.len() + slice.len();
        if needed > self.buf.capacity() && needed.saturating_mul(2) > self.capacity {
            self.buf.reserve_exact(self.capacity - self.buf.len());
        }
        self.buf.extend_from_slice(slice);
    }
}

fn close_pipe(shared: &Mutex<PipeState>) {
    let (reader_waker, close_waker) = {
        let mut state = lock(shared);
        if state.writer_closed {
            return;
        }
        state.writer_closed = true;
        (state.reader_waker.take(), state.close_waker.take())
    };
    if let Some(waker) = reader_waker {
        waker.wake();
    }
    if let Some(waker) = close_waker {
        waker.wake();
    }
}

/// Non-owning close handle registered on [`FailureState`] so downlink failures
/// close the upload pipe even after read/write halves are split.
#[derive(Clone)]
pub(super) struct PacketPipeClose {
    shared: Arc<Mutex<PipeState>>,
}

impl PacketPipeClose {
    pub(super) fn close(&self) {
        close_pipe(&self.shared);
    }
}

pub(super) fn packet_pipe(capacity: usize) -> (PacketPipeWriter, PacketPipeReader) {
    let shared = Arc::new(Mutex::new(PipeState {
        buf: Vec::new(),
        spare: None,
        capacity: capacity.max(1),
        writer_closed: false,
        reader_closed: false,
        error: None,
        writer_waker: None,
        reader_waker: None,
        close_waker: None,
    }));
    (
        PacketPipeWriter {
            shared: Arc::clone(&shared),
        },
        PacketPipeReader { shared },
    )
}

pub(super) struct PacketPipeWriter {
    shared: Arc<Mutex<PipeState>>,
}

impl PacketPipeWriter {
    pub(super) fn closer(&self) -> PacketPipeClose {
        PacketPipeClose {
            shared: Arc::clone(&self.shared),
        }
    }

    pub(super) fn close(&self) {
        close_pipe(&self.shared);
    }

    pub(super) fn poll_write_bytes(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        let coop = ready!(coop::poll_proceed(cx));
        let mut state = lock(&self.shared);
        if let Err(error) = state.take_error() {
            coop.made_progress();
            return Poll::Ready(Err(error));
        }
        if state.writer_closed || state.reader_closed {
            coop.made_progress();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Some(len) = bytes.as_ref().map(BytesMut::len) else {
            coop.made_progress();
            return Poll::Ready(Ok(()));
        };
        if len == 0 {
            *bytes = None;
            coop.made_progress();
            return Poll::Ready(Ok(()));
        }
        let space = state.capacity - state.buf.len();
        if space == 0 {
            remember(&mut state.writer_waker, cx.waker());
            return Poll::Pending;
        }
        coop.made_progress();
        let accepted = len.min(space);
        let bm = bytes.as_mut().expect("checked Some");
        state.append(&bm[..accepted]);
        if accepted == len {
            *bytes = None;
        } else {
            let _ = bm.split_to(accepted);
        }
        let reader_waker = state.reader_waker.take();
        drop(state);
        if let Some(waker) = reader_waker {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for PacketPipeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let coop = ready!(coop::poll_proceed(cx));
        let mut state = lock(&self.shared);
        if let Err(error) = state.take_error() {
            coop.made_progress();
            return Poll::Ready(Err(error));
        }
        if state.writer_closed || state.reader_closed {
            coop.made_progress();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if input.is_empty() {
            coop.made_progress();
            return Poll::Ready(Ok(0));
        }
        let space = state.capacity - state.buf.len();
        if space == 0 {
            remember(&mut state.writer_waker, cx.waker());
            return Poll::Pending;
        }
        coop.made_progress();
        let accepted = input.len().min(space);
        state.append(&input[..accepted]);
        let reader_waker = state.reader_waker.take();
        drop(state);
        if let Some(waker) = reader_waker {
            waker.wake();
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

impl Drop for PacketPipeWriter {
    fn drop(&mut self) {
        self.close();
    }
}

pub(super) struct PacketPipeReader {
    shared: Arc<Mutex<PipeState>>,
}

impl PacketPipeReader {
    fn poll_has_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut state = lock(&self.shared);
        if let Err(error) = state.take_error() {
            return Poll::Ready(Err(error));
        }
        if !state.buf.is_empty() {
            return Poll::Ready(Ok(true));
        }
        if state.writer_closed {
            return Poll::Ready(Ok(false));
        }
        if state.buf.capacity() > IDLE_BUF_RETAIN {
            state.buf = Vec::new();
        }
        state.spare = None;
        remember(&mut state.reader_waker, cx.waker());
        Poll::Pending
    }

    async fn wait_has_data(&mut self) -> io::Result<bool> {
        std::future::poll_fn(|cx| self.poll_has_data(cx)).await
    }

    fn poll_closed(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = lock(&self.shared);
        if let Err(error) = state.take_error() {
            return Poll::Ready(Err(error));
        }
        if state.writer_closed {
            return Poll::Ready(Ok(()));
        }
        remember(&mut state.close_waker, cx.waker());
        Poll::Pending
    }

    async fn wait_closed(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_closed(cx)).await
    }

    fn writer_closed(&self) -> bool {
        lock(&self.shared).writer_closed
    }

    fn small_initial_len(&self) -> Option<usize> {
        let state = lock(&self.shared);
        if !state.writer_closed
            && !state.buf.is_empty()
            && state.buf.len() <= INITIAL_HEADER_MAX_LEN
        {
            Some(state.buf.len())
        } else {
            None
        }
    }

    fn poll_more_or_closed(
        &mut self,
        cx: &mut Context<'_>,
        baseline: usize,
    ) -> Poll<io::Result<()>> {
        let mut state = lock(&self.shared);
        if let Err(error) = state.take_error() {
            return Poll::Ready(Err(error));
        }
        if state.buf.len() > baseline || state.writer_closed {
            return Poll::Ready(Ok(()));
        }
        remember(&mut state.reader_waker, cx.waker());
        Poll::Pending
    }

    fn take(&mut self) -> io::Result<Vec<u8>> {
        let (body, writer_waker) = {
            let mut state = lock(&self.shared);
            state.take_error()?;
            let next = state.spare.take().unwrap_or_default();
            let body = std::mem::replace(&mut state.buf, next);
            (body, state.writer_waker.take())
        };
        if let Some(waker) = writer_waker {
            waker.wake();
        }
        Ok(body)
    }

    fn recycle(&mut self, mut spent: Vec<u8>) {
        spent.clear();
        let mut state = lock(&self.shared);
        if state.spare.is_none() {
            state.spare = Some(spent);
        }
    }

    fn fail(&self, error: &io::Error) {
        let (writer_waker, reader_waker, close_waker) = {
            let mut state = lock(&self.shared);
            state.record_error(error);
            state.reader_closed = true;
            (
                state.writer_waker.take(),
                state.reader_waker.take(),
                state.close_waker.take(),
            )
        };
        for waker in [writer_waker, reader_waker, close_waker]
            .into_iter()
            .flatten()
        {
            waker.wake();
        }
    }
}

impl Drop for PacketPipeReader {
    fn drop(&mut self) {
        let writer_waker = {
            let mut state = lock(&self.shared);
            state.reader_closed = true;
            if state.error.is_none() && !state.writer_closed {
                state.record_error(&io::ErrorKind::BrokenPipe.into());
            }
            state.writer_waker.take()
        };
        if let Some(waker) = writer_waker {
            waker.wake();
        }
    }
}

pub(super) struct PacketUpload {
    writer: PacketPipeWriter,
    done: Option<oneshot::Receiver<()>>,
    worker: Option<JoinHandle<()>>,
    shutdown_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    shutdown_timed_out: bool,
    failure: Arc<FailureState>,
    /// Upload headroom reserved on the shared h2 connection for this tunnel;
    /// released when the tunnel's upload half is dropped.
    _reservation: Option<UploadReservation>,
}

impl PacketUpload {
    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    pub(super) fn poll_write_bytes(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.writer.poll_write_bytes(cx, bytes)
    }

    pub(super) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    pub(super) fn close(&mut self) {
        self.writer.close();
    }

    pub(super) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.close();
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
                    return Poll::Ready(Err(io::Error::other("xhttp packet: upload worker gone")));
                }
                match self.failure.error() {
                    Some(error) => Poll::Ready(Err(error)),
                    None => Poll::Ready(Ok(())),
                }
            }
            Poll::Pending => {
                let sleep = self
                    .shutdown_sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(SHUTDOWN_FLUSH_TIMEOUT)));
                if sleep.as_mut().poll(cx).is_ready() {
                    self.done = None;
                    self.shutdown_timed_out = true;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "xhttp packet: shutdown flush timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl Drop for PacketUpload {
    fn drop(&mut self) {
        self.writer.close();
        let Some(mut worker) = self.worker.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            worker.abort();
            return;
        };
        runtime.spawn(async move {
            if tokio::time::timeout(WORKER_DRAIN_TIMEOUT, &mut worker)
                .await
                .is_err()
            {
                worker.abort();
                let _ = worker.await;
            }
        });
    }
}

pub(super) fn open_h2_packet_stream(
    down: H2Stream,
    config: &XhttpConfig,
    session: SharedH2,
    factory: RequestFactory,
    session_id: String,
    failure: Arc<FailureState>,
    reservation: UploadReservation,
) -> Box<dyn Stream> {
    let sender: Arc<dyn XhttpPacketSender> = Arc::new(H2PacketSender {
        session,
        failure: Arc::clone(&failure),
    });
    let capacity = draw_range(config.sc_max_each_post_bytes);
    let interval = config.sc_min_posts_interval_ms;
    let upload = start_packet_upload(
        capacity,
        sender,
        factory,
        session_id,
        interval,
        Arc::clone(&failure),
        Some(reservation),
    );
    super::split::packet_stream_h2(down, upload, failure)
}

/// Run the same bounded packet-up scheduler over a client-supplied transport.
/// Its stream credit is managed by that transport, outside the H2 pool.
pub fn packet_stream_external(
    down: impl super::XhttpDownlink,
    config: &XhttpConfig,
    factory: RequestFactory,
    sender: Arc<dyn XhttpPacketSender>,
    session_id: String,
    failure: Arc<FailureState>,
) -> crate::Result<Box<dyn Stream>> {
    super::validate_config(config)?;
    let upload = start_packet_upload(
        draw_range(config.sc_max_each_post_bytes),
        sender,
        factory,
        session_id,
        config.sc_min_posts_interval_ms,
        Arc::clone(&failure),
        None,
    );
    Ok(super::split::packet_stream_external(down, upload, failure))
}

fn start_packet_upload(
    capacity: usize,
    transport: Arc<dyn XhttpPacketSender>,
    factory: RequestFactory,
    session_id: String,
    interval: (usize, usize),
    failure: Arc<FailureState>,
    reservation: Option<UploadReservation>,
) -> PacketUpload {
    let (writer, reader) = packet_pipe(capacity);
    failure.set_packet_closer(writer.closer());
    let (done_tx, done_rx) = oneshot::channel();
    let worker = tokio::spawn(run_packet_worker(
        reader,
        transport,
        factory,
        session_id,
        interval,
        Arc::clone(&failure),
        done_tx,
    ));
    PacketUpload {
        writer,
        done: Some(done_rx),
        worker: Some(worker),
        shutdown_sleep: None,
        shutdown_timed_out: false,
        failure,
        _reservation: reservation,
    }
}

async fn run_packet_worker(
    mut input: PacketPipeReader,
    transport: Arc<dyn XhttpPacketSender>,
    factory: RequestFactory,
    session_id: String,
    interval: (usize, usize),
    failure: Arc<FailureState>,
    done: oneshot::Sender<()>,
) {
    let result = packet_loop(
        &mut input,
        &transport,
        &factory,
        &session_id,
        interval,
        &failure,
    )
    .await;
    match result {
        Ok(()) => failure.notify_packet_upload_closed(),
        Err(error) => {
            failure.set(&error);
            input.fail(&error);
        }
    }
    let _ = done.send(());
}

fn draw_interval(range: (usize, usize)) -> Duration {
    use rand::Rng as _;
    let (min, max) = range;
    let millis = if min >= max {
        min
    } else {
        rand::rng().random_range(min..=max)
    };
    Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
}

async fn wait_pacing(
    input: &mut PacketPipeReader,
    target: Instant,
    failure: &FailureState,
) -> io::Result<()> {
    if input.writer_closed() {
        return Ok(());
    }
    let remaining = target.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok(());
    }
    let sleep = tokio::time::sleep(remaining);
    tokio::pin!(sleep);
    let closed = input.wait_closed();
    tokio::pin!(closed);
    let failed = failure.wait_failed();
    tokio::pin!(failed);
    tokio::select! {
        () = &mut sleep => Ok(()),
        result = &mut closed => result,
        error = &mut failed => Err(error),
    }
}

async fn join_response(responses: &mut JoinSet<io::Result<()>>) -> io::Result<()> {
    match responses.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(error)) => Err(io::Error::other(format!(
            "xhttp packet response task: {error}"
        ))),
        None => Ok(()),
    }
}

async fn packet_loop(
    input: &mut PacketPipeReader,
    transport: &Arc<dyn XhttpPacketSender>,
    factory: &RequestFactory,
    session_id: &str,
    interval: (usize, usize),
    failure: &Arc<FailureState>,
) -> io::Result<()> {
    let mut responses: JoinSet<io::Result<()>> = JoinSet::new();
    let mut seq: u64 = 0;
    let mut last_post: Option<Instant> = None;
    loop {
        if let Some(error) = failure.error() {
            responses.abort_all();
            return Err(error);
        }
        while let Some(completed) = responses.try_join_next() {
            match completed {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    responses.abort_all();
                    return Err(error);
                }
                Err(error) => {
                    responses.abort_all();
                    return Err(io::Error::other(format!(
                        "xhttp packet response task: {error}"
                    )));
                }
            }
        }
        while responses.len() >= PACKET_RESPONSE_CAP {
            if let Err(error) = join_response(&mut responses).await {
                responses.abort_all();
                return Err(error);
            }
        }

        let has_data = {
            let data = input.wait_has_data();
            tokio::pin!(data);
            let failed = failure.wait_failed();
            tokio::pin!(failed);
            tokio::select! {
                result = &mut data => result?,
                error = &mut failed => {
                    responses.abort_all();
                    return Err(error);
                }
            }
        };
        if !has_data {
            while !responses.is_empty() {
                if let Err(error) = join_response(&mut responses).await {
                    responses.abort_all();
                    return Err(error);
                }
            }
            break;
        }
        if let Some(last) = last_post {
            if interval.0 > 0 && !input.writer_closed() {
                let gap = draw_interval(interval);
                wait_pacing(input, last + gap, failure).await?;
            }
        } else if interval.0 > 0 {
            if let Some(initial_len) = input.small_initial_len() {
                // Coalesce an eager protocol handshake header (e.g. VLESS's
                // 26-byte header flushed by initial `poll_read`) with the
                // client's immediately following request payload so `POST #0`
                // carries both instead of stalling payload #1 behind the
                // 30 ms `sc-min-posts-interval-ms` pacing window.
                let sleep = tokio::time::sleep(INITIAL_COALESCE_WINDOW);
                tokio::pin!(sleep);
                let more = std::future::poll_fn(|cx| input.poll_more_or_closed(cx, initial_len));
                tokio::pin!(more);
                let failed = failure.wait_failed();
                tokio::pin!(failed);
                tokio::select! {
                    () = &mut sleep => {}
                    result = &mut more => result?,
                    error = &mut failed => {
                        responses.abort_all();
                        return Err(error);
                    }
                }
            }
        }
        let body = input.take()?;
        if body.is_empty() {
            continue;
        }
        if let Some(error) = failure.error() {
            responses.abort_all();
            return Err(error);
        }
        last_post = Some(Instant::now());
        let seq_str = seq.to_string();
        let result = send_packet(
            transport,
            factory,
            session_id,
            &seq_str,
            &body,
            &mut responses,
            failure,
        )
        .await;
        input.recycle(body);
        if let Err(error) = result {
            responses.abort_all();
            return Err(error);
        }
        seq = seq.wrapping_add(1);
    }
    Ok(())
}

async fn send_packet(
    transport: &Arc<dyn XhttpPacketSender>,
    factory: &RequestFactory,
    session_id: &str,
    seq: &str,
    body: &[u8],
    responses: &mut JoinSet<io::Result<()>>,
    failure: &Arc<FailureState>,
) -> io::Result<()> {
    let mut request = factory
        .build(http::Method::POST, Some(session_id), Some(seq), false)
        .map_err(|error| io::Error::other(format!("xhttp packet request: {error}")))?;
    if let Ok(value) = http::HeaderValue::from_str(&body.len().to_string()) {
        request
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, value);
    }
    let response = transport.send_packet(request, body).await?;
    let failure = Arc::clone(failure);
    responses.spawn(async move {
        let result = response.await;
        if let Err(error) = &result {
            failure.set(error);
        }
        result
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    #[test]
    fn draw_interval_respects_range() {
        for _ in 0..16 {
            let gap = draw_interval((5, 9));
            assert!(gap >= Duration::from_millis(5) && gap <= Duration::from_millis(9));
        }
        assert_eq!(draw_interval((7, 7)), Duration::from_millis(7));
    }

    #[tokio::test]
    async fn pipe_bounds_buffer_and_backpressures_writer() {
        let (mut writer, mut reader) = packet_pipe(4);
        writer.write_all(b"abcd").await.expect("fill capacity");

        let pending = tokio::time::timeout(Duration::from_millis(50), writer.write(b"e")).await;
        assert!(pending.is_err(), "write past capacity must park");

        let body = reader.take().expect("take body");
        assert_eq!(&body[..], b"abcd");
        reader.recycle(body);
        assert!(reader.take().expect("empty take").is_empty());

        tokio::time::timeout(Duration::from_secs(1), writer.write_all(b"efgh"))
            .await
            .expect("parked writer must wake after drain")
            .expect("write after drain");
        assert_eq!(&reader.take().expect("take second body")[..], b"efgh");

        writer.close();
        assert!(!reader.wait_has_data().await.expect("closed empty"));
    }

    #[tokio::test]
    async fn reader_drop_fails_pending_writer() {
        let (mut writer, reader) = packet_pipe(4);
        writer.write_all(b"abcd").await.expect("fill");
        drop(reader);
        let err = writer.write_all(b"x").await.expect_err("closed pipe");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn packet_send_half_aborts_on_drop_without_clean_eos() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (body_tx, body_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io)
                .await
                .expect("server handshake");
            let mut body_tx = Some(body_tx);
            while let Some(result) = conn.accept().await {
                let (request, respond) = result.expect("accept request");
                let Some(tx) = body_tx.take() else {
                    continue;
                };
                tokio::spawn(async move {
                    let _respond = respond;
                    let mut body = request.into_body();
                    loop {
                        match body.data().await {
                            Some(Ok(chunk)) => {
                                let _ = body.flow_control().release_capacity(chunk.len());
                            }
                            Some(Err(_)) => {
                                let _ = tx.send(true);
                                return;
                            }
                            None => {
                                let _ = tx.send(false);
                                return;
                            }
                        }
                    }
                });
            }
        });
        let (client, conn) = h2::client::handshake(client_io)
            .await
            .expect("client handshake");
        let client_driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut ready = client.ready().await.expect("client ready");
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.com/")
            .body(())
            .expect("request");
        let (_response, send) = ready.send_request(request, false).expect("send request");
        let mut upload = SendHalf::new_packet(send);
        upload
            .write_all(b"partial-body")
            .await
            .expect("write partial");
        drop(upload);
        let reset = tokio::time::timeout(Duration::from_secs(2), body_rx)
            .await
            .expect("server observed stream end")
            .expect("server body task");
        server.abort();
        client_driver.abort();
        assert!(
            reset,
            "dropping an unfinished packet POST must reset, not send END_STREAM"
        );
    }
}

#[cfg(test)]
mod idle_memory_tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    #[tokio::test]
    async fn pipe_releases_large_idle_buffers() {
        const CAP: usize = 128 * 1024;
        let (mut writer, mut reader) = packet_pipe(CAP);
        let payload = vec![b'a'; CAP];
        writer.write_all(&payload).await.expect("fill capacity");
        let body = reader.take().expect("take body");
        assert_eq!(body.len(), CAP);
        assert_eq!(
            body.capacity(),
            CAP,
            "buffer must cap at configured post size"
        );
        let first_ptr = body.as_ptr();
        reader.recycle(body);

        // Next full cycle must reuse the recycled 128 KiB allocation unconditionally.
        writer.write_all(&payload).await.expect("fill second post");
        let second = reader.take().expect("take second");
        let third_check_ptr = {
            writer
                .write_all(&payload)
                .await
                .expect("fill while in-flight");
            reader.recycle(second);
            let third = reader.take().expect("take third");
            let ptr = third.as_ptr();
            reader.recycle(third);
            ptr
        };
        assert_eq!(third_check_ptr, first_ptr);

        let pending = tokio::time::timeout(Duration::from_millis(20), reader.wait_has_data()).await;
        assert!(pending.is_err(), "no data expected");
        let state = lock(&reader.shared);
        assert!(
            state.spare.is_none(),
            "large spare must be released when idle"
        );
        assert!(state.buf.capacity() <= IDLE_BUF_RETAIN);
    }
}
