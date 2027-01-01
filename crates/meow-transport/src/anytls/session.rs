//! AnyTLS multiplexed stream session (`v1` / `v2` wire protocol).
//!
//! ## Concurrency & Lock-Ordering Invariants
//!
//! 1. **Single Outbound FIFO (`out_tx` -> `process_stream_data`)**:
//!    Data frames (`Command::Push`) and stream close frames (`Command::Fin`) share
//!    one unbounded MPSC queue so `Stream::close()` is synchronous, idempotent, and
//!    strictly ordered behind every `Push` already admitted (`D1`). Data writers acquire
//!    a permit from `write_permits` (`QUEUED_FRAMES = 16`) before enqueueing; control
//!    frames bypass `write_permits` so heartbeats, `Fin`, `SynAck`, and `Alert` never
//!    deadlock behind a backpressured data window.
//! 2. **Stream Generation Identity (`Weak<Stream>` pointer check)**:
//!    Peer-chosen `stream_id`s on inbound sessions may be recycled immediately after
//!    a peer `Fin` (`NEW-03` / `F05`). Deferred `Fin` and `SynAck` frames carry
//!    `owner: Option<Weak<Stream>>` and verify `Weak::as_ptr == Arc::as_ptr` against
//!    `Session::streams` at dequeue time so a retired handler can never ACK or close
//!    a newly opened stream sharing the same `stream_id`.
//! 3. **Non-Blocking Inbound Admission & Bounded Buffers**:
//!    - `Command::Syn` enforces `Settings`-first ordering (replying with `Command::Alert`
//!      before teardown on violation), rejects `stream_id == 0` and non-empty `SYN`/`FIN`
//!      payloads, caps live streams at `MAX_STREAMS_PER_SESSION = 128`, and uses
//!      non-blocking `try_acquire_owned()` / `try_send()` on the inbound sink so a
//!      saturated handler pool refuses excess streams with `Command::Fin` instead of
//!      stalling `recv_loop`.
//!    - Inbound `Command::Push` charges three semaphores (`rx_budget` per-stream bytes,
//!      `rx_frames` per-stream chunk count, and `session_rx_budget` session-wide bytes);
//!      permits stay attached to queued chunks and release on read or stream teardown.
//! 4. **Client `SynWatchdog` (`SYN_WATCHDOG_TIMEOUT = 3s`, issue #625)**:
//!    On v2+ peers, opening `stream_id >= 2` arms a single lazy per-session watchdog
//!    task holding `Weak<Session>`. Any inbound `Command::SynAck` disarms it; expiry
//!    closes the whole session so a half-wedged peer that still answers heartbeats
//!    cannot stay pooled and stall subsequent dials for 30s.
//! 5. **Lock Ordering**:
//!    `Session::streams` (`tokio::sync::RwLock`) never nests inside synchronous leaf
//!    mutexes (`Stream::rx_state`, `synack_tx`, `owner_end`, `slab_pool`,
//!    `SynWatchdog::state`, `pool_close_notify`, `tasks`, `initial_buf`), and leaf
//!    mutexes never await or invoke user callbacks while held.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{
    mpsc, oneshot, AcquireError, Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, RwLock,
    Semaphore,
};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::anytls::padding::{PaddingFactory, SharedPaddingFactory, CHECK_MARK};
use crate::anytls::uot::{parse_socks_addr_prefix, UotAddr};
use crate::anytls::{AnyTlsError, Command, Frame, Result, StringMap, HEADER_OVERHEAD_SIZE};

pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024 - HEADER_OVERHEAD_SIZE;
const QUEUED_FRAMES: usize = 16;
const WIRE_SLAB_MIN_CAP: usize = MAX_FRAME_PAYLOAD + HEADER_OVERHEAD_SIZE;
const WIRE_SLAB_MAX_CAP: usize = 2 * WIRE_SLAB_MIN_CAP;
const WRITE_BUF_POOL_CAP: usize = QUEUED_FRAMES;
const STREAM_RX_BUDGET_BYTES: usize = 256 * 1024;
const SESSION_RX_BUDGET_BYTES: usize = 4 * 1024 * 1024;
const MAX_STREAM_PENDING_FRAMES: usize = 1024;
const MAX_STREAMS_PER_SESSION: usize = 128;
const SYN_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(3);
const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
pub struct SessionHeartbeatConfig {
    pub interval: Duration,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerEnd {
    LocalFinCommitted,
    RemoteFin,
    Discard,
}

pub(crate) type OwnerEndCallback = Box<dyn FnOnce(OwnerEnd) + Send + 'static>;

enum OutboundItem {
    Frame {
        frame: Frame,
        owner: Option<Weak<Stream>>,
        fin_stream: Option<Arc<Stream>>,
        _permit: Option<OwnedSemaphorePermit>,
    },
    Preframed {
        wire: BytesMut,
        _permit: OwnedSemaphorePermit,
    },
    Flush(oneshot::Sender<Result<()>>),
}

struct RxPermits {
    _stream_bytes: OwnedSemaphorePermit,
    _stream_frame: OwnedSemaphorePermit,
    _session_bytes: OwnedSemaphorePermit,
}

struct StreamRxState {
    chunks: VecDeque<(Bytes, Option<RxPermits>)>,
    eof: bool,
    err: Option<String>,
    waker: Option<Waker>,
}

pub struct Stream {
    id: u32,
    session: Weak<Session>,
    out_tx: mpsc::UnboundedSender<OutboundItem>,
    write_permits: Arc<Semaphore>,
    slab_pool: Arc<StdMutex<Vec<BytesMut>>>,
    rx_budget: Arc<Semaphore>,
    rx_frames: Arc<Semaphore>,
    rx_state: StdMutex<StreamRxState>,
    read_lock: AsyncMutex<()>,
    closed: AtomicBool,
    peer_fin: AtomicBool,
    close_notify: Notify,
    synack_tx: StdMutex<Option<oneshot::Sender<Result<()>>>>,
    owner_end: StdMutex<Option<OwnerEndCallback>>,
}

impl Stream {
    fn new(
        id: u32,
        session: Weak<Session>,
        out_tx: mpsc::UnboundedSender<OutboundItem>,
        write_permits: Arc<Semaphore>,
        slab_pool: Arc<StdMutex<Vec<BytesMut>>>,
        synack_tx: Option<oneshot::Sender<Result<()>>>,
        owner_end: Option<OwnerEndCallback>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            session,
            out_tx,
            write_permits,
            slab_pool,
            rx_budget: Arc::new(Semaphore::new(STREAM_RX_BUDGET_BYTES)),
            rx_frames: Arc::new(Semaphore::new(MAX_STREAM_PENDING_FRAMES)),
            rx_state: StdMutex::new(StreamRxState {
                chunks: VecDeque::new(),
                eof: false,
                err: None,
                waker: None,
            }),
            read_lock: AsyncMutex::new(()),
            closed: AtomicBool::new(false),
            peer_fin: AtomicBool::new(false),
            close_notify: Notify::new(),
            synack_tx: StdMutex::new(synack_tx),
            owner_end: StdMutex::new(owner_end),
        })
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close_waiter(&self) -> tokio::sync::futures::Notified<'_> {
        self.close_notify.notified()
    }

    fn close_rx_gates(&self) {
        self.rx_budget.close();
        self.rx_frames.close();
    }

    pub(crate) fn fire_owner_end(&self, end: OwnerEnd) {
        let cb = self
            .owner_end
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(cb) = cb {
            cb(end);
        }
    }

    fn wake_reader(&self, eof: bool, err: Option<String>) {
        let waker = {
            let mut st = self
                .rx_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if eof {
                st.eof = true;
            }
            if err.is_some() && st.err.is_none() {
                st.err = err;
            }
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    /// Retire stream upon peer `Fin` without echoing a local `Fin` back.
    /// Also fails any still-pending `synack_rx` so a peer refusing an open via
    /// `Fin` ahead of `SynAck` wakes the caller immediately (#543).
    pub(crate) fn close_from_peer_fin(&self) {
        self.peer_fin.store(true, Ordering::Release);
        if let Some(tx) = self
            .synack_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(Err(AnyTlsError::StreamClosed));
        }
        let first = !self.closed.swap(true, Ordering::AcqRel);
        self.close_rx_gates();
        self.wake_reader(true, None);
        if first {
            self.close_notify.notify_waiters();
        }
        self.fire_owner_end(OwnerEnd::RemoteFin);
    }

    pub fn close_with_error(&self, err: AnyTlsError) {
        let msg = err.to_string();
        if let Some(tx) = self
            .synack_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(Err(err));
        }
        let first = !self.closed.swap(true, Ordering::AcqRel);
        self.close_rx_gates();
        self.wake_reader(true, Some(msg));
        if first {
            self.close_notify.notify_waiters();
        }
        self.fire_owner_end(OwnerEnd::Discard);
    }

    pub fn notify_synack(&self, result: Result<()>) {
        if let Some(tx) = self
            .synack_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(result);
        }
    }

    pub fn close(self: &Arc<Self>) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.close_rx_gates();
        self.wake_reader(true, None);
        self.close_notify.notify_waiters();
        if self.peer_fin.load(Ordering::Acquire) {
            self.fire_owner_end(OwnerEnd::RemoteFin);
            return;
        }
        if let Some(sess) = self.session.upgrade() {
            sess.disable_buffering();
        }
        let send_ok = self
            .out_tx
            .send(OutboundItem::Frame {
                frame: Frame::control(Command::Fin, self.id),
                owner: Some(Arc::downgrade(self)),
                fin_stream: Some(Arc::clone(self)),
                _permit: None,
            })
            .is_ok();
        if !send_ok {
            self.fire_owner_end(OwnerEnd::Discard);
        }
    }

    fn poll_read_inner(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut st = self
            .rx_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some((front, _permits)) = st.chunks.front_mut() {
            if front.is_empty() {
                st.chunks.pop_front();
                continue;
            }
            let to_copy = front.len().min(buf.remaining());
            buf.put_slice(&front[..to_copy]);
            front.advance(to_copy);
            if front.is_empty() {
                st.chunks.pop_front();
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = st.err.as_ref() {
            return Poll::Ready(Err(io::Error::other(err.clone())));
        }
        if st.eof || self.is_closed() {
            return Poll::Ready(Ok(()));
        }
        st.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn try_read_socks_addr_inner(&self) -> Result<Option<UotAddr>> {
        let mut st = self
            .rx_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while st.chunks.front().is_some_and(|(b, _)| b.is_empty()) {
            st.chunks.pop_front();
        }
        let Some((front, _)) = st.chunks.front() else {
            return Ok(None);
        };
        let Some((addr, consumed)) = parse_socks_addr_prefix(front)? else {
            return Ok(None);
        };
        let (front_mut, _) = st.chunks.front_mut().expect("front checked");
        front_mut.advance(consumed);
        if front_mut.is_empty() {
            st.chunks.pop_front();
        }
        Ok(Some(addr))
    }

    fn push_inbound(&self, data: Bytes, permits: Option<RxPermits>) {
        if data.is_empty() || self.is_closed() {
            return;
        }
        let waker = {
            let mut st = self
                .rx_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.eof {
                return;
            }
            st.chunks.push_back((data, permits));
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub async fn read_guard(&self) -> StreamReadGuard<'_> {
        StreamReadGuard {
            stream: self,
            _guard: self.read_lock.lock().await,
        }
    }

    pub async fn read_data(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut g = self.read_guard().await;
        g.read(buf).await
    }

    pub async fn read_exact_data(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut g = self.read_guard().await;
        g.read_exact(buf).await
    }

    pub async fn send_data(&self, mut data: Bytes) -> Result<()> {
        if self.is_closed() {
            return Err(AnyTlsError::StreamClosed);
        }
        if let Some(sess) = self.session.upgrade() {
            sess.disable_buffering();
        }
        if data.is_empty() {
            return Ok(());
        }
        while !data.is_empty() {
            if self.is_closed() {
                return Err(AnyTlsError::StreamClosed);
            }
            let permit = Arc::clone(&self.write_permits)
                .acquire_owned()
                .await
                .map_err(|_| AnyTlsError::SessionClosed)?;
            if self.is_closed() {
                return Err(AnyTlsError::StreamClosed);
            }
            let chunk_len = data.len().min(MAX_FRAME_PAYLOAD);
            let chunk = data.split_to(chunk_len);
            self.out_tx
                .send(OutboundItem::Frame {
                    frame: Frame::data(self.id, chunk),
                    owner: None,
                    fin_stream: None,
                    _permit: Some(permit),
                })
                .map_err(|_| AnyTlsError::SessionClosed)?;
        }
        Ok(())
    }

    pub fn want_write_headroom(&self) -> usize {
        HEADER_OVERHEAD_SIZE
    }

    pub fn take_write_buf(&self, min_cap: usize) -> Option<BytesMut> {
        let mut pool = self
            .slab_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = pool.iter().rposition(|b| b.capacity() >= min_cap)?;
        let mut buf = pool.swap_remove(idx);
        buf.clear();
        Some(buf)
    }

    pub async fn flush_data(&self) -> io::Result<()> {
        if let Some(sess) = self.session.upgrade() {
            sess.disable_buffering();
        }
        let (tx, rx) = oneshot::channel();
        if self.out_tx.send(OutboundItem::Flush(tx)).is_err() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed"));
        }
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(AnyTlsError::Io(e))) => Err(e),
            Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())),
            Err(_) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed")),
        }
    }

    pub async fn shutdown_data(self: &Arc<Self>) -> io::Result<()> {
        self.close();
        self.flush_data().await
    }
}

pub struct StreamReadGuard<'a> {
    stream: &'a Stream,
    _guard: tokio::sync::MutexGuard<'a, ()>,
}

impl StreamReadGuard<'_> {
    pub async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            let mut rb = ReadBuf::new(buf);
            std::task::ready!(self.stream.poll_read_inner(cx, &mut rb))?;
            Poll::Ready(Ok(rb.filled().len()))
        })
        .await
    }

    pub async fn read_exact(&mut self, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read(buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "early eof on anytls stream",
                ));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

impl AsyncRead for StreamReadGuard<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream.poll_read_inner(cx, buf)
    }
}

type PermitFut = Pin<
    Box<dyn Future<Output = std::result::Result<OwnedSemaphorePermit, AcquireError>> + Send + Sync>,
>;

struct StreamWriterState {
    stream: Arc<Stream>,
    permit_fut: Option<PermitFut>,
    flush_rx: Option<oneshot::Receiver<Result<()>>>,
    shutdown_done: bool,
}

impl StreamWriterState {
    fn new(stream: Arc<Stream>) -> Self {
        Self {
            stream,
            permit_fut: None,
            flush_rx: None,
            shutdown_done: false,
        }
    }

    fn poll_permit(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<OwnedSemaphorePermit>> {
        if self.stream.is_closed() {
            self.permit_fut = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream closed",
            )));
        }
        if let Ok(permit) = Arc::clone(&self.stream.write_permits).try_acquire_owned() {
            self.permit_fut = None;
            return Poll::Ready(Ok(permit));
        }
        let fut = self.permit_fut.get_or_insert_with(|| {
            Box::pin(Arc::clone(&self.stream.write_permits).acquire_owned())
        });
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                self.permit_fut = None;
                if self.stream.is_closed() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls stream closed",
                    )));
                }
                Poll::Ready(Ok(permit))
            }
            Poll::Ready(Err(_)) => {
                self.permit_fut = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anytls session closed",
                )))
            }
        }
    }

    fn poll_write_data(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.stream.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let permit = std::task::ready!(self.poll_permit(cx))?;
        if let Some(sess) = self.stream.session.upgrade() {
            sess.disable_buffering();
        }
        let n = buf.len().min(MAX_FRAME_PAYLOAD);
        let mut wire = self
            .stream
            .take_write_buf(HEADER_OVERHEAD_SIZE + n)
            .unwrap_or_else(|| BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + n));
        wire.put_u8(Command::Push as u8);
        wire.put_u32(self.stream.id);
        wire.put_u16(n as u16);
        wire.extend_from_slice(&buf[..n]);
        self.stream
            .out_tx
            .send(OutboundItem::Preframed {
                wire,
                _permit: permit,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"))?;
        Poll::Ready(Ok(n))
    }

    fn poll_write_bytes_data(
        &mut self,
        cx: &mut Context<'_>,
        slot: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        let Some(buf) = slot.as_ref() else {
            return Poll::Ready(Ok(()));
        };
        if buf.is_empty() {
            *slot = None;
            return Poll::Ready(Ok(()));
        }
        let has_headroom = buf.len() >= HEADER_OVERHEAD_SIZE
            && buf[..HEADER_OVERHEAD_SIZE].iter().all(|&b| b == 0);
        if has_headroom && buf.len() == HEADER_OVERHEAD_SIZE {
            *slot = None;
            return Poll::Ready(Ok(()));
        }
        if let Some(sess) = self.stream.session.upgrade() {
            sess.disable_buffering();
        }

        if has_headroom && buf.len() <= HEADER_OVERHEAD_SIZE + MAX_FRAME_PAYLOAD {
            let permit = std::task::ready!(self.poll_permit(cx))?;
            let mut wire = slot.take().expect("checked Some");
            let payload_len = (wire.len() - HEADER_OVERHEAD_SIZE) as u16;
            wire[0] = Command::Push as u8;
            wire[1..5].copy_from_slice(&self.stream.id.to_be_bytes());
            wire[5..7].copy_from_slice(&payload_len.to_be_bytes());
            self.stream
                .out_tx
                .send(OutboundItem::Preframed {
                    wire,
                    _permit: permit,
                })
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"))?;
            return Poll::Ready(Ok(()));
        }

        // Oversized or bare buffer: strip leading headroom once, then drain in MAX_FRAME_PAYLOAD chunks.
        {
            let buf_mut = slot.as_mut().expect("checked Some");
            if has_headroom {
                buf_mut.advance(HEADER_OVERHEAD_SIZE);
            }
        }
        loop {
            let rem = slot.as_ref().map_or(0, BytesMut::len);
            if rem == 0 {
                *slot = None;
                return Poll::Ready(Ok(()));
            }
            let permit = std::task::ready!(self.poll_permit(cx))?;
            let buf_mut = slot.as_mut().expect("checked non-empty");
            let n = buf_mut.len().min(MAX_FRAME_PAYLOAD);
            let chunk = buf_mut.split_to(n).freeze();
            if buf_mut.is_empty() {
                *slot = None;
            }
            self.stream
                .out_tx
                .send(OutboundItem::Frame {
                    frame: Frame::data(self.stream.id, chunk),
                    owner: None,
                    fin_stream: None,
                    _permit: Some(permit),
                })
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "anytls session closed"))?;
        }
    }

    fn poll_flush_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flush_rx.is_none() {
            if let Some(sess) = self.stream.session.upgrade() {
                sess.disable_buffering();
            }
            let (tx, rx) = oneshot::channel();
            if self.stream.out_tx.send(OutboundItem::Flush(tx)).is_err() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "session closed",
                )));
            }
            self.flush_rx = Some(rx);
        }
        let rx = self.flush_rx.as_mut().expect("flush_rx installed");
        let res = std::task::ready!(Pin::new(rx).poll(cx));
        self.flush_rx = None;
        Poll::Ready(match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(AnyTlsError::Io(e))) => Err(e),
            Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())),
            Err(_) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed")),
        })
    }

    fn poll_shutdown_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_done {
            self.stream.close();
            self.shutdown_done = true;
        }
        self.poll_flush_data(cx)
    }
}

pub struct StreamIo {
    writer: StreamWriterState,
}

impl Clone for StreamIo {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.writer.stream))
    }
}

impl StreamIo {
    pub fn new(stream: Arc<Stream>) -> Self {
        Self {
            writer: StreamWriterState::new(stream),
        }
    }

    pub fn id(&self) -> u32 {
        self.writer.stream.id()
    }

    pub fn close(&self) {
        self.writer.stream.close();
    }

    pub fn stream(&self) -> &Arc<Stream> {
        &self.writer.stream
    }

    pub fn try_read_socks_addr(&mut self) -> Result<Option<UotAddr>> {
        self.writer.stream.try_read_socks_addr_inner()
    }

    pub fn want_write_headroom(&self) -> usize {
        self.writer.stream.want_write_headroom()
    }

    pub fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
        self.writer.stream.take_write_buf(min_cap)
    }

    pub fn poll_write_data(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.writer.poll_write_data(cx, buf)
    }

    pub fn poll_write_bytes_data(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.writer.poll_write_bytes_data(cx, bytes)
    }

    pub fn poll_flush_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.poll_flush_data(cx)
    }

    pub fn poll_shutdown_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.poll_shutdown_data(cx)
    }

    pub fn into_split(self) -> (StreamReadHalf, StreamWriteHalf) {
        let read_stream = Arc::clone(&self.writer.stream);
        (
            StreamReadHalf {
                stream: read_stream,
            },
            StreamWriteHalf {
                writer: self.writer,
            },
        )
    }
}

impl AsyncRead for StreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.writer.stream.poll_read_inner(cx, buf)
    }
}

impl AsyncWrite for StreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_data(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_data(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_shutdown_data(cx)
    }
}

pub struct StreamReadHalf {
    stream: Arc<Stream>,
}

impl AsyncRead for StreamReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream.poll_read_inner(cx, buf)
    }
}

pub struct StreamWriteHalf {
    writer: StreamWriterState,
}

impl StreamWriteHalf {
    pub fn want_write_headroom(&self) -> usize {
        self.writer.stream.want_write_headroom()
    }

    pub fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
        self.writer.stream.take_write_buf(min_cap)
    }

    pub fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().writer.poll_write_bytes_data(cx, bytes)
    }
}

impl AsyncWrite for StreamWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().writer.poll_write_data(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().writer.poll_flush_data(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().writer.poll_shutdown_data(cx)
    }
}

struct SynWatchdogState {
    deadline: Option<Instant>,
    sleeping_until: Option<Instant>,
    task_started: bool,
}

struct SynWatchdog {
    state: StdMutex<SynWatchdogState>,
    notify: Notify,
}

impl SynWatchdog {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: StdMutex::new(SynWatchdogState {
                deadline: None,
                sleeping_until: None,
                task_started: false,
            }),
            notify: Notify::new(),
        })
    }

    #[cfg(test)]
    fn is_armed(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline
            .is_some()
    }

    fn arm(session: &Arc<Session>, deadline: Instant) {
        let mut spawn_initial = false;
        let mut wake_task = false;
        {
            let mut st = session
                .syn_watchdog
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.deadline = Some(deadline);
            if !st.task_started {
                st.task_started = true;
                st.sleeping_until = Some(deadline);
                spawn_initial = true;
            } else if st.sleeping_until.is_none_or(|until| deadline < until) {
                wake_task = true;
            }
        }
        if spawn_initial {
            let Some(handle) = session
                .runtime_handle()
                .cloned()
                .or_else(|| tokio::runtime::Handle::try_current().ok())
            else {
                return;
            };
            let weak = Arc::downgrade(session);
            let watchdog = Arc::clone(&session.syn_watchdog);
            let close_notify = Arc::clone(&session.closed_notify);
            let task = handle.spawn(Self::run(weak, watchdog, close_notify, deadline));
            session
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(task);
        } else if wake_task {
            session.syn_watchdog.notify.notify_one();
        }
    }

    fn disarm(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline = None;
    }

    async fn run(
        weak: Weak<Session>,
        watchdog: Arc<Self>,
        close_notify: Arc<Notify>,
        initial_deadline: Instant,
    ) {
        let sleep = tokio::time::sleep_until(initial_deadline);
        tokio::pin!(sleep);
        let mut current_sleep = Some(initial_deadline);

        loop {
            let wake = watchdog.notify.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();

            let closed = close_notify.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            let Some(session) = weak.upgrade() else {
                break;
            };
            if session.is_closed() {
                break;
            }
            drop(session);

            enum Step {
                Expired,
                Sleep(Instant),
                Park,
            }
            let step = {
                let mut st = watchdog
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match st.deadline {
                    Some(dl) if Instant::now() >= dl => {
                        st.deadline = None;
                        st.sleeping_until = None;
                        Step::Expired
                    }
                    Some(dl) => {
                        st.sleeping_until = Some(dl);
                        Step::Sleep(dl)
                    }
                    None => {
                        st.sleeping_until = None;
                        Step::Park
                    }
                }
            };

            match step {
                Step::Expired => {
                    if let Some(session) = weak.upgrade() {
                        tracing::warn!(
                            session_id = session.id(),
                            "[Session] No SYNACK within {:?} of open_stream - closing session",
                            SYN_WATCHDOG_TIMEOUT
                        );
                        let _ = session.close().await;
                    }
                    break;
                }
                Step::Sleep(dl) => {
                    if current_sleep != Some(dl) {
                        sleep.as_mut().reset(dl);
                        current_sleep = Some(dl);
                    }
                    tokio::select! {
                        biased;
                        () = &mut closed => break,
                        () = &mut sleep => {}
                        () = &mut wake => {}
                    }
                }
                Step::Park => {
                    tokio::select! {
                        biased;
                        () = &mut closed => break,
                        () = &mut wake => {}
                    }
                }
            }
        }
    }
}

type InboundSpawner = Arc<dyn Fn(Arc<Stream>, Weak<Session>, OwnedSemaphorePermit) + Send + Sync>;
type PoolCloseCallback = Box<dyn FnOnce() + Send + 'static>;

enum NewStreamSink {
    None,
    Channel(mpsc::Sender<Arc<Stream>>),
    Spawner {
        slots: Arc<Semaphore>,
        spawn: InboundSpawner,
    },
}

static NEXT_SESSION_ID: AtomicUsize = AtomicUsize::new(1);

pub struct Session {
    id: u64,
    seq: AtomicUsize,
    is_client: bool,
    send_padding: bool,
    padding: SharedPaddingFactory,
    reader: AsyncMutex<Option<Box<dyn AsyncRead + Send + Unpin>>>,
    writer: AsyncMutex<Option<Box<dyn AsyncWrite + Send + Unpin>>>,
    out_tx: mpsc::UnboundedSender<OutboundItem>,
    out_rx: AsyncMutex<Option<mpsc::UnboundedReceiver<OutboundItem>>>,
    write_permits: Arc<Semaphore>,
    session_rx_budget: Arc<Semaphore>,
    slab_pool: Arc<StdMutex<Vec<BytesMut>>>,
    streams: RwLock<HashMap<u32, Arc<Stream>>>,
    next_stream_id: AtomicU32,
    buffering: AtomicBool,
    initial_buf: StdMutex<Vec<u8>>,
    pkt_counter: AtomicU32,
    peer_version: AtomicU8,
    client_settings_received: AtomicBool,
    padding_update_sent: AtomicBool,
    server_settings: Option<StringMap>,
    stream_sink: NewStreamSink,
    heartbeat: Option<SessionHeartbeatConfig>,
    heart_ack_notify: Notify,
    syn_watchdog: Arc<SynWatchdog>,
    is_closed: AtomicBool,
    closed_notify: Arc<Notify>,
    pool_close_notify: StdMutex<Option<PoolCloseCallback>>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    runtime_handle: Option<tokio::runtime::Handle>,
    self_weak: StdMutex<Weak<Session>>,
}

impl Session {
    pub const STREAM_ACCEPT_QUEUE: usize = 256;

    pub fn new_client<R, W>(
        reader: R,
        writer: W,
        padding: SharedPaddingFactory,
        heartbeat: Option<SessionHeartbeatConfig>,
    ) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed) as u64,
            seq: AtomicUsize::new(0),
            is_client: true,
            send_padding: true,
            padding,
            reader: AsyncMutex::new(Some(Box::new(reader))),
            writer: AsyncMutex::new(Some(Box::new(writer))),
            out_tx,
            out_rx: AsyncMutex::new(Some(out_rx)),
            write_permits: Arc::new(Semaphore::new(QUEUED_FRAMES)),
            session_rx_budget: Arc::new(Semaphore::new(SESSION_RX_BUDGET_BYTES)),
            slab_pool: Arc::new(StdMutex::new(Vec::with_capacity(WRITE_BUF_POOL_CAP))),
            streams: RwLock::new(HashMap::new()),
            next_stream_id: AtomicU32::new(1),
            buffering: AtomicBool::new(false),
            initial_buf: StdMutex::new(Vec::new()),
            pkt_counter: AtomicU32::new(0),
            peer_version: AtomicU8::new(1),
            client_settings_received: AtomicBool::new(false),
            padding_update_sent: AtomicBool::new(false),
            server_settings: None,
            stream_sink: NewStreamSink::None,
            heartbeat,
            heart_ack_notify: Notify::new(),
            syn_watchdog: SynWatchdog::new(),
            is_closed: AtomicBool::new(false),
            closed_notify: Arc::new(Notify::new()),
            pool_close_notify: StdMutex::new(None),
            tasks: StdMutex::new(Vec::new()),
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
            self_weak: StdMutex::new(Weak::new()),
        }
    }

    pub fn new_server<R, W>(reader: R, writer: W, padding: Arc<PaddingFactory>) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed) as u64,
            seq: AtomicUsize::new(0),
            is_client: false,
            send_padding: false,
            padding: padding.into_shared(),
            reader: AsyncMutex::new(Some(Box::new(reader))),
            writer: AsyncMutex::new(Some(Box::new(writer))),
            out_tx,
            out_rx: AsyncMutex::new(Some(out_rx)),
            write_permits: Arc::new(Semaphore::new(QUEUED_FRAMES)),
            session_rx_budget: Arc::new(Semaphore::new(SESSION_RX_BUDGET_BYTES)),
            slab_pool: Arc::new(StdMutex::new(Vec::with_capacity(WRITE_BUF_POOL_CAP))),
            streams: RwLock::new(HashMap::new()),
            next_stream_id: AtomicU32::new(1),
            buffering: AtomicBool::new(false),
            initial_buf: StdMutex::new(Vec::new()),
            pkt_counter: AtomicU32::new(0),
            peer_version: AtomicU8::new(1),
            client_settings_received: AtomicBool::new(false),
            padding_update_sent: AtomicBool::new(false),
            server_settings: None,
            stream_sink: NewStreamSink::None,
            heartbeat: None,
            heart_ack_notify: Notify::new(),
            syn_watchdog: SynWatchdog::new(),
            is_closed: AtomicBool::new(false),
            closed_notify: Arc::new(Notify::new()),
            pool_close_notify: StdMutex::new(None),
            tasks: StdMutex::new(Vec::new()),
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
            self_weak: StdMutex::new(Weak::new()),
        }
    }

    pub fn new_inbound_with_spawner<S, F>(
        io: S,
        padding: Arc<PaddingFactory>,
        slots: Arc<Semaphore>,
        spawner: F,
    ) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
        F: Fn(Arc<Stream>, Weak<Session>, OwnedSemaphorePermit) + Send + Sync + 'static,
    {
        let (reader, writer) = tokio::io::split(io);
        let mut sess = Self::new_server(reader, writer, padding);
        sess.stream_sink = NewStreamSink::Spawner {
            slots,
            spawn: Arc::new(spawner),
        };
        let arc = Arc::new(sess);
        *arc.self_weak
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::downgrade(&arc);
        arc
    }

    fn attach_self(self: &Arc<Self>) {
        let mut slot = self
            .self_weak
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.strong_count() == 0 {
            *slot = Arc::downgrade(self);
        }
    }

    pub(crate) fn runtime_handle(&self) -> Option<&tokio::runtime::Handle> {
        self.runtime_handle.as_ref()
    }

    pub(crate) fn set_pool_close_notify(&self, cb: PoolCloseCallback) {
        *self
            .pool_close_notify
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cb);
        if self.is_closed() {
            self.fire_pool_close_notify();
        }
    }

    fn fire_pool_close_notify(&self) {
        let cb = self
            .pool_close_notify
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(cb) = cb {
            cb();
        }
    }

    /// Publish session closure synchronously and notify the pool / waiters.
    /// Returns `true` on the winning `false -> true` transition.
    pub(crate) fn mark_closed_sync(&self) -> bool {
        let first = !self.is_closed.swap(true, Ordering::AcqRel);
        self.write_permits.close();
        self.session_rx_budget.close();
        self.syn_watchdog.disarm();
        self.closed_notify.notify_waiters();
        self.fire_pool_close_notify();
        let tasks = {
            let mut guard = self
                .tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        let current_task = tokio::task::try_id();
        for task in tasks {
            if Some(task.id()) != current_task {
                task.abort();
            }
        }
        first
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed) as u64
    }

    pub fn set_seq(&self, seq: u64) {
        self.seq.store(seq as usize, Ordering::Relaxed);
    }

    pub fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Acquire)
    }

    pub fn set_server_settings(&mut self, settings: Option<StringMap>) {
        self.server_settings = settings;
    }

    pub fn set_stream_callback(&mut self, callback: mpsc::Sender<Arc<Stream>>) {
        self.stream_sink = NewStreamSink::Channel(callback);
    }

    pub fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::Acquire)
    }

    pub async fn wait_closed(&self) {
        let notified = self.closed_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_closed() {
            notified.await;
        }
    }

    pub fn disable_buffering(&self) {
        self.buffering.store(false, Ordering::Release);
    }

    pub async fn close(&self) -> Result<()> {
        let first = self.mark_closed_sync();
        let drained: Vec<Arc<Stream>> = {
            let mut map = self.streams.write().await;
            map.drain().map(|(_, s)| s).collect()
        };
        for stream in drained {
            stream.close_with_error(AnyTlsError::SessionClosed);
        }
        if first {
            let _ = self.reader.lock().await.take();
            if let Some(mut w) = self.writer.lock().await.take() {
                let _ = tokio::time::timeout(Duration::from_millis(50), w.shutdown()).await;
            }
        }
        self.closed_notify.notify_waiters();
        Ok(())
    }

    pub async fn start_client(self: Arc<Self>) -> Result<()> {
        self.attach_self();
        let mut settings = StringMap::new();
        settings.insert("v", "2");
        settings.insert("client", "anytls-rs/0.1.0");
        settings.insert("padding-md5", self.padding.load().md5().to_string());
        let payload = settings.to_bytes();
        {
            let mut buf = self
                .initial_buf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buf.push(Command::Settings as u8);
            buf.extend_from_slice(&0u32.to_be_bytes());
            buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            buf.extend_from_slice(&payload);
            self.buffering.store(true, Ordering::Release);
        }

        let writer_sess = Arc::clone(&self);
        let writer_task = tokio::spawn(async move {
            if writer_sess.process_stream_data().await.is_err() {
                let _ = writer_sess.close().await;
            }
        });

        let reader_sess = Arc::clone(&self);
        let reader_task = tokio::spawn(async move {
            let _ = reader_sess.recv_loop().await;
            let _ = reader_sess.close().await;
        });

        let hb_task = self.heartbeat.map(|hb| {
            let hb_sess = Arc::clone(&self);
            let hb_start = Instant::now();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval_at(hb_start + hb.interval, hb.interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        biased;
                        () = hb_sess.wait_closed() => break,
                        _ = ticker.tick() => {}
                    }
                    if hb_sess.is_closed() {
                        break;
                    }
                    let acked = hb_sess.heart_ack_notify.notified();
                    tokio::pin!(acked);
                    acked.as_mut().enable();
                    if hb_sess
                        .write_control_frame(Frame::control(Command::HeartRequest, 0))
                        .await
                        .is_err()
                    {
                        let _ = hb_sess.close().await;
                        break;
                    }
                    let timed_out = tokio::select! {
                        biased;
                        () = hb_sess.wait_closed() => break,
                        res = tokio::time::timeout(hb.timeout, acked) => res.is_err(),
                    };
                    if timed_out {
                        let _ = hb_sess.close().await;
                        break;
                    }
                }
            })
        });

        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tasks.push(writer_task);
        tasks.push(reader_task);
        if let Some(hb) = hb_task {
            tasks.push(hb);
        }
        Ok(())
    }

    pub async fn run_server(self: &Arc<Self>) {
        self.attach_self();
        let writer_sess = Arc::clone(self);
        let recv_sess = Arc::clone(self);
        tokio::select! {
            _ = writer_sess.process_stream_data() => {}
            _ = recv_sess.recv_loop() => {}
        }
    }

    fn arm_syn_watchdog_if_needed(self: &Arc<Self>, stream_id: u32) {
        if self.is_client && stream_id >= 2 && self.peer_version() >= 2 && !self.is_closed() {
            SynWatchdog::arm(self, Instant::now() + SYN_WATCHDOG_TIMEOUT);
        }
    }

    pub async fn open_stream(
        self: &Arc<Self>,
    ) -> Result<(Arc<Stream>, oneshot::Receiver<Result<()>>)> {
        self.attach_self();
        if self.is_closed() {
            return Err(AnyTlsError::SessionClosed);
        }
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let (synack_tx, synack_rx) = oneshot::channel();
        let stream = Stream::new(
            stream_id,
            Arc::downgrade(self),
            self.out_tx.clone(),
            Arc::clone(&self.write_permits),
            Arc::clone(&self.slab_pool),
            Some(synack_tx),
            None,
        );
        {
            let mut map = self.streams.write().await;
            if self.is_closed() {
                return Err(AnyTlsError::SessionClosed);
            }
            map.insert(stream_id, Arc::clone(&stream));
        }
        self.arm_syn_watchdog_if_needed(stream_id);
        if self.buffering.load(Ordering::Acquire) {
            let mut buf = self
                .initial_buf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            buf.push(Command::Syn as u8);
            buf.extend_from_slice(&stream_id.to_be_bytes());
            buf.extend_from_slice(&0u16.to_be_bytes());
        } else if self
            .out_tx
            .send(OutboundItem::Frame {
                frame: Frame::control(Command::Syn, stream_id),
                owner: None,
                fin_stream: None,
                _permit: None,
            })
            .is_err()
        {
            self.streams.write().await.remove(&stream_id);
            return Err(AnyTlsError::SessionClosed);
        }
        Ok((stream, synack_rx))
    }

    pub(crate) async fn open_stream_with_initial_frames(
        self: &Arc<Self>,
        addr_bytes: Bytes,
        payload: Option<Bytes>,
        owner_end: Option<OwnerEndCallback>,
    ) -> Result<Arc<Stream>> {
        self.attach_self();
        if self.is_closed() {
            return Err(AnyTlsError::SessionClosed);
        }
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let stream = Stream::new(
            stream_id,
            Arc::downgrade(self),
            self.out_tx.clone(),
            Arc::clone(&self.write_permits),
            Arc::clone(&self.slab_pool),
            None,
            owner_end,
        );
        {
            let mut map = self.streams.write().await;
            if self.is_closed() {
                stream.fire_owner_end(OwnerEnd::Discard);
                return Err(AnyTlsError::SessionClosed);
            }
            map.insert(stream_id, Arc::clone(&stream));
        }
        self.arm_syn_watchdog_if_needed(stream_id);

        // Coalesce Settings (if buffered) + SYN + destination (+ optional UoT request)
        // into the first wire write.
        let mut coalesced = BytesMut::with_capacity(
            HEADER_OVERHEAD_SIZE * 3 + addr_bytes.len() + payload.as_ref().map_or(0, Bytes::len),
        );
        if self.buffering.swap(false, Ordering::AcqRel) {
            let mut init = self
                .initial_buf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            coalesced.extend_from_slice(&init);
            init.clear();
        }
        coalesced.put_u8(Command::Syn as u8);
        coalesced.put_u32(stream_id);
        coalesced.put_u16(0);

        coalesced.put_u8(Command::Push as u8);
        coalesced.put_u32(stream_id);
        coalesced.put_u16(addr_bytes.len() as u16);
        coalesced.extend_from_slice(&addr_bytes);

        if let Some(extra) = payload {
            if !extra.is_empty() {
                for chunk in extra.chunks(MAX_FRAME_PAYLOAD) {
                    coalesced.put_u8(Command::Push as u8);
                    coalesced.put_u32(stream_id);
                    coalesced.put_u16(chunk.len() as u16);
                    coalesced.extend_from_slice(chunk);
                }
            }
        }

        let Ok(permit) = Arc::clone(&self.write_permits).acquire_owned().await else {
            self.streams.write().await.remove(&stream_id);
            stream.fire_owner_end(OwnerEnd::Discard);
            return Err(AnyTlsError::SessionClosed);
        };
        if self
            .out_tx
            .send(OutboundItem::Preframed {
                wire: coalesced,
                _permit: permit,
            })
            .is_err()
        {
            self.streams.write().await.remove(&stream_id);
            stream.fire_owner_end(OwnerEnd::Discard);
            return Err(AnyTlsError::SessionClosed);
        }
        Ok(stream)
    }

    pub async fn write_control_frame(&self, frame: Frame) -> Result<()> {
        if self.is_closed() {
            return Err(AnyTlsError::SessionClosed);
        }
        self.disable_buffering();
        self.out_tx
            .send(OutboundItem::Frame {
                frame,
                owner: None,
                fin_stream: None,
                _permit: None,
            })
            .map_err(|_| AnyTlsError::SessionClosed)
    }

    async fn flush_control_bounded(&self, timeout: Duration) {
        if self.is_closed() {
            return;
        }
        self.disable_buffering();
        let (tx, rx) = oneshot::channel();
        if self.out_tx.send(OutboundItem::Flush(tx)).is_ok() {
            let _ = tokio::time::timeout(timeout, rx).await;
        }
    }

    pub async fn enqueue_handshake_success(&self, stream: &Arc<Stream>) -> Result<()> {
        if self.is_closed() || stream.is_closed() {
            return Err(AnyTlsError::StreamClosed);
        }
        if self.peer_version() < 2 {
            return Ok(());
        }
        {
            let streams = self.streams.read().await;
            let is_live = streams
                .get(&stream.id())
                .is_some_and(|cur| Arc::ptr_eq(cur, stream));
            if !is_live {
                return Err(AnyTlsError::StreamClosed);
            }
        }
        self.out_tx
            .send(OutboundItem::Frame {
                frame: Frame::control(Command::SynAck, stream.id()),
                owner: Some(Arc::downgrade(stream)),
                fin_stream: None,
                _permit: None,
            })
            .map_err(|_| AnyTlsError::SessionClosed)
    }

    pub async fn handshake_success(&self, stream: &Arc<Stream>) -> Result<()> {
        self.enqueue_handshake_success(stream).await
    }

    fn log_unmatched_synack(&self, stream_id: u32) {
        let next_id = self.next_stream_id.load(Ordering::Acquire);
        if (1..next_id).contains(&stream_id) {
            tracing::debug!(
                session_id = self.id,
                "[Session] Received late SYNACK for closed stream {}",
                stream_id
            );
        } else {
            tracing::warn!(
                session_id = self.id,
                "[Session] Received SYNACK for unknown stream {}",
                stream_id
            );
        }
    }

    fn recycle_slab(&self, mut slab: BytesMut) {
        let cap = slab.capacity();
        if !(WIRE_SLAB_MIN_CAP..=WIRE_SLAB_MAX_CAP).contains(&cap) {
            return;
        }
        slab.clear();
        let mut pool = self
            .slab_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pool.len() < WRITE_BUF_POOL_CAP {
            pool.push(slab);
        }
    }

    async fn write_all_raw(
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        mut buf: &[u8],
    ) -> Result<()> {
        while !buf.is_empty() {
            let n = writer.write(buf).await?;
            if n == 0 {
                return Err(AnyTlsError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "anytls writer wrote zero bytes",
                )));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    async fn write_batch_padded(
        &self,
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        mut buffer: BytesMut,
    ) -> Result<()> {
        if !self.send_padding || self.pkt_counter.load(Ordering::Relaxed) >= self.padding.stop() {
            Self::write_all_raw(writer, &buffer).await?;
            writer.flush().await?;
            return Ok(());
        }

        let factory = self.padding.load();
        let pkt = self.pkt_counter.fetch_add(1, Ordering::SeqCst) + 1;
        if pkt >= factory.stop() {
            Self::write_all_raw(writer, &buffer).await?;
            writer.flush().await?;
            return Ok(());
        }
        let sizes = factory.generate_record_payload_sizes(pkt);
        if sizes.is_empty() {
            Self::write_all_raw(writer, &buffer).await?;
            writer.flush().await?;
            return Ok(());
        }

        for size in sizes {
            let rem = buffer.len();
            if size == CHECK_MARK {
                if rem == 0 {
                    break;
                }
                continue;
            }
            let size = size as usize;
            if rem > size {
                Self::write_all_raw(writer, &buffer[..size]).await?;
                buffer.advance(size);
            } else if rem > 0 {
                let pad_len = size.saturating_sub(rem + HEADER_OVERHEAD_SIZE);
                if pad_len > 0 {
                    buffer.reserve(HEADER_OVERHEAD_SIZE + pad_len);
                    buffer.put_u8(Command::Waste as u8);
                    buffer.put_u32(0);
                    buffer.put_u16(pad_len as u16);
                    buffer.put_bytes(0, pad_len);
                }
                Self::write_all_raw(writer, &buffer).await?;
                buffer.clear();
            } else {
                let mut waste = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + size);
                waste.put_u8(Command::Waste as u8);
                waste.put_u32(0);
                waste.put_u16(size as u16);
                waste.put_bytes(0, size);
                Self::write_all_raw(writer, &waste).await?;
            }
        }
        if !buffer.is_empty() {
            Self::write_all_raw(writer, &buffer).await?;
        }
        writer.flush().await?;
        Ok(())
    }

    pub async fn process_stream_data(&self) -> Result<()> {
        let Some(mut rx) = self.out_rx.lock().await.take() else {
            return Ok(());
        };
        let mut batch = Vec::with_capacity(32);
        let mut scratch = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);

        loop {
            let first = tokio::select! {
                biased;
                () = self.wait_closed() => break,
                item = rx.recv() => match item {
                    Some(i) => i,
                    None => break,
                },
            };
            batch.push(first);
            while batch.len() < 32 {
                match rx.try_recv() {
                    Ok(item) => batch.push(item),
                    Err(_) => break,
                }
            }

            scratch.clear();
            if !self.buffering.load(Ordering::Acquire) {
                let mut init = self
                    .initial_buf
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !init.is_empty() {
                    scratch.extend_from_slice(&init);
                    init.clear();
                }
            }

            let mut flush_waiters: Vec<oneshot::Sender<Result<()>>> = Vec::new();
            let mut fin_commits: Vec<(u32, Weak<Stream>, Arc<Stream>)> = Vec::new();
            let mut slabs_to_recycle: Vec<BytesMut> = Vec::new();
            let mut has_control = false;

            for item in batch.drain(..) {
                match item {
                    OutboundItem::Frame {
                        frame,
                        owner,
                        fin_stream,
                        _permit,
                    } => {
                        if let Some(ref weak_owner) = owner {
                            let live = self
                                .streams
                                .read()
                                .await
                                .get(&frame.stream_id)
                                .is_some_and(|cur| weak_owner.as_ptr() == Arc::as_ptr(cur));
                            if !live {
                                if let Some(fs) = fin_stream {
                                    fs.fire_owner_end(OwnerEnd::RemoteFin);
                                }
                                continue;
                            }
                        }
                        if frame.cmd != Command::Push {
                            has_control = true;
                        }
                        if let (Command::Fin, Some(weak_owner), Some(fs)) =
                            (frame.cmd, owner, fin_stream)
                        {
                            fin_commits.push((frame.stream_id, weak_owner, fs));
                        }
                        if frame.data.len() > u16::MAX as usize {
                            return Err(AnyTlsError::InvalidFrame(
                                "frame exceeds u16 payload cap".into(),
                            ));
                        }
                        scratch.reserve(HEADER_OVERHEAD_SIZE + frame.data.len());
                        scratch.put_u8(frame.cmd as u8);
                        scratch.put_u32(frame.stream_id);
                        scratch.put_u16(frame.data.len() as u16);
                        scratch.extend_from_slice(&frame.data);
                    }
                    OutboundItem::Preframed { wire, _permit } => {
                        scratch.extend_from_slice(&wire);
                        slabs_to_recycle.push(wire);
                    }
                    OutboundItem::Flush(tx) => {
                        has_control = true;
                        flush_waiters.push(tx);
                    }
                }
            }

            let write_res = if !scratch.is_empty() {
                let mut guard = self.writer.lock().await;
                let Some(writer) = guard.as_mut() else {
                    Err(AnyTlsError::SessionClosed)?;
                    unreachable!()
                };
                let payload = scratch.split();
                if has_control {
                    match tokio::time::timeout(
                        CONTROL_WRITE_TIMEOUT,
                        self.write_batch_padded(&mut **writer, payload),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(AnyTlsError::Protocol("control write deadline".into())),
                    }
                } else {
                    self.write_batch_padded(&mut **writer, payload).await
                }
            } else if !flush_waiters.is_empty() {
                let mut guard = self.writer.lock().await;
                match guard.as_mut() {
                    Some(writer) => writer.flush().await.map_err(AnyTlsError::Io),
                    None => Err(AnyTlsError::SessionClosed),
                }
            } else {
                Ok(())
            };

            for slab in slabs_to_recycle {
                self.recycle_slab(slab);
            }

            if !fin_commits.is_empty() {
                let mut map = self.streams.write().await;
                for (sid, weak_owner, fs) in fin_commits {
                    if map
                        .get(&sid)
                        .is_some_and(|cur| weak_owner.as_ptr() == Arc::as_ptr(cur))
                    {
                        map.remove(&sid);
                    }
                    if write_res.is_ok() {
                        fs.fire_owner_end(OwnerEnd::LocalFinCommitted);
                    } else {
                        fs.fire_owner_end(OwnerEnd::Discard);
                    }
                }
            }

            for tx in flush_waiters {
                let res = match &write_res {
                    Ok(()) => Ok(()),
                    Err(e) => Err(AnyTlsError::Protocol(e.to_string())),
                };
                let _ = tx.send(res);
            }

            write_res?;
        }
        Ok(())
    }

    pub async fn recv_loop(&self) -> Result<()> {
        let Some(mut reader) = self.reader.lock().await.take() else {
            return Ok(());
        };
        let mut read_buf = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
        let mut tmp = [0u8; 32 * 1024];

        loop {
            while read_buf.len() >= HEADER_OVERHEAD_SIZE {
                let cmd = Command::from(read_buf[0]);
                let stream_id =
                    u32::from_be_bytes([read_buf[1], read_buf[2], read_buf[3], read_buf[4]]);
                let data_len = u16::from_be_bytes([read_buf[5], read_buf[6]]) as usize;
                if read_buf.len() < HEADER_OVERHEAD_SIZE + data_len {
                    break;
                }
                read_buf.advance(HEADER_OVERHEAD_SIZE);
                let data = if data_len > 0 {
                    read_buf.split_to(data_len).freeze()
                } else {
                    Bytes::new()
                };
                self.handle_inbound_frame(Frame {
                    cmd,
                    stream_id,
                    data,
                })
                .await?;
            }

            let n = tokio::select! {
                biased;
                () = self.wait_closed() => break,
                res = reader.read(&mut tmp) => res?,
            };
            if n == 0 {
                break;
            }
            read_buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    async fn handle_inbound_frame(&self, frame: Frame) -> Result<()> {
        match frame.cmd {
            Command::Waste => Ok(()),
            Command::Settings => {
                if self.is_client || frame.data.is_empty() {
                    return Ok(());
                }
                let settings = StringMap::from_bytes(&frame.data);
                if settings.is_empty() {
                    return Ok(());
                }
                self.client_settings_received.store(true, Ordering::Release);
                {
                    let pad = self.padding.load();
                    if settings.get("padding-md5") != Some(pad.md5())
                        && !self.padding_update_sent.swap(true, Ordering::AcqRel)
                    {
                        self.write_control_frame(Frame::with_data(
                            Command::UpdatePaddingScheme,
                            0,
                            Bytes::copy_from_slice(pad.raw_scheme()),
                        ))
                        .await?;
                    }
                }
                if let Some(v) = settings.get("v").and_then(|s| s.parse::<u32>().ok()) {
                    if v >= 2 {
                        self.peer_version
                            .store(v.min(u32::from(u8::MAX)) as u8, Ordering::Release);
                        let mut srv = StringMap::new();
                        if let Some(extra) = &self.server_settings {
                            for (k, val) in extra.clone().into_vec() {
                                srv.insert(k, val);
                            }
                        }
                        srv.insert("v", "2");
                        self.write_control_frame(Frame::with_data(
                            Command::ServerSettings,
                            0,
                            Bytes::from(srv.to_bytes()),
                        ))
                        .await?;
                    }
                }
                Ok(())
            }
            Command::ServerSettings => {
                if self.is_client && !frame.data.is_empty() {
                    let settings = StringMap::from_bytes(&frame.data);
                    if let Some(v) = settings.get("v").and_then(|s| s.parse::<u32>().ok()) {
                        self.peer_version
                            .store(v.min(u32::from(u8::MAX)) as u8, Ordering::Release);
                    }
                }
                Ok(())
            }
            Command::UpdatePaddingScheme => {
                if self.is_client && !frame.data.is_empty() {
                    if let Ok(factory) = PaddingFactory::new(&frame.data) {
                        self.padding.store(Arc::new(factory));
                    }
                }
                Ok(())
            }
            Command::Syn => {
                if self.is_client {
                    tracing::warn!(
                        session_id = self.id,
                        "[Session] Received SYN on client side (unexpected)"
                    );
                    return Ok(());
                }
                if !frame.data.is_empty() {
                    return Err(AnyTlsError::Protocol("SYN with payload".into()));
                }
                if !self.client_settings_received.load(Ordering::Acquire) {
                    tracing::warn!(
                        session_id = self.id,
                        "[Session] SYN for stream {} before client Settings",
                        frame.stream_id
                    );
                    if self
                        .write_control_frame(Frame::with_data(
                            Command::Alert,
                            0,
                            Bytes::from_static(b"client did not send its settings"),
                        ))
                        .await
                        .is_ok()
                    {
                        self.flush_control_bounded(Duration::from_millis(250)).await;
                    }
                    let _ = self.close().await;
                    return Err(AnyTlsError::Protocol(
                        "client did not send its settings".into(),
                    ));
                }
                if frame.stream_id == 0 {
                    tracing::warn!(
                        session_id = self.id,
                        "[Session] rejecting SYN with reserved stream_id 0"
                    );
                    return Ok(());
                }

                let self_weak = Weak::clone(
                    &self
                        .self_weak
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                let stream = Stream::new(
                    frame.stream_id,
                    Weak::clone(&self_weak),
                    self.out_tx.clone(),
                    Arc::clone(&self.write_permits),
                    Arc::clone(&self.slab_pool),
                    None,
                    None,
                );

                {
                    let mut map = self.streams.write().await;
                    if self.is_closed() {
                        return Ok(());
                    }
                    if map.contains_key(&frame.stream_id) {
                        tracing::warn!(
                            session_id = self.id,
                            "[Session] duplicate SYN for live stream {} — ignored",
                            frame.stream_id
                        );
                        return Ok(());
                    }
                    if map.len() >= MAX_STREAMS_PER_SESSION {
                        drop(map);
                        tracing::warn!(
                            session_id = self.id,
                            "[Session] refusing stream {} — {} stream limit",
                            frame.stream_id,
                            MAX_STREAMS_PER_SESSION
                        );
                        self.write_control_frame(Frame::control(Command::Fin, frame.stream_id))
                            .await?;
                        return Ok(());
                    }
                    map.insert(frame.stream_id, Arc::clone(&stream));
                }

                // Non-blocking admission: a saturated handler pool refuses only this stream
                // with `Fin` so `recv_loop` never deadlocks waiting for busy handlers.
                let refused = match &self.stream_sink {
                    NewStreamSink::None => true,
                    NewStreamSink::Channel(tx) => tx.try_send(Arc::clone(&stream)).is_err(),
                    NewStreamSink::Spawner { slots, spawn } => {
                        match Arc::clone(slots).try_acquire_owned() {
                            Ok(permit) => {
                                (spawn)(Arc::clone(&stream), self_weak, permit);
                                false
                            }
                            Err(_) => true,
                        }
                    }
                };
                if refused {
                    tracing::warn!(
                        session_id = self.id,
                        "[Session] stream {} admission saturated — refusing",
                        frame.stream_id
                    );
                    {
                        let mut map = self.streams.write().await;
                        if map
                            .get(&frame.stream_id)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &stream))
                        {
                            map.remove(&frame.stream_id);
                        }
                    }
                    stream.close_from_peer_fin();
                    self.write_control_frame(Frame::control(Command::Fin, frame.stream_id))
                        .await?;
                }
                Ok(())
            }
            Command::SynAck => {
                if !self.is_client {
                    tracing::warn!(
                        session_id = self.id,
                        "[Session] Received SYNACK on server side (unexpected)"
                    );
                    return Ok(());
                }
                self.syn_watchdog.disarm();
                if frame.data.is_empty() {
                    if let Some(stream) = self.streams.read().await.get(&frame.stream_id).cloned() {
                        let res = if self.is_closed() {
                            Err(AnyTlsError::SessionClosed)
                        } else {
                            Ok(())
                        };
                        stream.notify_synack(res);
                    } else {
                        self.log_unmatched_synack(frame.stream_id);
                    }
                } else {
                    let msg = String::from_utf8_lossy(&frame.data).to_string();
                    if let Some(stream) = self.streams.write().await.remove(&frame.stream_id) {
                        stream.close_with_error(AnyTlsError::Protocol(format!(
                            "remote error: {msg}"
                        )));
                    } else {
                        self.log_unmatched_synack(frame.stream_id);
                    }
                }
                Ok(())
            }
            Command::Push => {
                if frame.data.is_empty() {
                    return Ok(());
                }
                let Some(stream) = self.streams.read().await.get(&frame.stream_id).cloned() else {
                    return Ok(());
                };
                if stream.is_closed() {
                    return Ok(());
                }
                let needed = frame.data.len() as u32;
                let closed = stream.close_waiter();
                tokio::pin!(closed);
                closed.as_mut().enable();
                if stream.is_closed() {
                    return Ok(());
                }
                let acquire = async {
                    let sb = Arc::clone(&stream.rx_budget)
                        .acquire_many_owned(needed)
                        .await?;
                    let sf = Arc::clone(&stream.rx_frames).acquire_owned().await?;
                    let sess_b = Arc::clone(&self.session_rx_budget)
                        .acquire_many_owned(needed)
                        .await?;
                    Ok::<RxPermits, AcquireError>(RxPermits {
                        _stream_bytes: sb,
                        _stream_frame: sf,
                        _session_bytes: sess_b,
                    })
                };
                let permits = tokio::select! {
                    biased;
                    () = self.wait_closed() => return Err(AnyTlsError::SessionClosed),
                    () = &mut closed => return Ok(()),
                    res = acquire => match res {
                        Ok(p) => p,
                        Err(_) => return Ok(()),
                    }
                };
                stream.push_inbound(frame.data, Some(permits));
                Ok(())
            }
            Command::Fin => {
                if !frame.data.is_empty() {
                    return Err(AnyTlsError::Protocol("FIN with payload".into()));
                }
                if let Some(stream) = self.streams.write().await.remove(&frame.stream_id) {
                    stream.close_from_peer_fin();
                }
                Ok(())
            }
            Command::Alert => {
                if frame.data.is_empty() {
                    return Ok(());
                }
                let msg = String::from_utf8_lossy(&frame.data).to_string();
                let _ = self.close().await;
                Err(AnyTlsError::Protocol(format!("Alert: {msg}")))
            }
            Command::HeartRequest => {
                if !frame.data.is_empty() {
                    return Err(AnyTlsError::Protocol("HeartRequest with payload".into()));
                }
                self.write_control_frame(Frame::control(Command::HeartResponse, frame.stream_id))
                    .await
            }
            Command::HeartResponse => {
                self.heart_ack_notify.notify_waiters();
                Ok(())
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.mark_closed_sync();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    async fn write_raw_frame<W: AsyncWrite + Unpin>(
        w: &mut W,
        cmd: Command,
        sid: u32,
        data: &[u8],
    ) {
        let mut buf = Vec::with_capacity(HEADER_OVERHEAD_SIZE + data.len());
        buf.push(cmd as u8);
        buf.extend_from_slice(&sid.to_be_bytes());
        buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
        buf.extend_from_slice(data);
        w.write_all(&buf).await.unwrap();
        w.flush().await.unwrap();
    }

    async fn read_raw_frame<R: AsyncRead + Unpin>(r: &mut R) -> (Command, u32, Vec<u8>) {
        let mut hdr = [0u8; HEADER_OVERHEAD_SIZE];
        r.read_exact(&mut hdr).await.unwrap();
        let cmd = Command::from(hdr[0]);
        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut payload).await.unwrap();
        }
        (cmd, sid, payload)
    }

    type InboundHarness = (
        Arc<Session>,
        tokio::io::DuplexStream,
        Arc<Semaphore>,
        mpsc::UnboundedReceiver<(Arc<Stream>, OwnedSemaphorePermit)>,
    );

    fn spawn_inbound_session(duplex_cap: usize, slot_cap: usize) -> InboundHarness {
        let (sess_io, peer_io) = tokio::io::duplex(duplex_cap);
        let slots = Arc::new(Semaphore::new(slot_cap));
        let (tx, rx) = mpsc::unbounded_channel();
        let sess = Session::new_inbound_with_spawner(
            sess_io,
            PaddingFactory::default(),
            Arc::clone(&slots),
            move |stream, _weak, permit| {
                let _ = tx.send((stream, permit));
            },
        );
        let runner = Arc::clone(&sess);
        tokio::spawn(async move {
            runner.run_server().await;
            let _ = runner.close().await;
        });
        (sess, peer_io, slots, rx)
    }

    async fn send_v2_settings(peer: &mut tokio::io::DuplexStream) {
        let md5 = PaddingFactory::default().md5().to_string();
        write_raw_frame(
            peer,
            Command::Settings,
            0,
            format!("v=2\npadding-md5={md5}").as_bytes(),
        )
        .await;
        let (cmd, sid, data) = read_raw_frame(peer).await;
        assert_eq!((cmd, sid), (Command::ServerSettings, 0));
        assert_eq!(StringMap::from_bytes(&data).get("v"), Some("2"));
    }

    #[tokio::test]
    async fn syn_before_client_settings_emits_alert_and_closes_session() {
        let (sess, mut peer, _slots, _rx) = spawn_inbound_session(16 * 1024, 8);
        write_raw_frame(&mut peer, Command::Syn, 1, &[]).await;

        let (cmd, sid, data) =
            tokio::time::timeout(Duration::from_secs(2), read_raw_frame(&mut peer))
                .await
                .unwrap();
        assert_eq!((cmd, sid), (Command::Alert, 0));
        assert_eq!(data, b"client did not send its settings");
        tokio::time::timeout(Duration::from_secs(2), sess.wait_closed())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn channel_mode_server_also_rejects_syn_before_settings() {
        let (sess_io, mut peer) = tokio::io::duplex(16 * 1024);
        let (r, w) = tokio::io::split(sess_io);
        let (tx, _rx) = mpsc::channel(8);
        let mut sess = Session::new_server(r, w, PaddingFactory::default());
        sess.set_stream_callback(tx);
        let sess = Arc::new(sess);
        let runner = Arc::clone(&sess);
        tokio::spawn(async move {
            runner.run_server().await;
            let _ = runner.close().await;
        });

        write_raw_frame(&mut peer, Command::Syn, 1, &[]).await;
        let (cmd, _, data) =
            tokio::time::timeout(Duration::from_secs(2), read_raw_frame(&mut peer))
                .await
                .unwrap();
        assert_eq!(cmd, Command::Alert);
        assert_eq!(data, b"client did not send its settings");
        tokio::time::timeout(Duration::from_secs(2), sess.wait_closed())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn malformed_syn_fin_and_heart_request_with_payload_fail_protocol() {
        for (bad_cmd, sid) in [
            (Command::Syn, 1),
            (Command::Fin, 1),
            (Command::HeartRequest, 0),
        ] {
            let (sess, mut peer, _slots, _rx) = spawn_inbound_session(16 * 1024, 8);
            send_v2_settings(&mut peer).await;
            write_raw_frame(&mut peer, bad_cmd, sid, b"unexpected").await;
            tokio::time::timeout(Duration::from_secs(2), sess.wait_closed())
                .await
                .unwrap_or_else(|_| panic!("{bad_cmd:?} with payload must close session"));
        }
    }

    #[tokio::test]
    async fn spawner_slot_saturation_refuses_with_fin_without_deadlocking_recv_loop() {
        let (sess, mut peer, _slots, mut rx) = spawn_inbound_session(32 * 1024, 1);
        send_v2_settings(&mut peer).await;

        // Stream 1 takes the sole spawner slot.
        write_raw_frame(&mut peer, Command::Syn, 1, &[]).await;
        let (s1, permit1) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();

        // Stream 2 arrives while slot 1 is still held: must be immediately refused with Fin
        // AND `recv_loop` must keep delivering frames for Stream 1 + HeartRequest!
        write_raw_frame(&mut peer, Command::Syn, 2, &[]).await;
        let (cmd, sid, _) = tokio::time::timeout(Duration::from_secs(2), read_raw_frame(&mut peer))
            .await
            .expect("saturated spawner must refuse with Fin rather than blocking recv_loop");
        assert_eq!((cmd, sid), (Command::Fin, 2));

        write_raw_frame(&mut peer, Command::HeartRequest, 0, &[]).await;
        let (hcmd, _, _) = tokio::time::timeout(Duration::from_secs(2), read_raw_frame(&mut peer))
            .await
            .unwrap();
        assert_eq!(hcmd, Command::HeartResponse);

        write_raw_frame(&mut peer, Command::Push, 1, b"hello-s1").await;
        let mut buf = [0u8; 8];
        s1.read_exact_data(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-s1");

        // Releasing slot 1 lets Stream 3 succeed cleanly.
        drop(permit1);
        write_raw_frame(&mut peer, Command::Syn, 3, &[]).await;
        let (s3, _permit3) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s3.id(), 3);
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn max_streams_per_session_cap_refuses_excess_syn_with_fin() {
        let (sess, mut peer, _slots, mut rx) =
            spawn_inbound_session(128 * 1024, MAX_STREAMS_PER_SESSION + 16);
        send_v2_settings(&mut peer).await;

        let mut live = Vec::with_capacity(MAX_STREAMS_PER_SESSION);
        for sid in 1..=(MAX_STREAMS_PER_SESSION as u32) {
            write_raw_frame(&mut peer, Command::Syn, sid, &[]).await;
            live.push(rx.recv().await.unwrap());
        }

        let overflow_sid = (MAX_STREAMS_PER_SESSION as u32) + 1;
        write_raw_frame(&mut peer, Command::Syn, overflow_sid, &[]).await;
        let (cmd, sid, _) = tokio::time::timeout(Duration::from_secs(2), read_raw_frame(&mut peer))
            .await
            .unwrap();
        assert_eq!((cmd, sid), (Command::Fin, overflow_sid));
        assert!(rx.try_recv().is_err());

        drop(live);
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn reserved_stream_id_zero_and_duplicate_live_syn_are_ignored_safely() {
        let (sess, mut peer, _slots, mut rx) = spawn_inbound_session(32 * 1024, 8);
        send_v2_settings(&mut peer).await;

        write_raw_frame(&mut peer, Command::Syn, 0, &[]).await;
        write_raw_frame(&mut peer, Command::Syn, 5, &[]).await;
        let (s5, _p5) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(s5.id(), 5);

        // Duplicate SYN on live stream 5 must not replace or evict s5.
        write_raw_frame(&mut peer, Command::Syn, 5, &[]).await;
        write_raw_frame(&mut peer, Command::Push, 5, b"intact").await;
        let mut out = [0u8; 6];
        s5.read_exact_data(&mut out).await.unwrap();
        assert_eq!(&out, b"intact");
        assert!(rx.try_recv().is_err());

        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn retired_stream_owner_token_cannot_fin_or_synack_recycled_sid() {
        let (sess, mut peer, _slots, mut rx) = spawn_inbound_session(32 * 1024, 8);
        send_v2_settings(&mut peer).await;

        write_raw_frame(&mut peer, Command::Syn, 9, &[]).await;
        let (gen1, _p1) = rx.recv().await.unwrap();

        // Peer retires SID 9 and immediately reopens SID 9 as gen-2.
        write_raw_frame(&mut peer, Command::Fin, 9, &[]).await;
        write_raw_frame(&mut peer, Command::Syn, 9, &[]).await;
        let (gen2, _p2) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();

        // Stale gen-1 handshake_success and close must be rejected / suppressed.
        assert!(matches!(
            sess.enqueue_handshake_success(&gen1).await,
            Err(AnyTlsError::StreamClosed)
        ));
        gen1.close();

        sess.enqueue_handshake_success(&gen2).await.unwrap();
        let (cmd, sid, _) = tokio::time::timeout(Duration::from_secs(2), read_raw_frame(&mut peer))
            .await
            .unwrap();
        assert_eq!(
            (cmd, sid),
            (Command::SynAck, 9),
            "stale gen-1 close must not emit a Fin ahead of gen-2 SynAck"
        );
        sess.close().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn syn_watchdog_closes_v2_client_session_after_3s_without_synack() {
        let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(cli_io);
        let sess = Arc::new(Session::new_client(
            r,
            w,
            PaddingFactory::default().into_shared(),
            None,
        ));
        Arc::clone(&sess).start_client().await.unwrap();

        // Stream 1 opens before ServerSettings v=2 arrives -> watchdog not armed.
        let (_s1, _ack1) = sess.open_stream().await.unwrap();
        assert!(!sess.syn_watchdog.is_armed());

        // Peer negotiates v=2.
        write_raw_frame(&mut srv_io, Command::ServerSettings, 0, b"v=2").await;
        tokio::task::yield_now().await;
        while sess.peer_version() < 2 {
            tokio::task::yield_now().await;
        }

        // Drain server read side in background without ever sending SynAck.
        tokio::spawn(async move {
            let mut sink = [0u8; 4096];
            while let Ok(n) = srv_io.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });

        // Stream 2 on v2 peer arms the 3s watchdog.
        let (_s2, mut ack2) = sess.open_stream().await.unwrap();
        assert!(sess.syn_watchdog.is_armed());

        tokio::time::advance(Duration::from_millis(2900)).await;
        tokio::task::yield_now().await;
        assert!(!sess.is_closed(), "session must remain open before 3s");

        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::time::timeout(Duration::from_secs(1), sess.wait_closed())
            .await
            .expect("watchdog must close wedged v2 session at 3s");
        assert!(matches!(
            ack2.try_recv(),
            Ok(Err(AnyTlsError::SessionClosed))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn syn_watchdog_disarms_on_inbound_synack_and_keeps_session_alive() {
        let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(cli_io);
        let sess = Arc::new(Session::new_client(
            r,
            w,
            PaddingFactory::default().into_shared(),
            None,
        ));
        Arc::clone(&sess).start_client().await.unwrap();

        write_raw_frame(&mut srv_io, Command::ServerSettings, 0, b"v=2").await;
        while sess.peer_version() < 2 {
            tokio::task::yield_now().await;
        }

        let _s1 = sess
            .open_stream_with_initial_frames(
                Bytes::from_static(&[1, 127, 0, 0, 1, 0, 80]),
                None,
                None,
            )
            .await
            .unwrap();
        let s2 = sess
            .open_stream_with_initial_frames(
                Bytes::from_static(&[1, 127, 0, 0, 1, 0, 81]),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(s2.id(), 2);
        assert!(sess.syn_watchdog.is_armed());

        write_raw_frame(&mut srv_io, Command::SynAck, 2, &[]).await;
        while sess.syn_watchdog.is_armed() {
            tokio::task::yield_now().await;
        }

        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
        assert!(
            !sess.is_closed(),
            "disarmed watchdog must not close healthy session"
        );
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn peer_fin_before_synack_wakes_synack_waiter_and_error_synack_fires_discard() {
        let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(cli_io);
        let sess = Arc::new(Session::new_client(
            r,
            w,
            PaddingFactory::default().into_shared(),
            None,
        ));
        Arc::clone(&sess).start_client().await.unwrap();

        let (_s1, ack1) = sess.open_stream().await.unwrap();
        write_raw_frame(&mut srv_io, Command::Fin, 1, &[]).await;
        let res = tokio::time::timeout(Duration::from_secs(2), ack1)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(res, Err(AnyTlsError::StreamClosed)));

        let end_seen = Arc::new(StdMutex::new(None));
        let end_clone = Arc::clone(&end_seen);
        let s2 = sess
            .open_stream_with_initial_frames(
                Bytes::from_static(&[1, 127, 0, 0, 1, 0, 80]),
                None,
                Some(Box::new(move |end| {
                    *end_clone.lock().unwrap() = Some(end);
                })),
            )
            .await
            .unwrap();
        write_raw_frame(&mut srv_io, Command::SynAck, s2.id(), b"dial refused").await;
        let mut buf = [0u8; 8];
        let err = s2.read_data(&mut buf).await.unwrap_err();
        assert!(err.to_string().contains("dial refused"), "{err}");
        assert_eq!(*end_seen.lock().unwrap(), Some(OwnerEnd::Discard));
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn unmatched_synack_on_closed_and_unknown_streams_preserves_session() {
        let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(cli_io);
        let sess = Arc::new(Session::new_client(
            r,
            w,
            PaddingFactory::default().into_shared(),
            None,
        ));
        Arc::clone(&sess).start_client().await.unwrap();

        let (s1, _ack1) = sess.open_stream().await.unwrap();
        s1.close();
        // Drain client frames so local Fin commits and removes sid=1 from `streams`.
        let mut drain = [0u8; 1024];
        let _ = srv_io.read(&mut drain).await.unwrap();

        // Late SynAck for sid=1 (debug!) and unknown sid=0 / sid=99 (warn!) must not kill session.
        write_raw_frame(&mut srv_io, Command::SynAck, 1, &[]).await;
        write_raw_frame(&mut srv_io, Command::SynAck, 0, &[]).await;
        write_raw_frame(&mut srv_io, Command::SynAck, 99, &[]).await;
        write_raw_frame(&mut srv_io, Command::HeartRequest, 0, &[]).await;

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!sess.is_closed());
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn rx_budget_and_frame_cap_park_inbound_push_until_reader_drains() {
        let (sess, mut peer, _slots, mut rx) = spawn_inbound_session(512 * 1024, 4);
        send_v2_settings(&mut peer).await;

        write_raw_frame(&mut peer, Command::Syn, 1, &[]).await;
        let (s1, _p1) = rx.recv().await.unwrap();

        // Fill `STREAM_RX_BUDGET_BYTES` (256 KiB) + one extra 32 KiB frame that must park.
        let chunk = vec![0x5Au8; 32 * 1024];
        for _ in 0..(STREAM_RX_BUDGET_BYTES / chunk.len()) {
            write_raw_frame(&mut peer, Command::Push, 1, &chunk).await;
        }
        tokio::task::yield_now().await;
        assert_eq!(s1.rx_budget.available_permits(), 0);

        write_raw_frame(&mut peer, Command::Push, 1, &chunk).await;
        tokio::task::yield_now().await;

        // Draining all 9 chunks releases permits back to full capacity cleanly.
        let mut total = 0usize;
        let expected = STREAM_RX_BUDGET_BYTES + chunk.len();
        let mut read_buf = vec![0u8; 16 * 1024];
        while total < expected {
            let n = tokio::time::timeout(Duration::from_secs(2), s1.read_data(&mut read_buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            assert!(read_buf[..n].iter().all(|&b| b == 0x5A));
            total += n;
        }
        assert_eq!(s1.rx_budget.available_permits(), STREAM_RX_BUDGET_BYTES);
        assert_eq!(s1.rx_frames.available_permits(), MAX_STREAM_PENDING_FRAMES);
        sess.close().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_timeout_closes_unresponsive_peer_and_notifies_pool_callback() {
        let (cli_io, mut srv_io) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(cli_io);
        let notified = Arc::new(AtomicUsize::new(0));
        let notified_cb = Arc::clone(&notified);
        let sess = Arc::new(Session::new_client(
            r,
            w,
            PaddingFactory::default().into_shared(),
            Some(SessionHeartbeatConfig {
                interval: Duration::from_secs(5),
                timeout: Duration::from_secs(2),
            }),
        ));
        sess.set_pool_close_notify(Box::new(move || {
            notified_cb.fetch_add(1, Ordering::SeqCst);
        }));
        Arc::clone(&sess).start_client().await.unwrap();
        tokio::task::yield_now().await;

        let (reply_once_tx, reply_once_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            // Drain initial Settings + first HeartRequest (plus any padding Waste frames),
            // answer the first HeartRequest once, then go silent for the second tick.
            let mut reply_once_tx = Some(reply_once_tx);
            loop {
                let mut hdr = [0u8; HEADER_OVERHEAD_SIZE];
                if srv_io.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let cmd = Command::from(hdr[0]);
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                let mut payload = vec![0u8; len];
                if len > 0 && srv_io.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if cmd == Command::HeartRequest {
                    if let Some(tx) = reply_once_tx.take() {
                        write_raw_frame(&mut srv_io, Command::HeartResponse, sid, &[]).await;
                        let _ = tx.send(());
                    }
                }
            }
        });

        // Tick 1 at t=5s is answered -> session stays open past t=7s.
        tokio::time::advance(Duration::from_secs(5)).await;
        reply_once_rx.await.unwrap();
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert!(
            !sess.is_closed(),
            "answered heartbeat must keep session alive"
        );

        // Tick 2 fires at t=10s and goes unanswered -> still open at t=11.9s, closed at t=12.1s.
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(1900)).await;
        tokio::task::yield_now().await;
        assert!(
            !sess.is_closed(),
            "session must remain open before 2s timeout"
        );

        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::time::timeout(Duration::from_secs(1), sess.wait_closed())
            .await
            .expect("missed HeartResponse must close session");
        assert_eq!(notified.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn padding_update_and_alert_commands_follow_wire_contract() {
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let (cr, cw) = tokio::io::split(cli_io);
        let (sr, sw) = tokio::io::split(srv_io);

        let custom_scheme = b"stop=4\n0=10-10\n1=20-20\n2=c\n3=30-30";
        let srv_pad = Arc::new(PaddingFactory::new(custom_scheme).unwrap());
        let srv_md5 = srv_pad.md5().to_string();
        let cli_pad = PaddingFactory::default().into_shared();

        let srv = Arc::new(Session::new_server(sr, sw, srv_pad));
        let srv_run = Arc::clone(&srv);
        tokio::spawn(async move {
            srv_run.run_server().await;
        });

        let cli = Arc::new(Session::new_client(cr, cw, cli_pad.clone(), None));
        Arc::clone(&cli).start_client().await.unwrap();
        let (_s1, _ack) = cli.open_stream().await.unwrap();
        cli.disable_buffering();
        cli.write_control_frame(Frame::control(Command::Waste, 0))
            .await
            .unwrap();

        // Client receives server's UpdatePaddingScheme and adopts its MD5.
        tokio::time::timeout(Duration::from_secs(2), async {
            while cli_pad.load().md5() != srv_md5 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("client must adopt server-pushed UpdatePaddingScheme");

        // Server sending Alert closes client session immediately.
        srv.write_control_frame(Frame::with_data(
            Command::Alert,
            0,
            Bytes::from_static(b"maintenance"),
        ))
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), cli.wait_closed())
            .await
            .expect("Alert frame must close recipient session");
        srv.close().await.unwrap();
    }

    #[tokio::test]
    async fn write_bytes_bare_and_oversized_buffers_split_cleanly_and_recycle_slabs() {
        let (sess_io, mut peer) = tokio::io::duplex(256 * 1024);
        let (r, w) = tokio::io::split(sess_io);
        let sess = Arc::new(Session::new_server(r, w, PaddingFactory::default()));
        let writer = Arc::clone(&sess);
        tokio::spawn(async move {
            let _ = writer.process_stream_data().await;
        });

        let (stream, _) = sess.open_stream().await.unwrap();
        let _ = read_raw_frame(&mut peer).await; // SYN
        let mut io = StreamIo::new(Arc::clone(&stream));

        // 1. Bare buffer (no 7-byte zero headroom) -> split fallback preserves all bytes.
        let bare_payload = vec![0x33u8; 1024];
        let mut slot = Some(BytesMut::from(bare_payload.as_slice()));
        std::future::poll_fn(|cx| io.poll_write_bytes_data(cx, &mut slot))
            .await
            .unwrap();
        assert!(slot.is_none());
        let (cmd, sid, got) = read_raw_frame(&mut peer).await;
        assert_eq!((cmd, sid), (Command::Push, stream.id()));
        assert_eq!(got, bare_payload);

        // 2. Headroom-prefixed slab in `[WIRE_SLAB_MIN_CAP..=WIRE_SLAB_MAX_CAP]` recycles into pool.
        let mut slab = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
        slab.put_bytes(0, HEADER_OVERHEAD_SIZE);
        slab.extend_from_slice(&[0x77u8; 2048]);
        let mut slot = Some(slab);
        std::future::poll_fn(|cx| io.poll_write_bytes_data(cx, &mut slot))
            .await
            .unwrap();
        let (_, _, got2) = read_raw_frame(&mut peer).await;
        assert_eq!(got2, vec![0x77u8; 2048]);
        assert!(
            io.take_write_buf(WIRE_SLAB_MIN_CAP).is_some(),
            "64 KiB wire slab must recycle back to StreamIo::take_write_buf"
        );

        // 3. Oversized buffer (> MAX_FRAME_PAYLOAD) splits into 2 frames cleanly.
        let huge_len = MAX_FRAME_PAYLOAD + 500;
        let mut huge = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + huge_len);
        huge.put_bytes(0, HEADER_OVERHEAD_SIZE);
        huge.extend_from_slice(&vec![0x99u8; huge_len]);
        let mut slot = Some(huge);
        std::future::poll_fn(|cx| io.poll_write_bytes_data(cx, &mut slot))
            .await
            .unwrap();
        let (_, _, f1) = read_raw_frame(&mut peer).await;
        let (_, _, f2) = read_raw_frame(&mut peer).await;
        assert_eq!(f1.len(), MAX_FRAME_PAYLOAD);
        assert_eq!(f2.len(), 500);
        assert!(f1.iter().chain(&f2).all(|&b| b == 0x99));

        sess.close().await.unwrap();
    }
}
