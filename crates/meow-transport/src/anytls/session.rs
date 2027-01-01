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
//!    - Inbound `Command::Push` charges lock-free atomic counters (`rx_pending_bytes`,
//!      `rx_pending_frames`, and session-wide `SessionRxGate::pending_bytes`); charges stay
//!      attached to queued chunks until whole-chunk consumption or stream `Drop`.
//!      `Stream::poll_read_inner` detaches `Bytes` handles under `rx_state` in O(1) and runs
//!      payload `memcpy` plus slab refcount drops outside the lock to avoid Linux futex
//!      contention against `recv_loop`.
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
    mpsc, oneshot, Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, RwLock, Semaphore,
};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::anytls::padding::{PaddingFactory, SharedPaddingFactory, CHECK_MARK};
use crate::anytls::uot::{parse_socks_addr_prefix, UotAddr};
use crate::anytls::{AnyTlsError, Command, Frame, Result, StringMap, HEADER_OVERHEAD_SIZE};

pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024 - HEADER_OVERHEAD_SIZE;
const MAX_WIRE_FRAME_LEN: usize = HEADER_OVERHEAD_SIZE + (u16::MAX as usize);
const QUEUED_FRAMES: usize = 16;
const WIRE_SLAB_MIN_CAP: usize = MAX_FRAME_PAYLOAD + HEADER_OVERHEAD_SIZE;
const WIRE_SLAB_MAX_CAP: usize = 2 * WIRE_SLAB_MIN_CAP;
const WRITE_BUF_POOL_CAP: usize = QUEUED_FRAMES;
const IDLE_WRITE_BUF_POOL_CAP: usize = 2;
const SCRATCH_RETAIN_CAP: usize = 4 * WIRE_SLAB_MIN_CAP;
const RECV_TLS_RECORD_CAP: usize = 16 * 1024;
// 80 KiB (`5 x 16 KiB` TLS records) fits a full `64 KiB` (`meow` `65,536 B` or `sing-box`
// `65,542 B`) frame plus ~16 KiB TLS record headroom, phase-locking arbitrary client padding
// offsets into `<= 16 KiB` while `7` spare slabs cover the 256 KiB stream RX window + reader
// without steady-state allocator churn (`<= 640 KiB` active, trimmed to `0` after 250ms idle).
const RECV_SLAB_CAP: usize = 5 * RECV_TLS_RECORD_CAP;
const RECV_SPARE_SLABS: usize = 7;
const IDLE_SLAB_TRIM_DELAY: Duration = Duration::from_millis(250);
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
        tx_stream: Option<Arc<Stream>>,
        permit: Option<OwnedSemaphorePermit>,
    },
    Preframed {
        wire: BytesMut,
        is_control: bool,
        tx_stream: Option<Arc<Stream>>,
        permit: OwnedSemaphorePermit,
    },
    Flush {
        tx: oneshot::Sender<Result<()>>,
        is_control: bool,
    },
}

enum LiveWrite {
    Frame(Frame),
    Wire(BytesMut),
}

struct SessionRxGate {
    pending_bytes: AtomicUsize,
    waiters: AtomicUsize,
    closed: AtomicBool,
    notify: Notify,
}

impl SessionRxGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            pending_bytes: AtomicUsize::new(0),
            waiters: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }
}

struct RxWaiterGuard<'a>(&'a SessionRxGate);

impl Drop for RxWaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.waiters.fetch_sub(1, Ordering::Release);
    }
}

struct StreamRxState {
    chunks: VecDeque<(Bytes, u32)>,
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
    tx_unflushed: AtomicUsize,
    rx_pending_bytes: AtomicUsize,
    rx_pending_frames: AtomicUsize,
    rx_gate: Arc<SessionRxGate>,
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
        session_weak: Weak<Session>,
        session: &Session,
        synack_tx: Option<oneshot::Sender<Result<()>>>,
        owner_end: Option<OwnerEndCallback>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            session: session_weak,
            out_tx: session.out_tx.clone(),
            write_permits: Arc::clone(&session.write_permits),
            slab_pool: Arc::clone(&session.slab_pool),
            tx_unflushed: AtomicUsize::new(0),
            rx_pending_bytes: AtomicUsize::new(0),
            rx_pending_frames: AtomicUsize::new(0),
            rx_gate: Arc::clone(&session.rx_gate),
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

    fn release_rx_charge(&self, bytes: usize, frames: usize) {
        if bytes == 0 && frames == 0 {
            return;
        }
        if bytes > 0 {
            self.rx_pending_bytes.fetch_sub(bytes, Ordering::Relaxed);
            self.rx_gate
                .pending_bytes
                .fetch_sub(bytes, Ordering::Release);
        }
        if frames > 0 {
            self.rx_pending_frames.fetch_sub(frames, Ordering::Release);
        }
        std::sync::atomic::fence(Ordering::SeqCst);
        if self.rx_gate.waiters.load(Ordering::Relaxed) > 0 {
            self.rx_gate.notify.notify_one();
        }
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
                tx_stream: None,
                permit: None,
            })
            .is_ok();
        if !send_ok {
            self.fire_owner_end(OwnerEnd::Discard);
        }
    }

    fn poll_read_inner(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let mut budget = buf.remaining();
        if budget == 0 {
            return Poll::Ready(Ok(()));
        }
        const DETACH_CAP: usize = 8;
        let mut detached: [Option<Bytes>; DETACH_CAP] = Default::default();
        let mut detached_len = 0usize;
        let mut released_bytes = 0usize;
        let mut released_frames = 0usize;
        let mut replaced_waker: Option<Waker> = None;
        let outcome = {
            let mut st = self
                .rx_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while budget > 0 && detached_len < DETACH_CAP {
                let Some((front, _)) = st.chunks.front_mut() else {
                    break;
                };
                if front.is_empty() {
                    if let Some((_, charged)) = st.chunks.pop_front() {
                        if charged > 0 {
                            released_bytes += charged as usize;
                            released_frames += 1;
                        }
                    }
                    continue;
                }
                if front.len() <= budget {
                    let (chunk, charged) = st.chunks.pop_front().expect("front checked");
                    budget -= chunk.len();
                    if charged > 0 {
                        released_bytes += charged as usize;
                        released_frames += 1;
                    }
                    detached[detached_len] = Some(chunk);
                } else {
                    let piece = front.split_to(budget);
                    budget = 0;
                    detached[detached_len] = Some(piece);
                }
                detached_len += 1;
            }
            if detached_len > 0 {
                None
            } else if let Some(err) = st.err.as_ref() {
                Some(Poll::Ready(Err(io::Error::other(err.clone()))))
            } else if st.eof || self.is_closed() {
                Some(Poll::Ready(Ok(())))
            } else {
                if !st.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                    replaced_waker = st.waker.replace(cx.waker().clone());
                }
                Some(Poll::Pending)
            }
        };
        drop(replaced_waker);
        for chunk in &mut detached[..detached_len] {
            if let Some(bytes) = chunk.take() {
                buf.put_slice(&bytes);
            }
        }
        self.release_rx_charge(released_bytes, released_frames);
        outcome.unwrap_or(Poll::Ready(Ok(())))
    }

    fn try_read_socks_addr_inner(&self) -> Result<Option<UotAddr>> {
        let mut released_bytes = 0usize;
        let mut released_frames = 0usize;
        let res = {
            let mut st = self
                .rx_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while st.chunks.front().is_some_and(|(b, _)| b.is_empty()) {
                if let Some((_, charged)) = st.chunks.pop_front() {
                    if charged > 0 {
                        released_bytes += charged as usize;
                        released_frames += 1;
                    }
                }
            }
            match st.chunks.front() {
                None => Ok(None),
                Some((front, _)) => match parse_socks_addr_prefix(front)? {
                    None => Ok(None),
                    Some((addr, consumed)) => {
                        let (front_mut, _) = st.chunks.front_mut().expect("front checked");
                        front_mut.advance(consumed);
                        if front_mut.is_empty() {
                            if let Some((_, charged)) = st.chunks.pop_front() {
                                if charged > 0 {
                                    released_bytes += charged as usize;
                                    released_frames += 1;
                                }
                            }
                        }
                        Ok(Some(addr))
                    }
                },
            }
        };
        self.release_rx_charge(released_bytes, released_frames);
        res
    }

    /// Enqueue an already-charged inbound `Push` payload. When `wake_now` is `false`,
    /// returns `true` so `recv_loop` wakes the reader once the current in-memory
    /// `read_buf` burst for this stream finishes decoding.
    fn push_inbound(&self, data: Bytes, charged: u32, wake_now: bool) -> bool {
        if data.is_empty() || self.is_closed() {
            if charged > 0 {
                self.release_rx_charge(charged as usize, 1);
            }
            return false;
        }
        let mut rejected = false;
        let waker = {
            let mut st = self
                .rx_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.eof {
                rejected = true;
                None
            } else {
                st.chunks.push_back((data, charged));
                if wake_now {
                    st.waker.take()
                } else {
                    None
                }
            }
        };
        if rejected {
            if charged > 0 {
                self.release_rx_charge(charged as usize, 1);
            }
            return false;
        }
        if let Some(w) = waker {
            w.wake();
        }
        !wake_now
    }

    fn notify_readable(&self) {
        let waker = self
            .rx_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .waker
            .take();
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
            let permit = match Arc::clone(&self.write_permits).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    let closed = self.close_waiter();
                    tokio::pin!(closed);
                    closed.as_mut().enable();
                    if self.is_closed() {
                        return Err(AnyTlsError::StreamClosed);
                    }
                    tokio::select! {
                        biased;
                        () = &mut closed => return Err(AnyTlsError::StreamClosed),
                        res = Arc::clone(&self.write_permits).acquire_owned() => {
                            res.map_err(|_| AnyTlsError::SessionClosed)?
                        }
                    }
                }
            };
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
                    tx_stream: None,
                    permit: Some(permit),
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
        if self
            .out_tx
            .send(OutboundItem::Flush {
                tx,
                is_control: false,
            })
            .is_err()
        {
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

impl Drop for Stream {
    fn drop(&mut self) {
        let st = self
            .rx_state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut bytes = 0usize;
        let mut frames = 0usize;
        for (_, charged) in st.chunks.drain(..) {
            if charged > 0 {
                bytes += charged as usize;
                frames += 1;
            }
        }
        self.release_rx_charge(bytes, frames);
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

type PermitFut = Pin<Box<dyn Future<Output = io::Result<OwnedSemaphorePermit>> + Send + Sync>>;

struct StreamWriterState {
    stream: Arc<Stream>,
    permit_fut: Option<PermitFut>,
    flush_rx: Option<oneshot::Receiver<Result<()>>>,
    has_unflushed_write: bool,
    buffering_cleared: bool,
    shutdown_done: bool,
}

impl StreamWriterState {
    fn new(stream: Arc<Stream>) -> Self {
        Self {
            stream,
            permit_fut: None,
            flush_rx: None,
            has_unflushed_write: false,
            buffering_cleared: false,
            shutdown_done: false,
        }
    }

    fn ensure_buffering_disabled(&mut self) {
        if !self.buffering_cleared {
            if let Some(sess) = self.stream.session.upgrade() {
                sess.disable_buffering();
            }
            self.buffering_cleared = true;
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
        let stream = Arc::clone(&self.stream);
        let fut = self.permit_fut.get_or_insert_with(|| {
            Box::pin(async move {
                let closed = stream.close_waiter();
                tokio::pin!(closed);
                closed.as_mut().enable();
                if stream.is_closed() {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls stream closed",
                    ));
                }
                tokio::select! {
                    biased;
                    () = &mut closed => Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "anytls stream closed",
                    )),
                    res = Arc::clone(&stream.write_permits).acquire_owned() => match res {
                        Ok(permit) if !stream.is_closed() => Ok(permit),
                        Ok(_) => Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "anytls stream closed",
                        )),
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "anytls session closed",
                        )),
                    },
                }
            })
        });
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.permit_fut = None;
                Poll::Ready(res)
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
        self.ensure_buffering_disabled();
        let n = buf.len().min(MAX_FRAME_PAYLOAD);
        let mut wire = self
            .stream
            .take_write_buf(HEADER_OVERHEAD_SIZE + n)
            .unwrap_or_else(|| BytesMut::with_capacity(WIRE_SLAB_MIN_CAP));
        wire.put_u8(Command::Push as u8);
        wire.put_u32(self.stream.id);
        wire.put_u16(n as u16);
        wire.extend_from_slice(&buf[..n]);
        self.stream.tx_unflushed.fetch_add(1, Ordering::AcqRel);
        if self
            .stream
            .out_tx
            .send(OutboundItem::Preframed {
                wire,
                is_control: false,
                tx_stream: Some(Arc::clone(&self.stream)),
                permit,
            })
            .is_err()
        {
            self.stream.tx_unflushed.fetch_sub(1, Ordering::AcqRel);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            )));
        }
        self.has_unflushed_write = true;
        self.flush_rx = None;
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
        self.ensure_buffering_disabled();

        if has_headroom && buf.len() <= HEADER_OVERHEAD_SIZE + MAX_FRAME_PAYLOAD {
            let permit = std::task::ready!(self.poll_permit(cx))?;
            let mut wire = slot.take().expect("checked Some");
            let payload_len = (wire.len() - HEADER_OVERHEAD_SIZE) as u16;
            wire[0] = Command::Push as u8;
            wire[1..5].copy_from_slice(&self.stream.id.to_be_bytes());
            wire[5..7].copy_from_slice(&payload_len.to_be_bytes());
            self.stream.tx_unflushed.fetch_add(1, Ordering::AcqRel);
            if self
                .stream
                .out_tx
                .send(OutboundItem::Preframed {
                    wire,
                    is_control: false,
                    tx_stream: Some(Arc::clone(&self.stream)),
                    permit,
                })
                .is_err()
            {
                self.stream.tx_unflushed.fetch_sub(1, Ordering::AcqRel);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anytls session closed",
                )));
            }
            self.has_unflushed_write = true;
            self.flush_rx = None;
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
            self.stream.tx_unflushed.fetch_add(1, Ordering::AcqRel);
            if self
                .stream
                .out_tx
                .send(OutboundItem::Frame {
                    frame: Frame::data(self.stream.id, chunk),
                    owner: None,
                    fin_stream: None,
                    tx_stream: Some(Arc::clone(&self.stream)),
                    permit: Some(permit),
                })
                .is_err()
            {
                self.stream.tx_unflushed.fetch_sub(1, Ordering::AcqRel);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "anytls session closed",
                )));
            }
            self.has_unflushed_write = true;
            self.flush_rx = None;
        }
    }

    fn poll_flush_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flush_rx.is_none() {
            if self.has_unflushed_write
                && !self.stream.is_closed()
                && self.stream.tx_unflushed.load(Ordering::Acquire) == 0
            {
                self.has_unflushed_write = false;
                return Poll::Ready(Ok(()));
            }
            self.ensure_buffering_disabled();
            let (tx, rx) = oneshot::channel();
            if self
                .stream
                .out_tx
                .send(OutboundItem::Flush {
                    tx,
                    is_control: false,
                })
                .is_err()
            {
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
            Ok(Ok(())) => {
                self.has_unflushed_write = false;
                Ok(())
            }
            Ok(Err(AnyTlsError::Io(e))) => Err(e),
            Ok(Err(e)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())),
            Err(_) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "session closed")),
        })
    }

    fn poll_shutdown_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_done {
            self.stream.close();
            self.has_unflushed_write = false;
            self.flush_rx = None;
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
    rx_gate: Arc<SessionRxGate>,
    slab_pool: Arc<StdMutex<Vec<BytesMut>>>,
    streams: RwLock<HashMap<u32, Arc<Stream>>>,
    next_stream_id: AtomicU32,
    buffering: AtomicBool,
    has_initial_buf: AtomicBool,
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
            rx_gate: SessionRxGate::new(),
            slab_pool: Arc::new(StdMutex::new(Vec::with_capacity(WRITE_BUF_POOL_CAP))),
            streams: RwLock::new(HashMap::new()),
            next_stream_id: AtomicU32::new(1),
            buffering: AtomicBool::new(false),
            has_initial_buf: AtomicBool::new(false),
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
            rx_gate: SessionRxGate::new(),
            slab_pool: Arc::new(StdMutex::new(Vec::with_capacity(WRITE_BUF_POOL_CAP))),
            streams: RwLock::new(HashMap::new()),
            next_stream_id: AtomicU32::new(1),
            buffering: AtomicBool::new(false),
            has_initial_buf: AtomicBool::new(false),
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

    pub(crate) fn trim_write_pool_to(&self, max_keep: usize) {
        let excess = {
            let mut pool = self
                .slab_pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if max_keep == 0 {
                std::mem::take(&mut *pool)
            } else if pool.len() > max_keep {
                pool.split_off(max_keep)
            } else {
                Vec::new()
            }
        };
        drop(excess);
        if !self.has_initial_buf.load(Ordering::Acquire) {
            let mut init = self
                .initial_buf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if init.is_empty() {
                init.shrink_to_fit();
            }
        }
    }

    pub(crate) fn trim_idle_pool_return(&self) {
        self.trim_write_pool_to(IDLE_WRITE_BUF_POOL_CAP);
    }

    pub(crate) fn trim_idle_buffers(&self) {
        self.trim_write_pool_to(0);
    }

    fn has_pooled_write_slabs(&self) -> bool {
        !self
            .slab_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }

    #[cfg(test)]
    pub(crate) fn pooled_write_slab_count(&self) -> usize {
        self.slab_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Publish session closure synchronously and notify the pool / waiters.
    /// Returns `true` on the winning `false -> true` transition.
    pub(crate) fn mark_closed_sync(&self) -> bool {
        let first = !self.is_closed.swap(true, Ordering::AcqRel);
        self.write_permits.close();
        self.rx_gate.closed.store(true, Ordering::Release);
        self.rx_gate.notify.notify_waiters();
        self.syn_watchdog.disarm();
        self.trim_idle_buffers();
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
        if self.buffering.load(Ordering::Acquire) {
            let _guard = self
                .initial_buf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.buffering.store(false, Ordering::Release);
        }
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
            self.has_initial_buf.store(true, Ordering::Release);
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
        let stream = Stream::new(stream_id, Arc::downgrade(self), self, Some(synack_tx), None);
        {
            let mut map = self.streams.write().await;
            if self.is_closed() {
                return Err(AnyTlsError::SessionClosed);
            }
            map.insert(stream_id, Arc::clone(&stream));
        }
        self.arm_syn_watchdog_if_needed(stream_id);
        let buffered = if self.buffering.load(Ordering::Acquire) {
            let mut buf = self
                .initial_buf
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.buffering.load(Ordering::Acquire) {
                buf.push(Command::Syn as u8);
                buf.extend_from_slice(&stream_id.to_be_bytes());
                buf.extend_from_slice(&0u16.to_be_bytes());
                self.has_initial_buf.store(true, Ordering::Release);
                true
            } else {
                false
            }
        } else {
            false
        };
        if !buffered
            && self
                .out_tx
                .send(OutboundItem::Frame {
                    frame: Frame::control(Command::Syn, stream_id),
                    owner: None,
                    fin_stream: None,
                    tx_stream: None,
                    permit: None,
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
        let stream = Stream::new(stream_id, Arc::downgrade(self), self, None, owner_end);
        {
            let mut map = self.streams.write().await;
            if self.is_closed() {
                stream.fire_owner_end(OwnerEnd::Discard);
                return Err(AnyTlsError::SessionClosed);
            }
            map.insert(stream_id, Arc::clone(&stream));
        }
        self.arm_syn_watchdog_if_needed(stream_id);
        self.disable_buffering();

        // Coalesce SYN + destination (+ optional UoT request) into one wire item;
        // `process_stream_data` prepends any buffered `Settings` ahead of the first FIFO item.
        let mut coalesced = BytesMut::with_capacity(
            HEADER_OVERHEAD_SIZE * 2 + addr_bytes.len() + payload.as_ref().map_or(0, Bytes::len),
        );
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
        stream.tx_unflushed.fetch_add(1, Ordering::AcqRel);
        if self
            .out_tx
            .send(OutboundItem::Preframed {
                wire: coalesced,
                is_control: true,
                tx_stream: Some(Arc::clone(&stream)),
                permit,
            })
            .is_err()
        {
            stream.tx_unflushed.fetch_sub(1, Ordering::AcqRel);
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
                tx_stream: None,
                permit: None,
            })
            .map_err(|_| AnyTlsError::SessionClosed)
    }

    async fn flush_control_bounded(&self, timeout: Duration) {
        if self.is_closed() {
            return;
        }
        self.disable_buffering();
        let (tx, rx) = oneshot::channel();
        if self
            .out_tx
            .send(OutboundItem::Flush {
                tx,
                is_control: true,
            })
            .is_ok()
        {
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
                tx_stream: None,
                permit: None,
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

    /// Reclaim uniquely-owned wire slabs (including the final sibling slice of a
    /// shared 64 KiB relay slab once earlier slices in `items` drop) before
    /// permits release, so woken writers immediately hit a warm `slab_pool`.
    fn recycle_live_slabs(&self, items: &mut Vec<LiveWrite>) {
        let mut reclaimed: Vec<BytesMut> = Vec::new();
        for item in items.drain(..) {
            if let LiveWrite::Wire(mut slab) = item {
                slab.clear();
                if slab.try_reclaim(WIRE_SLAB_MIN_CAP)
                    && (WIRE_SLAB_MIN_CAP..=WIRE_SLAB_MAX_CAP).contains(&slab.capacity())
                {
                    reclaimed.push(slab);
                }
            }
        }
        if reclaimed.is_empty() {
            return;
        }
        let mut pool = self
            .slab_pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for slab in reclaimed {
            if pool.len() >= WRITE_BUF_POOL_CAP {
                break;
            }
            pool.push(slab);
        }
    }

    async fn write_all_raw(
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        mut buf: &[u8],
        control_deadline: bool,
    ) -> Result<()> {
        while !buf.is_empty() {
            let n = if control_deadline {
                match tokio::time::timeout(CONTROL_WRITE_TIMEOUT, writer.write(buf)).await {
                    Ok(res) => res?,
                    Err(_) => return Err(AnyTlsError::Protocol("control write deadline".into())),
                }
            } else {
                writer.write(buf).await?
            };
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

    async fn flush_raw(
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        control_deadline: bool,
    ) -> Result<()> {
        if control_deadline {
            match tokio::time::timeout(CONTROL_WRITE_TIMEOUT, writer.flush()).await {
                Ok(res) => res.map_err(AnyTlsError::Io),
                Err(_) => Err(AnyTlsError::Protocol("control write deadline".into())),
            }
        } else {
            writer.flush().await.map_err(AnyTlsError::Io)
        }
    }

    /// Pad only the leading prefix covering `sizes` (`pad_budget` bytes) in `scratch` and
    /// stream any unpadded bulk tail directly via `write_unpadded_batch`, keeping wire
    /// record splits byte-identical without coalescing `16 x 64 KiB` batches into `scratch`.
    async fn write_padded_batch(
        &self,
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        init_prefix: &[u8],
        items: &[LiveWrite],
        scratch: &mut BytesMut,
        control_deadline: bool,
    ) -> Result<()> {
        let factory = self.padding.load();
        let stop = factory.stop();
        let pkt = self.pkt_counter.fetch_add(1, Ordering::SeqCst) + 1;
        if pkt >= stop {
            let res = Self::write_unpadded_batch(
                writer,
                init_prefix,
                items,
                scratch,
                control_deadline,
                true,
            )
            .await;
            *scratch = BytesMut::new();
            return res;
        }
        let sizes = factory.generate_record_payload_sizes(pkt);
        if sizes.is_empty() {
            let res = Self::write_unpadded_batch(
                writer,
                init_prefix,
                items,
                scratch,
                control_deadline,
                true,
            )
            .await;
            if pkt + 1 >= stop {
                *scratch = BytesMut::new();
            }
            return res;
        }

        let pad_budget: usize = sizes
            .iter()
            .copied()
            .filter(|&s| s > 0)
            .map(|s| s as usize)
            .sum();
        let mut prefix_len = init_prefix.len();
        let mut split_idx = 0usize;
        while prefix_len <= pad_budget && split_idx < items.len() {
            prefix_len += match &items[split_idx] {
                LiveWrite::Wire(wire) => wire.len(),
                LiveWrite::Frame(frame) => HEADER_OVERHEAD_SIZE + frame.data.len(),
            };
            split_idx += 1;
        }

        scratch.clear();
        if scratch.capacity() < prefix_len {
            *scratch = BytesMut::new();
            scratch.reserve(prefix_len);
        }
        scratch.extend_from_slice(init_prefix);
        for item in &items[..split_idx] {
            match item {
                LiveWrite::Wire(wire) => scratch.extend_from_slice(wire),
                LiveWrite::Frame(frame) => {
                    scratch.put_u8(frame.cmd as u8);
                    scratch.put_u32(frame.stream_id);
                    scratch.put_u16(frame.data.len() as u16);
                    scratch.extend_from_slice(&frame.data);
                }
            }
        }

        let mut pos = 0usize;
        for size in sizes {
            let rem = scratch.len() - pos;
            if size == CHECK_MARK {
                if rem == 0 {
                    break;
                }
                continue;
            }
            let size = size as usize;
            if rem > size {
                Self::write_all_raw(writer, &scratch[pos..pos + size], control_deadline).await?;
                pos += size;
            } else if rem > 0 {
                let pad_len = size.saturating_sub(rem + HEADER_OVERHEAD_SIZE);
                if pad_len > 0 {
                    scratch.reserve(HEADER_OVERHEAD_SIZE + pad_len);
                    scratch.put_u8(Command::Waste as u8);
                    scratch.put_u32(0);
                    scratch.put_u16(pad_len as u16);
                    scratch.put_bytes(0, pad_len);
                }
                Self::write_all_raw(writer, &scratch[pos..], control_deadline).await?;
                pos = scratch.len();
            } else {
                scratch.clear();
                pos = 0;
                scratch.reserve(HEADER_OVERHEAD_SIZE + size);
                scratch.put_u8(Command::Waste as u8);
                scratch.put_u32(0);
                scratch.put_u16(size as u16);
                scratch.put_bytes(0, size);
                Self::write_all_raw(writer, scratch, control_deadline).await?;
                scratch.clear();
            }
        }
        if pos < scratch.len() {
            Self::write_all_raw(writer, &scratch[pos..], control_deadline).await?;
        }
        scratch.clear();

        if split_idx < items.len() {
            Self::write_unpadded_batch(
                writer,
                &[],
                &items[split_idx..],
                scratch,
                control_deadline,
                true,
            )
            .await?;
        } else {
            Self::flush_raw(writer, control_deadline).await?;
        }
        if pkt + 1 >= stop || scratch.capacity() > SCRATCH_RETAIN_CAP {
            *scratch = BytesMut::new();
        }
        Ok(())
    }

    #[inline]
    fn is_aligned_bulk_wire(buf: &[u8]) -> bool {
        if buf.len() < 2 * RECV_TLS_RECORD_CAP {
            return false;
        }
        let tail = buf.len() % RECV_TLS_RECORD_CAP;
        tail == 0 || tail >= RECV_TLS_RECORD_CAP / 2
    }

    async fn push_coalesced(
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        scratch: &mut BytesMut,
        mut src: &[u8],
        control_deadline: bool,
    ) -> Result<()> {
        while !src.is_empty() {
            if scratch.is_empty() && src.len() >= WIRE_SLAB_MIN_CAP {
                let aligned = (src.len() / WIRE_SLAB_MIN_CAP) * WIRE_SLAB_MIN_CAP;
                Self::write_all_raw(writer, &src[..aligned], control_deadline).await?;
                src = &src[aligned..];
                continue;
            }
            if scratch.capacity() < WIRE_SLAB_MIN_CAP {
                let mut grown = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
                grown.extend_from_slice(scratch);
                *scratch = grown;
            }
            let room = WIRE_SLAB_MIN_CAP - scratch.len();
            let take = src.len().min(room);
            scratch.extend_from_slice(&src[..take]);
            src = &src[take..];
            if scratch.len() == WIRE_SLAB_MIN_CAP {
                Self::write_all_raw(writer, scratch, control_deadline).await?;
                scratch.clear();
            }
        }
        Ok(())
    }

    async fn write_unpadded_batch(
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        init_prefix: &[u8],
        items: &[LiveWrite],
        scratch: &mut BytesMut,
        control_deadline: bool,
        should_flush: bool,
    ) -> Result<()> {
        scratch.clear();
        if init_prefix.is_empty() {
            if let [LiveWrite::Wire(wire)] = items {
                Self::write_all_raw(writer, wire, control_deadline).await?;
                if should_flush {
                    Self::flush_raw(writer, control_deadline).await?;
                }
                return Ok(());
            }
        } else {
            Self::push_coalesced(writer, scratch, init_prefix, control_deadline).await?;
        }

        for item in items {
            match item {
                LiveWrite::Wire(wire) if Self::is_aligned_bulk_wire(wire) => {
                    if !scratch.is_empty() {
                        Self::write_all_raw(writer, scratch, control_deadline).await?;
                        scratch.clear();
                    }
                    Self::write_all_raw(writer, wire, control_deadline).await?;
                }
                LiveWrite::Wire(wire) => {
                    Self::push_coalesced(writer, scratch, wire, control_deadline).await?;
                }
                LiveWrite::Frame(frame) => {
                    let mut hdr = [0u8; HEADER_OVERHEAD_SIZE];
                    hdr[0] = frame.cmd as u8;
                    hdr[1..5].copy_from_slice(&frame.stream_id.to_be_bytes());
                    hdr[5..7].copy_from_slice(&(frame.data.len() as u16).to_be_bytes());
                    Self::push_coalesced(writer, scratch, &hdr, control_deadline).await?;
                    Self::push_coalesced(writer, scratch, &frame.data, control_deadline).await?;
                }
            }
        }
        if !scratch.is_empty() {
            Self::write_all_raw(writer, scratch, control_deadline).await?;
            scratch.clear();
        }
        if scratch.capacity() > SCRATCH_RETAIN_CAP {
            *scratch = BytesMut::new();
        }
        if should_flush {
            Self::flush_raw(writer, control_deadline).await?;
        }
        Ok(())
    }

    pub async fn process_stream_data(&self) -> Result<()> {
        let Some(mut rx) = self.out_rx.lock().await.take() else {
            return Ok(());
        };
        let res = self.process_stream_data_inner(&mut rx).await;
        rx.close();
        while let Ok(item) = rx.try_recv() {
            if let OutboundItem::Frame {
                fin_stream: Some(fs),
                ..
            } = item
            {
                fs.fire_owner_end(OwnerEnd::Discard);
            }
        }
        res
    }

    async fn process_stream_data_inner(
        &self,
        rx: &mut mpsc::UnboundedReceiver<OutboundItem>,
    ) -> Result<()> {
        let mut batch = Vec::with_capacity(32);
        let mut live_items: Vec<LiveWrite> = Vec::with_capacity(32);
        let mut permits: Vec<OwnedSemaphorePermit> = Vec::with_capacity(32);
        let mut unflushed_tx: Vec<(Arc<Stream>, usize)> = Vec::with_capacity(8);
        let mut scratch = BytesMut::new();
        let mut init_prefix: Vec<u8> = Vec::new();
        let mut dirty_flush = false;
        let mut idle_timer = IdleSlabTimer::new();

        loop {
            let first = tokio::select! {
                biased;
                () = self.wait_closed() => return Ok(()),
                item = std::future::poll_fn(|cx| {
                    if let Poll::Ready(item) = rx.poll_recv(cx) {
                        idle_timer.note_activity();
                        return Poll::Ready(item);
                    }
                    let scratch_has_cap = scratch.capacity() > 0;
                    if idle_timer.poll_expired(cx, || scratch_has_cap || self.has_pooled_write_slabs()) {
                        scratch = BytesMut::new();
                        self.trim_idle_buffers();
                    }
                    Poll::Pending
                }) => match item {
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

            init_prefix.clear();
            if self.has_initial_buf.load(Ordering::Acquire)
                && !self.buffering.load(Ordering::Acquire)
            {
                let mut init = self
                    .initial_buf
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !self.buffering.load(Ordering::Acquire) && !init.is_empty() {
                    init_prefix.extend_from_slice(&init);
                    init.clear();
                    self.has_initial_buf.store(false, Ordering::Release);
                }
            }

            let mut flush_waiters: Vec<oneshot::Sender<Result<()>>> = Vec::new();
            let mut fin_commits: Vec<(u32, Weak<Stream>, Arc<Stream>)> = Vec::new();
            let mut has_control = !init_prefix.is_empty();

            for item in batch.drain(..) {
                match item {
                    OutboundItem::Frame {
                        frame,
                        owner,
                        fin_stream,
                        tx_stream,
                        permit,
                    } => {
                        if let Some(s) = tx_stream {
                            if let Some((_, count)) = unflushed_tx
                                .last_mut()
                                .filter(|(ls, _)| Arc::ptr_eq(ls, &s))
                            {
                                *count += 1;
                            } else {
                                unflushed_tx.push((s, 1));
                            }
                        }
                        if let Some(p) = permit {
                            permits.push(p);
                        }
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
                        live_items.push(LiveWrite::Frame(frame));
                    }
                    OutboundItem::Preframed {
                        wire,
                        is_control,
                        tx_stream,
                        permit,
                    } => {
                        if let Some(s) = tx_stream {
                            if let Some((_, count)) = unflushed_tx
                                .last_mut()
                                .filter(|(ls, _)| Arc::ptr_eq(ls, &s))
                            {
                                *count += 1;
                            } else {
                                unflushed_tx.push((s, 1));
                            }
                        }
                        if is_control {
                            has_control = true;
                        }
                        permits.push(permit);
                        live_items.push(LiveWrite::Wire(wire));
                    }
                    OutboundItem::Flush { tx, is_control } => {
                        if !tx.is_closed() {
                            if is_control {
                                has_control = true;
                            }
                            flush_waiters.push(tx);
                        }
                    }
                }
            }

            let use_padding =
                self.send_padding && self.pkt_counter.load(Ordering::Relaxed) < self.padding.stop();
            let must_flush = has_control || !fin_commits.is_empty() || !flush_waiters.is_empty();
            let has_wire_bytes = !init_prefix.is_empty() || !live_items.is_empty();
            let mut did_flush = false;

            let write_res = if has_wire_bytes {
                let mut guard = self.writer.lock().await;
                let Some(writer) = guard.as_mut() else {
                    return Err(AnyTlsError::SessionClosed);
                };
                if use_padding {
                    dirty_flush = false;
                    let res = self
                        .write_padded_batch(
                            &mut **writer,
                            &init_prefix,
                            &live_items,
                            &mut scratch,
                            has_control,
                        )
                        .await;
                    did_flush = res.is_ok();
                    res
                } else {
                    let mut res = Self::write_unpadded_batch(
                        &mut **writer,
                        &init_prefix,
                        &live_items,
                        &mut scratch,
                        has_control,
                        false,
                    )
                    .await;
                    if res.is_ok() {
                        if must_flush || rx.is_empty() {
                            res = Self::flush_raw(&mut **writer, has_control).await;
                            if res.is_ok() {
                                dirty_flush = false;
                                did_flush = true;
                            }
                        } else {
                            dirty_flush = true;
                        }
                    }
                    res
                }
            } else if must_flush || (dirty_flush && rx.is_empty()) {
                let mut guard = self.writer.lock().await;
                match guard.as_mut() {
                    Some(writer) => {
                        let res = Self::flush_raw(&mut **writer, has_control).await;
                        if res.is_ok() {
                            dirty_flush = false;
                            did_flush = true;
                        }
                        res
                    }
                    None => Err(AnyTlsError::SessionClosed),
                }
            } else {
                Ok(())
            };

            if write_res.is_ok() {
                self.recycle_live_slabs(&mut live_items);
                if did_flush {
                    for (stream, count) in unflushed_tx.drain(..) {
                        stream.tx_unflushed.fetch_sub(count, Ordering::Release);
                    }
                }
            } else {
                live_items.clear();
                unflushed_tx.clear();
            }
            permits.clear();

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

        if dirty_flush && !self.is_closed() {
            let mut guard = self.writer.lock().await;
            if let Some(writer) = guard.as_mut() {
                writer.flush().await?;
                for (stream, count) in unflushed_tx.drain(..) {
                    stream.tx_unflushed.fetch_sub(count, Ordering::Release);
                }
            }
        }
        Ok(())
    }

    pub async fn recv_loop(&self) -> Result<()> {
        let Some(mut reader) = self.reader.lock().await.take() else {
            return Ok(());
        };
        let mut read_buf = BytesMut::with_capacity(RECV_SLAB_CAP);
        let mut spare_slabs: Vec<BytesMut> = Vec::with_capacity(RECV_SPARE_SLABS);
        let mut last_push: Option<(u32, Arc<Stream>)> = None;
        let mut deferred_wake: Option<Arc<Stream>> = None;
        let mut idle_timer = IdleSlabTimer::new();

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
                if cmd == Command::Push {
                    if deferred_wake.as_ref().is_some_and(|s| s.id != stream_id) {
                        if let Some(prev) = deferred_wake.take() {
                            prev.notify_readable();
                        }
                    }
                    if data.is_empty() {
                        continue;
                    }
                    let cached = last_push
                        .as_ref()
                        .filter(|(id, s)| *id == stream_id && !s.is_closed())
                        .map(|(_, s)| Arc::clone(s));
                    let stream = match cached {
                        Some(s) => s,
                        None => {
                            if let Some(prev) = deferred_wake.take() {
                                prev.notify_readable();
                            }
                            let found = self.streams.read().await.get(&stream_id).cloned();
                            match found.filter(|s| !s.is_closed()) {
                                Some(s) => {
                                    last_push = Some((stream_id, Arc::clone(&s)));
                                    s
                                }
                                None => {
                                    last_push = None;
                                    continue;
                                }
                            }
                        }
                    };
                    let more_same_stream_ready = read_buf.len() >= HEADER_OVERHEAD_SIZE
                        && Command::from(read_buf[0]) == Command::Push
                        && u32::from_be_bytes([read_buf[1], read_buf[2], read_buf[3], read_buf[4]])
                            == stream_id
                        && read_buf.len()
                            >= HEADER_OVERHEAD_SIZE
                                + u16::from_be_bytes([read_buf[5], read_buf[6]]) as usize;
                    let len = data.len();
                    if self.try_charge_rx(&stream, len) {
                        if stream.push_inbound(data, len as u32, !more_same_stream_ready) {
                            deferred_wake = Some(stream);
                        } else {
                            deferred_wake = None;
                        }
                    } else {
                        if let Some(prev) = deferred_wake.take() {
                            prev.notify_readable();
                        }
                        self.deliver_inbound_push_slow(&stream, data).await?;
                    }
                } else {
                    if let Some(prev) = deferred_wake.take() {
                        prev.notify_readable();
                    }
                    if cmd != Command::Waste {
                        last_push = None;
                    }
                    self.handle_inbound_frame(Frame {
                        cmd,
                        stream_id,
                        data,
                    })
                    .await?;
                }
            }
            if let Some(prev) = deferred_wake.take() {
                prev.notify_readable();
            }

            prepare_recv_buf(&mut read_buf, &mut spare_slabs);
            debug_assert!(read_buf.capacity() > read_buf.len());
            let n = {
                let read_fut = reader.read_buf(&mut read_buf);
                tokio::pin!(read_fut);
                tokio::select! {
                    biased;
                    () = self.wait_closed() => break,
                    res = std::future::poll_fn(|cx| {
                        if let Poll::Ready(res) = read_fut.as_mut().poll(cx) {
                            idle_timer.note_activity();
                            return Poll::Ready(res);
                        }
                        let has_spares = !spare_slabs.is_empty();
                        if idle_timer.poll_expired(cx, || has_spares) {
                            spare_slabs.clear();
                            spare_slabs.shrink_to_fit();
                        }
                        Poll::Pending
                    }) => res?,
                }
            };
            if n == 0 {
                break;
            }
        }
        Ok(())
    }

    fn try_charge_rx(&self, stream: &Stream, len: usize) -> bool {
        let sb = stream.rx_pending_bytes.load(Ordering::Acquire);
        let sf = stream.rx_pending_frames.load(Ordering::Acquire);
        let sess_b = self.rx_gate.pending_bytes.load(Ordering::Acquire);
        if sb + len <= STREAM_RX_BUDGET_BYTES
            && sf < MAX_STREAM_PENDING_FRAMES
            && sess_b + len <= SESSION_RX_BUDGET_BYTES
        {
            stream.rx_pending_bytes.fetch_add(len, Ordering::Relaxed);
            stream.rx_pending_frames.fetch_add(1, Ordering::Relaxed);
            self.rx_gate.pending_bytes.fetch_add(len, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    async fn deliver_inbound_push_slow(&self, stream: &Arc<Stream>, data: Bytes) -> Result<()> {
        if stream.is_closed() {
            return Ok(());
        }
        let len = data.len();
        self.rx_gate.waiters.fetch_add(1, Ordering::Relaxed);
        let _guard = RxWaiterGuard(&self.rx_gate);
        loop {
            let space = self.rx_gate.notify.notified();
            tokio::pin!(space);
            space.as_mut().enable();

            let stream_closed = stream.close_waiter();
            tokio::pin!(stream_closed);
            stream_closed.as_mut().enable();

            std::sync::atomic::fence(Ordering::SeqCst);
            if self.is_closed() || self.rx_gate.closed.load(Ordering::Acquire) {
                return Err(AnyTlsError::SessionClosed);
            }
            if stream.is_closed() {
                return Ok(());
            }
            if self.try_charge_rx(stream, len) {
                drop(_guard);
                let _ = stream.push_inbound(data, len as u32, true);
                return Ok(());
            }
            tokio::select! {
                biased;
                () = self.wait_closed() => return Err(AnyTlsError::SessionClosed),
                () = &mut stream_closed => return Ok(()),
                () = &mut space => {}
            }
        }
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
                let stream =
                    Stream::new(frame.stream_id, Weak::clone(&self_weak), self, None, None);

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
                let len = frame.data.len();
                if self.try_charge_rx(&stream, len) {
                    let _ = stream.push_inbound(frame.data, len as u32, true);
                    Ok(())
                } else {
                    self.deliver_inbound_push_slow(&stream, frame.data).await
                }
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

/// Reusable lazy-sliding idle timer so microsecond inter-frame `Poll::Pending`
/// gaps during bulk relay never allocate a `Sleep` or churn Tokio's timer wheel.
struct IdleSlabTimer {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    armed: bool,
    saw_activity: bool,
    last_active: Option<Instant>,
}

impl IdleSlabTimer {
    const fn new() -> Self {
        Self {
            sleep: None,
            armed: false,
            saw_activity: false,
            last_active: None,
        }
    }

    #[inline]
    fn note_activity(&mut self) {
        if self.armed {
            self.saw_activity = true;
        }
    }

    fn poll_expired(&mut self, cx: &mut Context<'_>, mut has_cache: impl FnMut() -> bool) -> bool {
        if !self.armed {
            if !has_cache() {
                return false;
            }
            let now = Instant::now();
            self.last_active = Some(now);
            self.saw_activity = false;
            self.armed = true;
            let deadline = now + IDLE_SLAB_TRIM_DELAY;
            match self.sleep.as_mut() {
                Some(s) => s.as_mut().reset(deadline),
                None => self.sleep = Some(Box::pin(tokio::time::sleep_until(deadline))),
            }
        } else if self.saw_activity {
            self.last_active = Some(Instant::now());
            self.saw_activity = false;
        }

        let sleep = self.sleep.as_mut().expect("armed initializes sleep");
        loop {
            if sleep.as_mut().poll(cx).is_pending() {
                return false;
            }
            if !has_cache() {
                self.armed = false;
                return false;
            }
            let now = Instant::now();
            let deadline = self
                .last_active
                .map_or(now, |last| last + IDLE_SLAB_TRIM_DELAY);
            if now >= deadline {
                self.armed = false;
                return true;
            }
            sleep.as_mut().reset(deadline);
        }
    }
}

fn park_recv_slab(spare: &mut Vec<BytesMut>, slab: BytesMut) {
    if slab.capacity() == 0 {
        return;
    }
    if spare.len() < RECV_SPARE_SLABS {
        spare.push(slab);
    } else {
        spare.rotate_left(1);
        *spare.last_mut().expect("RECV_SPARE_SLABS > 0") = slab;
    }
}

fn prepare_recv_buf(buf: &mut BytesMut, spare: &mut Vec<BytesMut>) {
    let len = buf.len();
    if len == 0 {
        if buf.try_reclaim(RECV_SLAB_CAP) || buf.capacity() >= MAX_WIRE_FRAME_LEN {
            return;
        }
        for slot in spare.iter_mut() {
            if slot.try_reclaim(RECV_SLAB_CAP) {
                std::mem::swap(buf, slot);
                return;
            }
        }
        let old = std::mem::replace(buf, BytesMut::with_capacity(RECV_SLAB_CAP));
        park_recv_slab(spare, old);
        return;
    }

    let required_total = if len >= HEADER_OVERHEAD_SIZE {
        (HEADER_OVERHEAD_SIZE + u16::from_be_bytes([buf[5], buf[6]]) as usize).max(len + 1)
    } else {
        len + WIRE_SLAB_MIN_CAP
    };
    // Keep at least one full 16 KiB TLS record of spare space so BoringSSL bulk reads
    // never issue 14-byte runt `SSL_read`s after decoding 32 KiB peer frames.
    let min_read_cap = (len + RECV_TLS_RECORD_CAP).min(RECV_SLAB_CAP);
    let target_cap = required_total.max(min_read_cap);
    if buf.capacity() >= target_cap
        || (buf.try_reclaim(target_cap.max(RECV_SLAB_CAP)) && buf.capacity() >= target_cap)
    {
        return;
    }
    if target_cap <= RECV_SLAB_CAP {
        for slot in spare.iter_mut() {
            if slot.try_reclaim(RECV_SLAB_CAP) {
                debug_assert!(slot.is_empty());
                slot.extend_from_slice(buf);
                buf.clear();
                std::mem::swap(buf, slot);
                return;
            }
        }
        let mut fresh = BytesMut::with_capacity(RECV_SLAB_CAP);
        fresh.extend_from_slice(buf);
        buf.clear();
        let old = std::mem::replace(buf, fresh);
        park_recv_slab(spare, old);
        return;
    }
    buf.reserve(target_cap - len);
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
        assert_eq!(
            s1.rx_pending_bytes.load(Ordering::Acquire),
            STREAM_RX_BUDGET_BYTES
        );

        write_raw_frame(&mut peer, Command::Push, 1, &chunk).await;
        tokio::task::yield_now().await;

        // Draining all 9 chunks releases pending byte/frame charges back to zero cleanly.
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
        assert_eq!(s1.rx_pending_bytes.load(Ordering::Acquire), 0);
        assert_eq!(s1.rx_pending_frames.load(Ordering::Acquire), 0);
        assert_eq!(sess.rx_gate.pending_bytes.load(Ordering::Acquire), 0);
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

        // 4. Four 16 KiB slices carved from one 64 KiB slab reclaim back to 64 KiB.
        let mut shared = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
        for tag in [0x11u8, 0x22, 0x33, 0x44] {
            let rem_cap = shared.capacity();
            let slice_len = 16 * 1024;
            let mut piece = if rem_cap >= 2 * slice_len {
                shared.put_bytes(0, HEADER_OVERHEAD_SIZE);
                shared.put_bytes(tag, slice_len - HEADER_OVERHEAD_SIZE);
                shared.split_to(slice_len)
            } else {
                let mut tail = std::mem::take(&mut shared);
                tail.put_bytes(0, HEADER_OVERHEAD_SIZE);
                tail.put_bytes(tag, slice_len - HEADER_OVERHEAD_SIZE);
                tail
            };
            let mut piece_slot = Some(std::mem::take(&mut piece));
            std::future::poll_fn(|cx| io.poll_write_bytes_data(cx, &mut piece_slot))
                .await
                .unwrap();
            let (_, _, got_piece) = read_raw_frame(&mut peer).await;
            assert_eq!(got_piece.len(), slice_len - HEADER_OVERHEAD_SIZE);
            assert!(got_piece.iter().all(|&b| b == tag));
        }
        std::future::poll_fn(|cx| io.poll_flush_data(cx))
            .await
            .unwrap();
        assert!(
            io.take_write_buf(WIRE_SLAB_MIN_CAP).is_some(),
            "final 16 KiB slice of a 64 KiB slab must reclaim full 64 KiB into slab_pool"
        );

        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn write_after_pending_flush_invalidates_stale_flush_waiter() {
        struct GateFlushWriter {
            inner: tokio::io::WriteHalf<tokio::io::DuplexStream>,
            completed: Arc<AtomicUsize>,
            allowed: Arc<AtomicUsize>,
            parked_waker: Arc<StdMutex<Option<Waker>>>,
            entered: Arc<Notify>,
        }
        impl AsyncWrite for GateFlushWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let done = self.completed.load(Ordering::Acquire);
                if done >= self.allowed.load(Ordering::Acquire) {
                    *self.parked_waker.lock().unwrap() = Some(cx.waker().clone());
                    self.entered.notify_one();
                    return Poll::Pending;
                }
                std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
                self.completed.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (sess_io, mut peer) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(sess_io);
        let completed = Arc::new(AtomicUsize::new(0));
        let allowed = Arc::new(AtomicUsize::new(1));
        let parked_waker = Arc::new(StdMutex::new(None));
        let entered = Arc::new(Notify::new());
        let sess = Arc::new(Session::new_server(
            r,
            GateFlushWriter {
                inner: w,
                completed: Arc::clone(&completed),
                allowed: Arc::clone(&allowed),
                parked_waker: Arc::clone(&parked_waker),
                entered: Arc::clone(&entered),
            },
            PaddingFactory::default(),
        ));
        let writer = Arc::clone(&sess);
        tokio::spawn(async move {
            let _ = writer.process_stream_data().await;
        });

        let (stream, _) = sess.open_stream().await.unwrap();
        let (cmd1, _, _) = read_raw_frame(&mut peer).await;
        assert_eq!(cmd1, Command::Syn);
        while completed.load(Ordering::Acquire) < 1 {
            tokio::task::yield_now().await;
        }
        let mut io = StreamIo::new(Arc::clone(&stream));

        // 1. Start Flush #1 and wait until `process_stream_data` parks inside `poll_flush`.
        let wait1 = entered.notified();
        tokio::pin!(wait1);
        wait1.as_mut().enable();
        std::future::poll_fn(|cx| {
            assert!(io.poll_flush_data(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        wait1.await;

        // 2. Write new data after Flush #1 started; this must invalidate `io`'s `flush_rx`.
        std::future::poll_fn(|cx| io.poll_write_data(cx, b"after-flush"))
            .await
            .unwrap();

        // 3. Allow ONLY Flush #1 to complete (`completed -> 2`); `process_stream_data` then
        // writes `b"after-flush"` and parks on its batch flush (`done == 2 >= allowed == 2`).
        let wait2 = entered.notified();
        tokio::pin!(wait2);
        wait2.as_mut().enable();
        allowed.store(2, Ordering::Release);
        if let Some(w) = parked_waker.lock().unwrap().take() {
            w.wake();
        }
        wait2.await;
        std::future::poll_fn(|cx| {
            assert!(
                io.poll_flush_data(cx).is_pending(),
                "second flush must wait for Flush #2 behind the new write, not reuse Flush #1"
            );
            Poll::Ready(())
        })
        .await;

        // 4. Unblock remaining flushes -> `poll_flush_data` resolves cleanly.
        allowed.store(usize::MAX, Ordering::Release);
        if let Some(w) = parked_waker.lock().unwrap().take() {
            w.wake();
        }
        std::future::poll_fn(|cx| io.poll_flush_data(cx))
            .await
            .unwrap();

        let (cmd2, _, payload) = read_raw_frame(&mut peer).await;
        assert_eq!(cmd2, Command::Push);
        assert_eq!(payload, b"after-flush");
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn recv_loop_reclaims_slabs_handles_u16_max_frame_and_coalesces_reads() {
        let (sess, mut peer, _slots, mut rx) = spawn_inbound_session(256 * 1024, 4);
        send_v2_settings(&mut peer).await;

        write_raw_frame(&mut peer, Command::Syn, 1, &[]).await;
        let (s1, _p1) = rx.recv().await.unwrap();
        let mut io = StreamIo::new(Arc::clone(&s1));

        for b in [b"part-a-".as_slice(), b"part-b-", b"part-c"] {
            write_raw_frame(&mut peer, Command::Push, 1, b).await;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut coalesced = [0u8; 64];
        let n = io.read(&mut coalesced).await.unwrap();
        assert_eq!(&coalesced[..n], b"part-a-part-b-part-c");

        let max_frame: Vec<u8> = (0..usize::from(u16::MAX))
            .map(|i| (i % 251) as u8)
            .collect();
        let expected = max_frame.clone();
        let writer = tokio::spawn(async move {
            write_raw_frame(&mut peer, Command::Push, 1, &max_frame).await;
            peer
        });
        let mut got = vec![0u8; usize::from(u16::MAX)];
        io.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        let _peer = writer.await.unwrap();
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn dropping_unread_stream_releases_session_rx_gate_and_unblocks_sibling_push() {
        let stream_count = SESSION_RX_BUDGET_BYTES / STREAM_RX_BUDGET_BYTES;
        let (sess, mut peer, _slots, mut rx) = spawn_inbound_session(6 * 1024 * 1024, 32);
        send_v2_settings(&mut peer).await;

        let chunk = vec![0x42u8; 32 * 1024];
        let frames_per_stream = STREAM_RX_BUDGET_BYTES / chunk.len();
        let mut held = Vec::with_capacity(stream_count);
        for sid in 1..=(stream_count as u32) {
            write_raw_frame(&mut peer, Command::Syn, sid, &[]).await;
            let pair = rx.recv().await.unwrap();
            for _ in 0..frames_per_stream {
                write_raw_frame(&mut peer, Command::Push, sid, &chunk).await;
            }
            held.push(pair);
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while sess.rx_gate.pending_bytes.load(Ordering::Acquire) < SESSION_RX_BUDGET_BYTES {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("session rx budget must saturate across unread streams");

        let sibling_sid = (stream_count as u32) + 1;
        write_raw_frame(&mut peer, Command::Syn, sibling_sid, &[]).await;
        let (sibling, _sibling_permit) = rx.recv().await.unwrap();

        let sibling_chunk = vec![0xA5u8; 32 * 1024];
        write_raw_frame(&mut peer, Command::Push, sibling_sid, &sibling_chunk).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while sess.rx_gate.waiters.load(Ordering::Acquire) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("recv_loop must park in deliver_inbound_push_slow on saturated session budget");

        // Close and drop one unread stream; committing its Fin removes it from `Session::streams`
        // so `Drop for Stream` releases its 256 KiB charge and wakes the parked sibling Push.
        let (s1, p1) = held.remove(0);
        s1.close();
        drop(s1);
        drop(p1);
        let (cmd, fin_sid, _) =
            tokio::time::timeout(Duration::from_secs(2), read_raw_frame(&mut peer))
                .await
                .unwrap();
        assert_eq!((cmd, fin_sid), (Command::Fin, 1));

        let mut got = vec![0u8; sibling_chunk.len()];
        tokio::time::timeout(Duration::from_secs(2), sibling.read_exact_data(&mut got))
            .await
            .expect("dropping unread stream must wake sibling Push waiter")
            .unwrap();
        assert_eq!(got, sibling_chunk);
        assert_eq!(sess.rx_gate.waiters.load(Ordering::Acquire), 0);

        drop(sibling);
        for (s, p) in held {
            s.close();
            drop(s);
            drop(p);
            let _ = read_raw_frame(&mut peer).await;
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while sess.rx_gate.pending_bytes.load(Ordering::Acquire) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all pending rx bytes must return to zero after stream drops");
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn poll_write_data_sub_64k_warms_and_reuses_wire_slab_pool() {
        let (sess_io, mut peer) = tokio::io::duplex(256 * 1024);
        let (r, w) = tokio::io::split(sess_io);
        let sess = Arc::new(Session::new_server(r, w, PaddingFactory::default()));
        let writer = Arc::clone(&sess);
        tokio::spawn(async move {
            let _ = writer.process_stream_data().await;
        });

        let (stream, _) = sess.open_stream().await.unwrap();
        let _ = read_raw_frame(&mut peer).await;
        let mut io = StreamIo::new(Arc::clone(&stream));

        let payload = vec![0x5Cu8; 16 * 1024];
        let n = std::future::poll_fn(|cx| io.poll_write_data(cx, &payload))
            .await
            .unwrap();
        assert_eq!(n, payload.len());
        std::future::poll_fn(|cx| io.poll_flush_data(cx))
            .await
            .unwrap();
        let (cmd, sid, got) = read_raw_frame(&mut peer).await;
        assert_eq!((cmd, sid), (Command::Push, stream.id()));
        assert_eq!(got, payload);
        assert!(
            io.take_write_buf(WIRE_SLAB_MIN_CAP).is_some(),
            "sub-64 KiB poll_write_data must allocate WIRE_SLAB_MIN_CAP so recycle_live_slabs warms slab_pool"
        );
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn padded_client_batch_matches_reference_wire_and_bounds_scratch_capacity() {
        struct RecordWriter(Vec<Vec<u8>>);
        impl AsyncWrite for RecordWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let scheme = b"stop=3\n1=200-200\n2=120-120,c,300-300";
        let pad = Arc::new(PaddingFactory::new(scheme).unwrap()).into_shared();
        let (a, _b) = tokio::io::duplex(1024);
        let (r, w) = tokio::io::split(a);
        let sess = Session::new_client(r, w, pad, None);

        // Packet 1: 55 B init_prefix + 16 x 64 KiB Wire slabs (~1 MiB burst).
        let init_prefix = vec![0xAAu8; 55];
        let mut items = Vec::with_capacity(16);
        let mut expected = init_prefix.clone();
        for i in 0..16u8 {
            let mut slab = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
            slab.put_u8(Command::Push as u8);
            slab.put_u32(1);
            slab.put_u16(MAX_FRAME_PAYLOAD as u16);
            slab.put_bytes(i.wrapping_add(1), MAX_FRAME_PAYLOAD);
            expected.extend_from_slice(&slab);
            items.push(LiveWrite::Wire(slab));
        }

        let mut rec1 = RecordWriter(Vec::new());
        let mut scratch = BytesMut::new();
        sess.write_padded_batch(&mut rec1, &init_prefix, &items, &mut scratch, true)
            .await
            .unwrap();
        assert_eq!(
            rec1.0[0].len(),
            200,
            "leading padded record must keep exact scheme size"
        );
        assert!(
            scratch.capacity() <= WIRE_SLAB_MIN_CAP + init_prefix.len(),
            "padded scratch must never coalesce 1 MiB multi-slab batch: cap={}",
            scratch.capacity()
        );
        let flat1: Vec<u8> = rec1.0.into_iter().flatten().collect();
        assert_eq!(flat1, expected);

        // Packet 2: short control frame (< 120 B) with CHECK_MARK (`c`) stops after Waste pad.
        let short_items = vec![LiveWrite::Frame(Frame::with_data(
            Command::Push,
            1,
            Bytes::from_static(b"hello"),
        ))];
        let mut rec2 = RecordWriter(Vec::new());
        sess.write_padded_batch(&mut rec2, &[], &short_items, &mut scratch, true)
            .await
            .unwrap();
        assert_eq!(
            rec2.0.len(),
            1,
            "CHECK_MARK must stop after first padded record when rem == 0"
        );
        assert_eq!(rec2.0[0].len(), 120);
        assert_eq!(
            scratch.capacity(),
            0,
            "scratch must release once pkt + 1 >= stop"
        );
    }

    #[test]
    fn prepare_recv_buf_eliminates_runt_reads_on_32k_mihomo_frames() {
        const MIHOMO_PAYLOAD: usize = 32 * 1024;
        const MIHOMO_WIRE: usize = HEADER_OVERHEAD_SIZE + MIHOMO_PAYLOAD;
        const TLS_BULK_FILL: usize = 4 * RECV_TLS_RECORD_CAP;

        let mut wire = Vec::with_capacity(32 * MIHOMO_WIRE);
        for i in 0..32u8 {
            wire.push(Command::Push as u8);
            wire.extend_from_slice(&1u32.to_be_bytes());
            wire.extend_from_slice(&(MIHOMO_PAYLOAD as u16).to_be_bytes());
            wire.extend(std::iter::repeat_n(i, MIHOMO_PAYLOAD));
        }

        let mut read_buf = BytesMut::with_capacity(RECV_SLAB_CAP);
        let mut spare = Vec::with_capacity(RECV_SPARE_SLABS);
        let mut in_flight: VecDeque<Bytes> = VecDeque::new();
        let mut cursor = 0usize;
        let mut decoded = 0usize;
        let mut fills = 0usize;

        while cursor < wire.len() {
            prepare_recv_buf(&mut read_buf, &mut spare);
            let avail_room = read_buf.capacity() - read_buf.len();
            assert!(
                avail_room >= RECV_TLS_RECORD_CAP,
                "prepare_recv_buf left a <16 KiB runt TLS read window ({avail_room} B)"
            );
            assert!(spare.len() <= RECV_SPARE_SLABS);
            let take = avail_room.min(TLS_BULK_FILL).min(wire.len() - cursor);
            read_buf.extend_from_slice(&wire[cursor..cursor + take]);
            cursor += take;
            fills += 1;

            while read_buf.len() >= HEADER_OVERHEAD_SIZE {
                let dlen = u16::from_be_bytes([read_buf[5], read_buf[6]]) as usize;
                if read_buf.len() < HEADER_OVERHEAD_SIZE + dlen {
                    break;
                }
                read_buf.advance(HEADER_OVERHEAD_SIZE);
                let chunk = read_buf.split_to(dlen).freeze();
                assert_eq!(chunk.len(), MIHOMO_PAYLOAD);
                assert!(chunk.iter().all(|&b| b == decoded as u8));
                in_flight.push_back(chunk);
                decoded += 1;
                if in_flight.len() > 4 {
                    in_flight.pop_front();
                }
            }
        }
        assert_eq!(decoded, 32);
        // 32 x 32,775 B = 1,048,800 B (~16.003 x 64 KiB fills); without 16 KiB record headroom,
        // 14-byte runt reads double the read loop to >= 32 iterations.
        assert!(
            fills <= 18,
            "expected ~17 bulk fills for 32 x 32 KiB frames, got {fills}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_cooldown_trims_tx_slab_pool_and_rx_spare_slabs() {
        let (sess, mut peer, _slots, mut rx) = spawn_inbound_session(512 * 1024, 4);
        send_v2_settings(&mut peer).await;
        write_raw_frame(&mut peer, Command::Syn, 1, &[]).await;
        let (s1, _p1) = rx.recv().await.unwrap();
        let mut io = StreamIo::new(Arc::clone(&s1));

        // Warm TX `slab_pool` via a 64 KiB headroom write.
        let mut slab = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
        slab.put_bytes(0, HEADER_OVERHEAD_SIZE);
        slab.extend_from_slice(&[0x31u8; 4096]);
        let mut slot = Some(slab);
        std::future::poll_fn(|cx| io.poll_write_bytes_data(cx, &mut slot))
            .await
            .unwrap();
        std::future::poll_fn(|cx| io.poll_flush_data(cx))
            .await
            .unwrap();
        let _ = read_raw_frame(&mut peer).await;
        assert_eq!(sess.pooled_write_slab_count(), 1);

        // Queue 4 x 48 KiB inbound Push frames before reading so `recv_loop` populates `spare_slabs`.
        let rx_chunk = vec![0x62u8; 48 * 1024];
        for _ in 0..4 {
            write_raw_frame(&mut peer, Command::Push, 1, &rx_chunk).await;
        }
        let mut sink = vec![0u8; 4 * rx_chunk.len()];
        io.read_exact(&mut sink).await.unwrap();
        assert!(sink.iter().all(|&b| b == 0x62));

        // Still warm at 150ms (< 250ms IDLE_SLAB_TRIM_DELAY); activity at t=150ms slides the window.
        tokio::time::advance(Duration::from_millis(150)).await;
        tokio::task::yield_now().await;
        assert_eq!(sess.pooled_write_slab_count(), 1);

        let mut mid = io
            .take_write_buf(WIRE_SLAB_MIN_CAP)
            .expect("warm slab at 150ms");
        mid.put_bytes(0, HEADER_OVERHEAD_SIZE);
        mid.extend_from_slice(&[0x44u8; 1024]);
        let mut mid_slot = Some(mid);
        std::future::poll_fn(|cx| io.poll_write_bytes_data(cx, &mut mid_slot))
            .await
            .unwrap();
        std::future::poll_fn(|cx| io.poll_flush_data(cx))
            .await
            .unwrap();
        let _ = read_raw_frame(&mut peer).await;
        assert_eq!(sess.pooled_write_slab_count(), 1);

        // At t=300ms (150ms since t=150ms activity, past original 250ms), timer must NOT trim early.
        tokio::time::advance(Duration::from_millis(150)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            sess.pooled_write_slab_count(),
            1,
            "intermediate activity must slide idle trim deadline without premature eviction"
        );

        // At t=420ms (270ms since t=150ms activity), pooled slabs trim to 0 cleanly.
        tokio::time::advance(Duration::from_millis(120)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            sess.pooled_write_slab_count(),
            0,
            "idle session must release pooled TX slabs 250ms after last activity"
        );

        write_raw_frame(&mut peer, Command::Push, 1, b"post-trim").await;
        let mut post = [0u8; 9];
        io.read_exact(&mut post).await.unwrap();
        assert_eq!(&post, b"post-trim");
        sess.close().await.unwrap();
    }

    #[test]
    fn prepare_recv_buf_phase_locks_random_padding_and_reclaims_singbox_u16_max_frames() {
        const TLS_BULK_FILL: usize = 4 * RECV_TLS_RECORD_CAP;

        for payload_len in [MAX_FRAME_PAYLOAD, usize::from(u16::MAX)] {
            for pad_offset in [0usize, 255, 16_385, 33_333, 49_152, 65_530] {
                let mut wire = Vec::with_capacity(
                    HEADER_OVERHEAD_SIZE + pad_offset + 24 * (HEADER_OVERHEAD_SIZE + payload_len),
                );
                if pad_offset > 0 {
                    wire.push(Command::Waste as u8);
                    wire.extend_from_slice(&0u32.to_be_bytes());
                    wire.extend_from_slice(&(pad_offset as u16).to_be_bytes());
                    wire.extend(std::iter::repeat_n(0u8, pad_offset));
                }
                for i in 0..24u8 {
                    wire.push(Command::Push as u8);
                    wire.extend_from_slice(&1u32.to_be_bytes());
                    wire.extend_from_slice(&(payload_len as u16).to_be_bytes());
                    wire.extend(std::iter::repeat_n(i.wrapping_add(1), payload_len));
                }

                let mut read_buf = BytesMut::with_capacity(RECV_SLAB_CAP);
                let mut spare = Vec::with_capacity(RECV_SPARE_SLABS);
                let mut known_bases = vec![read_buf.as_ptr() as usize];
                let record_base = |b: &BytesMut, bases: &mut Vec<usize>| {
                    let base = b.as_ptr() as usize;
                    if !bases.iter().any(|&k| base >= k && base < k + RECV_SLAB_CAP) {
                        bases.push(base);
                    }
                };
                let mut in_flight: VecDeque<Bytes> = VecDeque::new();
                let mut cursor = 0usize;
                let mut decoded = 0usize;

                while cursor < wire.len() {
                    prepare_recv_buf(&mut read_buf, &mut spare);
                    record_base(&read_buf, &mut known_bases);
                    let avail_room = read_buf.capacity() - read_buf.len();
                    assert!(
                        avail_room >= RECV_TLS_RECORD_CAP,
                        "runt TLS read window ({avail_room} B) at pad_offset={pad_offset}"
                    );
                    let take = avail_room.min(TLS_BULK_FILL).min(wire.len() - cursor);
                    read_buf.extend_from_slice(&wire[cursor..cursor + take]);
                    cursor += take;

                    while read_buf.len() >= HEADER_OVERHEAD_SIZE {
                        let cmd = Command::from(read_buf[0]);
                        let dlen = u16::from_be_bytes([read_buf[5], read_buf[6]]) as usize;
                        if read_buf.len() < HEADER_OVERHEAD_SIZE + dlen {
                            break;
                        }
                        read_buf.advance(HEADER_OVERHEAD_SIZE);
                        let chunk = read_buf.split_to(dlen).freeze();
                        if cmd == Command::Push {
                            assert_eq!(chunk.len(), payload_len);
                            assert!(chunk.iter().all(|&b| b == (decoded as u8).wrapping_add(1)));
                            decoded += 1;
                            // Hold 4 full 64 KiB frames (256 KiB stream RX window) + 1 reader slice.
                            in_flight.push_back(chunk);
                            if in_flight.len() > 5 {
                                in_flight.pop_front();
                            }
                        }
                    }
                }
                assert_eq!(decoded, 24);
                assert!(
                    known_bases.len() <= 1 + RECV_SPARE_SLABS,
                    "RX slab pool churned allocations ({} > {}) for payload_len={payload_len}, pad_offset={pad_offset}",
                    known_bases.len(),
                    1 + RECV_SPARE_SLABS
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn poll_flush_data_fast_path_and_non_control_flush_skip_control_deadline() {
        struct GateFlushWriter {
            inner: tokio::io::WriteHalf<tokio::io::DuplexStream>,
            flushes: Arc<AtomicUsize>,
            block_flush: Arc<AtomicBool>,
            parked: Arc<StdMutex<Option<Waker>>>,
        }
        impl AsyncWrite for GateFlushWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if self.block_flush.load(Ordering::Acquire) {
                    *self.parked.lock().unwrap() = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
                self.flushes.fetch_add(1, Ordering::AcqRel);
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (sess_io, mut peer) = tokio::io::duplex(128 * 1024);
        let (r, w) = tokio::io::split(sess_io);
        let flushes = Arc::new(AtomicUsize::new(0));
        let block_flush = Arc::new(AtomicBool::new(false));
        let parked = Arc::new(StdMutex::new(None));
        let sess = Arc::new(Session::new_server(
            r,
            GateFlushWriter {
                inner: w,
                flushes: Arc::clone(&flushes),
                block_flush: Arc::clone(&block_flush),
                parked: Arc::clone(&parked),
            },
            PaddingFactory::default(),
        ));
        let writer = Arc::clone(&sess);
        tokio::spawn(async move {
            let _ = writer.process_stream_data().await;
        });

        let (stream, _) = sess.open_stream().await.unwrap();
        let (cmd1, _, _) = read_raw_frame(&mut peer).await;
        assert_eq!(cmd1, Command::Syn);
        let mut io = StreamIo::new(Arc::clone(&stream));

        // 1. Once `process_stream_data` flushes the batch, `poll_flush_data` resolves synchronously
        // on its first poll without enqueueing an extra `OutboundItem::Flush` round-trip.
        std::future::poll_fn(|cx| io.poll_write_data(cx, b"fast-flush"))
            .await
            .unwrap();
        let (_, _, got1) = read_raw_frame(&mut peer).await;
        assert_eq!(got1, b"fast-flush");
        while stream.tx_unflushed.load(Ordering::Acquire) != 0 {
            tokio::task::yield_now().await;
        }
        let flushes_before = flushes.load(Ordering::Acquire);
        std::future::poll_fn(|cx| {
            assert!(
                matches!(io.poll_flush_data(cx), Poll::Ready(Ok(()))),
                "poll_flush_data must complete synchronously when tx_unflushed == 0"
            );
            Poll::Ready(())
        })
        .await;
        tokio::task::yield_now().await;
        assert_eq!(flushes.load(Ordering::Acquire), flushes_before);

        // 2. Data flushes must NOT arm the 5s `CONTROL_WRITE_TIMEOUT` deadline under slow TCP backpressure.
        block_flush.store(true, Ordering::Release);
        std::future::poll_fn(|cx| io.poll_write_data(cx, b"slow-data"))
            .await
            .unwrap();
        std::future::poll_fn(|cx| {
            assert!(io.poll_flush_data(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        tokio::time::advance(CONTROL_WRITE_TIMEOUT + Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        block_flush.store(false, Ordering::Release);
        if let Some(w) = parked.lock().unwrap().take() {
            w.wake();
        }
        std::future::poll_fn(|cx| io.poll_flush_data(cx))
            .await
            .expect("data flush must not abort with CONTROL_WRITE_TIMEOUT");
        let (_, _, got2) = read_raw_frame(&mut peer).await;
        assert_eq!(got2, b"slow-data");
        sess.close().await.unwrap();
    }

    #[tokio::test]
    async fn write_unpadded_batch_packs_partial_32k_frames_to_64k_and_keeps_64k_slabs_zero_copy() {
        struct ChunkRecordWriter(Vec<Vec<u8>>);
        impl AsyncWrite for ChunkRecordWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0.push(buf.to_vec());
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        // 1. Four 64 KiB (`WIRE_SLAB_MIN_CAP`) slabs write zero-copy without allocating `scratch`.
        let mut full_items = Vec::with_capacity(4);
        let mut expected_full = Vec::with_capacity(4 * WIRE_SLAB_MIN_CAP);
        for tag in 1..=4u8 {
            let mut slab = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
            slab.put_u8(Command::Push as u8);
            slab.put_u32(1);
            slab.put_u16(MAX_FRAME_PAYLOAD as u16);
            slab.put_bytes(tag, MAX_FRAME_PAYLOAD);
            expected_full.extend_from_slice(&slab);
            full_items.push(LiveWrite::Wire(slab));
        }
        let mut rec_full = ChunkRecordWriter(Vec::new());
        let mut scratch = BytesMut::new();
        Session::write_unpadded_batch(&mut rec_full, &[], &full_items, &mut scratch, false, true)
            .await
            .unwrap();
        assert_eq!(scratch.capacity(), 0, "64 KiB slabs must stay zero-copy");
        assert_eq!(
            rec_full.0.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![WIRE_SLAB_MIN_CAP; 4]
        );
        assert_eq!(
            rec_full.0.into_iter().flatten().collect::<Vec<_>>(),
            expected_full
        );

        // 1b. Four 65,535 B `SsFastWriteHalf` bulk slabs (`4 * 16,382 + 7`) also stay zero-copy.
        const SS_WIRE_LEN: usize = WIRE_SLAB_MIN_CAP - 1;
        const SS_PAYLOAD_LEN: usize = SS_WIRE_LEN - HEADER_OVERHEAD_SIZE;
        let mut ss_items = Vec::with_capacity(4);
        for tag in 9..=12u8 {
            let mut slab = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
            slab.put_u8(Command::Push as u8);
            slab.put_u32(1);
            slab.put_u16(SS_PAYLOAD_LEN as u16);
            slab.put_bytes(tag, SS_PAYLOAD_LEN);
            ss_items.push(LiveWrite::Wire(slab));
        }
        let mut rec_ss = ChunkRecordWriter(Vec::new());
        Session::write_unpadded_batch(&mut rec_ss, &[], &ss_items, &mut scratch, false, true)
            .await
            .unwrap();
        assert_eq!(
            scratch.capacity(),
            0,
            "65,535 B SsFastWriteHalf slabs must stay zero-copy"
        );
        assert_eq!(
            rec_ss.0.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![SS_WIRE_LEN; 4]
        );

        // 2. Four 32,775 B partial TCP frames coalesce onto exact 64 KiB TLS batch boundaries
        // (`[65536, 65536, 28]`) instead of emitting four separate 7-byte runt records.
        const PARTIAL_PAYLOAD: usize = 32 * 1024;
        let mut partial_items = Vec::with_capacity(4);
        let mut expected_partial = Vec::with_capacity(4 * (HEADER_OVERHEAD_SIZE + PARTIAL_PAYLOAD));
        for tag in 5..=8u8 {
            let mut slab = BytesMut::with_capacity(WIRE_SLAB_MIN_CAP);
            slab.put_u8(Command::Push as u8);
            slab.put_u32(1);
            slab.put_u16(PARTIAL_PAYLOAD as u16);
            slab.put_bytes(tag, PARTIAL_PAYLOAD);
            expected_partial.extend_from_slice(&slab);
            partial_items.push(LiveWrite::Wire(slab));
        }
        let mut rec_partial = ChunkRecordWriter(Vec::new());
        Session::write_unpadded_batch(
            &mut rec_partial,
            &[],
            &partial_items,
            &mut scratch,
            false,
            true,
        )
        .await
        .unwrap();
        assert_eq!(scratch.capacity(), WIRE_SLAB_MIN_CAP);
        assert_eq!(
            rec_partial.0.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![
                WIRE_SLAB_MIN_CAP,
                WIRE_SLAB_MIN_CAP,
                4 * HEADER_OVERHEAD_SIZE
            ]
        );
        assert_eq!(
            rec_partial.0.into_iter().flatten().collect::<Vec<_>>(),
            expected_partial
        );
    }
}
