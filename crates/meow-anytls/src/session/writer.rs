//! Cancellation-safe admission to the session's single wire writer.

use crate::protocol::{Command, Frame, HEADER_OVERHEAD_SIZE};
use crate::session::stream::{FlushCommitToken, LocalFinCommitToken, WriteCompletion};
use crate::util::{AnyTlsError, Result};
use bytes::BytesMut;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError, oneshot};

/// Largest payload one frame carries. Chosen so a relay-sized bulk fill
/// plus its 7-byte header fits one 64 KiB scratch exactly: the relay
/// reserves `HEADER_OVERHEAD_SIZE` ahead of a `64 KiB - 7` read window,
/// so every fill ships as ONE frame — a 65535 cap would split a
/// 65536-byte fill into a full frame + a 7-byte tail fragment.
pub const MAX_FRAME_PAYLOAD: usize = 64 * 1024 - HEADER_OVERHEAD_SIZE;
// The protocol ceiling is u16::MAX (the wire length field); the value
// above is the batching sweet spot beneath it — a relay-sized fill +
// header fits 64 KiB exactly.
const _: () = assert!(MAX_FRAME_PAYLOAD <= u16::MAX as usize);
// At most 16 data/control frames (about 1 MiB of payload) per session.
// FIN and flush markers bypass the budget so Drop never needs to spawn a task.
// Keeping the in-flight queue bounded to 16 frames matches WRITE_BUF_POOL_CAP
// so every bulk 64 KiB slab recycles through the session pool instead of
// spilling cross-thread large frees into mimalloc.
pub(crate) const QUEUED_FRAMES: usize = 16;

/// Minimum capacity of a recycled write slab (one full bulk AnyTLS frame).
pub(crate) const WIRE_SLAB_MIN_CAP: usize = MAX_FRAME_PAYLOAD + HEADER_OVERHEAD_SIZE;
/// Upper bound on retained slab capacity so oversized buffers are never pinned.
pub(crate) const WIRE_SLAB_MAX_CAP: usize = 2 * WIRE_SLAB_MIN_CAP;
/// Maximum recycled 64 KiB slabs retained per active session.
pub(crate) const WRITE_BUF_POOL_CAP: usize = QUEUED_FRAMES;

/// Payload cap per command kind: data frames use the batching bound so
/// a relay-sized fill + header fits 64 KiB; control frames ride the
/// protocol's u16 ceiling — an UpdatePaddingScheme can legitimately be
/// larger than the batching target and must still send.
fn frame_payload_cap(cmd: Command) -> usize {
    if cmd == Command::Push {
        MAX_FRAME_PAYLOAD
    } else {
        u16::MAX as usize
    }
}

/// Shared writer-budget state. The Tokio semaphore remains the actual
/// permit allocator; this object is the single publication point through
/// which owned-permit release, cancelled acquisitions and close notify
/// zero-credit write observers.
pub(crate) type WriteBudget = Arc<WriteBudgetInner>;

pub(crate) struct WriteBudgetInner {
    semaphore: Arc<Semaphore>,
    epoch: AtomicUsize,
    observer_count: AtomicUsize,
    state: Mutex<WriteBudgetState>,
}

#[derive(Default)]
struct WriteBudgetState {
    next_observer: u64,
    observers: BTreeMap<u64, WriteBudgetObserver>,
}

struct WriteBudgetObserver {
    needed: u32,
    owner: usize,
    waker: Waker,
}

impl WriteBudgetInner {
    fn new(permits: usize) -> WriteBudget {
        Arc::new(Self {
            semaphore: Arc::new(Semaphore::new(permits)),
            epoch: AtomicUsize::new(0),
            observer_count: AtomicUsize::new(0),
            state: Mutex::new(WriteBudgetState {
                next_observer: 1,
                observers: BTreeMap::new(),
            }),
        })
    }

    pub(crate) fn semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.semaphore)
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.semaphore.is_closed()
    }

    #[cfg(test)]
    pub(crate) fn observer_count(&self) -> usize {
        self.state.lock().unwrap().observers.len()
    }

    pub(crate) fn epoch(&self) -> usize {
        self.epoch.load(Ordering::Acquire)
    }

    pub(crate) fn try_acquire_many_owned(
        self: &Arc<Self>,
        count: u32,
    ) -> std::result::Result<WritePermit, TryAcquireError> {
        Arc::clone(&self.semaphore)
            .try_acquire_many_owned(count)
            .map(|permit| WritePermit::new(permit, Arc::clone(self)))
    }

    pub(crate) fn acquire_owned(self: &Arc<Self>) -> BudgetAcquire {
        self.acquire_many_owned(1)
    }

    pub(crate) fn acquire_many_owned(self: &Arc<Self>, count: u32) -> BudgetAcquire {
        BudgetAcquire {
            budget: Arc::clone(self),
            inner: Some(Box::pin(
                Arc::clone(&self.semaphore).acquire_many_owned(count),
            )),
            complete: false,
        }
    }

    /// Publish a possible increase in available budget. Only observers whose
    /// full request can currently be satisfied are detached; wakeup happens
    /// after the registry lock has been released.
    pub(crate) fn publish_change(&self) {
        // SeqCst pairing with `register_observer`'s observer_count store then
        // epoch load guarantees a concurrent registration either observes the
        // bumped epoch (and retries) or is visible to this load.
        self.epoch.fetch_add(1, Ordering::SeqCst);
        if self.observer_count.load(Ordering::SeqCst) == 0 {
            return;
        }
        let waiters = {
            let mut state = self.state.lock().unwrap();
            let available = self.semaphore.available_permits();
            let closed = self.semaphore.is_closed();
            let keys = state
                .observers
                .iter()
                .filter(|(_, observer)| closed || observer.needed as usize <= available)
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            let waiters = keys
                .into_iter()
                .filter_map(|id| state.observers.remove(&id).map(|observer| observer.waker))
                .collect::<Vec<_>>();
            self.observer_count
                .store(state.observers.len(), Ordering::Release);
            waiters
        };
        for waker in waiters {
            waker.wake();
        }
    }

    fn close(&self) {
        self.semaphore.close();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        let waiters = {
            let mut state = self.state.lock().unwrap();
            let waiters = std::mem::take(&mut state.observers)
                .into_values()
                .map(|observer| observer.waker)
                .collect::<Vec<_>>();
            self.observer_count.store(0, Ordering::Release);
            waiters
        };
        for waker in waiters {
            waker.wake();
        }
    }

    /// Register a zero-credit observer only if the budget epoch observed
    /// before the failed try-acquire is still current. Registration never
    /// reserves permits; a cancellation can therefore leave at most this
    /// inert record on its live handle.
    pub(crate) fn register_observer(
        self: &Arc<Self>,
        epoch: usize,
        needed: u32,
        owner: usize,
        waker: Waker,
        registration: &mut Option<WriteObserverRegistration>,
    ) -> WriteObserverRegister {
        let mut replaced = None;
        let result = {
            let mut state = self.state.lock().unwrap();
            if self.semaphore.is_closed() {
                WriteObserverRegister::Closed
            } else {
                let id = if let Some(existing) = registration.as_ref() {
                    existing.id
                } else {
                    let id = state.next_observer;
                    state.next_observer = state.next_observer.wrapping_add(1);
                    id
                };
                let prev = state.observers.insert(
                    id,
                    WriteBudgetObserver {
                        needed,
                        owner,
                        waker,
                    },
                );
                // Publish non-zero observer_count BEFORE re-checking epoch so
                // `publish_change`'s lock-free fast path cannot miss us.
                self.observer_count
                    .store(state.observers.len(), Ordering::SeqCst);
                if self.epoch.load(Ordering::SeqCst) != epoch {
                    let evicted = if let Some(prev) = prev {
                        state.observers.insert(id, prev)
                    } else {
                        state.observers.remove(&id)
                    };
                    self.observer_count
                        .store(state.observers.len(), Ordering::Release);
                    replaced = evicted;
                    WriteObserverRegister::EpochChanged
                } else {
                    replaced = prev;
                    WriteObserverRegister::Registered(id)
                }
            }
        };
        drop(replaced);
        if let WriteObserverRegister::Registered(id) = result
            && registration.is_none()
        {
            *registration = Some(WriteObserverRegistration {
                budget: Arc::clone(self),
                id,
            });
        }
        result
    }

    fn unregister_observer(&self, id: u64) {
        let removed = {
            let mut state = self.state.lock().unwrap();
            let removed = state.observers.remove(&id);
            self.observer_count
                .store(state.observers.len(), Ordering::Release);
            removed
        };
        drop(removed);
    }

    /// Stream close detaches every zero-credit observer belonging to that
    /// stream. Their handles still exist, so this is a wakeup rather than a
    /// budget-epoch publication.
    pub(crate) fn remove_owner_observers(&self, owner: usize) -> Vec<Waker> {
        let mut state = self.state.lock().unwrap();
        let keys = state
            .observers
            .iter()
            .filter(|(_, observer)| observer.owner == owner)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let waiters = keys
            .into_iter()
            .filter_map(|id| state.observers.remove(&id).map(|observer| observer.waker))
            .collect::<Vec<_>>();
        self.observer_count
            .store(state.observers.len(), Ordering::Release);
        waiters
    }
}

pub(crate) enum WriteObserverRegister {
    Registered(u64),
    EpochChanged,
    Closed,
}

pub(crate) struct WriteObserverRegistration {
    budget: WriteBudget,
    id: u64,
}

impl Drop for WriteObserverRegistration {
    fn drop(&mut self) {
        self.budget.unregister_observer(self.id);
    }
}

/// Owned writer-budget permits. Moving the Tokio permit through the queue is
/// unchanged; this wrapper only makes its terminal Drop the single observer
/// publication point.
pub(crate) struct WritePermit {
    inner: Option<OwnedSemaphorePermit>,
    budget: WriteBudget,
}

impl WritePermit {
    pub(crate) fn new(permit: OwnedSemaphorePermit, budget: WriteBudget) -> Self {
        Self {
            inner: Some(permit),
            budget,
        }
    }

    pub(crate) fn split(&mut self, count: usize) -> Option<Self> {
        self.inner
            .as_mut()?
            .split(count)
            .map(|permit| Self::new(permit, Arc::clone(&self.budget)))
    }
}

impl Drop for WritePermit {
    fn drop(&mut self) {
        if let Some(permit) = self.inner.take() {
            drop(permit);
            self.budget.publish_change();
        }
    }
}

/// Cancellation/interruption publication for a Tokio acquisition future.
/// Dropping it while incomplete cannot tell whether Tokio had already
/// assigned a permit internally; publishing anyway is a harmless extra
/// observer wake, while omitting it would lose the real handoff case.
type BudgetAcquireFuture = Pin<
    Box<
        dyn Future<Output = std::result::Result<OwnedSemaphorePermit, tokio::sync::AcquireError>>
            + Send,
    >,
>;

pub(crate) struct BudgetAcquire {
    budget: WriteBudget,
    inner: Option<BudgetAcquireFuture>,
    complete: bool,
}

impl Future for BudgetAcquire {
    type Output = std::result::Result<WritePermit, tokio::sync::AcquireError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let inner = this
            .inner
            .as_mut()
            .expect("budget acquisition polled after completion");
        match inner.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(permit)) => {
                this.complete = true;
                Poll::Ready(Ok(WritePermit::new(permit, Arc::clone(&this.budget))))
            }
            Poll::Ready(Err(error)) => {
                this.complete = true;
                Poll::Ready(Err(error))
            }
        }
    }
}

impl Drop for BudgetAcquire {
    fn drop(&mut self) {
        // Tokio may already have assigned permits to an incomplete acquisition
        // even though its task was never re-polled. Return those permits before
        // publishing the cancellation, or zero-credit observers can sleep
        // through the only budget-increasing event.
        drop(self.inner.take());
        if !self.complete {
            self.budget.publish_change();
        }
    }
}

/// RAII token tracking an in-flight control frame so the session writer
/// enforces its forward-progress deadline while at least one control frame
/// is queued or writing, without imposing that timer on data-only batches.
pub(crate) struct ControlTicket {
    counter: Arc<AtomicUsize>,
}

impl Drop for ControlTicket {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Release);
    }
}

pub(crate) enum WriteRequest {
    Frame {
        frame: Frame,
        _permit: Option<WritePermit>,
        _control: Option<ControlTicket>,
        completion: Option<oneshot::Sender<Result<()>>>,
        /// The `Stream` instance that issued this frame, when the frame
        /// must not outlive its owner's sid ownership (Fin, SynAck).
        /// Checked under the physical writer lock right before bytes hit
        /// the transport so a retired handler's frame can neither reach
        /// the peer nor evict a recycled SID's new stream (F05/F06).
        owner: Option<std::sync::Weak<crate::session::stream::Stream>>,
        /// Set when a bounded caller (`write_control_frame*`) timed out
        /// or was cancelled before commit — strands the queued frame at
        /// the wire-commit gate so it cannot fire late (F06).
        abandoned: Option<Arc<AtomicBool>>,
        /// Completion half of a local FIN's wire-commit state. Dropping the
        /// frame before the writer publishes a result fails that state.
        fin_commit: Option<LocalFinCommitToken>,
    },
    /// A pre-encoded contiguous wire image — `[header | payload]` in ONE
    /// `BytesMut` — produced by `Stream::poll_write_bytes_data` when the
    /// caller's slot carried the frame's headroom prefix. Keeping `BytesMut`
    /// lets the session writer reclaim and recycle the 64 KiB slab back to
    /// producers after writing instead of dropping it cross-thread.
    Wire {
        wire: BytesMut,
        _permit: Option<WritePermit>,
        completion: Option<oneshot::Sender<Result<()>>>,
    },
    Flush(Option<FlushCommitToken>),
}

impl WriteRequest {
    pub(crate) fn frame(
        frame: Frame,
        permit: Option<WritePermit>,
        owner: Option<std::sync::Weak<crate::session::stream::Stream>>,
        fin_commit: Option<LocalFinCommitToken>,
    ) -> Self {
        Self::Frame {
            frame,
            _permit: permit,
            _control: None,
            completion: None,
            owner,
            abandoned: None,
            fin_commit,
        }
    }
}

#[derive(Default)]
struct QueueState {
    closed: bool,
    requests: VecDeque<WriteRequest>,
    ingress_seq: u64,
    flush_barrier: Option<FlushBarrier>,
    write_buf_pool: Vec<BytesMut>,
}

pub(crate) struct CloseCleanup {
    requests: VecDeque<WriteRequest>,
    pooled_bufs: Vec<BytesMut>,
}

#[cfg(test)]
impl CloseCleanup {
    pub(crate) fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }
}

pub(crate) struct FlushBarrier {
    covers: u64,
    completion: Arc<WriteCompletion<Result<()>>>,
}

#[derive(Default)]
struct Queue {
    state: Mutex<QueueState>,
    ready: Notify,
}

#[must_use]
pub(crate) struct WakeBits {
    control: bool,
}

pub(crate) struct FlushSubmit {
    pub(crate) completion: Arc<WriteCompletion<Result<()>>>,
    pub(crate) wake: Option<WakeBits>,
    superseded: Option<FlushBarrier>,
}

impl FlushSubmit {
    pub(crate) fn take_cleanup(&mut self) -> Option<FlushBarrier> {
        self.superseded.take()
    }
}

pub(crate) struct WriteReceiver(StreamWriter);

pub(crate) enum TryRecvError {
    Empty,
    Closed,
}

impl WriteReceiver {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.queue.state.lock().unwrap().requests.is_empty()
    }

    pub(crate) fn try_recv(&self) -> std::result::Result<WriteRequest, TryRecvError> {
        let mut state = self.0.queue.state.lock().unwrap();
        if let Some(request) = state.requests.pop_front() {
            Ok(request)
        } else if state.closed {
            Err(TryRecvError::Closed)
        } else {
            Err(TryRecvError::Empty)
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<WriteRequest> {
        loop {
            let notified = self.0.queue.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_recv() {
                Ok(request) => return Some(request),
                Err(TryRecvError::Closed) => return None,
                Err(TryRecvError::Empty) => notified.await,
            }
        }
    }
}

impl Drop for WriteReceiver {
    fn drop(&mut self) {
        if let Some(requests) = self.0.prepare_close() {
            self.0.dispatch_close(requests);
        }
    }
}

/// Shared handle to a session writer. Created by `Session`, cloned into streams.
#[derive(Clone)]
pub struct StreamWriter {
    queue: Arc<Queue>,
    pub(crate) budget: WriteBudget,
    pending_controls: Arc<AtomicUsize>,
    pub(crate) control_notify: Arc<Notify>,
}

impl StreamWriter {
    pub(crate) fn channel() -> (Self, WriteReceiver) {
        let writer = Self {
            queue: Arc::new(Queue::default()),
            budget: WriteBudgetInner::new(QUEUED_FRAMES),
            pending_controls: Arc::new(AtomicUsize::new(0)),
            control_notify: Arc::new(Notify::new()),
        };
        let receiver = WriteReceiver(writer.clone());
        (writer, receiver)
    }

    pub(crate) fn prepare_close(&self) -> Option<CloseCleanup> {
        let mut state = self.queue.state.lock().unwrap();
        if state.closed {
            return None;
        }
        state.closed = true;
        Some(CloseCleanup {
            requests: std::mem::take(&mut state.requests),
            pooled_bufs: std::mem::take(&mut state.write_buf_pool),
        })
    }

    pub(crate) fn dispatch_close(&self, cleanup: CloseCleanup) {
        self.budget.close();
        self.queue.ready.notify_one();
        drop(cleanup.requests);
        drop(cleanup.pooled_bufs);
    }

    pub(crate) fn take_write_buf(&self, min_cap: usize) -> Option<BytesMut> {
        let mut state = self.queue.state.lock().unwrap();
        if state.closed {
            return None;
        }
        // Scan from the tail (LIFO cache-hot slab) without discarding smaller
        // pooled slabs when a caller requests >64 KiB (e.g. an initial SS batch
        // with salt + address header).
        let idx = state
            .write_buf_pool
            .iter()
            .rposition(|buf| buf.capacity() >= min_cap)?;
        Some(state.write_buf_pool.swap_remove(idx))
    }

    /// Return reclaimed write slabs to the session pool, dropping any excess
    /// outside the queue lock. Returns `true` when at least one slab was stored.
    pub(crate) fn recycle_write_bufs(&self, bufs: &mut Vec<BytesMut>) -> bool {
        let mut stored = false;
        {
            let mut state = self.queue.state.lock().unwrap();
            if !state.closed {
                while state.write_buf_pool.len() < WRITE_BUF_POOL_CAP {
                    let Some(buf) = bufs.pop() else {
                        break;
                    };
                    state.write_buf_pool.push(buf);
                    stored = true;
                }
            }
        }
        bufs.clear();
        stored
    }

    pub(crate) fn clear_write_buf_pool(&self) {
        let pooled = {
            let mut state = self.queue.state.lock().unwrap();
            std::mem::take(&mut state.write_buf_pool)
        };
        drop(pooled);
    }

    #[cfg(test)]
    pub(crate) fn pooled_write_buf_count(&self) -> usize {
        self.queue.state.lock().unwrap().write_buf_pool.len()
    }

    pub(crate) fn has_pending_controls(&self) -> bool {
        self.pending_controls.load(Ordering::Acquire) > 0
    }

    #[allow(
        clippy::result_large_err,
        reason = "return the rejected request intact without allocating"
    )]
    pub(crate) fn submit(
        &self,
        mut request: WriteRequest,
    ) -> std::result::Result<WakeBits, WriteRequest> {
        let mut state = self.queue.state.lock().unwrap();
        if state.closed {
            return Err(request);
        }
        let mut control = false;
        if let WriteRequest::Frame {
            frame, _control, ..
        } = &mut request
            && !matches!(frame.cmd, Command::Push | Command::Waste)
        {
            control = true;
            self.pending_controls.fetch_add(1, Ordering::AcqRel);
            *_control = Some(ControlTicket {
                counter: Arc::clone(&self.pending_controls),
            });
        }
        let data_or_control = !matches!(request, WriteRequest::Flush(_));
        state.requests.push_back(request);
        if data_or_control {
            state.ingress_seq = state.ingress_seq.wrapping_add(1);
        }
        Ok(WakeBits { control })
    }

    /// The producer only takes the caller's buffer and splits its permit once
    /// the entire data-only group is guaranteed admission.
    pub(crate) fn submit_data_batch(
        &self,
        append: impl FnOnce(&mut VecDeque<WriteRequest>),
    ) -> Option<WakeBits> {
        let mut state = self.queue.state.lock().unwrap();
        if state.closed {
            return None;
        }
        append(&mut state.requests);
        state.ingress_seq = state.ingress_seq.wrapping_add(1);
        Some(WakeBits { control: false })
    }

    /// Atomically snapshot the FIFO ingress position and install/reuse the
    /// barrier covering it. Snapshot, cache hit, and append share this queue
    /// critical section, so no producer can bypass a flush coverage point.
    pub(crate) fn submit_flush(&self) -> Result<FlushSubmit> {
        let mut superseded = None;
        let (completion, wake) = {
            let mut state = self.queue.state.lock().unwrap();
            if state.closed {
                return Err(AnyTlsError::SessionClosed);
            }
            let covers = state.ingress_seq;
            if let Some(barrier) = &state.flush_barrier
                && barrier.covers >= covers
            {
                (Arc::clone(&barrier.completion), None)
            } else {
                let completion = WriteCompletion::new();
                state
                    .requests
                    .push_back(WriteRequest::Flush(Some(FlushCommitToken::new(
                        Arc::clone(&completion),
                        Err(AnyTlsError::SessionClosed),
                    ))));
                superseded = state.flush_barrier.replace(FlushBarrier {
                    covers,
                    completion: Arc::clone(&completion),
                });
                (completion, Some(WakeBits { control: false }))
            }
        };
        Ok(FlushSubmit {
            completion,
            wake,
            superseded,
        })
    }

    pub(crate) fn dispatch(&self, wake: WakeBits) {
        self.queue.ready.notify_one();
        if wake.control {
            self.control_notify.notify_waiters();
        }
    }

    #[cfg(test)]
    pub(crate) fn queue_is_unlocked(&self) -> bool {
        self.queue.state.try_lock().is_ok()
    }

    fn enqueue(&self, request: WriteRequest) -> Result<()> {
        let wake = self
            .submit(request)
            .map_err(|_| AnyTlsError::SessionClosed)?;
        self.dispatch(wake);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn enqueue_flush_marker(&self) -> Result<()> {
        self.enqueue(WriteRequest::Flush(None))
    }

    pub(crate) async fn write_frame(&self, frame: Frame) -> Result<()> {
        self.write_frame_owned(frame, None).await
    }

    /// `write_frame` with an owner token — see [`WriteRequest::Frame::owner`].
    pub(crate) async fn write_frame_owned(
        &self,
        frame: Frame,
        owner: Option<std::sync::Weak<crate::session::stream::Stream>>,
    ) -> Result<()> {
        self.write_frame_cancellable(frame, owner, None).await
    }

    pub(crate) async fn write_frame_cancellable(
        &self,
        frame: Frame,
        owner: Option<std::sync::Weak<crate::session::stream::Stream>>,
        abandoned: Option<Arc<AtomicBool>>,
    ) -> Result<()> {
        if frame.data.len() > frame_payload_cap(frame.cmd) {
            return Err(AnyTlsError::Protocol(
                "frame payload exceeds u16 length".into(),
            ));
        }
        let permit = self
            .budget
            .acquire_owned()
            .await
            .map_err(|_| AnyTlsError::SessionClosed)?;
        let (tx, rx) = oneshot::channel();
        self.enqueue(WriteRequest::Frame {
            frame,
            _permit: Some(permit),
            _control: None,
            completion: Some(tx),
            owner,
            abandoned,
            fin_commit: None,
        })?;
        rx.await.map_err(|_| AnyTlsError::SessionClosed)?
    }

    /// Enqueue a stream's opening `[SYN, addr, (Flush), (payload)]` sequence
    /// under one semaphore acquire, one queue lock, and one writer wakeup so
    /// reused sessions coalesce SYN + destination into a single TLS record.
    pub(crate) async fn enqueue_open_frames(
        &self,
        syn: Frame,
        addr: Frame,
        payload: Option<Frame>,
        flush_after_addr: bool,
    ) -> Result<()> {
        if addr.data.len() > frame_payload_cap(addr.cmd) {
            return Err(AnyTlsError::Protocol(
                "frame payload exceeds u16 length".into(),
            ));
        }
        if let Some(ref p) = payload
            && p.data.len() > frame_payload_cap(p.cmd)
        {
            return Err(AnyTlsError::Protocol(
                "frame payload exceeds u16 length".into(),
            ));
        }
        let permit_count = 2 + u32::from(payload.is_some());
        let mut permits = match self.budget.try_acquire_many_owned(permit_count) {
            Ok(permits) => permits,
            Err(TryAcquireError::Closed) => return Err(AnyTlsError::SessionClosed),
            Err(TryAcquireError::NoPermits) => self
                .budget
                .acquire_many_owned(permit_count)
                .await
                .map_err(|_| AnyTlsError::SessionClosed)?,
        };
        let syn_permit = permits.split(1).expect("syn permit");
        let (addr_permit, payload_permit) = if payload.is_some() {
            let addr_permit = permits.split(1).expect("addr permit");
            (addr_permit, Some(permits))
        } else {
            (permits, None)
        };

        let closed = {
            let mut state = self.queue.state.lock().unwrap();
            if state.closed {
                true
            } else {
                self.pending_controls.fetch_add(1, Ordering::AcqRel);
                state.requests.push_back(WriteRequest::Frame {
                    frame: syn,
                    _permit: Some(syn_permit),
                    _control: Some(ControlTicket {
                        counter: Arc::clone(&self.pending_controls),
                    }),
                    completion: None,
                    owner: None,
                    abandoned: None,
                    fin_commit: None,
                });
                state.requests.push_back(WriteRequest::Frame {
                    frame: addr,
                    _permit: Some(addr_permit),
                    _control: None,
                    completion: None,
                    owner: None,
                    abandoned: None,
                    fin_commit: None,
                });
                if flush_after_addr {
                    state.requests.push_back(WriteRequest::Flush(None));
                }
                if let Some(p) = payload {
                    state.requests.push_back(WriteRequest::Frame {
                        frame: p,
                        _permit: payload_permit,
                        _control: None,
                        completion: None,
                        owner: None,
                        abandoned: None,
                        fin_commit: None,
                    });
                }
                state.ingress_seq = state.ingress_seq.wrapping_add(u64::from(permit_count));
                false
            }
        };
        if closed {
            return Err(AnyTlsError::SessionClosed);
        }
        self.dispatch(WakeBits { control: true });
        Ok(())
    }

    /// Fire-and-forget admission: the identical budget permit + FIFO
    /// queueing as [`write_frame`](Self::write_frame), but resolves once
    /// the frame is queued — the single writer task completes the
    /// physical write in order. Used where the write+flush round-trip
    /// would only add latency (the stream-open SYN and address frames,
    /// matching anytls-go's enqueue semantics). A closed session still
    /// fails fast through the budget check.
    pub(crate) async fn enqueue_frame(&self, frame: Frame) -> Result<()> {
        self.enqueue_frame_owned(frame, None).await
    }

    /// Non-blocking fire-and-forget admission with an owner token. Returns
    /// `Ok(Some(frame))` when the writer budget is full so the caller can fall
    /// back to the bounded async path without paying a timer registration on
    /// the common uncontended case.
    pub(crate) fn try_enqueue_frame_owned(
        &self,
        frame: Frame,
        owner: Option<std::sync::Weak<crate::session::stream::Stream>>,
    ) -> Result<Option<Frame>> {
        if frame.data.len() > frame_payload_cap(frame.cmd) {
            return Err(AnyTlsError::Protocol(
                "frame payload exceeds u16 length".into(),
            ));
        }
        let permit = match self.budget.try_acquire_many_owned(1) {
            Ok(permit) => permit,
            Err(TryAcquireError::Closed) => return Err(AnyTlsError::SessionClosed),
            Err(TryAcquireError::NoPermits) => return Ok(Some(frame)),
        };
        self.enqueue(WriteRequest::Frame {
            frame,
            _permit: Some(permit),
            _control: None,
            completion: None,
            owner,
            abandoned: None,
            fin_commit: None,
        })?;
        Ok(None)
    }

    /// Fire-and-forget admission with an owner token — see
    /// [`WriteRequest::Frame::owner`] (used for server `SynAck` so it stays
    /// strictly ordered ahead of subsequent `Push`/`Fin` frames without
    /// blocking upstream dialing on a wire flush).
    pub(crate) async fn enqueue_frame_owned(
        &self,
        frame: Frame,
        owner: Option<std::sync::Weak<crate::session::stream::Stream>>,
    ) -> Result<()> {
        if frame.data.len() > frame_payload_cap(frame.cmd) {
            return Err(AnyTlsError::Protocol(
                "frame payload exceeds u16 length".into(),
            ));
        }
        let permit = match self.budget.try_acquire_many_owned(1) {
            Ok(permit) => permit,
            Err(TryAcquireError::Closed) => return Err(AnyTlsError::SessionClosed),
            Err(TryAcquireError::NoPermits) => self
                .budget
                .acquire_owned()
                .await
                .map_err(|_| AnyTlsError::SessionClosed)?,
        };
        self.enqueue(WriteRequest::Frame {
            frame,
            _permit: Some(permit),
            _control: None,
            completion: None,
            owner,
            abandoned: None,
            fin_commit: None,
        })
    }
}
