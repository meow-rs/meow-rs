//! A multiplexed AnyTLS stream with bounded, cancellation-safe writes.

use crate::protocol::{Command, Frame, HEADER_OVERHEAD_SIZE};
use crate::session::StreamReader;
use crate::session::session::clone_result;
use crate::session::stream_reader::{ClientReadCompletion, ClientRecvSlot};
use crate::session::writer::{
    FlushSubmit, MAX_FRAME_PAYLOAD, QUEUED_FRAMES, StreamWriter, WakeBits, WriteBudget,
    WriteObserverRegister, WriteObserverRegistration, WritePermit, WriteRequest,
};
use crate::util::{AnyTlsError, Result};
use bytes::{Bytes, BytesMut};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, oneshot};
use tokio_util::sync::PollSemaphore;

struct CompletionState<T> {
    result: Option<T>,
    waiters: BTreeMap<u64, Waker>,
    next_waiter: u64,
}

pub(crate) struct WriteCompletion<T>(Mutex<CompletionState<T>>);

impl<T> WriteCompletion<T> {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(CompletionState {
            result: None,
            waiters: BTreeMap::new(),
            next_waiter: 1,
        })))
    }

    /// Atomically observe the persisted result or register this operation's
    /// stable waiter ID. Re-polls replace only that ID's waker; cancellation
    /// drops the registration and removes the same ID.
    fn poll_registered<R>(
        self: &Arc<Self>,
        cx: &Context<'_>,
        registration: &mut Option<WaitRegistration<T>>,
        read: impl FnOnce(&T) -> R,
    ) -> Poll<R> {
        // Waker construction is user code too: clone before entering the
        // completion registry, not inside its critical section.
        let waker = cx.waker().clone();
        let mut replaced = None;
        let mut new_id = None;
        let ready = {
            let mut state = self.0.lock().unwrap();
            if let Some(result) = &state.result {
                Some(read(result))
            } else if let Some(registration) = registration.as_ref()
                && Arc::ptr_eq(&registration.completion, self)
            {
                replaced = state.waiters.insert(registration.id, waker);
                None
            } else {
                let id = state.next_waiter;
                state.next_waiter = state.next_waiter.wrapping_add(1);
                state.waiters.insert(id, waker);
                new_id = Some(id);
                None
            }
        };
        drop(replaced);
        if let Some(result) = ready {
            registration.take();
            return Poll::Ready(result);
        }
        if let Some(id) = new_id {
            let stale = registration.replace(WaitRegistration {
                completion: Arc::clone(self),
                id,
            });
            drop(stale);
        }
        Poll::Pending
    }

    fn unregister(&self, id: u64) -> Option<Waker> {
        self.0.lock().unwrap().waiters.remove(&id)
    }

    /// Persist the result and detach waiters without waking them. Batched
    /// commit protocols use this when two independently visible states must
    /// both be settled before either waiter is allowed to run.
    pub(crate) fn complete_extract(&self, result: T) -> Vec<Waker> {
        let mut state = self.0.lock().unwrap();
        if state.result.is_some() {
            return Vec::new();
        }
        state.result = Some(result);
        std::mem::take(&mut state.waiters).into_values().collect()
    }

    fn complete(&self, result: T) {
        for waiter in self.complete_extract(result) {
            waiter.wake();
        }
    }

    #[cfg(test)]
    fn waiter_count(&self) -> usize {
        self.0.lock().unwrap().waiters.len()
    }
}

/// Operation-owned completion wait registration. Its Drop is the only
/// cancellation point the completion registry can rely on.
struct WaitRegistration<T> {
    completion: Arc<WriteCompletion<T>>,
    id: u64,
}

impl<T> Drop for WaitRegistration<T> {
    fn drop(&mut self) {
        let waker = self.completion.unregister(self.id);
        drop(waker);
    }
}

pub(crate) type LocalFinCommit = WriteCompletion<bool>;
pub(crate) type LocalFinCommitToken = CompletionToken<bool>;
pub(crate) type FlushCommitToken = CompletionToken<Result<()>>;

impl LocalFinCommit {
    pub(crate) fn result(&self) -> Option<bool> {
        self.0.lock().unwrap().result
    }

    pub(crate) async fn wait(self: &Arc<Self>) -> bool {
        struct Wait<'a> {
            completion: &'a Arc<LocalFinCommit>,
            registration: Option<WaitRegistration<bool>>,
        }
        impl Future for Wait<'_> {
            type Output = bool;
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<bool> {
                let this = &mut *self;
                this.completion
                    .poll_registered(cx, &mut this.registration, |result| *result)
            }
        }
        Wait {
            completion: self,
            registration: None,
        }
        .await
    }
}

/// Dropping an uncommitted request settles its barrier as a failure.
pub(crate) struct CompletionToken<T> {
    pending: Option<(Arc<WriteCompletion<T>>, T)>,
}

impl<T> CompletionToken<T> {
    pub(crate) fn new(commit: Arc<WriteCompletion<T>>, fallback: T) -> Self {
        Self {
            pending: Some((commit, fallback)),
        }
    }

    pub(crate) fn complete_extract(mut self, result: T) -> Vec<Waker> {
        if let Some((commit, _)) = self.pending.take() {
            commit.complete_extract(result)
        } else {
            Vec::new()
        }
    }

    #[cfg(test)]
    pub(crate) fn complete(self, result: T) {
        for waiter in self.complete_extract(result) {
            waiter.wake();
        }
    }
}

impl<T> Drop for CompletionToken<T> {
    fn drop(&mut self) {
        if let Some((commit, fallback)) = self.pending.take() {
            commit.complete(fallback);
        }
    }
}

enum WriteClose {
    Open,
    Peer,
    Aborted,
    LocalFinQueued(Arc<LocalFinCommit>),
    LocalFinRejected,
}

struct AcquisitionEntry {
    epoch: usize,
    poll: BudgetedPollSemaphore,
    waker: Waker,
}

struct WriteState {
    close: WriteClose,
    acquire_generation: usize,
    acquisitions: BTreeMap<u64, AcquisitionEntry>,
    next_acquisition: u64,
}

impl WriteState {
    fn is_closed(&self) -> bool {
        !matches!(self.close, WriteClose::Open)
    }

    fn retire_acquisitions(&mut self) -> WriteCloseWake {
        self.acquire_generation = self.acquire_generation.wrapping_add(1);
        WriteCloseWake {
            acquisitions: std::mem::take(&mut self.acquisitions)
                .into_values()
                .collect(),
        }
    }
}

struct WriteCloseWake {
    acquisitions: Vec<AcquisitionEntry>,
}

impl WriteCloseWake {
    fn dispatch(self) {
        for entry in self.acquisitions {
            // The acquisition is deliberately dropped before the operation
            // waker: cancellation may hand an internally assigned permit back
            // to the budget, and both effects are already outside every
            // admission lock at this point.
            drop(entry.poll);
            entry.waker.wake();
        }
    }
}

/// RAII ownership of one explicit operation's acquisition registration.
/// Cancellation removes only this operation's ID; the acquisition itself is
/// destructed outside the write-state lock.
struct WriteAcquisition {
    state: Arc<Mutex<WriteState>>,
    id: u64,
    active: bool,
}

impl WriteAcquisition {
    fn drop_registration(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let entry = {
            let mut state = self.state.lock().unwrap();
            state.acquisitions.remove(&self.id)
        };
        drop(entry);
    }
}

impl Drop for WriteAcquisition {
    fn drop(&mut self) {
        self.drop_registration();
    }
}

/// Dropping the polling object cancels any acquisition Tokio may already
/// have armed inside it. The wake is a conservative publication: it is also
/// emitted when no permit had been assigned, which is harmless compared with
/// losing the real handoff case.
struct BudgetedPollSemaphore {
    poll: Option<PollSemaphore>,
    budget: WriteBudget,
    complete: bool,
}

impl BudgetedPollSemaphore {
    fn new(writer: &StreamWriter) -> Self {
        Self {
            poll: Some(PollSemaphore::new(writer.budget.semaphore())),
            budget: Arc::clone(&writer.budget),
            complete: false,
        }
    }

    fn poll_acquire_many(&mut self, cx: &mut Context<'_>, count: u32) -> Poll<Option<WritePermit>> {
        let poll = self
            .poll
            .as_mut()
            .expect("stream budget acquisition polled after completion");
        match poll.poll_acquire_many(cx, count) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.complete = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(permit)) => {
                self.complete = true;
                Poll::Ready(Some(WritePermit::new(permit, Arc::clone(&self.budget))))
            }
        }
    }
}

impl Drop for BudgetedPollSemaphore {
    fn drop(&mut self) {
        // Cancellation may race Tokio's internal permit handoff. Drop the
        // acquisition first so a partially or fully assigned grant is back in
        // the semaphore before observers are asked to retry.
        drop(self.poll.take());
        if !self.complete {
            self.budget.publish_change();
        }
    }
}

#[derive(Default)]
struct WriteHandleState {
    observer: Option<WriteObserverRegistration>,
    observer_count: u32,
}

impl WriteHandleState {
    fn clear(&mut self) {
        self.observer = None;
        self.observer_count = 0;
    }
}

#[derive(Default)]
struct FlushHandleState {
    completion: Option<Arc<WriteCompletion<Result<()>>>>,
    registration: Option<WaitRegistration<Result<()>>>,
}

impl FlushHandleState {
    fn clear(&mut self) {
        self.completion = None;
        self.registration = None;
    }
}

#[derive(Default)]
struct ShutdownHandleState {
    fin: Option<Arc<LocalFinCommit>>,
    fin_registration: Option<WaitRegistration<bool>>,
    flush: FlushHandleState,
}

pub(crate) struct PreparedClose {
    wake: WriteCloseWake,
    pub(crate) synack: Option<oneshot::Sender<Result<()>>>,
    pub(crate) owner_end: Option<OwnerEndCallback>,
    pub(crate) local_fin: Option<Arc<LocalFinCommit>>,
}

impl PreparedClose {
    pub(crate) fn dispatch_write(&mut self, stream: &Stream) {
        let wake = std::mem::replace(
            &mut self.wake,
            WriteCloseWake {
                acquisitions: Vec::new(),
            },
        );
        stream.dispatch_write_close(wake);
    }
}

/// Why a pooled stream's owner left the session map (issue #1015).
/// Fired outside the stream-map lock; the pool decides return vs close.
pub(crate) enum OwnerEnd {
    /// Local FIN was committed by the session writer (wire write succeeded).
    LocalFinCommitted,
    /// Remote FIN evicted the owner and no local FIN was pending.
    RemoteFin,
    /// Writer failed, session closed, error eviction, or other unsafe path.
    Discard,
}

pub(crate) type OwnerEndCallback = Box<dyn FnOnce(OwnerEnd) + Send + 'static>;

/// Retire a registered stream if opening it fails or its dial is cancelled.
pub(crate) struct OpeningStreamGuard(Option<Arc<Stream>>);

impl OpeningStreamGuard {
    pub(crate) fn new(stream: Arc<Stream>) -> Self {
        Self(Some(stream))
    }
    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for OpeningStreamGuard {
    fn drop(&mut self) {
        if let Some(stream) = &self.0 {
            stream.close();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReadOwnerId(u64);

#[derive(Default)]
struct ReadCoordinatorState {
    readiness_epoch: u64,
    physical_poll_active: bool,
    deferred_readiness: bool,
    owner: Option<ReadOwnerId>,
    permit_waiters: BTreeMap<u64, Waker>,
    data_waiters: BTreeMap<u64, Waker>,
    owner_data_waiter: Option<u64>,
    next_waiter: u64,
    next_owner: u64,
    #[cfg(test)]
    wake_inside_physical_probe: bool,
    #[cfg(test)]
    physical_poll_hook: Option<Box<dyn FnMut() + Send>>,
}

#[derive(Default)]
struct ReadWakeBatch {
    permit_waiters: Vec<Waker>,
    data_waiters: Vec<Waker>,
    self_wake: Option<Waker>,
}

impl ReadWakeBatch {
    fn dispatch(self, completion: Option<ClientReadCompletion>) {
        // The producer's delivery waiter runs first: it can admit the next
        // frame before readers re-enter, and every lock relevant to the read
        // path has already been released at this point.
        if let Some(completion) = completion {
            completion.dispatch();
        }
        for waiter in self.data_waiters {
            waiter.wake();
        }
        for waiter in self.permit_waiters {
            waiter.wake();
        }
        if let Some(waker) = self.self_wake {
            waker.wake();
        }
    }
}

impl ReadCoordinatorState {
    fn next_id(&mut self) -> u64 {
        let id = self.next_waiter;
        self.next_waiter = self.next_waiter.wrapping_add(1);
        id
    }

    fn next_owner_id(&mut self) -> ReadOwnerId {
        let id = ReadOwnerId(self.next_owner);
        self.next_owner = self.next_owner.wrapping_add(1);
        id
    }
}

/// One stable internal endpoint for receive-channel readiness. External
/// readers register only interest here; the channel always keeps this waker,
/// never a rotating borrowed-task waker.
struct ReadCoordinatorInner {
    state: Mutex<ReadCoordinatorState>,
}

impl ReadCoordinatorInner {
    fn new() -> Self {
        Self {
            state: Mutex::new(ReadCoordinatorState {
                readiness_epoch: 0,
                physical_poll_active: false,
                deferred_readiness: false,
                owner: None,
                permit_waiters: BTreeMap::new(),
                data_waiters: BTreeMap::new(),
                owner_data_waiter: None,
                next_waiter: 1,
                next_owner: 1,
                #[cfg(test)]
                wake_inside_physical_probe: false,
                #[cfg(test)]
                physical_poll_hook: None,
            }),
        }
    }

    fn begin_physical_poll(&self) -> u64 {
        let mut state = self.state.lock().unwrap();
        debug_assert!(
            !state.physical_poll_active,
            "logical read exclusion must prevent nested physical polls"
        );
        state.physical_poll_active = true;
        state.readiness_epoch
    }

    fn publish_readiness(&self) {
        let waiters = {
            let mut state = self.state.lock().unwrap();
            state.readiness_epoch = state.readiness_epoch.wrapping_add(1);
            state.deferred_readiness = true;
            if state.physical_poll_active {
                Vec::new()
            } else if state.owner.is_some() {
                // The framed owner may be asleep inside its exclusive scan:
                // readiness reaches that owner, while competing readers stay
                // deferred until the guard releases exclusion.
                state
                    .owner_data_waiter
                    .and_then(|id| state.data_waiters.remove(&id))
                    .into_iter()
                    .collect()
            } else {
                state.deferred_readiness = false;
                std::mem::take(&mut state.data_waiters)
                    .into_values()
                    .collect::<Vec<_>>()
            }
        };
        for waiter in waiters {
            waiter.wake();
        }
    }

    fn release_logical(&self, owner: Option<ReadOwnerId>) -> ReadWakeBatch {
        self.release_logical_inner(owner, false)
    }

    fn release_logical_with_poll_reset(&self, owner: ReadOwnerId) -> ReadWakeBatch {
        self.release_logical_inner(Some(owner), true)
    }

    fn release_logical_inner(
        &self,
        owner: Option<ReadOwnerId>,
        reset_physical_poll: bool,
    ) -> ReadWakeBatch {
        let mut batch = ReadWakeBatch::default();
        let mut removed_owner = None;
        {
            let mut state = self.state.lock().unwrap();
            if reset_physical_poll {
                state.physical_poll_active = false;
            }
            let Some(owner_id) = owner else {
                return batch;
            };
            if state.owner != Some(owner_id) {
                return batch;
            }
            state.owner = None;
            if let Some(id) = state.owner_data_waiter.take() {
                removed_owner = state.data_waiters.remove(&id);
            }
            batch.permit_waiters = std::mem::take(&mut state.permit_waiters)
                .into_values()
                .collect();
            if state.deferred_readiness {
                state.deferred_readiness = false;
                batch.data_waiters = std::mem::take(&mut state.data_waiters)
                    .into_values()
                    .collect();
            }
        }
        drop(removed_owner);
        batch
    }

    #[cfg(test)]
    fn arm_wake_inside_physical_probe(&self) {
        self.state.lock().unwrap().wake_inside_physical_probe = true;
    }

    #[cfg(test)]
    fn take_wake_inside_physical_probe(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        std::mem::take(&mut state.wake_inside_physical_probe)
    }

    #[cfg(test)]
    fn arm_physical_poll_hook(&self, hook: Box<dyn FnMut() + Send>) {
        self.state.lock().unwrap().physical_poll_hook = Some(hook);
    }

    #[cfg(test)]
    fn take_physical_poll_hook(&self) -> Option<Box<dyn FnMut() + Send>> {
        self.state.lock().unwrap().physical_poll_hook.take()
    }
}

impl Wake for ReadCoordinatorInner {
    fn wake(self: Arc<Self>) {
        self.publish_readiness();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.publish_readiness();
    }
}

struct LogicalReadPermit {
    inner: Arc<ReadCoordinatorInner>,
    owner: Option<ReadOwnerId>,
}

impl Drop for LogicalReadPermit {
    fn drop(&mut self) {
        self.inner.release_logical(self.owner.take()).dispatch(None);
    }
}

struct ReadPermitRegistration {
    inner: Arc<ReadCoordinatorInner>,
    id: Option<u64>,
}

impl ReadPermitRegistration {
    fn new(inner: Arc<ReadCoordinatorInner>) -> Self {
        Self { inner, id: None }
    }

    /// Non-blocking logical-exclusion entry for synchronous peek helpers.
    /// Returns `None` without registering any waiter when another reader owns
    /// exclusion.
    fn try_begin_sync_poll(&mut self) -> Option<(ReadOwnerId, u64)> {
        let mut replaced = None;
        let acquired = {
            let mut state = self.inner.state.lock().unwrap();
            if state.owner.is_none() {
                let owner = state.next_owner_id();
                state.owner = Some(owner);
                debug_assert!(
                    !state.physical_poll_active,
                    "logical read exclusion must prevent nested physical polls"
                );
                state.physical_poll_active = true;
                let epoch = state.readiness_epoch;
                if let Some(id) = self.id.take() {
                    replaced = state.permit_waiters.remove(&id);
                }
                Some((owner, epoch))
            } else {
                None
            }
        };
        drop(replaced);
        acquired
    }

    /// Acquire logical exclusion and enter the physical poll interval under a
    /// single coordinator lock, avoiding `Arc::clone` and `Waker::clone` on the
    /// uncontended hot path. Only clones `cx.waker()` (outside the lock) when
    /// another consumer currently holds logical exclusion.
    fn try_begin_borrowed_poll(&mut self, cx: &Context<'_>) -> Option<(ReadOwnerId, u64)> {
        if let Some(fast) = self.try_begin_sync_poll() {
            return Some(fast);
        }

        // Contended path: clone user waker outside the coordinator lock.
        let waker = cx.waker().clone();
        let mut replaced = None;
        let acquired = {
            let mut state = self.inner.state.lock().unwrap();
            if state.owner.is_none() {
                let owner = state.next_owner_id();
                state.owner = Some(owner);
                debug_assert!(
                    !state.physical_poll_active,
                    "logical read exclusion must prevent nested physical polls"
                );
                state.physical_poll_active = true;
                let epoch = state.readiness_epoch;
                if let Some(id) = self.id.take() {
                    replaced = state.permit_waiters.remove(&id);
                }
                Some((owner, epoch))
            } else {
                let id = match self.id {
                    Some(id) => id,
                    None => {
                        let id = state.next_id();
                        self.id = Some(id);
                        id
                    }
                };
                replaced = state.permit_waiters.insert(id, waker);
                None
            }
        };
        drop(replaced);
        acquired
    }

    /// Try to win logical exclusion. A busy state records only interest;
    /// the eventual wakeup is not a permit handoff, so a cancelled borrowed
    /// future cannot retain either the permit or part of it.
    fn poll_acquire(&mut self, waker: Waker) -> Option<LogicalReadPermit> {
        let mut replaced = None;
        let acquired = {
            let mut state = self.inner.state.lock().unwrap();
            if state.owner.is_none() {
                let owner = state.next_owner_id();
                state.owner = Some(owner);
                if let Some(id) = self.id.take() {
                    replaced = state.permit_waiters.remove(&id);
                }
                Some(owner)
            } else {
                let id = match self.id {
                    Some(id) => id,
                    None => {
                        let id = state.next_id();
                        self.id = Some(id);
                        id
                    }
                };
                replaced = state.permit_waiters.insert(id, waker);
                None
            }
        };
        drop(replaced);
        acquired.map(|owner| LogicalReadPermit {
            inner: Arc::clone(&self.inner),
            owner: Some(owner),
        })
    }
}

impl Drop for ReadPermitRegistration {
    fn drop(&mut self) {
        let (removed, waiters) = {
            let mut state = self.inner.state.lock().unwrap();
            let removed = self
                .id
                .take()
                .and_then(|id| state.permit_waiters.remove(&id));
            // If the logical permit is already free, cancelling the waiter
            // that happened to be first must not strand the rest: wakeups do
            // not transfer the permit, so there may be no later release event
            // to rediscover them.
            let waiters = if state.owner.is_none() {
                std::mem::take(&mut state.permit_waiters)
                    .into_values()
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            (removed, waiters)
        };
        drop(removed);
        for waiter in waiters {
            waiter.wake();
        }
    }
}

struct LogicalReadAcquire {
    registration: ReadPermitRegistration,
}

impl LogicalReadAcquire {
    fn new(inner: Arc<ReadCoordinatorInner>) -> Self {
        Self {
            registration: ReadPermitRegistration::new(inner),
        }
    }
}

impl Future for LogicalReadAcquire {
    type Output = LogicalReadPermit;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let waker = cx.waker().clone();
        match self.registration.poll_acquire(waker) {
            Some(permit) => Poll::Ready(permit),
            None => Poll::Pending,
        }
    }
}

struct ReadDataRegistration {
    inner: Arc<ReadCoordinatorInner>,
    id: Option<u64>,
}

impl ReadDataRegistration {
    fn new(inner: Arc<ReadCoordinatorInner>) -> Self {
        Self { inner, id: None }
    }

    /// Close a non-pending synchronous read interval and release borrowed
    /// exclusion without touching any `Context`/`Waker`.
    fn finish_sync_poll(
        &mut self,
        epoch: u64,
        readiness_available: bool,
        release_owner: Option<ReadOwnerId>,
    ) -> ReadWakeBatch {
        let mut replaced = None;
        let mut batch = ReadWakeBatch::default();
        {
            let mut state = self.inner.state.lock().unwrap();
            state.physical_poll_active = false;
            let epoch_changed = state.readiness_epoch != epoch;
            state.deferred_readiness = readiness_available || epoch_changed;
            if let Some(id) = self.id.take() {
                replaced = state.data_waiters.remove(&id);
                if state.owner_data_waiter == Some(id) {
                    state.owner_data_waiter = None;
                }
            }
            if let Some(owner_id) = release_owner
                && state.owner == Some(owner_id)
            {
                state.owner = None;
                if !state.permit_waiters.is_empty() {
                    batch.permit_waiters = std::mem::take(&mut state.permit_waiters)
                        .into_values()
                        .collect();
                }
                if state.deferred_readiness {
                    state.deferred_readiness = false;
                    if !state.data_waiters.is_empty() {
                        batch.data_waiters = std::mem::take(&mut state.data_waiters)
                            .into_values()
                            .collect();
                    }
                }
            }
        }
        drop(replaced);
        batch
    }

    /// Close one physical poll interval. Data-interest registration,
    /// interval completion and (for borrowed reads) logical-permit release
    /// are one coordinator critical section; every wakeup is returned inert
    /// and fired by the caller after that lock is gone.
    fn finish_physical_poll(
        &mut self,
        epoch: u64,
        pending: bool,
        readiness_available: bool,
        cx: &Context<'_>,
        release_owner: Option<ReadOwnerId>,
    ) -> ReadWakeBatch {
        // Clone the caller's waker outside the lock, and only when the poll
        // actually pended — ready reads never store a waker.
        let waker = pending.then(|| cx.waker().clone());
        let mut replaced = None;
        let mut batch = ReadWakeBatch::default();
        {
            let mut state = self.inner.state.lock().unwrap();
            state.physical_poll_active = false;
            let epoch_changed = state.readiness_epoch != epoch;
            // A changed epoch is conservatively treated as live readiness:
            // the publication may have landed after the availability snapshot
            // but before this coordinated close. A same-epoch empty poll, by
            // contrast, clears stale deferred readiness instead of turning a
            // mere permit release into a data notification.
            let data_ready = readiness_available || epoch_changed;
            state.deferred_readiness = data_ready;

            if let Some(waker) = waker {
                if epoch_changed {
                    if let Some(id) = self.id.take() {
                        replaced = state.data_waiters.remove(&id);
                        if state.owner_data_waiter == Some(id) {
                            state.owner_data_waiter = None;
                        }
                    }
                    batch.self_wake = Some(waker);
                } else {
                    let id = match self.id {
                        Some(id) => id,
                        None => {
                            let id = state.next_id();
                            self.id = Some(id);
                            id
                        }
                    };
                    replaced = state.data_waiters.insert(id, waker);
                    if release_owner.is_none() {
                        state.owner_data_waiter = Some(id);
                    }
                }
            } else if let Some(id) = self.id.take() {
                replaced = state.data_waiters.remove(&id);
                if state.owner_data_waiter == Some(id) {
                    state.owner_data_waiter = None;
                }
            }

            if let Some(owner_id) = release_owner
                && state.owner == Some(owner_id)
            {
                state.owner = None;
                if !state.permit_waiters.is_empty() {
                    batch.permit_waiters = std::mem::take(&mut state.permit_waiters)
                        .into_values()
                        .collect();
                }
                if state.deferred_readiness {
                    state.deferred_readiness = false;
                    if !state.data_waiters.is_empty() {
                        batch.data_waiters = std::mem::take(&mut state.data_waiters)
                            .into_values()
                            .collect();
                    }
                }
            }
        }
        drop(replaced);
        batch
    }

    fn clear(&mut self) {
        let removed = {
            let mut state = self.inner.state.lock().unwrap();
            self.id.take().and_then(|id| {
                if state.owner_data_waiter == Some(id) {
                    state.owner_data_waiter = None;
                }
                state.data_waiters.remove(&id)
            })
        };
        drop(removed);
    }
}

impl Drop for ReadDataRegistration {
    fn drop(&mut self) {
        self.clear();
    }
}

struct ReadHandleState {
    permit: ReadPermitRegistration,
    data: ReadDataRegistration,
}

impl ReadHandleState {
    fn new(inner: Arc<ReadCoordinatorInner>) -> Self {
        Self {
            permit: ReadPermitRegistration::new(Arc::clone(&inner)),
            data: ReadDataRegistration::new(inner),
        }
    }
}

/// Stream represents a single data stream within a Session.
pub struct Stream {
    id: u32,
    /// Self-weak bound by the session right after `Arc::new` — the
    /// instance identity tagged onto this stream's FIN/SynAck frames.
    self_weak: Mutex<std::sync::Weak<Stream>>,
    reader: Arc<Mutex<StreamReader>>,
    readiness: Arc<ReadCoordinatorInner>,
    readiness_waker: Waker,
    writer: StreamWriter,
    // Only synchronous admission and close operations run under this lock.
    // In particular, no network I/O or await occurs while it is held.
    write_state: Arc<Mutex<WriteState>>,
    close_notify: Notify,
    synack_tx: Mutex<Option<oneshot::Sender<Result<()>>>>,
    /// Write-only bookkeeping — upstream parity for `closeErr`.
    close_error: Mutex<Option<AnyTlsError>>,
    /// Operation state for the exclusive `AsyncRead`/`AsyncWrite` impl on a
    /// bare Stream. These are not shared compatibility waiters: mutable
    /// ownership of the Stream is what scopes them.
    read: ReadHandleState,
    write: WriteHandleState,
    flush: FlushHandleState,
    shutdown: ShutdownHandleState,
    /// One-shot owner-death callback for a pooled checkout.
    owner_end: Mutex<Option<OwnerEndCallback>>,
    /// Client receive slot synchronously retired by local close.
    client_recv_slot: Option<Arc<ClientRecvSlot>>,
    /// Test hook: pause `close_with_error` immediately after revoking the
    /// receive slot, before its owner-end settlement can run.
    #[cfg(test)]
    close_error_revoke_hold: Mutex<Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>>,
}

impl Stream {
    pub fn new(
        id: u32,
        reader: StreamReader,
        writer: StreamWriter,
    ) -> (Self, oneshot::Receiver<Result<()>>) {
        let (synack_tx, synack_rx) = oneshot::channel();
        (
            Self::new_inner(id, reader, writer, Some(synack_tx)),
            synack_rx,
        )
    }

    pub(crate) fn new_without_synack(id: u32, reader: StreamReader, writer: StreamWriter) -> Self {
        Self::new_inner(id, reader, writer, None)
    }

    fn new_inner(
        id: u32,
        reader: StreamReader,
        writer: StreamWriter,
        synack_tx: Option<oneshot::Sender<Result<()>>>,
    ) -> Self {
        let client_recv_slot = reader.client_recv_slot();
        let readiness = Arc::new(ReadCoordinatorInner::new());
        let readiness_waker = Waker::from(Arc::clone(&readiness));
        Self {
            id,
            self_weak: Mutex::new(std::sync::Weak::new()),
            reader: Arc::new(Mutex::new(reader)),
            readiness: Arc::clone(&readiness),
            readiness_waker,
            writer,
            write_state: Arc::new(Mutex::new(WriteState {
                close: WriteClose::Open,
                acquire_generation: 0,
                acquisitions: BTreeMap::new(),
                next_acquisition: 1,
            })),
            close_notify: Notify::new(),
            synack_tx: Mutex::new(synack_tx),
            close_error: Mutex::new(None),
            read: ReadHandleState::new(Arc::clone(&readiness)),
            write: WriteHandleState::default(),
            flush: FlushHandleState::default(),
            shutdown: ShutdownHandleState::default(),
            owner_end: Mutex::new(None),
            client_recv_slot,
            #[cfg(test)]
            close_error_revoke_hold: Mutex::new(None),
        }
    }

    /// Resolve the stream's synack-waiter once; subsequent calls no-op.
    pub fn notify_synack(&self, result: Result<()>) {
        if let Some(tx) = self.take_synack_sender() {
            let _ = tx.send(result);
        }
    }

    pub(crate) fn take_synack_sender(&self) -> Option<oneshot::Sender<Result<()>>> {
        self.synack_tx.lock().unwrap().take()
    }

    #[cfg(test)]
    pub(crate) fn synack_tx_is_unlocked_for_test(&self) -> bool {
        match self.synack_tx.try_lock() {
            Ok(guard) => {
                drop(guard);
                true
            }
            Err(_) => false,
        }
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    /// Bind the self-weak used to tag this instance's control frames.
    pub(crate) fn bind_self(self: &Arc<Self>) {
        *self.self_weak.lock().unwrap() = Arc::downgrade(self);
    }

    /// The owner token a control frame carries — `None` on an unbound
    /// (bare) stream.
    pub(crate) fn owner(&self) -> Option<std::sync::Weak<Stream>> {
        let w = self.self_weak.lock().unwrap().clone();
        (w.strong_count() > 0).then_some(w)
    }

    fn write_owner_key(&self) -> usize {
        Arc::as_ptr(&self.write_state) as usize
    }

    /// Publish write closure and claim terminal effects without waking anyone.
    pub(crate) fn prepare_close_locally(
        &self,
        err: AnyTlsError,
        clean_peer: bool,
    ) -> PreparedClose {
        let mut state = self.write_state.lock().unwrap();
        let synack = self.take_synack_sender();
        let owner_end = self.take_owner_end();
        let local_fin = match &state.close {
            WriteClose::LocalFinQueued(commit) => Some(Arc::clone(commit)),
            _ => None,
        };
        if matches!(state.close, WriteClose::Open | WriteClose::Peer) {
            state.close = if clean_peer {
                WriteClose::Peer
            } else {
                WriteClose::Aborted
            };
        }
        let wake = state.retire_acquisitions();
        *self.close_error.lock().unwrap() = Some(err);
        PreparedClose {
            wake,
            synack,
            owner_end,
            local_fin,
        }
    }

    fn dispatch_write_close(&self, wake: WriteCloseWake) {
        let observer_wakers = self
            .writer
            .budget
            .remove_owner_observers(self.write_owner_key());
        wake.dispatch();
        for waker in observer_wakers {
            waker.wake();
        }
        self.close_notify.notify_waiters();
    }

    /// Mark the stream closed locally without emitting a `Fin` —
    /// upstream `closeLocally` semantics.
    pub fn close_with_error(&self, err: AnyTlsError) {
        let mut close = self.prepare_close_locally(err, false);
        if let Some(slot) = &self.client_recv_slot {
            slot.terminate();
        }
        #[cfg(test)]
        {
            let hold = self.close_error_revoke_hold.lock().unwrap().take();
            if let Some((entered, release)) = hold {
                entered.wait();
                release.wait();
            }
        }
        close.dispatch_write(self);
        if let Some(tx) = close.synack {
            let _ = tx.send(Err(AnyTlsError::StreamClosed));
        }
        if let Some(callback) = close.owner_end {
            callback(OwnerEnd::Discard);
        }
    }

    pub fn is_closed(&self) -> bool {
        self.write_state.lock().unwrap().is_closed()
    }

    #[cfg(test)]
    pub(crate) fn try_is_write_closed(&self) -> Option<bool> {
        self.write_state
            .try_lock()
            .ok()
            .map(|state| state.is_closed())
    }

    pub(crate) fn set_owner_end(&self, callback: OwnerEndCallback) {
        *self.owner_end.lock().unwrap() = Some(callback);
    }

    pub(crate) fn take_owner_end(&self) -> Option<OwnerEndCallback> {
        self.owner_end.lock().unwrap().take()
    }

    #[cfg(test)]
    pub(crate) fn hold_close_with_error_after_revoke(
        &self,
        entered: Arc<std::sync::Barrier>,
        release: Arc<std::sync::Barrier>,
    ) {
        *self.close_error_revoke_hold.lock().unwrap() = Some((entered, release));
    }

    fn mark_closed(&self, terminate_recv: bool) {
        let mut state = self.write_state.lock().unwrap();
        if state.is_closed() {
            return;
        }
        let commit = LocalFinCommit::new();
        let submission = self.writer.submit(WriteRequest::frame(
            Frame::control(Command::Fin, self.id),
            None,
            self.owner(),
            Some(LocalFinCommitToken::new(Arc::clone(&commit), false)),
        ));
        state.close = if submission.is_ok() {
            WriteClose::LocalFinQueued(commit)
        } else {
            WriteClose::LocalFinRejected
        };
        let wake = state.retire_acquisitions();
        drop(state);
        match submission {
            Ok(wake_bits) => self.writer.dispatch(wake_bits),
            Err(request) => drop(request),
        }
        // Local termination must not depend on a peer FIN, writer commit,
        // or the reader's Drop. Remote-FIN eviction deliberately passes
        // false here so receive-sender removal remains the EOF publication
        // point.
        if terminate_recv && let Some(slot) = &self.client_recv_slot {
            slot.terminate();
        }
        self.dispatch_write_close(wake);
    }

    /// Queue exactly one FIN after all accepted writes, including from Drop.
    pub fn close(&self) {
        self.mark_closed(true);
    }

    #[cfg(test)]
    pub(crate) fn close_write_only_for_test(&self) {
        self.mark_closed(false);
    }

    /// A future resolving when the stream dies — local close, peer FIN,
    /// eviction, or session teardown.
    pub fn close_waiter(&self) -> tokio::sync::futures::Notified<'_> {
        self.close_notify.notified()
    }

    #[cfg(test)]
    pub(crate) fn reader(&self) -> &Arc<Mutex<StreamReader>> {
        &self.reader
    }

    /// Take the logical receive guard. It preserves framed-reader exclusion
    /// without holding the physical reader mutex across chunk boundaries.
    pub async fn read_guard(&self) -> StreamReadGuard<'_> {
        let logical = LogicalReadAcquire::new(Arc::clone(&self.readiness)).await;
        StreamReadGuard {
            stream: self,
            _logical: logical,
            trait_data: ReadDataRegistration::new(Arc::clone(&self.readiness)),
        }
    }

    /// Read one chunk through the ordinary managed receive path. Unlike a
    /// framed guard, the logical permit is released before completion and
    /// readiness wakeups are dispatched.
    pub async fn read_data(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut handle = ReadHandleState::new(Arc::clone(&self.readiness));
        std::future::poll_fn(|cx| {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut read_buf = ReadBuf::new(&mut *buf);
            match poll_borrowed_read(
                &self.reader,
                &self.readiness,
                &self.readiness_waker,
                cx,
                &mut read_buf,
                &mut handle,
            ) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    /// Exact reads dispatch every completed frame before starting the next
    /// chunk; they never carry the physical reader lock across the whole span.
    pub async fn read_exact_data(&self, buf: &mut [u8]) -> std::io::Result<()> {
        let mut reader = self.read_guard().await;
        reader.read_exact(buf).await
    }

    /// Accept one frame with session-wide backpressure. Cancellation either
    /// enqueues the entire frame or none of it; the session owns physical I/O.
    pub async fn send_data(&self, data: Bytes) -> Result<()> {
        if data.len() > MAX_FRAME_PAYLOAD {
            return Err(AnyTlsError::Protocol(
                "frame payload exceeds u16 length".into(),
            ));
        }
        if self.is_closed() {
            return Err(AnyTlsError::StreamClosed);
        }
        if data.is_empty() {
            return Ok(());
        }
        let mut data = data;
        loop {
            let granted = WritePermitAcquire::new(self, 1)
                .await
                .map_err(|error| match error {
                    WriteAcquireError::StreamClosed => AnyTlsError::StreamClosed,
                    WriteAcquireError::SessionClosed => AnyTlsError::SessionClosed,
                })?;
            match self.submit_data(data, granted.permit, granted.epoch) {
                DataSubmit::Done(result) => return result,
                DataSubmit::Retry(restored) => data = restored,
            }
        }
    }

    fn submit_data(&self, data: Bytes, permit: WritePermit, epoch: usize) -> DataSubmit {
        let mut data = Some(data);
        let mut permit = Some(permit);
        let outcome = {
            let state = self.write_state.lock().unwrap();
            if state.is_closed() {
                DataAdmission::StreamClosed
            } else if state.acquire_generation != epoch {
                DataAdmission::Stale
            } else {
                match self.writer.submit_data_batch(|queue| {
                    queue.push_back(WriteRequest::frame(
                        Frame::data(self.id, data.take().expect("data admission submits once")),
                        permit.take(),
                        None,
                        None,
                    ));
                }) {
                    Some(wake) => DataAdmission::Admitted(wake),
                    None => DataAdmission::SessionClosed,
                }
            }
        };
        // Rejected permits and payloads are released only after write_state and
        // the queue lock have both been released. A stale payload is returned
        // by value so retry never copies or duplicates it.
        drop(permit);
        match outcome {
            DataAdmission::Admitted(wake) => {
                self.writer.dispatch(wake);
                DataSubmit::Done(Ok(()))
            }
            DataAdmission::StreamClosed => DataSubmit::Done(Err(AnyTlsError::StreamClosed)),
            DataAdmission::SessionClosed => DataSubmit::Done(Err(AnyTlsError::SessionClosed)),
            DataAdmission::Stale => DataSubmit::Retry(data.take().expect("stale payload retained")),
        }
    }

    /// Framing headroom this stream asks callers to reserve ahead of each
    /// owned `WriteBytes` slot.
    pub fn want_write_headroom(&self) -> usize {
        HEADER_OVERHEAD_SIZE
    }

    pub fn take_write_buf(&self, min_cap: usize) -> Option<BytesMut> {
        self.writer.take_write_buf(min_cap)
    }

    fn invalidate_handle_flush(flush: &mut FlushHandleState) {
        flush.clear();
    }

    /// Explicit fixed-snapshot session-FIFO flush. The barrier is chosen on
    /// this future's first poll and remains fixed for its lifetime;
    /// cancellation unregisters only this future's wait registration.
    pub async fn flush_data(&self) -> std::io::Result<()> {
        let submission = submit_flush_admission(&self.write_state, &self.writer)?;
        if let Some(wake) = submission.wake {
            self.writer.dispatch(wake);
        }
        let completion = submission.completion;
        let mut registration = None;
        std::future::poll_fn(|cx| {
            completion.poll_registered(cx, &mut registration, |result| {
                clone_result(result).map_err(std::io::Error::other)
            })
        })
        .await
    }

    /// Explicit bare-stream shutdown: queue the FIN, then wait for that
    /// FIN's independent physical commit rather than for an old flush cache.
    pub async fn shutdown_data(&self) -> std::io::Result<()> {
        self.close();
        let fin = {
            match &self.write_state.lock().unwrap().close {
                WriteClose::LocalFinQueued(commit) => Some(Arc::clone(commit)),
                WriteClose::Peer => None,
                _ => return Err(write_closed()),
            }
        };
        if let Some(commit) = fin {
            if commit.wait().await {
                return Ok(());
            }
            return Err(write_closed());
        }
        self.flush_data().await
    }
}

fn submit_flush_admission(
    write_state: &Arc<Mutex<WriteState>>,
    writer: &StreamWriter,
) -> std::result::Result<FlushSubmit, std::io::Error> {
    let outcome = {
        let mut state = write_state.lock().unwrap();
        if matches!(
            state.close,
            WriteClose::Aborted | WriteClose::LocalFinRejected
        ) {
            None
        } else {
            // Epoch retirement, barrier selection and FIFO append share the
            // write_state → queue admission critical section.
            let retired = state.retire_acquisitions();
            Some(match writer.submit_flush() {
                Ok(submission) => Ok((submission, retired)),
                Err(error) => Err((error, retired)),
            })
        }
    };
    let Some(outcome) = outcome else {
        return Err(write_closed());
    };
    match outcome {
        Ok((mut submission, retired)) => {
            drop(submission.take_cleanup());
            retired.dispatch();
            Ok(submission)
        }
        Err((_error, retired)) => {
            retired.dispatch();
            Err(write_closed())
        }
    }
}

fn poll_flush_data_core(
    write_state: &Arc<Mutex<WriteState>>,
    writer: &StreamWriter,
    cx: &mut Context<'_>,
    handle: &mut FlushHandleState,
) -> Poll<std::io::Result<()>> {
    if handle.completion.is_none() {
        let submission = match submit_flush_admission(write_state, writer) {
            Ok(submission) => submission,
            Err(error) => return Poll::Ready(Err(error)),
        };
        if let Some(wake) = submission.wake {
            writer.dispatch(wake);
        }
        handle.completion = Some(submission.completion);
    }
    let completion = Arc::clone(handle.completion.as_ref().expect("flush target installed"));
    let result = completion.poll_registered(cx, &mut handle.registration, |result| {
        clone_result(result).map_err(std::io::Error::other)
    });
    if result.is_ready() {
        handle.clear();
    }
    result
}

fn poll_shutdown_data_core(
    write_state: &Arc<Mutex<WriteState>>,
    writer: &StreamWriter,
    cx: &mut Context<'_>,
    handle: &mut ShutdownHandleState,
) -> Poll<std::io::Result<()>> {
    if handle.fin.is_none() {
        match &write_state.lock().unwrap().close {
            WriteClose::LocalFinQueued(commit) => handle.fin = Some(Arc::clone(commit)),
            WriteClose::Peer => {}
            _ => return Poll::Ready(Err(write_closed())),
        }
    }
    if let Some(commit) = handle.fin.as_ref().map(Arc::clone) {
        return commit.poll_registered(cx, &mut handle.fin_registration, |committed| {
            if *committed {
                Ok(())
            } else {
                Err(write_closed())
            }
        });
    }
    poll_flush_data_core(write_state, writer, cx, &mut handle.flush)
}

enum WriteAcquireError {
    StreamClosed,
    SessionClosed,
}

struct GrantedWritePermit {
    permit: WritePermit,
    epoch: usize,
}

enum AcquisitionStart {
    Closed,
    Entry {
        epoch: usize,
        poll: BudgetedPollSemaphore,
        waker: Waker,
    },
    Missing {
        epoch: usize,
    },
}

/// Explicit operation-owned budget acquisition. Between polls the complete
/// Tokio acquisition and waker live in the stream registry under this
/// operation's ID; while being polled they are owned by this future outside
/// every lock. Cancellation removes only that ID.
struct WritePermitAcquire<'a> {
    stream: &'a Stream,
    count: u32,
    registration: Option<WriteAcquisition>,
}

impl<'a> WritePermitAcquire<'a> {
    fn new(stream: &'a Stream, count: u32) -> Self {
        Self {
            stream,
            count,
            registration: None,
        }
    }
}

impl Future for WritePermitAcquire<'_> {
    type Output = std::result::Result<GrantedWritePermit, WriteAcquireError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        // Clone before every write-state critical section. When the entry is
        // put back, this is the exact waker registration; when it is not,
        // the unused clone is dropped outside the lock as well.
        let waker = cx.waker().clone();
        loop {
            let start = {
                let mut state = this.stream.write_state.lock().unwrap();
                if state.is_closed() {
                    AcquisitionStart::Closed
                } else if let Some(registration) = this.registration.as_ref() {
                    if let Some(entry) = state.acquisitions.remove(&registration.id) {
                        AcquisitionStart::Entry {
                            epoch: entry.epoch,
                            poll: entry.poll,
                            waker: entry.waker,
                        }
                    } else {
                        AcquisitionStart::Missing {
                            epoch: state.acquire_generation,
                        }
                    }
                } else {
                    AcquisitionStart::Missing {
                        epoch: state.acquire_generation,
                    }
                }
            };
            let (epoch, mut poll) = match start {
                AcquisitionStart::Closed => {
                    this.registration = None;
                    return Poll::Ready(Err(WriteAcquireError::StreamClosed));
                }
                AcquisitionStart::Entry {
                    epoch,
                    poll,
                    waker: old_waker,
                } => {
                    drop(old_waker);
                    (epoch, poll)
                }
                AcquisitionStart::Missing { epoch } => {
                    (epoch, BudgetedPollSemaphore::new(&this.stream.writer))
                }
            };

            let acquired = poll.poll_acquire_many(cx, this.count);
            match acquired {
                Poll::Pending => {
                    let valid = {
                        let state = this.stream.write_state.lock().unwrap();
                        !state.is_closed() && state.acquire_generation == epoch
                    };
                    if !valid {
                        let closed = this.stream.is_closed();
                        drop(poll);
                        if closed {
                            this.registration = None;
                            return Poll::Ready(Err(WriteAcquireError::StreamClosed));
                        }
                        continue;
                    }
                    let entry = AcquisitionEntry {
                        epoch,
                        poll,
                        waker: waker.clone(),
                    };
                    let inserted = {
                        let mut state = this.stream.write_state.lock().unwrap();
                        if state.is_closed() || state.acquire_generation != epoch {
                            None
                        } else {
                            let id = if let Some(registration) = this.registration.as_ref() {
                                registration.id
                            } else {
                                let id = state.next_acquisition;
                                state.next_acquisition = state.next_acquisition.wrapping_add(1);
                                id
                            };
                            state.acquisitions.insert(id, entry);
                            Some(id)
                        }
                    };
                    let Some(id) = inserted else {
                        // `entry` was moved only on the success branch above.
                        // On rejection it remains entirely outside the lock in
                        // the caller-visible control flow; the extra epoch
                        // publication from dropping it is conservative.
                        if this.stream.is_closed() {
                            this.registration = None;
                            return Poll::Ready(Err(WriteAcquireError::StreamClosed));
                        }
                        continue;
                    };
                    if this.registration.is_none() {
                        this.registration = Some(WriteAcquisition {
                            state: Arc::clone(&this.stream.write_state),
                            id,
                            active: true,
                        });
                    }
                    return Poll::Pending;
                }
                Poll::Ready(None) => {
                    drop(poll);
                    this.registration = None;
                    return Poll::Ready(Err(WriteAcquireError::SessionClosed));
                }
                Poll::Ready(Some(permit)) => {
                    let (closed, current_epoch) = {
                        let state = this.stream.write_state.lock().unwrap();
                        (state.is_closed(), state.acquire_generation)
                    };
                    if closed || current_epoch != epoch {
                        drop(permit);
                        drop(poll);
                        if closed {
                            this.registration = None;
                            return Poll::Ready(Err(WriteAcquireError::StreamClosed));
                        }
                        continue;
                    }
                    drop(poll);
                    this.registration = None;
                    return Poll::Ready(Ok(GrantedWritePermit { permit, epoch }));
                }
            }
        }
    }
}

enum Admission {
    Admitted(WakeBits),
    StreamClosed,
    SessionClosed,
}

enum DataAdmission {
    Admitted(WakeBits),
    StreamClosed,
    SessionClosed,
    Stale,
}

enum DataSubmit {
    Done(Result<()>),
    Retry(Bytes),
}

/// `write_state → queue` admission. The critical section performs only the
/// close re-check and atomic queue append; the permit and every rejected
/// frame are released after both locks have been released, and the returned
/// writer wake is dispatched by the caller.
fn admit_write_core(
    write_state: &Arc<Mutex<WriteState>>,
    permit: WritePermit,
    submit: impl FnOnce(&mut Option<WritePermit>) -> Option<WakeBits>,
) -> Admission {
    let mut permit = Some(permit);
    let mut submit = Some(submit);
    let admission = {
        let state = write_state.lock().unwrap();
        if state.is_closed() {
            Admission::StreamClosed
        } else {
            match submit.take().expect("admission submit consumed once")(&mut permit) {
                Some(wake) => Admission::Admitted(wake),
                None => Admission::SessionClosed,
            }
        }
    };
    drop(permit);
    admission
}

/// Borrowed `AsyncWrite`/`WriteBytes` admission. Pending never stores a real
/// or partial permit in the handle: only a zero-credit observer keyed by the
/// needed permit count survives until the handle's next poll or Drop.
#[allow(
    clippy::too_many_arguments,
    reason = "internal helper shared by poll_write and poll_write_bytes with caller-owned state references"
)]
fn poll_borrowed_write_with<T>(
    write_state: &Arc<Mutex<WriteState>>,
    writer: &StreamWriter,
    owner_key: usize,
    cx: &mut Context<'_>,
    count: usize,
    handle: &mut WriteHandleState,
    submit: impl FnOnce(&mut Option<WritePermit>) -> Option<WakeBits>,
    done: T,
) -> Poll<std::io::Result<T>> {
    let mut submit = Some(submit);
    let count32 = count as u32;
    loop {
        if handle.observer.is_some() && handle.observer_count != count32 {
            handle.clear();
        }
        let epoch = writer.budget.epoch();
        match writer.budget.try_acquire_many_owned(count32) {
            Ok(permit) => {
                handle.clear();
                let admission = admit_write_core(
                    write_state,
                    permit,
                    submit.take().expect("submit consumed once"),
                );
                return match admission {
                    Admission::Admitted(wake) => {
                        writer.dispatch(wake);
                        Poll::Ready(Ok(done))
                    }
                    Admission::StreamClosed | Admission::SessionClosed => {
                        Poll::Ready(Err(write_closed()))
                    }
                };
            }
            Err(tokio::sync::TryAcquireError::Closed) => {
                handle.clear();
                return Poll::Ready(Err(write_closed()));
            }
            Err(tokio::sync::TryAcquireError::NoPermits) => {
                if write_state.lock().unwrap().is_closed() {
                    handle.clear();
                    return Poll::Ready(Err(write_closed()));
                }
                match writer.budget.register_observer(
                    epoch,
                    count32,
                    owner_key,
                    cx.waker().clone(),
                    &mut handle.observer,
                ) {
                    WriteObserverRegister::Registered(_) => {
                        handle.observer_count = count32;
                        // Registration and stream-close removal both go through
                        // the budget registry, but close itself is published in
                        // write_state. Re-check after insertion: either close is
                        // already visible here, or its owner scan is guaranteed
                        // to see this registration and wake it.
                        if write_state.lock().unwrap().is_closed() {
                            handle.clear();
                            return Poll::Ready(Err(write_closed()));
                        }
                        return Poll::Pending;
                    }
                    WriteObserverRegister::EpochChanged => continue,
                    WriteObserverRegister::Closed => {
                        handle.clear();
                        return Poll::Ready(Err(write_closed()));
                    }
                }
            }
        }
    }
}

fn poll_write_bytes_with_handle(
    write_state: &Arc<Mutex<WriteState>>,
    writer: &StreamWriter,
    owner_key: usize,
    stream_id: u32,
    cx: &mut Context<'_>,
    bytes: &mut Option<BytesMut>,
    handle: &mut WriteHandleState,
) -> Poll<std::io::Result<()>> {
    let Some(b) = bytes.as_ref() else {
        return Poll::Ready(if write_state.lock().unwrap().is_closed() {
            Err(write_closed())
        } else {
            Ok(())
        });
    };
    if b.is_empty() {
        if write_state.lock().unwrap().is_closed() {
            return Poll::Ready(Err(write_closed()));
        }
        bytes.take();
        return Poll::Ready(Ok(()));
    }
    // Caller-reserved framing space? A complying caller's slot leads with
    // HEADER_OVERHEAD_SIZE zeros; a bare-payload slot falls back to per-frame
    // headers but remains legal for direct Stream callers.
    let headroom =
        if b.len() >= HEADER_OVERHEAD_SIZE && b[..HEADER_OVERHEAD_SIZE].iter().all(|v| *v == 0) {
            HEADER_OVERHEAD_SIZE
        } else {
            0
        };
    let payload_len = b.len() - headroom;
    let frames_needed = payload_len
        .div_ceil(MAX_FRAME_PAYLOAD)
        .clamp(1, QUEUED_FRAMES);
    let mut remainder = BytesMut::new();
    std::task::ready!(poll_borrowed_write_with(
        write_state,
        writer,
        owner_key,
        cx,
        frames_needed,
        &mut *handle,
        |permit| {
            writer.submit_data_batch(|queue| {
                let mut rest = bytes.take().expect("slot checked non-empty");
                let permit = permit.as_mut().expect("admission acquired frame permits");
                for index in 0..frames_needed {
                    let one = permit.split(1).expect("one permit per frame");
                    if index == 0 && headroom > 0 {
                        let take = headroom + payload_len.min(MAX_FRAME_PAYLOAD);
                        let mut image = if take == rest.len() {
                            // Whole-slab move preserves unique ownership (no Arc
                            // promotion) so the session writer can recycle the slab.
                            std::mem::take(&mut rest)
                        } else {
                            rest.split_to(take)
                        };
                        let plen = (take - headroom) as u16;
                        image[0] = u8::from(Command::Push);
                        image[1..5].copy_from_slice(&stream_id.to_be_bytes());
                        image[5..7].copy_from_slice(&plen.to_be_bytes());
                        queue.push_back(WriteRequest::Wire {
                            wire: image,
                            _permit: Some(one),
                            completion: None,
                        });
                    } else {
                        let take = rest.len().min(MAX_FRAME_PAYLOAD);
                        let chunk = rest.split_to(take);
                        queue.push_back(WriteRequest::frame(
                            Frame::data(stream_id, chunk.freeze()),
                            Some(one),
                            None,
                            None,
                        ));
                    }
                }
                remainder = rest;
            })
        },
        ()
    ))?;
    if !remainder.is_empty() {
        // Only reachable for a slot needing > QUEUED_FRAMES frames: put back
        // the undrained remainder behind a fresh reserved prefix so it
        // satisfies the same slot contract on the next poll.
        let mut pending = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + remainder.len());
        pending.extend_from_slice(&[0u8; HEADER_OVERHEAD_SIZE]);
        pending.extend_from_slice(&remainder);
        *bytes = Some(pending);
    }
    Poll::Ready(Ok(()))
}

fn write_closed() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "AnyTLS write side closed")
}

struct PhysicalRead {
    epoch: u64,
    result: Poll<std::io::Result<()>>,
    readiness_available: bool,
    completion: Option<ClientReadCompletion>,
}

/// Stack-borrowed rollback guard for `poll_borrowed_read`: normally consumed
/// by `finish_physical_poll` with zero drop work; releases exclusion and
/// clears `physical_poll_active` only if a panic unwinds mid-poll.
struct BorrowedPollGuard<'a> {
    inner: &'a ReadCoordinatorInner,
    owner: Option<ReadOwnerId>,
}

impl Drop for BorrowedPollGuard<'_> {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            self.inner
                .release_logical_with_poll_reset(owner)
                .dispatch(None);
        }
    }
}

fn poll_physical_readbuf_in_epoch(
    reader: &Arc<Mutex<StreamReader>>,
    #[cfg_attr(not(test), allow(unused_variables))] readiness: &Arc<ReadCoordinatorInner>,
    readiness_waker: &Waker,
    epoch: u64,
    buf: &mut ReadBuf<'_>,
) -> PhysicalRead {
    // The receive channel sees only this stable internal waker. External
    // operation wakers live in the coordinator's interest registry instead.
    let mut readiness_cx = Context::from_waker(readiness_waker);
    let mut guard = reader.lock().unwrap();
    let (result, completion) = guard.poll_read_with_completion(&mut readiness_cx, buf);
    #[cfg(test)]
    {
        if readiness.take_wake_inside_physical_probe() {
            readiness_waker.wake_by_ref();
        }
        if let Some(mut hook) = readiness.take_physical_poll_hook() {
            hook();
        }
    }
    let readiness_available = guard.readiness_available();
    drop(guard);
    PhysicalRead {
        epoch,
        result,
        readiness_available,
        completion,
    }
}

fn poll_read_readbuf_with_permit(
    reader: &Arc<Mutex<StreamReader>>,
    readiness: &Arc<ReadCoordinatorInner>,
    readiness_waker: &Waker,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
    registration: &mut ReadDataRegistration,
) -> Poll<std::io::Result<()>> {
    let epoch = readiness.begin_physical_poll();
    let physical = poll_physical_readbuf_in_epoch(reader, readiness, readiness_waker, epoch, buf);
    let pending = physical.result.is_pending();
    let wake = registration.finish_physical_poll(
        physical.epoch,
        pending,
        physical.readiness_available,
        cx,
        None,
    );
    wake.dispatch(physical.completion);
    physical.result
}

fn poll_read_slice_with_permit(
    reader: &Arc<Mutex<StreamReader>>,
    readiness: &Arc<ReadCoordinatorInner>,
    readiness_waker: &Waker,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    registration: &mut ReadDataRegistration,
) -> Poll<std::io::Result<usize>> {
    if buf.is_empty() {
        registration.clear();
        return Poll::Ready(Ok(0));
    }
    let mut read_buf = ReadBuf::new(buf);
    match poll_read_readbuf_with_permit(
        reader,
        readiness,
        readiness_waker,
        cx,
        &mut read_buf,
        registration,
    ) {
        Poll::Ready(Ok(())) => {
            let len = read_buf.filled().len();
            Poll::Ready(Ok(len))
        }
        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        Poll::Pending => Poll::Pending,
    }
}

fn poll_borrowed_read(
    reader: &Arc<Mutex<StreamReader>>,
    readiness: &Arc<ReadCoordinatorInner>,
    readiness_waker: &Waker,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
    handle: &mut ReadHandleState,
) -> Poll<std::io::Result<()>> {
    if buf.remaining() == 0 {
        handle.data.clear();
        return Poll::Ready(Ok(()));
    }
    let Some((owner, epoch)) = handle.permit.try_begin_borrowed_poll(cx) else {
        // The operation cannot inspect data while another consumer owns the
        // byte stream. Keep only permit interest; a stale data interest would
        // be a useless extra wake.
        handle.data.clear();
        return Poll::Pending;
    };
    let mut owner_guard = BorrowedPollGuard {
        inner: readiness,
        owner: Some(owner),
    };
    let physical = poll_physical_readbuf_in_epoch(reader, readiness, readiness_waker, epoch, buf);
    let pending = physical.result.is_pending();
    let wake = handle.data.finish_physical_poll(
        physical.epoch,
        pending,
        physical.readiness_available,
        cx,
        owner_guard.owner.take(),
    );
    wake.dispatch(physical.completion);
    physical.result
}

/// Logical stream-reader guard for framed parsers. Methods delegate to the
/// managed receive path: every chunk releases the physical reader mutex before
/// a final-byte delivery wakeup is dispatched.
pub struct StreamReadGuard<'a> {
    stream: &'a Stream,
    // Data interest is cancelled before exclusion is released: Rust drops
    // fields in declaration order, so stale owner interest cannot be drained
    // as if it belonged to a competing reader.
    trait_data: ReadDataRegistration,
    _logical: LogicalReadPermit,
}

impl StreamReadGuard<'_> {
    pub async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let stream = self.stream;
        let mut registration = ReadDataRegistration::new(Arc::clone(&stream.readiness));
        std::future::poll_fn(|cx| {
            poll_read_slice_with_permit(
                &stream.reader,
                &stream.readiness,
                &stream.readiness_waker,
                cx,
                buf,
                &mut registration,
            )
        })
        .await
    }

    pub async fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let mut offset = 0;
        while offset < buf.len() {
            let n = self.read(&mut buf[offset..]).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "Failed to read exact {} bytes, only read {}",
                        buf.len(),
                        offset
                    ),
                ));
            }
            offset += n;
        }
        Ok(())
    }
}

impl AsyncRead for StreamReadGuard<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        poll_read_readbuf_with_permit(
            &this.stream.reader,
            &this.stream.readiness,
            &this.stream.readiness_waker,
            cx,
            buf,
            &mut this.trait_data,
        )
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        poll_borrowed_read(
            &this.reader,
            &this.readiness,
            &this.readiness_waker,
            cx,
            buf,
            &mut this.read,
        )
    }
}

#[derive(Default)]
struct WriteHalfState {
    write: WriteHandleState,
    flush: FlushHandleState,
    shutdown: ShutdownHandleState,
}

impl WriteHalfState {
    fn poll_write_data(
        &mut self,
        stream: &Stream,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = buf.len().min(MAX_FRAME_PAYLOAD);
        let write_state = &stream.write_state;
        let writer = &stream.writer;
        let owner_key = stream.write_owner_key();
        let stream_id = stream.id;
        let result = poll_borrowed_write_with(
            write_state,
            writer,
            owner_key,
            cx,
            1,
            &mut self.write,
            |permit| {
                writer.submit_data_batch(|queue| {
                    queue.push_back(WriteRequest::frame(
                        Frame::data(stream_id, Bytes::copy_from_slice(&buf[..len])),
                        permit.take(),
                        None,
                        None,
                    ));
                })
            },
            len,
        );
        if matches!(result, Poll::Ready(Ok(_))) {
            Stream::invalidate_handle_flush(&mut self.flush);
        }
        result
    }

    fn poll_write_bytes_data(
        &mut self,
        stream: &Stream,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        let result = poll_write_bytes_with_handle(
            &stream.write_state,
            &stream.writer,
            stream.write_owner_key(),
            stream.id,
            cx,
            bytes,
            &mut self.write,
        );
        if matches!(result, Poll::Ready(Ok(()))) {
            Stream::invalidate_handle_flush(&mut self.flush);
        }
        result
    }

    fn poll_flush_data(
        &mut self,
        stream: &Stream,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.flush.completion.is_none() {
            self.write.clear();
        }
        poll_flush_data_core(&stream.write_state, &stream.writer, cx, &mut self.flush)
    }

    fn poll_shutdown_data(
        &mut self,
        stream: &Stream,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        stream.close();
        poll_shutdown_data_core(&stream.write_state, &stream.writer, cx, &mut self.shutdown)
    }
}

/// `Arc<Stream>` as a relay-facing conn. `Clone` copies only the stream
/// reference: every handle owns independent read/write/flush/shutdown
/// operation state.
pub struct StreamIo {
    stream: Arc<Stream>,
    read: ReadHandleState,
    write: WriteHalfState,
}

impl StreamIo {
    pub fn new(stream: Arc<Stream>) -> Self {
        let read = ReadHandleState::new(Arc::clone(&stream.readiness));
        Self {
            stream,
            read,
            write: WriteHalfState::default(),
        }
    }

    pub fn stream(&self) -> &Arc<Stream> {
        &self.stream
    }

    /// Synchronous fast path for reading the stream's leading SOCKS5
    /// destination address when `[SYN, addr]` already arrived in one batch.
    /// Returns `Ok(None)` without consuming bytes when incomplete or contended,
    /// letting callers fall back to `uot::read_socks_addr`.
    pub fn try_read_socks_addr(&mut self) -> Result<Option<crate::uot::UotAddr>> {
        let Some((owner, epoch)) = self.read.permit.try_begin_sync_poll() else {
            return Ok(None);
        };
        let mut owner_guard = BorrowedPollGuard {
            inner: &self.stream.readiness,
            owner: Some(owner),
        };
        let (result, readiness_available) = {
            let mut guard = self.stream.reader.lock().unwrap();
            let res = guard.try_read_server_socks_addr();
            let avail = guard.readiness_available();
            (res, avail)
        };
        let wake =
            self.read
                .data
                .finish_sync_poll(epoch, readiness_available, owner_guard.owner.take());
        wake.dispatch(None);
        result
    }

    /// State-handle write poll: registrations belong to this `StreamIo`
    /// clone, never to the shared stream or to another clone.
    pub fn poll_write_data(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.write.poll_write_data(&self.stream, cx, buf)
    }

    pub fn poll_write_bytes_data(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        self.write.poll_write_bytes_data(&self.stream, cx, bytes)
    }

    pub fn poll_flush_data(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.write.poll_flush_data(&self.stream, cx)
    }

    pub fn into_split(self) -> (StreamReadHalf, StreamWriteHalf) {
        let read_stream = Arc::clone(&self.stream);
        (
            StreamReadHalf {
                stream: read_stream,
                read: self.read,
            },
            StreamWriteHalf {
                stream: self.stream,
                state: self.write,
            },
        )
    }

    pub fn poll_shutdown_data(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.write.poll_shutdown_data(&self.stream, cx)
    }
}

impl Clone for StreamIo {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.stream))
    }
}

impl std::ops::Deref for StreamIo {
    type Target = Stream;
    fn deref(&self) -> &Stream {
        &self.stream
    }
}

impl AsyncRead for StreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        poll_borrowed_read(
            &this.stream.reader,
            &this.stream.readiness,
            &this.stream.readiness_waker,
            cx,
            buf,
            &mut this.read,
        )
    }
}

impl AsyncWrite for StreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.get_mut().poll_write_data(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().poll_flush_data(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().poll_shutdown_data(cx)
    }
}

impl meow_common::WriteBytes for StreamIo {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().poll_write_bytes_data(cx, bytes)
    }
    fn want_write_headroom(&self) -> usize {
        self.stream.want_write_headroom()
    }
    fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
        self.stream.take_write_buf(min_cap)
    }
    fn recycles_write_bufs(&self) -> bool {
        true
    }
}

/// `ProxyConn` for the frame-multiplexed stream: NO `tcp_stream` (the
/// relay must never splice a muxed logical flow), `write_bytes` exposes
/// the headroom path above so inbound TCP relays batch zero-copy.
impl meow_common::ProxyConn for StreamIo {
    fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
        Some(self)
    }

    fn can_split(&self) -> bool {
        true
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        let (r, w) = (*self).into_split();
        Some((Box::new(r), Box::new(w)))
    }
}

pub struct StreamReadHalf {
    stream: Arc<Stream>,
    read: ReadHandleState,
}

impl AsyncRead for StreamReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        poll_borrowed_read(
            &this.stream.reader,
            &this.stream.readiness,
            &this.stream.readiness_waker,
            cx,
            buf,
            &mut this.read,
        )
    }
}

pub struct StreamWriteHalf {
    stream: Arc<Stream>,
    state: WriteHalfState,
}

impl StreamWriteHalf {
    pub fn stream(&self) -> &Arc<Stream> {
        &self.stream
    }
}

impl AsyncWrite for StreamWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.state.poll_write_data(&this.stream, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.state.poll_flush_data(&this.stream, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.state.poll_shutdown_data(&this.stream, cx)
    }
}

impl meow_common::WriteBytes for StreamWriteHalf {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.state.poll_write_bytes_data(&this.stream, cx, bytes)
    }

    fn want_write_headroom(&self) -> usize {
        self.stream.want_write_headroom()
    }

    fn take_write_buf(&mut self, min_cap: usize) -> Option<BytesMut> {
        self.stream.take_write_buf(min_cap)
    }

    fn recycles_write_bufs(&self) -> bool {
        true
    }
}

impl meow_common::ConnWriteHalf for StreamWriteHalf {
    fn write_bytes(&mut self) -> Option<&mut dyn meow_common::WriteBytes> {
        Some(self)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = buf.len().min(MAX_FRAME_PAYLOAD);
        let write_state = &this.write_state;
        let writer = &this.writer;
        let owner_key = this.write_owner_key();
        let stream_id = this.id;
        let result = poll_borrowed_write_with(
            write_state,
            writer,
            owner_key,
            cx,
            1,
            &mut this.write,
            |permit| {
                writer.submit_data_batch(|queue| {
                    queue.push_back(WriteRequest::frame(
                        Frame::data(stream_id, Bytes::copy_from_slice(&buf[..len])),
                        permit.take(),
                        None,
                        None,
                    ));
                })
            },
            len,
        );
        if matches!(result, Poll::Ready(Ok(_))) {
            Stream::invalidate_handle_flush(&mut this.flush);
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.flush.completion.is_none() {
            this.write.clear();
        }
        poll_flush_data_core(&this.write_state, &this.writer, cx, &mut this.flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.close();
        poll_shutdown_data_core(&this.write_state, &this.writer, cx, &mut this.shutdown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::writer::WriteReceiver;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    fn stream() -> (Stream, WriteReceiver) {
        let (writer, rx) = StreamWriter::channel();
        let (_, reader_rx) = mpsc::unbounded_channel();
        (
            Stream::new(1, StreamReader::new(1, reader_rx), writer).0,
            rx,
        )
    }

    fn client_stream() -> (
        Stream,
        WriteReceiver,
        mpsc::UnboundedSender<crate::session::stream_reader::ClientRxMark>,
        Arc<ClientRecvSlot>,
    ) {
        let (writer, rx) = StreamWriter::channel();
        let meter = Arc::new(crate::session::stream_reader::ClientDemuxMeter::default());
        let (tx, events, slot) = crate::session::stream_reader::client_receive_channel(meter);
        (
            Stream::new(
                1,
                StreamReader::new_client(1, events, Arc::clone(&slot)),
                writer,
            )
            .0,
            rx,
            tx,
            slot,
        )
    }

    fn frame(request: WriteRequest) -> Frame {
        match request {
            WriteRequest::Frame { frame, .. } => frame,
            WriteRequest::Flush(_) | WriteRequest::Wire { .. } => panic!("expected frame"),
        }
    }

    #[tokio::test]
    async fn writes_are_bounded_and_fin_follows_accepted_data() {
        let (mut stream, mut rx) = stream();
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        assert!(rx.try_recv().is_err());
        for _ in 0..QUEUED_FRAMES {
            stream.write_all(b"data").await.unwrap();
        }
        let mut write = Box::pin(stream.write(b"blocked"));
        assert!(
            write
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(write);
        stream.close();
        assert!(
            stream
                .send_data(Bytes::from_static(b"after-fin"))
                .await
                .is_err()
        );
        for _ in 0..QUEUED_FRAMES {
            assert_eq!(frame(rx.recv().await.unwrap()).data, b"data"[..]);
        }
        assert_eq!(frame(rx.recv().await.unwrap()).cmd, Command::Fin);
        stream.close();
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn oversized_tcp_write_is_chunked() {
        let (mut stream, mut rx) = stream();
        let data = vec![42; MAX_FRAME_PAYLOAD + 5];
        stream.write_all(&data).await.unwrap();
        assert_eq!(
            frame(rx.recv().await.unwrap()).data.len(),
            MAX_FRAME_PAYLOAD
        );
        assert_eq!(frame(rx.recv().await.unwrap()).data.len(), 5);
        assert!(stream.send_data(Bytes::from(data)).await.is_err());
    }

    #[tokio::test]
    async fn flush_waits_for_writer_acknowledgement() {
        let (mut stream, mut rx) = stream();
        let mut flush = Box::pin(stream.flush());
        assert!(
            flush
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        match rx.recv().await.unwrap() {
            WriteRequest::Flush(Some(commit)) => commit.complete(Ok(())),
            _ => panic!("expected flush"),
        }
        flush.await.unwrap();
    }

    #[tokio::test]
    async fn close_wakes_a_blocked_async_send() {
        let (mut stream, _rx) = stream();
        for _ in 0..QUEUED_FRAMES {
            stream.write_all(b"data").await.unwrap();
        }
        let mut send = Box::pin(stream.send_data(Bytes::from_static(b"blocked")));
        assert!(
            send.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        stream.close();
        assert!(send.await.is_err());
    }

    /// B3: a slot carrying the caller's reserved headroom prefix ships
    /// as ONE contiguous `WriteRequest::Wire` — header overlaid in
    /// place, payload untouched, pointer identity preserved.
    #[tokio::test]
    async fn headroom_slot_produces_contiguous_wire_frame() {
        let (stream, mut rx) = stream();
        let mut io = StreamIo::new(Arc::new(stream));
        let mut buf = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + 11);
        buf.extend_from_slice(&[0u8; HEADER_OVERHEAD_SIZE]);
        buf.extend_from_slice(b"hello world");
        let payload_ptr = buf[HEADER_OVERHEAD_SIZE..].as_ptr();
        let mut slot = Some(buf);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            io.poll_write_bytes_data(&mut cx, &mut slot),
            Poll::Ready(Ok(()))
        ));
        assert!(slot.is_none(), "consumed slot is cleared");
        match rx.recv().await.unwrap() {
            WriteRequest::Wire { wire, .. } => {
                // [cmd | sid | len | payload] — one contiguous Bytes.
                assert_eq!(wire[0], u8::from(Command::Push));
                assert_eq!(u32::from_be_bytes(wire[1..5].try_into().unwrap()), 1);
                assert_eq!(u16::from_be_bytes([wire[5], wire[6]]), 11);
                assert_eq!(&wire[7..], b"hello world");
                // The wire image IS the caller's allocation: the payload
                // starts exactly where the caller's payload did.
                assert_eq!(wire[HEADER_OVERHEAD_SIZE..].as_ptr(), payload_ptr);
            }
            other => panic!("expected a Wire request, got a frame of {:?}", {
                match other {
                    WriteRequest::Frame { frame, .. } => u8::from(frame.cmd),
                    WriteRequest::Flush(_) => 255,
                    WriteRequest::Wire { .. } => unreachable!(),
                }
            }),
        }
        assert!(rx.try_recv().is_err(), "one fill → one frame");
    }

    /// B3: a slot WITHOUT the reserved prefix takes the ordinary
    /// `Frame::data` path — payload split at `MAX_FRAME_PAYLOAD`, one
    /// budget permit per frame.
    #[tokio::test]
    async fn bare_slot_chunks_into_plain_frames() {
        let (stream, mut rx) = stream();
        let mut io = StreamIo::new(Arc::new(stream));
        let payload = vec![0x5Au8; MAX_FRAME_PAYLOAD + 5];
        let mut slot = Some(BytesMut::from(&payload[..]));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            io.poll_write_bytes_data(&mut cx, &mut slot),
            Poll::Ready(Ok(()))
        ));
        assert!(slot.is_none());
        let first = frame(rx.recv().await.unwrap());
        assert_eq!(first.cmd, Command::Push);
        assert_eq!(first.data.len(), MAX_FRAME_PAYLOAD);
        let second = frame(rx.recv().await.unwrap());
        assert_eq!(second.data.len(), 5);
        assert_eq!(&second.data[..], &payload[MAX_FRAME_PAYLOAD..]);
        assert!(rx.try_recv().is_err());
    }

    /// B3: the headroom prefix and a >MAX_FRAME_PAYLOAD payload combine
    /// into a contiguous first frame + `Frame::data` continuation — and
    /// the first frame is exactly `HEADER + MAX_FRAME_PAYLOAD` long.
    #[tokio::test]
    async fn headroom_slot_oversized_continues_as_plain_frames() {
        let (stream, mut rx) = stream();
        let mut io = StreamIo::new(Arc::new(stream));
        let mut buf = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + MAX_FRAME_PAYLOAD + 3);
        buf.extend_from_slice(&[0u8; HEADER_OVERHEAD_SIZE]);
        buf.extend_from_slice(&vec![0x77u8; MAX_FRAME_PAYLOAD + 3]);
        let mut slot = Some(buf);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            io.poll_write_bytes_data(&mut cx, &mut slot),
            Poll::Ready(Ok(()))
        ));
        match rx.recv().await.unwrap() {
            WriteRequest::Wire { wire, .. } => {
                assert_eq!(wire.len(), HEADER_OVERHEAD_SIZE + MAX_FRAME_PAYLOAD);
                assert_eq!(
                    u16::from_be_bytes([wire[5], wire[6]]) as usize,
                    MAX_FRAME_PAYLOAD
                );
            }
            _ => panic!("first frame must be the contiguous Wire image"),
        }
        let rest = frame(rx.recv().await.unwrap());
        assert_eq!(rest.data.len(), 3);
        assert!(rx.try_recv().is_err());
    }

    /// B3: a saturated budget pends the poll and leaves the caller's
    /// slot untouched — the all-or-nothing acquire is what keeps the
    /// re-presented buffer's headroom check unambiguous.
    #[tokio::test]
    async fn headroom_slot_pending_leaves_buffer_untouched() {
        let (stream, mut rx) = stream();
        let mut io = StreamIo::new(Arc::new(stream));
        // Exhaust the writer budget.
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..QUEUED_FRAMES {
            match io.poll_write_data(&mut cx, b"x") {
                Poll::Ready(Ok(_)) => {}
                other => panic!("budget fill must succeed, got {other:?}"),
            }
        }
        let mut buf = BytesMut::from(&[0u8; HEADER_OVERHEAD_SIZE + 4][..]);
        buf[HEADER_OVERHEAD_SIZE..].copy_from_slice(b"data");
        let buf_snapshot = buf.clone();
        let mut slot = Some(buf);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            io.poll_write_bytes_data(&mut cx, &mut slot),
            Poll::Pending
        ));
        let slot_ref = slot.as_ref().expect("slot stays Some on Pending");
        assert_eq!(&slot_ref[..], &buf_snapshot[..], "untouched for retry");
        // Drain one queued frame → retry must now succeed.
        let _ = rx.recv().await.unwrap();
        assert!(matches!(
            io.poll_write_bytes_data(&mut cx, &mut slot),
            Poll::Ready(Ok(()))
        ));
    }

    #[tokio::test]
    async fn test_stream_read() {
        let (writer, _rx) = StreamWriter::channel();
        let (reader_tx, reader_rx) = mpsc::unbounded_channel();
        let (mut stream, _) = Stream::new(1, StreamReader::new(1, reader_rx), writer);
        reader_tx.send(Bytes::from_static(b"world").into()).unwrap();
        let mut buf = [0; 10];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 5);
        assert_eq!(&buf[..5], b"world");
    }

    fn drain_fins(rx: &WriteReceiver) -> usize {
        let mut fins = 0;
        while let Ok(request) = rx.try_recv() {
            if frame(request).cmd == Command::Fin {
                fins += 1;
            }
        }
        fins
    }

    fn close_locally(stream: &Stream) -> Option<Arc<LocalFinCommit>> {
        let mut close = stream.prepare_close_locally(AnyTlsError::StreamClosed, true);
        close.dispatch_write(stream);
        close.local_fin
    }

    #[test]
    fn close_locally_then_close_enqueues_no_fin() {
        let (stream, rx) = stream();
        assert!(close_locally(&stream).is_none());
        stream.close();
        assert_eq!(drain_fins(&rx), 0);
    }

    #[test]
    fn close_then_close_locally_enqueues_one_fin() {
        let (stream, rx) = stream();
        stream.close();
        assert!(close_locally(&stream).is_some());
        assert_eq!(drain_fins(&rx), 1);
    }

    #[tokio::test]
    async fn dropped_fin_commit_token_wakes_waiter_as_failure() {
        let commit = LocalFinCommit::new();
        let token = LocalFinCommitToken::new(Arc::clone(&commit), false);
        let wait = commit.wait();
        tokio::pin!(wait);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        drop(token);
        let committed = tokio::time::timeout(std::time::Duration::from_secs(5), wait)
            .await
            .expect("dropped FIN token must settle its waiter");
        assert!(!committed, "dropping an unwritten FIN token is failure");
    }

    #[test]
    fn close_and_close_locally_race_enqueues_at_most_one_fin() {
        for _ in 0..64 {
            let (stream, rx) = stream();
            let stream = Arc::new(stream);
            let start = Arc::new(std::sync::Barrier::new(2));
            let closer = {
                let stream = Arc::clone(&stream);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    stream.close();
                })
            };
            let local = {
                let stream = Arc::clone(&stream);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    close_locally(&stream)
                })
            };
            closer.join().expect("close thread");
            let pending = local.join().expect("close_locally thread");
            let fins = drain_fins(&rx);
            assert!(fins <= 1, "at most one FIN, got {fins}");
            if pending.is_some() {
                assert_eq!(fins, 1, "close won: FIN was enqueued");
            } else {
                assert_eq!(fins, 0, "closeLocally won: FIN suppressed");
            }
        }
    }

    struct WriteStateProbe {
        stream: Arc<Stream>,
        state: AtomicUsize,
    }

    impl Wake for WriteStateProbe {
        fn wake(self: Arc<Self>) {
            let mut bits = 0;
            if let Ok(state) = self.stream.write_state.try_lock() {
                bits |= 1;
                bits |= usize::from(state.is_closed()) << 1;
                bits |= usize::from(matches!(state.close, WriteClose::LocalFinQueued(_))) << 2;
            }
            bits |= usize::from(self.stream.writer.queue_is_unlocked()) << 3;
            self.state.store(bits, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn final3_queue_wakes_after_admission_locks_are_released() {
        for path in ["send_data", "poll_write", "owned", "flush", "FIN"] {
            let (stream, mut rx) = stream();
            let stream = Arc::new(stream);
            let mut io = StreamIo::new(Arc::clone(&stream));
            let probe = Arc::new(WriteStateProbe {
                stream: Arc::clone(&stream),
                state: AtomicUsize::new(0),
            });
            let waker = Waker::from(Arc::clone(&probe));
            let mut recv = Box::pin(rx.recv());
            assert!(
                recv.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let mut cx = Context::from_waker(Waker::noop());
            match path {
                "send_data" => stream.send_data(Bytes::from_static(b"a")).await.unwrap(),
                "poll_write" => assert!(matches!(
                    io.poll_write_data(&mut cx, b"a"),
                    Poll::Ready(Ok(1))
                )),
                "owned" => {
                    let mut data = Some(BytesMut::from(&b"\0\0\0\0\0\0\0a"[..]));
                    assert!(matches!(
                        io.poll_write_bytes_data(&mut cx, &mut data),
                        Poll::Ready(Ok(()))
                    ));
                    assert!(data.is_none());
                }
                "flush" => assert!(io.poll_flush_data(&mut cx).is_pending()),
                "FIN" => stream.close(),
                _ => unreachable!(),
            }
            assert_eq!(
                probe.state.load(Ordering::SeqCst),
                if path == "FIN" { 0b1111 } else { 0b1001 },
                "{path} queue wake ran before admission was published and unlocked"
            );
            let request = recv.await.unwrap();
            match path {
                "owned" => assert!(matches!(request, WriteRequest::Wire { .. })),
                "flush" => assert!(matches!(request, WriteRequest::Flush(_))),
                "FIN" => assert_eq!(frame(request).cmd, Command::Fin),
                _ => assert_eq!(frame(request).cmd, Command::Push),
            }
            assert!(rx.try_recv().is_err());
        }
    }

    struct ReadBoundaryProbe {
        reader: Arc<Mutex<StreamReader>>,
        readiness: Arc<ReadCoordinatorInner>,
        state: AtomicUsize,
    }

    impl Wake for ReadBoundaryProbe {
        fn wake(self: Arc<Self>) {
            let mut bits = 1;
            if self.reader.try_lock().is_ok() {
                bits |= 2;
            }
            let acquired = {
                let mut state = self.readiness.state.lock().unwrap();
                if state.owner.is_some() {
                    None
                } else {
                    let owner = state.next_owner_id();
                    state.owner = Some(owner);
                    Some(owner)
                }
            };
            if let Some(owner) = acquired {
                bits |= 4;
                self.readiness.release_logical(Some(owner)).dispatch(None);
            }
            self.state.store(bits, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn final6_internal_readiness_wake_is_deferred_until_lock_release() {
        let (stream, _rx, _tx, _slot) = client_stream();
        let probe = Arc::new(ReadBoundaryProbe {
            reader: Arc::clone(&stream.reader),
            readiness: Arc::clone(&stream.readiness),
            state: AtomicUsize::new(0),
        });
        let mut first_buf = [0u8; 1];
        let mut first = std::pin::pin!(stream.read_data(&mut first_buf));
        let first_waker = Waker::from(Arc::clone(&probe));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&first_waker))
                .is_pending()
        );

        stream.readiness.arm_wake_inside_physical_probe();
        let mut second_buf = [0u8; 1];
        let mut second = std::pin::pin!(stream.read_data(&mut second_buf));
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(
            probe.state.load(Ordering::SeqCst),
            0b111,
            "wake must observe the physical guard dropped and logical release published"
        );
    }

    struct GuardContestProbe {
        stream: &'static Stream,
        acquire: Mutex<Option<Pin<Box<dyn Future<Output = StreamReadGuard<'static>> + Send>>>>,
        guard: Mutex<Option<StreamReadGuard<'static>>>,
    }

    impl GuardContestProbe {
        fn new(stream: &'static Stream) -> Self {
            Self {
                stream,
                acquire: Mutex::new(None),
                guard: Mutex::new(None),
            }
        }

        fn poll_guard(self: &Arc<Self>) {
            if self.guard.lock().unwrap().is_some() {
                return;
            }
            let waker = Waker::from(Arc::clone(self));
            let mut cx = Context::from_waker(&waker);
            let Ok(mut acquire) = self.acquire.try_lock() else {
                return;
            };
            if acquire.is_none() {
                *acquire = Some(Box::pin(self.stream.read_guard()));
            }
            if let Some(future) = acquire.as_mut()
                && let Poll::Ready(guard) = future.as_mut().poll(&mut cx)
            {
                *acquire = None;
                *self.guard.lock().unwrap() = Some(guard);
            }
        }
    }

    impl Wake for GuardContestProbe {
        fn wake(self: Arc<Self>) {
            self.poll_guard();
        }
    }

    #[tokio::test]
    async fn final7_stale_logical_permit_cannot_release_new_owner() {
        let (stream, _rx, tx, slot) = client_stream();
        let deliveries = [
            slot.offer_and_mark(Bytes::from_static(b"a"), &tx).unwrap(),
            slot.offer_and_mark(Bytes::from_static(b"b"), &tx).unwrap(),
            slot.offer_and_mark(Bytes::from_static(b"c"), &tx).unwrap(),
        ];
        let stream: &'static Stream = Box::leak(Box::new(stream));
        let probe = Arc::new(GuardContestProbe::new(stream));
        stream.readiness.arm_physical_poll_hook(Box::new({
            let probe = Arc::clone(&probe);
            move || probe.poll_guard()
        }));

        let mut first = [0u8; 1];
        assert_eq!(stream.read_data(&mut first).await.unwrap(), 1);
        assert_eq!(&first, b"a");
        assert!(
            probe.guard.lock().unwrap().is_some(),
            "the synchronously woken contender must own the framed guard"
        );

        let competitor = tokio::spawn(async move {
            let mut buf = [0u8; 1];
            let len = stream.read_data(&mut buf).await.unwrap();
            (len, buf[0])
        });
        tokio::task::yield_now().await;
        assert!(
            !competitor.is_finished(),
            "a competing reader must remain pending while the new owner holds exclusion"
        );

        {
            let mut guard_slot = probe.guard.lock().unwrap();
            let guard = guard_slot.as_mut().expect("guard retained");
            let mut second = [0u8; 1];
            let mut read = Box::pin(guard.read(&mut second));
            let ready = matches!(
                read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Ok(1))
            );
            drop(read);
            assert!(ready);
            assert_eq!(&second, b"b");
        }
        probe.guard.lock().unwrap().take();
        let (len, byte) = tokio::time::timeout(std::time::Duration::from_secs(2), competitor)
            .await
            .expect("competitor must progress after guard drop")
            .unwrap();
        assert_eq!((len, byte), (1, b'c'));
        drop(deliveries);
    }

    #[tokio::test]
    async fn final7_cancelled_framed_segment_can_reread_without_new_readiness() {
        let (stream, _rx, tx, slot) = client_stream();
        let stream: &'static Stream = Box::leak(Box::new(stream));
        let guard = stream.read_guard().await;
        let guard_cell = Arc::new(tokio::sync::Mutex::new(guard));
        let cancelled = tokio::spawn({
            let guard_cell = Arc::clone(&guard_cell);
            async move {
                let mut guard = guard_cell.lock().await;
                let mut buf = [0u8; 2];
                guard.read(&mut buf).await.unwrap()
            }
        });
        for _ in 0..100 {
            if stream
                .readiness
                .state
                .lock()
                .unwrap()
                .owner_data_waiter
                .is_some()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            stream
                .readiness
                .state
                .lock()
                .unwrap()
                .owner_data_waiter
                .is_some(),
            "framed segment must register owner data interest before cancellation"
        );
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());
        for _ in 0..100 {
            if stream
                .readiness
                .state
                .lock()
                .unwrap()
                .owner_data_waiter
                .is_none()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            stream
                .readiness
                .state
                .lock()
                .unwrap()
                .owner_data_waiter
                .is_none(),
            "segment cancellation must withdraw owner data interest"
        );

        let delivery = slot
            .offer_and_mark(Bytes::from_static(b"ab"), &tx)
            .expect("frame offer");
        let mut guard = guard_cell.lock().await;
        let mut buf = [0u8; 2];
        let len = tokio::time::timeout(std::time::Duration::from_secs(2), guard.read(&mut buf))
            .await
            .expect("cancel-then-reread must not need another mpsc mark")
            .unwrap();
        assert_eq!((len, &buf), (2, b"ab"));
        drop(delivery);
    }

    #[tokio::test]
    async fn final7_eof_preserved_by_guard_release_wakes_waiting_competitor() {
        let (stream, _rx, _tx, slot) = client_stream();
        let stream: &'static Stream = Box::leak(Box::new(stream));
        let guard = stream.read_guard().await;
        let competitor = tokio::spawn(async move {
            let mut buf = [0u8; 1];
            stream.read_data(&mut buf).await.unwrap()
        });
        for _ in 0..100 {
            if !stream
                .readiness
                .state
                .lock()
                .unwrap()
                .permit_waiters
                .is_empty()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            !stream
                .readiness
                .state
                .lock()
                .unwrap()
                .permit_waiters
                .is_empty(),
            "competitor must be waiting for logical exclusion"
        );
        slot.terminate();
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert!(
            !competitor.is_finished(),
            "EOF must stay deferred while the framed guard owns the byte stream"
        );
        drop(guard);
        let len = tokio::time::timeout(std::time::Duration::from_secs(2), competitor)
            .await
            .expect("guard drop must deliver preserved EOF readiness")
            .unwrap();
        assert_eq!(len, 0);
    }

    #[tokio::test]
    async fn final6_stale_explicit_write_permit_is_returned_and_readmitted_once() {
        let (stream, rx) = stream();
        let mut acquire = std::pin::pin!(WritePermitAcquire::new(&stream, 1));
        let granted = match acquire
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(granted)) => granted,
            _ => panic!("permit must be granted before admission"),
        };
        let submission = submit_flush_admission(&stream.write_state, &stream.writer).unwrap();
        assert!(submission.wake.is_some());

        let payload = Bytes::from_static(b"stale-once");
        match stream.submit_data(payload.clone(), granted.permit, granted.epoch) {
            DataSubmit::Retry(restored) => assert_eq!(restored, payload),
            DataSubmit::Done(result) => {
                panic!("stale grant admitted before revalidation: {result:?}")
            }
        }
        assert_eq!(stream.writer.budget.available_permits(), QUEUED_FRAMES);
        assert!(matches!(rx.try_recv(), Ok(WriteRequest::Flush(Some(_)))));
        assert!(rx.try_recv().is_err());

        let mut acquire = std::pin::pin!(WritePermitAcquire::new(&stream, 1));
        let granted = match acquire
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(granted)) => granted,
            _ => panic!("fresh permit must be granted"),
        };
        assert!(matches!(
            stream.submit_data(payload.clone(), granted.permit, granted.epoch),
            DataSubmit::Done(Ok(()))
        ));
        let frame = frame(rx.try_recv().ok().expect("queued write request"));
        assert_eq!(frame.cmd, Command::Push);
        assert_eq!(frame.data, payload);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn final6_close_before_explicit_admission_appends_zero_frames() {
        let (stream, rx) = stream();
        let mut acquire = std::pin::pin!(WritePermitAcquire::new(&stream, 1));
        let granted = match acquire
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(Ok(granted)) => granted,
            _ => panic!("permit must be granted before close"),
        };
        stream.close();
        assert!(matches!(
            stream.submit_data(
                Bytes::from_static(b"must-not-append"),
                granted.permit,
                granted.epoch
            ),
            DataSubmit::Done(Err(AnyTlsError::StreamClosed))
        ));
        assert_eq!(
            frame(rx.try_recv().ok().expect("queued write request")).cmd,
            Command::Fin
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn final3_permit_acquisition_is_not_admission() {
        let (stream, rx) = stream();
        let late = Arc::clone(&stream.writer.budget)
            .acquire_owned()
            .await
            .unwrap();
        stream
            .send_data(Bytes::from_static(b"accepted"))
            .await
            .unwrap();
        stream.close();
        assert!(matches!(
            stream.submit_data(Bytes::from_static(b"late"), late, 0),
            DataSubmit::Done(Err(AnyTlsError::StreamClosed))
        ));
        let first = frame(rx.try_recv().ok().unwrap());
        assert_eq!(first.cmd, Command::Push);
        assert_eq!(first.data, Bytes::from_static(b"accepted"));
        assert_eq!(frame(rx.try_recv().ok().unwrap()).cmd, Command::Fin);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn final3_rejected_requests_return_permits_unlocked_and_preserve_owned_slot() {
        let (stream, _rx) = stream();
        let stream = Arc::new(stream);
        let mut io = StreamIo::new(Arc::clone(&stream));
        let budget = &stream.writer.budget;
        let permit = Arc::clone(budget).acquire_owned().await.unwrap();
        let probe = Arc::new(WriteStateProbe {
            stream: Arc::clone(&stream),
            state: AtomicUsize::new(0),
        });
        let mut waiter = Box::pin(Arc::clone(budget).acquire_many_owned(QUEUED_FRAMES as u32));
        let waker = Waker::from(Arc::clone(&probe));
        assert!(
            waiter
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let discarded = stream.writer.prepare_close().unwrap();
        assert!(discarded.is_empty());
        assert!(matches!(
            stream.submit_data(Bytes::from_static(b"rejected"), permit, 0),
            DataSubmit::Done(Err(AnyTlsError::SessionClosed))
        ));
        assert_eq!(probe.state.load(Ordering::SeqCst), 0b1001);
        drop(waiter.await.unwrap());
        let mut data = Some(BytesMut::from(&vec![b'a'; MAX_FRAME_PAYLOAD + 1][..]));
        let pointer = data.as_ref().unwrap().as_ptr();
        assert!(matches!(
            io.poll_write_bytes_data(&mut Context::from_waker(Waker::noop()), &mut data),
            Poll::Ready(Err(_))
        ));
        let data = data.unwrap();
        assert_eq!(data.as_ptr(), pointer);
        assert_eq!(data.len(), MAX_FRAME_PAYLOAD + 1);
        assert_eq!(budget.available_permits(), QUEUED_FRAMES);
    }

    async fn cancelled_acquisition_wakes_borrowed_writer(stream_wrapper: bool, count: u32) {
        let (stream, _rx) = stream();
        let stream = Arc::new(stream);
        let budget = Arc::clone(&stream.writer.budget);
        let mut held = budget
            .try_acquire_many_owned(QUEUED_FRAMES as u32)
            .expect("test budget starts empty");
        let one = held
            .split(1)
            .expect("one permit splits from the held budget");

        let writer_task = tokio::spawn({
            let stream = Arc::clone(&stream);
            async move {
                let mut io = StreamIo::new(stream);
                std::future::poll_fn(|cx| io.poll_write_data(cx, b"z")).await
            }
        });
        for _ in 0..20 {
            if budget.observer_count() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(budget.observer_count(), 1, "borrowed writer is asleep");

        if stream_wrapper {
            let mut acquisition = Box::pin(WritePermitAcquire::new(&stream, count));
            assert!(
                acquisition
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(one);
            drop(acquisition);
        } else {
            let mut acquisition = Box::pin(budget.acquire_many_owned(count));
            assert!(
                acquisition
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(one);
            drop(acquisition);
        }

        let written = tokio::time::timeout(std::time::Duration::from_secs(1), writer_task)
            .await
            .expect("cancelled acquisition did not republish its returned budget")
            .expect("borrowed writer task")
            .expect("borrowed write");
        assert_eq!(written, 1);
        drop(held);
    }

    #[tokio::test]
    async fn final6_budget_acquire_cancel_full_handoff_wakes_borrowed_writer() {
        cancelled_acquisition_wakes_borrowed_writer(false, 1).await;
    }

    #[tokio::test]
    async fn final6_budget_acquire_cancel_partial_handoff_wakes_borrowed_writer() {
        cancelled_acquisition_wakes_borrowed_writer(false, 2).await;
    }

    #[tokio::test]
    async fn final6_stream_acquire_cancel_full_handoff_wakes_borrowed_writer() {
        cancelled_acquisition_wakes_borrowed_writer(true, 1).await;
    }

    #[tokio::test]
    async fn final6_stream_acquire_cancel_partial_handoff_wakes_borrowed_writer() {
        cancelled_acquisition_wakes_borrowed_writer(true, 2).await;
    }

    #[tokio::test]
    async fn final5_borrowed_write_pending_holds_no_budget_and_rewakes() {
        let (stream, mut rx) = stream();
        let stream = Arc::new(stream);
        let mut io = StreamIo::new(Arc::clone(&stream));
        let budget = &stream.writer.budget;
        let held = Arc::clone(budget)
            .acquire_many_owned((QUEUED_FRAMES - 1) as u32)
            .await
            .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut data = Some(BytesMut::from(&vec![b'a'; MAX_FRAME_PAYLOAD + 1][..]));
        assert!(io.poll_write_bytes_data(&mut cx, &mut data).is_pending());
        assert_eq!(
            budget.available_permits(),
            1,
            "borrowed Pending must not retain an actual or partial grant"
        );
        assert!(data.is_some(), "the caller slot is untouched while pending");
        drop(held);
        assert!(matches!(
            io.poll_write_bytes_data(&mut cx, &mut data),
            Poll::Ready(Ok(()))
        ));
        assert!(data.is_none());
        assert_eq!(frame(rx.recv().await.unwrap()).cmd, Command::Push);
    }

    async fn shutdown_waiters_observe_fin_not_old_flush(success: bool) {
        let (stream, mut rx) = stream();
        let stream = Arc::new(stream);
        let mut io = StreamIo::new(Arc::clone(&stream));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(io.poll_flush_data(&mut cx).is_pending());
        let WriteRequest::Flush(Some(old_flush)) = rx.try_recv().ok().unwrap() else {
            panic!("expected ordinary flush");
        };
        let spawn_waiter = || {
            let mut io = io.clone();
            let (armed, entered) = oneshot::channel();
            let task = tokio::spawn(async move {
                let mut armed = Some(armed);
                std::future::poll_fn(|cx| {
                    let result = io.poll_shutdown_data(cx);
                    if let Some(armed) = armed.take() {
                        let _ = armed.send(result.is_pending());
                    }
                    result
                })
                .await
            });
            (task, entered)
        };
        let (first, first_armed) = spawn_waiter();
        assert!(first_armed.await.unwrap());
        old_flush.complete(Ok(()));
        let (second, second_armed) = spawn_waiter();
        assert!(second_armed.await.unwrap(), "old flush did not cover FIN");
        assert!(
            !first.is_finished(),
            "old flush released the first shutdown"
        );
        stream.close();
        let WriteRequest::Frame {
            frame,
            fin_commit: Some(commit),
            ..
        } = rx.recv().await.unwrap()
        else {
            panic!("expected the single FIN");
        };
        assert_eq!(frame.cmd, Command::Fin);
        assert!(
            rx.try_recv().is_err(),
            "shutdown does not enqueue another barrier"
        );
        commit.complete(success);
        for waiter in [first, second] {
            let result = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
                .await
                .expect("FIN completion did not wake a shutdown task")
                .unwrap();
            assert_eq!(result.is_ok(), success);
        }
        assert!(
            matches!(io.poll_shutdown_data(&mut cx), Poll::Ready(result) if result.is_ok() == success)
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn two_shutdown_tasks_wait_for_fin_success() {
        shutdown_waiters_observe_fin_not_old_flush(true).await;
    }

    #[tokio::test]
    async fn two_shutdown_tasks_wake_on_fin_failure() {
        shutdown_waiters_observe_fin_not_old_flush(false).await;
    }

    #[tokio::test]
    async fn final3_flush_generation_tracks_async_psh_and_fin() {
        let (stream, rx) = stream();
        let mut cx = Context::from_waker(Waker::noop());
        let mut flush_a = StreamIo::new(Arc::new(stream));
        assert!(flush_a.poll_flush_data(&mut cx).is_pending());
        let WriteRequest::Flush(Some(before_data)) = rx.try_recv().ok().unwrap() else {
            panic!("initial flush")
        };
        flush_a
            .send_data(Bytes::from_static(b"data"))
            .await
            .unwrap();
        before_data.complete(Ok(()));
        assert!(matches!(
            flush_a.poll_flush_data(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut flush_b = flush_a.clone();
        assert!(
            flush_b.poll_flush_data(&mut cx).is_pending(),
            "completed flush cannot cover a newer PSH"
        );
        assert_eq!(frame(rx.try_recv().ok().unwrap()).cmd, Command::Push);
        let WriteRequest::Flush(Some(before_fin)) = rx.try_recv().ok().unwrap() else {
            panic!("PSH barrier")
        };
        flush_b.close();
        before_fin.complete(Ok(()));
        assert!(matches!(
            flush_b.poll_flush_data(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut flush_c = flush_b.clone();
        assert!(
            flush_c.poll_flush_data(&mut cx).is_pending(),
            "completed flush cannot cover a newer FIN"
        );
        let mut shutdown_io = flush_c.clone();
        assert!(shutdown_io.poll_shutdown_data(&mut cx).is_pending());
        let WriteRequest::Frame {
            frame,
            fin_commit: Some(fin),
            ..
        } = rx.try_recv().ok().unwrap()
        else {
            panic!("single FIN")
        };
        assert_eq!(frame.cmd, Command::Fin);
        let WriteRequest::Flush(Some(after_fin)) = rx.try_recv().ok().unwrap() else {
            panic!("FIN barrier")
        };
        assert!(rx.try_recv().is_err());
        fin.complete(true);
        assert!(matches!(
            shutdown_io.poll_shutdown_data(&mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut flush_d = shutdown_io.clone();
        assert!(
            flush_d.poll_flush_data(&mut cx).is_pending(),
            "ordinary flush waits for its own marker"
        );
        after_fin.complete(Ok(()));
        assert!(matches!(
            flush_d.poll_flush_data(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn final5_flush_identity_survives_cancel_write_and_old_barrier() {
        let (stream, mut rx) = stream();
        let stream = Arc::new(stream);
        let mut io = StreamIo::new(Arc::clone(&stream));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(io.poll_flush_data(&mut cx).is_pending());
        let WriteRequest::Flush(Some(old_flush)) = rx.recv().await.unwrap() else {
            panic!("first flush barrier")
        };

        // Not polling the first flush again is its cancellation. A successful
        // newly admitted write on the same handle must invalidate that binding.
        assert!(matches!(
            io.poll_write_data(&mut cx, b"newer"),
            Poll::Ready(Ok(5))
        ));
        assert!(io.poll_flush_data(&mut cx).is_pending());
        assert_eq!(frame(rx.recv().await.unwrap()).cmd, Command::Push);
        let WriteRequest::Flush(Some(new_flush)) =
            tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
                .await
                .expect("post-write flush barrier was not reissued")
                .unwrap()
        else {
            panic!("post-write flush barrier")
        };
        old_flush.complete(Ok(()));
        assert!(
            io.poll_flush_data(&mut cx).is_pending(),
            "stale pre-write success must not satisfy the new flush"
        );
        new_flush.complete(Ok(()));
        assert!(matches!(io.poll_flush_data(&mut cx), Poll::Ready(Ok(()))));
    }

    #[tokio::test]
    async fn final5_explicit_flush_snapshots_prior_writes_across_handles() {
        let (stream, mut rx) = stream();
        let stream = Arc::new(stream);
        let mut io = StreamIo::new(Arc::clone(&stream));
        io.write_all(b"before").await.unwrap();
        let flush = stream.flush_data();
        tokio::pin!(flush);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            frame(rx.recv().await.unwrap()).data,
            Bytes::from_static(b"before")
        );
        let WriteRequest::Flush(Some(barrier)) = rx.recv().await.unwrap() else {
            panic!("explicit flush barrier")
        };
        io.write_all(b"after").await.unwrap();
        barrier.complete(Ok(()));
        flush.await.unwrap();
        assert_eq!(
            frame(rx.recv().await.unwrap()).data,
            Bytes::from_static(b"after")
        );
    }

    #[tokio::test]
    async fn final5_borrowed_write_cancel_deregisters_zero_credit_observer() {
        let (stream, _rx) = stream();
        let stream = Arc::new(stream);
        let mut io = StreamIo::new(Arc::clone(&stream));
        let budget = &stream.writer.budget;
        let held = Arc::clone(budget)
            .acquire_many_owned((QUEUED_FRAMES - 1) as u32)
            .await
            .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut data = Some(BytesMut::from(&vec![b'a'; MAX_FRAME_PAYLOAD + 1][..]));
        assert!(io.poll_write_bytes_data(&mut cx, &mut data).is_pending());
        assert_eq!(budget.observer_count(), 1);
        drop(io);
        assert_eq!(budget.observer_count(), 0);
        drop(held);
        assert_eq!(budget.available_permits(), QUEUED_FRAMES);
    }

    #[tokio::test]
    async fn final5_read_cancel_releases_logical_permit_and_wake_is_interest_only() {
        let (stream, _rx) = stream();
        let stream = Arc::new(stream);
        let first = stream.read_guard().await;
        let waiter = tokio::spawn({
            let stream = Arc::clone(&stream);
            async move {
                let _guard = stream.read_guard().await;
            }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(first);
        tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
            .await
            .expect("logical read permit release did not wake the queued operation")
            .unwrap();
    }

    #[test]
    fn final5_logical_permit_release_wakes_registered_interest() {
        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let inner = Arc::new(ReadCoordinatorInner::new());
        let mut first = ReadPermitRegistration::new(Arc::clone(&inner));
        let mut second = ReadPermitRegistration::new(Arc::clone(&inner));
        let first_permit = first
            .poll_acquire(Waker::noop().clone())
            .expect("first logical acquisition");
        let count = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        assert!(second.poll_acquire(waker).is_none());
        drop(first_permit);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert!(second.poll_acquire(Waker::noop().clone()).is_some());
    }

    #[tokio::test]
    async fn final4_completion_waiters_deregister_on_cancel_and_repoll_in_place() {
        let completion = WriteCompletion::<Result<()>>::new();
        let mut registration = None;
        let wake_a = Waker::noop();
        let wake_b = Waker::noop();
        assert!(
            completion
                .poll_registered(&Context::from_waker(wake_a), &mut registration, |_| ())
                .is_pending()
        );
        assert_eq!(completion.waiter_count(), 1);
        assert!(
            completion
                .poll_registered(&Context::from_waker(wake_b), &mut registration, |_| ())
                .is_pending()
        );
        assert_eq!(completion.waiter_count(), 1, "repoll replaces in place");
        drop(registration);
        assert_eq!(completion.waiter_count(), 0);

        for _ in 0..8 {
            let task_completion = Arc::clone(&completion);
            let task = tokio::spawn(async move {
                let mut registration = None;
                std::future::poll_fn(|cx| {
                    task_completion.poll_registered(cx, &mut registration, |_| ())
                })
                .await
            });
            tokio::task::yield_now().await;
            assert_eq!(completion.waiter_count(), 1);
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(completion.waiter_count(), 0);
        }
    }

    #[tokio::test]
    async fn final4_independent_write_acquisitions_are_each_woken() {
        let (stream, mut rx) = stream();
        let stream = Arc::new(stream);
        for _ in 0..QUEUED_FRAMES {
            stream.send_data(Bytes::from_static(b"x")).await.unwrap();
        }
        assert_eq!(stream.writer.budget.available_permits(), 0);
        let io = StreamIo::new(Arc::clone(&stream));
        let mut tasks = Vec::new();
        for byte in *b"bc" {
            let mut io = io.clone();
            tasks.push(tokio::spawn(async move {
                std::future::poll_fn(|cx| io.poll_write_data(cx, &[byte])).await
            }));
        }
        tokio::task::yield_now().await;
        assert!(tasks.iter().all(|task| !task.is_finished()));
        for _ in 0..2 {
            drop(rx.recv().await.expect("queued frame"));
            tokio::task::yield_now().await;
        }
        for task in tasks {
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(2), task)
                    .await
                    .expect("contending writer stranded")
                    .unwrap()
                    .unwrap(),
                1
            );
        }
    }

    #[tokio::test]
    async fn stream_io_into_split_concurrent_rw_and_write_bytes_slab_pool() {
        use meow_common::ProxyConn as _;

        let (writer, mut rx) = StreamWriter::channel();
        let (reader_tx, reader_rx) = mpsc::unbounded_channel();
        let (stream, _) = Stream::new(1, StreamReader::new(1, reader_rx), writer);
        let stream = Arc::new(stream);
        let io = Box::new(StreamIo::new(Arc::clone(&stream)));
        assert!(io.can_split());
        let (mut rd, mut wr) = io.into_split().expect("StreamIo must split");

        let headroom = {
            let wb = wr
                .write_bytes()
                .expect("StreamWriteHalf exposes WriteBytes");
            assert_eq!(wb.want_write_headroom(), HEADER_OVERHEAD_SIZE);
            assert!(wb.recycles_write_bufs());
            wb.want_write_headroom()
        };

        let recycled = BytesMut::with_capacity(64 * 1024);
        let recycled_ptr = recycled.as_ptr();
        assert!(stream.writer.recycle_write_bufs(&mut vec![recycled]));
        let mut slot_buf = wr
            .write_bytes()
            .unwrap()
            .take_write_buf(64 * 1024)
            .expect("recycled slab returned");
        assert_eq!(slot_buf.as_ptr(), recycled_ptr);

        slot_buf.resize(headroom, 0);
        slot_buf.extend_from_slice(b"hello-split-wb");
        let payload_ptr = slot_buf[headroom..].as_ptr();
        let mut slot = Some(slot_buf);
        let write_task = tokio::spawn(async move {
            std::future::poll_fn(|cx| {
                let wb = wr.write_bytes().unwrap();
                Pin::new(wb).poll_write_bytes(cx, &mut slot)
            })
            .await
            .unwrap();
            assert!(slot.is_none());
        });

        let read_task = tokio::spawn(async move {
            let mut got = [0u8; 11];
            rd.read_exact(&mut got).await.unwrap();
            got
        });

        reader_tx
            .send(Bytes::from_static(b"reply-split").into())
            .unwrap();
        match rx.recv().await.expect("queued write request") {
            WriteRequest::Wire { wire, .. } => {
                assert_eq!(&wire[HEADER_OVERHEAD_SIZE..], b"hello-split-wb");
                assert_eq!(wire[HEADER_OVERHEAD_SIZE..].as_ptr(), payload_ptr);
            }
            _ => panic!("expected contiguous Wire frame"),
        }

        write_task.await.unwrap();
        assert_eq!(&read_task.await.unwrap(), b"reply-split");
    }

    #[tokio::test]
    async fn try_read_socks_addr_fast_path_preserves_trailing_payload_and_falls_back_on_split() {
        use tokio::io::AsyncReadExt;

        // 1. Coalesced destination + payload in one frame.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (writer, _wrx) = StreamWriter::channel();
        let stream = Arc::new(Stream::new_without_synack(
            1,
            StreamReader::new(1, rx),
            writer,
        ));
        let mut io = StreamIo::new(stream);
        assert!(io.try_read_socks_addr().unwrap().is_none());

        tx.send(Bytes::from_static(&[0x01, 127, 0, 0, 1, 0x01, 0xbb, b'o', b'k']).into())
            .unwrap();
        drop(tx);
        let addr = io.try_read_socks_addr().unwrap().expect("coalesced addr");
        assert!(matches!(
            addr,
            crate::uot::UotAddr::Ip(sa) if sa == "127.0.0.1:443".parse().unwrap()
        ));
        let mut rest = Vec::new();
        io.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"ok");

        // 2. Split address across two frames leaves bytes intact for async fallback.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (writer, _wrx) = StreamWriter::channel();
        let stream = Arc::new(Stream::new_without_synack(
            2,
            StreamReader::new(2, rx),
            writer,
        ));
        let mut io = StreamIo::new(stream);
        tx.send(Bytes::from_static(&[0x03, 0x04, b'e', b'x']).into())
            .unwrap();
        tx.send(Bytes::from_static(&[b'a', b'm', 0x00, 0x50, b'!']).into())
            .unwrap();
        drop(tx);
        assert!(io.try_read_socks_addr().unwrap().is_none());
        let addr = crate::uot::read_socks_addr(&mut io).await.unwrap();
        assert!(matches!(addr, crate::uot::UotAddr::Domain(ref h, 80) if h == "exam"));
        let mut tail = Vec::new();
        io.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"!");

        // 3. Malformed ATYP surfaces as Err immediately.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (writer, _wrx) = StreamWriter::channel();
        let stream = Arc::new(Stream::new_without_synack(
            3,
            StreamReader::new(3, rx),
            writer,
        ));
        let mut io = StreamIo::new(stream);
        tx.send(Bytes::from_static(&[0x7f, 0x00]).into()).unwrap();
        assert!(io.try_read_socks_addr().is_err());
    }
}
