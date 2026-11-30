//! A multiplexed AnyTLS stream with bounded, cancellation-safe writes.

use crate::protocol::{Command, Frame, HEADER_OVERHEAD_SIZE};
use crate::session::StreamReader;
use crate::session::session::clone_result;
use crate::session::stream_reader::ClientRecvSlot;
use crate::session::writer::{
    MAX_FRAME_PAYLOAD, QUEUED_FRAMES, StreamWriter, WakeBits, WriteRequest,
};
use crate::util::{AnyTlsError, Result};
use bytes::{Bytes, BytesMut};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, OwnedSemaphorePermit, oneshot};
use tokio_util::sync::PollSemaphore;

struct CompletionState<T> {
    result: Option<T>,
    waiters: Vec<Waker>,
}

pub(crate) struct WriteCompletion<T>(Mutex<CompletionState<T>>);

impl<T> WriteCompletion<T> {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(CompletionState {
            result: None,
            waiters: Vec::new(),
        })))
    }

    fn poll<R>(&self, cx: &Context<'_>, read: impl FnOnce(&T) -> R) -> Poll<R> {
        let waker = cx.waker().clone();
        let mut state = self.0.lock().unwrap();
        if let Some(result) = &state.result {
            return Poll::Ready(read(result));
        }
        if !state.waiters.iter().any(|waiter| waiter.will_wake(&waker)) {
            state.waiters.push(waker);
        }
        Poll::Pending
    }

    fn complete(&self, result: T) {
        let waiters = {
            let mut state = self.0.lock().unwrap();
            state.result = Some(result);
            std::mem::take(&mut state.waiters)
        };
        for waiter in waiters {
            waiter.wake();
        }
    }
}

pub(crate) type LocalFinCommit = WriteCompletion<bool>;
pub(crate) type LocalFinCommitToken = CompletionToken<bool>;
pub(crate) type FlushCommitToken = CompletionToken<Result<()>>;

impl LocalFinCommit {
    pub(crate) fn result(&self) -> Option<bool> {
        self.0.lock().unwrap().result
    }

    pub(crate) async fn wait(&self) -> bool {
        std::future::poll_fn(|cx| self.poll(cx, |result| *result)).await
    }
}

/// Dropping an uncommitted request settles its barrier as a failure.
pub(crate) struct CompletionToken<T> {
    pending: Option<(Arc<WriteCompletion<T>>, T)>,
}

impl<T> CompletionToken<T> {
    fn new(commit: Arc<WriteCompletion<T>>, fallback: T) -> Self {
        Self {
            pending: Some((commit, fallback)),
        }
    }

    pub(crate) fn complete(mut self, result: T) {
        if let Some((commit, _)) = self.pending.take() {
            commit.complete(result);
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

struct WriteState {
    close: WriteClose,
    /// `None` while the current generation's acquisition is polled outside the lock.
    permits: Option<PollSemaphore>,
    acquire_generation: usize,
    write_generation: usize,
    flush: Option<(usize, Arc<WriteCompletion<Result<()>>>)>,
    waker: Option<Waker>,
}

impl WriteState {
    fn is_closed(&self) -> bool {
        !matches!(self.close, WriteClose::Open)
    }

    fn retire_acquisition(&mut self, replacement: PollSemaphore) -> WriteCloseWake {
        self.acquire_generation = self.acquire_generation.wrapping_add(1);
        WriteCloseWake {
            permits: self.permits.replace(replacement),
            waker: self.waker.take(),
        }
    }
}

struct WriteCloseWake {
    permits: Option<PollSemaphore>,
    waker: Option<Waker>,
}

impl WriteCloseWake {
    fn dispatch(self) {
        drop(self.permits);
        if let Some(waker) = self.waker {
            waker.wake();
        }
    }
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
                permits: None,
                waker: None,
            },
        );
        wake.dispatch();
        stream.close_notify.notify_waiters();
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

/// A `'static` pending `reader.lock_owned()` acquisition — the
/// contention fallback `poll_read` stores between polls.
type PendingReadLock =
    Pin<Box<dyn Future<Output = tokio::sync::OwnedMutexGuard<StreamReader>> + Send>>;

/// Stream represents a single data stream within a Session.
pub struct Stream {
    id: u32,
    /// Self-weak bound by the session right after `Arc::new` — the
    /// instance identity tagged onto this stream's FIN/SynAck frames.
    /// Stream *ids* are peer-assigned and recyclable, so the wire writer
    /// commits those frames only while this exact instance still owns
    /// the sid in the session map (F05: a retired handler's frame must
    /// not kill a recycled SID's new stream). A `Weak` needs no
    /// instance counter, so the identity is portable to targets without
    /// 64-bit atomics (F19/N05) and cannot collide with an un-reaped
    /// old generation — its control block outlives the stream itself.
    self_weak: Mutex<std::sync::Weak<Stream>>,
    reader: Arc<tokio::sync::Mutex<StreamReader>>,
    writer: StreamWriter,
    // Only synchronous admission and close operations run under this lock.
    // In particular, no network I/O or await occurs while it is held.
    write_state: Mutex<WriteState>,
    close_notify: Notify,
    // Synchronous mutexes too — each critical section is a bare
    // `Option` take/store, so `notify_synack`/`close_with_error` can be
    // sync fns. That matters: an eviction path calls them right after
    // removing the stream from the session maps, and an `.await` there
    // would open a cancellation window in which the waiter pends
    // forever on an already-evicted stream (issue #621).
    synack_tx: Mutex<Option<oneshot::Sender<Result<()>>>>,
    /// Write-only bookkeeping — upstream parity for `closeErr`. Nothing
    /// reads it; kept so the close reason is inspectable in debugging.
    close_error: Mutex<Option<AnyTlsError>>,
    /// `poll_read`'s pending lock acquisition under contention. Only
    /// populated while an `&self` reader path holds `reader`; the
    /// uncontended `try_lock` fast path never allocates. The `Mutex`
    /// exists only for `Stream: Sync` — `poll_read` reaches the value
    /// through `get_mut`, so no lock is ever taken.
    pending_read: Mutex<Option<PendingReadLock>>,
    /// One-shot owner-death callback for a pooled checkout. Taken by the
    /// session eviction path after the owner leaves the stream map.
    owner_end: Mutex<Option<OwnerEndCallback>>,
    /// Client receive slot synchronously retired by local close. Server
    /// readers keep their metered PendingBytes channel instead.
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
        let permits = PollSemaphore::new(Arc::clone(&writer.budget));
        let client_recv_slot = reader.client_recv_slot();
        (
            Self {
                id,
                self_weak: Mutex::new(std::sync::Weak::new()),
                reader: Arc::new(tokio::sync::Mutex::new(reader)),
                writer,
                write_state: Mutex::new(WriteState {
                    close: WriteClose::Open,
                    permits: Some(permits),
                    acquire_generation: 0,
                    write_generation: 0,
                    flush: None,
                    waker: None,
                }),
                close_notify: Notify::new(),
                synack_tx: Mutex::new(Some(synack_tx)),
                close_error: Mutex::new(None),
                pending_read: Mutex::new(None),
                owner_end: Mutex::new(None),
                client_recv_slot,
                #[cfg(test)]
                close_error_revoke_hold: Mutex::new(None),
            },
            synack_rx,
        )
    }

    /// Resolve the stream's synack-waiter once; subsequent calls no-op
    /// (the first notify wins — e.g. a SynAck already landed).
    ///
    /// Deliberately synchronous: callers invoke this immediately after
    /// evicting the stream from the session maps, and an await between
    /// removal and wakeup would be a cancellation gap (issue #621).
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
    /// Called by the session immediately after `Arc::new` — streams
    /// only ever live inside an Arc.
    pub(crate) fn bind_self(self: &Arc<Self>) {
        *self.self_weak.lock().unwrap() = Arc::downgrade(self);
    }

    /// The owner token a control frame carries — `None` on an unbound
    /// (bare) stream, which cannot collide under a recycled sid, so the
    /// unconditional-legacy path is correct for it.
    pub(crate) fn owner(&self) -> Option<std::sync::Weak<Stream>> {
        let w = self.self_weak.lock().unwrap().clone();
        (w.strong_count() > 0).then_some(w)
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
            state.write_generation = state.write_generation.wrapping_add(1);
        }
        let wake = state.retire_acquisition(PollSemaphore::new(Arc::clone(&self.writer.budget)));
        *self.close_error.lock().unwrap() = Some(err);
        PreparedClose {
            wake,
            synack,
            owner_end,
            local_fin,
        }
    }

    /// Mark the stream closed locally without emitting a `Fin` —
    /// upstream `closeLocally` semantics. Because this public teardown can
    /// bypass every FIN/commit path, a pooled owner lease cannot wait for
    /// one: terminate it as a discard here.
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
        state.write_generation = state.write_generation.wrapping_add(1);
        let wake = state.retire_acquisition(PollSemaphore::new(Arc::clone(&self.writer.budget)));
        drop(state);
        match submission {
            Ok(wake) => self.writer.dispatch(wake),
            Err(request) => drop(request),
        }
        // Local termination must not depend on a peer FIN, writer commit,
        // or the reader's Drop. Remote-FIN eviction deliberately passes
        // false here so receive-sender removal remains the EOF publication
        // point.
        if terminate_recv && let Some(slot) = &self.client_recv_slot {
            slot.terminate();
        }
        wake.dispatch();
        self.close_notify.notify_waiters();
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
    /// eviction, or session teardown. Listeners race a stream's work
    /// against it so a retired instance stops dispatching immediately
    /// instead of finishing a dial on the session's behalf.
    pub fn close_waiter(&self) -> tokio::sync::futures::Notified<'_> {
        self.close_notify.notified()
    }

    pub fn reader(&self) -> &Arc<tokio::sync::Mutex<StreamReader>> {
        &self.reader
    }

    /// Accept one frame with session-wide backpressure. Cancellation either
    /// enqueues the entire frame or none of it; the session owns physical I/O.
    pub async fn send_data(&self, data: Bytes) -> Result<()> {
        if data.len() > MAX_FRAME_PAYLOAD {
            return Err(AnyTlsError::Protocol(
                "frame payload exceeds u16 length".into(),
            ));
        }
        let closed = self.close_notify.notified();
        tokio::pin!(closed);
        closed.as_mut().enable();
        if self.is_closed() {
            return Err(AnyTlsError::StreamClosed);
        }
        if data.is_empty() {
            return Ok(());
        }
        let permit = tokio::select! {
            biased;
            _ = &mut closed => return Err(AnyTlsError::StreamClosed),
            permit = Arc::clone(&self.writer.budget).acquire_owned() =>
                permit.map_err(|_| AnyTlsError::SessionClosed)?,
        };
        self.submit_data(data, permit)
    }

    fn submit_data(&self, data: Bytes, permit: OwnedSemaphorePermit) -> Result<()> {
        let mut state = self.write_state.lock().unwrap();
        if state.is_closed() {
            return Err(AnyTlsError::StreamClosed);
        }
        let submitted = self.writer.submit(WriteRequest::frame(
            Frame::data(self.id, data),
            Some(permit),
            None,
            None,
        ));
        if submitted.is_ok() {
            state.write_generation = state.write_generation.wrapping_add(1);
        }
        drop(state);
        self.writer
            .dispatch(submitted.map_err(|_| AnyTlsError::SessionClosed)?);
        Ok(())
    }

    /// One poll-write acquisition may be outside the lock at a time. Flush and
    /// close can invalidate it; even a granted permit must re-enter admission.
    fn poll_write_with<T>(
        &self,
        cx: &mut Context<'_>,
        count: usize,
        submit: impl FnOnce(&mut Option<OwnedSemaphorePermit>) -> Option<WakeBits>,
        done: T,
    ) -> Poll<std::io::Result<T>> {
        loop {
            let mut current_waker = Some(cx.waker().clone());
            let (mut permits, generation, old_waker) = {
                let mut state = self.write_state.lock().unwrap();
                if state.is_closed() {
                    return Poll::Ready(Err(write_closed()));
                }
                let Some(permits) = state.permits.take() else {
                    let old_waker = std::mem::replace(&mut state.waker, current_waker);
                    drop(state);
                    drop(old_waker);
                    return Poll::Pending;
                };
                (permits, state.acquire_generation, state.waker.take())
            };
            drop(old_waker);
            let acquired = permits.poll_acquire_many(cx, count as u32);
            let mut state = self.write_state.lock().unwrap();
            if state.acquire_generation != generation {
                drop(state);
                drop(acquired);
                drop(permits);
                continue;
            }
            state.permits = Some(permits);
            let contender = state.waker.take();
            let result = match acquired {
                Poll::Pending => {
                    state.waker = current_waker.take();
                    drop(state);
                    Poll::Pending
                }
                Poll::Ready(None) => {
                    drop(state);
                    Poll::Ready(Err(write_closed()))
                }
                Poll::Ready(mut permit) => {
                    let submitted = submit(&mut permit);
                    if submitted.is_some() {
                        state.write_generation = state.write_generation.wrapping_add(1);
                    }
                    drop(state);
                    drop(permit);
                    match submitted {
                        Some(wake) => {
                            self.writer.dispatch(wake);
                            Poll::Ready(Ok(done))
                        }
                        None => Poll::Ready(Err(write_closed())),
                    }
                }
            };
            if let Some(waker) = contender {
                waker.wake();
            }
            return result;
        }
    }

    pub fn poll_write_data(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = buf.len().min(MAX_FRAME_PAYLOAD);
        self.poll_write_with(
            cx,
            1,
            |permit| {
                self.writer.submit_data_batch(|queue| {
                    queue.push_back(WriteRequest::frame(
                        Frame::data(self.id, Bytes::copy_from_slice(&buf[..len])),
                        permit.take(),
                        None,
                        None,
                    ));
                })
            },
            len,
        )
    }

    /// Framing headroom this stream asks callers to reserve ahead of each
    /// [`poll_write_bytes_data`](Self::poll_write_bytes_data) slot: the
    /// 7-byte frame header
    /// ([`Command` | stream id | length]). The relay reads it once per
    /// direction and leads every fill with that many zeros; the stream
    /// overlays the header in place, turning one fill into ONE
    /// contiguous wire image with no payload copy.
    pub fn want_write_headroom(&self) -> usize {
        HEADER_OVERHEAD_SIZE
    }

    /// Owned-buffer counterpart of `poll_write_data` behind the relay's
    /// `WriteBytes` probe: the caller's `BytesMut` region becomes the
    /// frame payload via `split_to` — no `copy_from_slice`, no second
    /// allocation.
    ///
    /// The `Option` slot stays the caller's staging area per the
    /// `WriteBytes` contract: `Poll::Ready(Ok)` leaves it `None` once
    /// every chunk was queued — a slot needing more frames than the
    /// whole writer budget instead leaves a `Some` remainder for
    /// re-presentation (the continuation below re-prefixes it, so the
    /// headroom check stays unambiguous); `Poll::Pending` leaves the
    /// buffer untouched for the caller to re-present — permit
    /// acquisition is all-or-nothing BEFORE the slot is taken, so a
    /// re-presented slot is always either the caller's or that
    /// fresh-prefixed remainder.
    ///
    /// Headroom contract: when the slot begins with
    /// `HEADER_OVERHEAD_SIZE` zero bytes — what a caller honouring
    /// [`want_write_headroom`](Self::want_write_headroom) reserves —
    /// the first frame's header is written into that prefix and the
    /// whole `[header | payload]` image is queued as one contiguous
    /// `Bytes` (`WriteRequest::Wire`); a slot without the reserved
    /// prefix takes the per-frame `Frame::data` path. A slot larger
    /// than `MAX_FRAME_PAYLOAD` drains as several frames under one
    /// poll, one budget permit each — ordering is the session queue's
    /// FIFO.
    pub fn poll_write_bytes_data(
        &self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        let Some(b) = bytes.as_ref() else {
            return Poll::Ready(if self.is_closed() {
                Err(write_closed())
            } else {
                Ok(())
            });
        };
        if b.is_empty() {
            if self.is_closed() {
                return Poll::Ready(Err(write_closed()));
            }
            bytes.take();
            return Poll::Ready(Ok(()));
        }
        // Caller-reserved framing space? A complying caller's slot leads
        // with `HEADER_OVERHEAD_SIZE` zeros (the relay puts them ahead
        // of every read); a bare-payload slot falls back to per-frame
        // headers — a WriteBytes-contract violation that still works but
        // forfeits the contiguous path (the conn's `poll_write_bytes`
        // debug_asserts it; the fallback stays legal for direct Stream
        // callers, which tests deliberately exercise).
        let headroom = if b.len() >= HEADER_OVERHEAD_SIZE
            && b[..HEADER_OVERHEAD_SIZE].iter().all(|v| *v == 0)
        {
            HEADER_OVERHEAD_SIZE
        } else {
            0
        };
        let payload_len = b.len() - headroom;
        // One permit per emitted frame, acquired atomically before the
        // slot is taken: `Pending` leaves the caller's buffer exactly as
        let frames_needed = payload_len
            .div_ceil(MAX_FRAME_PAYLOAD)
            .clamp(1, QUEUED_FRAMES);
        let mut remainder = BytesMut::new();
        std::task::ready!(self.poll_write_with(
            cx,
            frames_needed,
            |permit| {
                self.writer.submit_data_batch(|queue| {
                    let mut rest = bytes.take().expect("slot checked non-empty");
                    let permit = permit.as_mut().expect("admission acquired frame permits");
                    for index in 0..frames_needed {
                        let one = permit.split(1).expect("one permit per frame");
                        if index == 0 && headroom > 0 {
                            let take = headroom + payload_len.min(MAX_FRAME_PAYLOAD);
                            let mut image = rest.split_to(take);
                            let plen = (take - headroom) as u16;
                            image[0] = u8::from(Command::Push);
                            image[1..5].copy_from_slice(&self.id.to_be_bytes());
                            image[5..7].copy_from_slice(&plen.to_be_bytes());
                            queue.push_back(WriteRequest::Wire {
                                wire: image.freeze(),
                                _permit: Some(one),
                                completion: None,
                            });
                        } else {
                            let take = rest.len().min(MAX_FRAME_PAYLOAD);
                            let chunk = rest.split_to(take);
                            queue.push_back(WriteRequest::frame(
                                Frame::data(self.id, chunk.freeze()),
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
            // Only reachable for a slot needing > QUEUED_FRAMES frames
            // (>4 MiB): put back the undrained remainder behind a fresh
            // reserved prefix so it satisfies the same slot contract on
            // the next poll — the headroom check above stays sound
            // whether the slot is the caller's or this continuation.
            let mut pending = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + remainder.len());
            pending.extend_from_slice(&[0u8; HEADER_OVERHEAD_SIZE]);
            pending.extend_from_slice(&remainder);
            *bytes = Some(pending);
        }
        Poll::Ready(Ok(()))
    }

    pub fn poll_flush_data(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut state = self.write_state.lock().unwrap();
        if matches!(
            state.close,
            WriteClose::Aborted | WriteClose::LocalFinRejected
        ) {
            return Poll::Ready(Err(write_closed()));
        }
        let generation = state.write_generation;
        let acquire = state.retire_acquisition(PollSemaphore::new(Arc::clone(&self.writer.budget)));
        let (completion, submitted, superseded) = match &state.flush {
            Some((covered, completion)) if *covered == generation => {
                (Arc::clone(completion), None, None)
            }
            _ => {
                let completion = WriteCompletion::new();
                let submitted =
                    self.writer
                        .submit(WriteRequest::Flush(Some(FlushCommitToken::new(
                            Arc::clone(&completion),
                            Err(AnyTlsError::SessionClosed),
                        ))));
                let superseded = state.flush.replace((generation, Arc::clone(&completion)));
                (completion, Some(submitted), superseded)
            }
        };
        drop(state);
        if let Some(submitted) = submitted {
            match submitted {
                Ok(wake) => self.writer.dispatch(wake),
                Err(request) => drop(request),
            }
        }
        drop(superseded);
        acquire.dispatch();
        completion.poll(cx, |result| {
            clone_result(result).map_err(std::io::Error::other)
        })
    }

    pub fn poll_shutdown_data(&self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.close();
        let commit = match &self.write_state.lock().unwrap().close {
            WriteClose::LocalFinQueued(commit) => Some(Arc::clone(commit)),
            WriteClose::Peer => None,
            _ => return Poll::Ready(Err(write_closed())),
        };
        match commit {
            Some(commit) => commit.poll(cx, |committed| {
                if *committed {
                    Ok(())
                } else {
                    Err(write_closed())
                }
            }),
            None => self.poll_flush_data(cx),
        }
    }
}

fn write_closed() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "AnyTLS write side closed")
}

impl Stream {
    /// `&self` read entry shared by `AsyncRead for Stream` and
    /// `AsyncRead for Arc<Stream>` — every state item it touches is
    /// already behind a mutex, so the only difference is how
    /// `pending_read` is reached (`lock()` here, `get_mut()` was
    /// possible on the `&mut` path; the critical section is a bare
    /// get-or-insert plus one poll either way).
    fn poll_read_data(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Fast path — uncontended: `try_lock` borrows the reader and
        // drives `StreamReader::poll_read` straight into `buf`. Zero
        // allocation, no boxed future; the B4 `Bytes` leftover feeds
        // the caller directly. (The old code rebuilt a `Box::pin`d
        // read future + a `vec![0; remaining]` scratch on EVERY poll,
        // Pending included, then dropped both.)
        if let Ok(mut guard) = self.reader.try_lock() {
            return Pin::new(&mut *guard).poll_read(cx, buf);
        }

        // Contended — an `&self` reader path holds the mutex. Ride one
        // stored `lock_owned` future across polls: `OwnedMutexGuard` is
        // `'static`, so the future can live on `self` until the mutex
        // is free, and the waker is registered once with the mutex's
        // wait queue rather than re-armed every poll.
        let mut pending = self.pending_read.lock().unwrap();
        let fut = pending.get_or_insert_with(|| {
            let reader = Arc::clone(&self.reader);
            Box::pin(async move { reader.lock_owned().await })
        });
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(mut guard) => {
                *pending = None;
                drop(pending);
                Pin::new(&mut *guard).poll_read(cx, buf)
            }
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().poll_read_data(cx, buf)
    }
}

/// `Arc<Stream>` as a relay-facing conn: the session's stream-accept
/// channel hands inbound listeners `Arc<Stream>`s and `Arc` is not a
/// fundamental type, so `AsyncRead`/`AsyncWrite` can't be implemented on
/// it directly — this newtype carries them. `Deref<Target = Stream>`
/// keeps `id()`/`close()`/`reader()` reachable; reads share the same
/// reader mutex the `Stream` impl drives; writes go through the same
/// `&self` enqueue path `Stream` itself uses.
#[derive(Clone)]
pub struct StreamIo(pub Arc<Stream>);

impl std::ops::Deref for StreamIo {
    type Target = Stream;
    fn deref(&self) -> &Stream {
        &self.0
    }
}

impl AsyncRead for StreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.0.poll_read_data(cx, buf)
    }
}

impl AsyncWrite for StreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0.poll_write_data(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.poll_flush_data(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.poll_shutdown_data(cx)
    }
}

/// The owned-`Bytes` write path the tunnel relay probes for: forwards to
/// [`Stream::poll_write_bytes_data`] so a relay fill becomes one frame
/// with the header overlaid in the caller's reserved headroom — no
/// per-frame `copy_from_slice`.
impl meow_common::WriteBytes for StreamIo {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<std::io::Result<()>> {
        self.0.poll_write_bytes_data(cx, bytes)
    }
    fn want_write_headroom(&self) -> usize {
        self.0.want_write_headroom()
    }
}

/// `ProxyConn` for the frame-multiplexed stream: NO `tcp_stream` (the
/// relay must never splice a muxed logical flow), `write_bytes` exposes
/// the headroom path above so inbound TCP relays batch zero-copy.
impl meow_common::ProxyConn for StreamIo {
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
        self.poll_write_data(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush_data(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_shutdown_data(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::stream_reader::{ClientDemuxMeter, client_receive_channel};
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
        for _ in 0..64 {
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
        for _ in 0..64 {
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
        for _ in 0..64 {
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
        let mut buf = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + 11);
        buf.extend_from_slice(&[0u8; HEADER_OVERHEAD_SIZE]);
        buf.extend_from_slice(b"hello world");
        let payload_ptr = buf[HEADER_OVERHEAD_SIZE..].as_ptr();
        let mut slot = Some(buf);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            stream.poll_write_bytes_data(&mut cx, &mut slot),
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
        let payload = vec![0x5Au8; MAX_FRAME_PAYLOAD + 5];
        let mut slot = Some(BytesMut::from(&payload[..]));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            stream.poll_write_bytes_data(&mut cx, &mut slot),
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
        let mut buf = BytesMut::with_capacity(HEADER_OVERHEAD_SIZE + MAX_FRAME_PAYLOAD + 3);
        buf.extend_from_slice(&[0u8; HEADER_OVERHEAD_SIZE]);
        buf.extend_from_slice(&vec![0x77u8; MAX_FRAME_PAYLOAD + 3]);
        let mut slot = Some(buf);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            stream.poll_write_bytes_data(&mut cx, &mut slot),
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
        // Exhaust the writer budget.
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..QUEUED_FRAMES {
            match stream.poll_write_data(&mut cx, b"x") {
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
            stream.poll_write_bytes_data(&mut cx, &mut slot),
            Poll::Pending
        ));
        let slot_ref = slot.as_ref().expect("slot stays Some on Pending");
        assert_eq!(&slot_ref[..], &buf_snapshot[..], "untouched for retry");
        // Drain one queued frame → retry must now succeed.
        let _ = rx.recv().await.unwrap();
        assert!(matches!(
            stream.poll_write_bytes_data(&mut cx, &mut slot),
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
                    stream.poll_write_data(&mut cx, b"a"),
                    Poll::Ready(Ok(1))
                )),
                "owned" => {
                    let mut data = Some(BytesMut::from(&b"\0\0\0\0\0\0\0a"[..]));
                    assert!(matches!(
                        stream.poll_write_bytes_data(&mut cx, &mut data),
                        Poll::Ready(Ok(()))
                    ));
                    assert!(data.is_none());
                }
                "flush" => assert!(stream.poll_flush_data(&mut cx).is_pending()),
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
            stream.submit_data(Bytes::from_static(b"late"), late),
            Err(AnyTlsError::StreamClosed)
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
            stream.submit_data(Bytes::from_static(b"rejected"), permit),
            Err(AnyTlsError::SessionClosed)
        ));
        assert_eq!(probe.state.load(Ordering::SeqCst), 0b1001);
        drop(waiter.await.unwrap());
        let mut data = Some(BytesMut::from(&vec![b'a'; MAX_FRAME_PAYLOAD + 1][..]));
        let pointer = data.as_ref().unwrap().as_ptr();
        assert!(matches!(
            stream.poll_write_bytes_data(&mut Context::from_waker(Waker::noop()), &mut data),
            Poll::Ready(Err(_))
        ));
        let data = data.unwrap();
        assert_eq!(data.as_ptr(), pointer);
        assert_eq!(data.len(), MAX_FRAME_PAYLOAD + 1);
        assert_eq!(budget.available_permits(), QUEUED_FRAMES);
    }

    #[tokio::test]
    async fn final3_changes_to_poll_semaphore_return_partial_grants_unlocked() {
        for action in ["flush", "close", "change count"] {
            let (stream, _rx) = stream();
            let stream = Arc::new(stream);
            let budget = &stream.writer.budget;
            let _held = Arc::clone(budget)
                .acquire_many_owned((QUEUED_FRAMES - 1) as u32)
                .await
                .unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let mut data = Some(BytesMut::from(&vec![b'a'; MAX_FRAME_PAYLOAD + 1][..]));
            assert!(
                stream
                    .poll_write_bytes_data(&mut cx, &mut data)
                    .is_pending()
            );
            assert_eq!(budget.available_permits(), 0);
            let probe = Arc::new(WriteStateProbe {
                stream: Arc::clone(&stream),
                state: AtomicUsize::new(0),
            });
            let waker = Waker::from(Arc::clone(&probe));
            let mut next = Box::pin(Arc::clone(budget).acquire_owned());
            assert!(
                next.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            match action {
                "flush" => assert!(stream.poll_flush_data(&mut cx).is_pending()),
                "close" => stream.close(),
                "change count" => assert!(stream.poll_write_data(&mut cx, b"x").is_pending()),
                _ => unreachable!(),
            }
            assert_eq!(
                probe.state.load(Ordering::SeqCst) & 0b1001,
                0b1001,
                "{action} returned a grant under an admission lock"
            );
            drop(next.await.unwrap());
        }
    }

    struct PendingReadProbe {
        stream: Arc<Stream>,
        state: AtomicUsize,
    }

    impl Wake for PendingReadProbe {
        fn wake(self: Arc<Self>) {
            self.state.store(
                if self.stream.pending_read.try_lock().is_ok() {
                    1
                } else {
                    2
                },
                Ordering::SeqCst,
            );
        }
    }

    #[tokio::test]
    async fn contended_read_releases_pending_lock_before_final_byte_wake() {
        let meter = Arc::new(ClientDemuxMeter::default());
        let (mark_tx, events, slot) = client_receive_channel(meter);
        let reader = StreamReader::new_client(1, events, Arc::clone(&slot));
        let (writer, _write_rx) = StreamWriter::channel();
        let stream = Arc::new(Stream::new(1, reader, writer).0);
        let mut noop_cx = Context::from_waker(Waker::noop());

        let held_reader = stream.reader().lock().await;
        let mut blocked_storage = [0u8; 1];
        let mut blocked_buf = ReadBuf::new(&mut blocked_storage);
        assert!(
            stream
                .poll_read_data(&mut noop_cx, &mut blocked_buf)
                .is_pending()
        );
        assert!(stream.pending_read.lock().unwrap().is_some());

        let delivery = slot
            .offer_and_mark(Bytes::from_static(b"x"), &mark_tx)
            .expect("empty client slot accepts one frame");
        let probe = Arc::new(PendingReadProbe {
            stream: Arc::clone(&stream),
            state: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut probe_cx = Context::from_waker(&waker);
        let wait = delivery.wait();
        tokio::pin!(wait);
        assert!(wait.as_mut().poll(&mut probe_cx).is_pending());

        drop(held_reader);
        assert!(
            stream.reader.try_lock().is_err(),
            "the queued owned lock must still own the reader mutex handoff"
        );
        let mut storage = [0u8; 1];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(matches!(
            stream.poll_read_data(&mut noop_cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"x");
        assert_eq!(
            probe.state.load(Ordering::SeqCst),
            1,
            "final-byte delivery wake ran while pending_read was still held"
        );
        assert!(stream.pending_read.lock().unwrap().is_none());
        assert!(wait.as_mut().poll(&mut noop_cx).is_ready());
    }

    async fn shutdown_waiters_observe_fin_not_old_flush(success: bool) {
        let (stream, mut rx) = stream();
        let stream = Arc::new(stream);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(stream.poll_flush_data(&mut cx).is_pending());
        let WriteRequest::Flush(Some(old_flush)) = rx.try_recv().ok().unwrap() else {
            panic!("expected ordinary flush");
        };
        let spawn_waiter = || {
            let stream = Arc::clone(&stream);
            let (armed, entered) = oneshot::channel();
            let task = tokio::spawn(async move {
                let mut armed = Some(armed);
                std::future::poll_fn(|cx| {
                    let result = stream.poll_shutdown_data(cx);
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
            matches!(stream.poll_shutdown_data(&mut cx), Poll::Ready(result) if result.is_ok() == success)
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
        assert!(stream.poll_flush_data(&mut cx).is_pending());
        let WriteRequest::Flush(Some(before_data)) = rx.try_recv().ok().unwrap() else {
            panic!("initial flush")
        };
        stream.send_data(Bytes::from_static(b"data")).await.unwrap();
        before_data.complete(Ok(()));
        assert!(
            stream.poll_flush_data(&mut cx).is_pending(),
            "completed flush cannot cover a newer PSH"
        );
        assert_eq!(frame(rx.try_recv().ok().unwrap()).cmd, Command::Push);
        let WriteRequest::Flush(Some(before_fin)) = rx.try_recv().ok().unwrap() else {
            panic!("PSH barrier")
        };
        stream.close();
        before_fin.complete(Ok(()));
        assert!(
            stream.poll_flush_data(&mut cx).is_pending(),
            "completed flush cannot cover a newer FIN"
        );
        assert!(stream.poll_shutdown_data(&mut cx).is_pending());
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
            stream.poll_shutdown_data(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(
            stream.poll_flush_data(&mut cx).is_pending(),
            "ordinary flush waits for its own marker"
        );
        after_fin.complete(Ok(()));
        assert!(matches!(
            stream.poll_flush_data(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(rx.try_recv().is_err());
    }
}
