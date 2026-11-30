//! Cancellation-safe admission to the session's single wire writer.

use crate::protocol::{Command, Frame, HEADER_OVERHEAD_SIZE};
use crate::session::stream::{FlushCommitToken, LocalFinCommitToken, WriteCompletion};
use crate::util::{AnyTlsError, Result};
use bytes::Bytes;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, oneshot};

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
// At most 64 data/control frames (about 4 MiB of payload) per session.
// FIN and flush markers bypass the budget so Drop never needs to spawn a task.
pub(crate) const QUEUED_FRAMES: usize = 64;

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
        _permit: Option<OwnedSemaphorePermit>,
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
    /// `Bytes` — produced by `Stream::poll_write_bytes_data` when the
    /// caller's slot carried the frame's headroom prefix. Skips the
    /// session's per-frame header+payload reassembly entirely: the batch
    /// writer moves it to the wire untouched.
    Wire {
        wire: Bytes,
        _permit: Option<OwnedSemaphorePermit>,
        completion: Option<oneshot::Sender<Result<()>>>,
    },
    Flush(Option<FlushCommitToken>),
}

impl WriteRequest {
    pub(crate) fn frame(
        frame: Frame,
        permit: Option<OwnedSemaphorePermit>,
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
}

struct FlushBarrier {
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
}

pub(crate) struct WriteReceiver(StreamWriter);

pub(crate) enum TryRecvError {
    Empty,
    Closed,
}

impl WriteReceiver {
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
    pub(crate) budget: Arc<Semaphore>,
    pending_controls: Arc<AtomicUsize>,
    pub(crate) control_notify: Arc<Notify>,
}

impl StreamWriter {
    pub(crate) fn channel() -> (Self, WriteReceiver) {
        let writer = Self {
            queue: Arc::new(Queue::default()),
            budget: Arc::new(Semaphore::new(QUEUED_FRAMES)),
            pending_controls: Arc::new(AtomicUsize::new(0)),
            control_notify: Arc::new(Notify::new()),
        };
        let receiver = WriteReceiver(writer.clone());
        (writer, receiver)
    }

    pub(crate) fn prepare_close(&self) -> Option<VecDeque<WriteRequest>> {
        let mut state = self.queue.state.lock().unwrap();
        if state.closed {
            return None;
        }
        state.closed = true;
        Some(std::mem::take(&mut state.requests))
    }

    pub(crate) fn dispatch_close(&self, requests: VecDeque<WriteRequest>) {
        self.budget.close();
        self.queue.ready.notify_one();
        drop(requests);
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
        drop(superseded);
        Ok(FlushSubmit { completion, wake })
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
        let permit = Arc::clone(&self.budget)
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

    /// Fire-and-forget admission: the identical budget permit + FIFO
    /// queueing as [`write_frame`](Self::write_frame), but resolves once
    /// the frame is queued — the single writer task completes the
    /// physical write in order. Used where the write+flush round-trip
    /// would only add latency (the stream-open SYN and address frames,
    /// matching anytls-go's enqueue semantics). A closed session still
    /// fails fast through the budget check.
    pub(crate) async fn enqueue_frame(&self, frame: Frame) -> Result<()> {
        if frame.data.len() > frame_payload_cap(frame.cmd) {
            return Err(AnyTlsError::Protocol(
                "frame payload exceeds u16 length".into(),
            ));
        }
        let permit = Arc::clone(&self.budget)
            .acquire_owned()
            .await
            .map_err(|_| AnyTlsError::SessionClosed)?;
        self.enqueue(WriteRequest::frame(frame, Some(permit), None, None))
    }
}
